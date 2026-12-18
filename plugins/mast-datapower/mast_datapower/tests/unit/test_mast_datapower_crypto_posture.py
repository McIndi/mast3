# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the posture rules of the crypto inventory
(`mast.crypto.posture` and `mast.crypto.rules`).
Each rule has a test on a small snapshot made for it.
"""
import os
import tempfile
from datetime import datetime, timedelta, timezone
from unittest import mock

from sqlalchemy import select

from mast import jobs, registry
from mast.credentials import store as credentials
from mast.crypto import posture
from mast.crypto import rules
from mast_datapower.crypto import inventory
from mast_datapower.crypto.models import DETAILS
from mast.crypto.models import CryptoException, CryptoFinding, CryptoSnapshot
from mast.crypto.rules import Settings
from mast.jobs import db
from mast.jobs.auth import Forbidden, Principal
from mast.testsuite.unit.test_mast_credentials import ADMIN, role_users
from mast.testing import PluginCase, PostgresMixin
from mast.testsuite.unit.web_helpers import WebCase

T0 = datetime(2026, 11, 23, 18, 0, tzinfo=timezone.utc)
D = "app1"
OPERATOR = Principal("otto")
# What an operator of DataPower has
OPERATOR_GROUPS = ["viewer", "operator"]


def obj(cls, name, attrs=None, state="enabled", plaintext=False,
        running=True, saved=True, domain=D):
    return (domain, cls, name), {
        "admin_state": state, "attrs": {} if attrs is None else attrs,
        "has_plaintext_password": plaintext, "running": running,
        "saved": saved}


def cert(days=400, key_alg="RSA", key_bits=2048,
         sig_alg="sha256WithRSAEncryption", self_signed=False, subject=None,
         sha="a", at=T0):
    """A parsed certificate that expires `days` after `at`."""
    return {"sha256": sha * 64, "subject": subject or "CN=test",
            "issuer": "CN=test" if self_signed else "CN=CA",
            "serial": "1", "sig_alg": sig_alg, "key_alg": key_alg,
            "key_bits": key_bits, "curve": None,
            "not_before": (at - timedelta(days=10)).isoformat(),
            "not_after": (at + timedelta(days=days)).isoformat(),
            "sans": [], "self_signed": self_signed}


def snapshot(objects=(), certs=None, files=(), edges=(), problems=(),
             file_users=None):
    """What `inventory.collect` returns. Without `file_users`, as a
    snapshot from before MAST kept the users of each file."""
    found = {"firmware": "IDG.11.0.0.3", "spec_file": "etc/v11.0.0.3-C.xml",
             "method": DETAILS, "objects": dict(objects),
             "certs": dict(certs or {}), "files": list(files),
             "edges": set(edges), "problems": list(problems)}
    if file_users is not None:
        found["file_users"] = file_users
    return found


def certificate(name, filename=None, **kwargs):
    """A CryptoCertificate object and its parsed certificate."""
    return obj("CryptoCertificate", name,
               {"Filename": filename or "cert:///{}.pem".format(name),
                "PasswordAlias": "off"}), ((D, name), cert(**kwargs))


def baseline_only(case):
    """Turn off the pqc pack for the test `case`: the tests here count
    every finding of the baseline rules, and the pqc pack (tested in
    test_mast_datapower_crypto_pqc) would add its own."""
    off = Settings(disabled_packs=frozenset(("pqc", "cnsa")))
    for target in ("mast.crypto.posture.settings",
                   "mast.crypto.rules.settings"):
        patcher = mock.patch(target, return_value=off)
        patcher.start()
        case.addCleanup(patcher.stop)


class PostureCase(PluginCase):
    # The tests of the pqc pack set it to True
    pqc = False

    def setUp(self):
        super().setUp()
        self.as_user(ADMIN.name, ["admin"])
        self.as_user(OPERATOR.name, OPERATOR_GROUPS, roles=["operator"])
        if not self.pqc:
            baseline_only(self)
        registry.add("dp1", "datapower", "10.0.0.1")
        registry.add("dp2", "datapower", "10.0.0.2")

    def keep(self, collected, appliance="dp1", when=T0):
        return inventory.save(registry.by_name(appliance).id, collected, when)

    def findings(self, collected, appliance="dp1", rule=None, now=T0):
        """Keep `collected`, run the rules, and return `(rule, severity,
        subject)` of its findings (of `rule`, an id or a tuple of ids, if
        given)."""
        snapshot_id = self.keep(collected, appliance)
        posture.evaluate(snapshot_id, now=now)
        rules = (rule,) if isinstance(rule, str) else rule
        return sorted((f["rule_id"], f["severity"], f["subject"])
                      for f in posture.findings_of([snapshot_id], now=now)
                      if rules is None or f["rule_id"] in rules)


class TestCertificates(PostureCase):

    def test_expired(self):
        old, parsed = certificate("old", days=-3)
        ignored = obj("CryptoCertificate", "ignored",
                      {"Filename": "cert:///i.pem", "IgnoreExpiration": "on"})
        found = self.findings(snapshot(
            [old, ignored], dict([parsed, ((D, "ignored"), cert(days=-1))])),
            rule="core.cert-expired")
        self.assertEqual(found, [
            ("core.cert-expired", "critical", D + "/CryptoCertificate/ignored"),
            ("core.cert-expired", "critical", D + "/CryptoCertificate/old")])
        messages = [f["message"] for f in posture.findings_of(
            [s.id for s in self.snapshots()])]
        self.assertTrue(any("IgnoreExpiration is on" in m for m in messages))
        self.assertTrue(any("3 days before" in m for m in messages))

    def snapshots(self):
        with db.session(write=False) as session:
            return list(session.scalars(select(CryptoSnapshot)))

    def test_expiring_by_how_soon(self):
        items = [certificate(name, days=days, sha=name[-1]) for name, days in
                 (("c1", 10), ("c2", 45), ("c3", 80), ("c4", 120))]
        found = self.findings(snapshot([i[0] for i in items],
                                       dict(i[1] for i in items)),
                              rule="core.cert-expiring")
        self.assertEqual([(f[1], f[2].rsplit("/", 1)[1]) for f in found],
                         [("high", "c1"), ("low", "c3"), ("medium", "c2")])

    def test_the_thresholds_come_from_crypto_conf(self):
        item, parsed = certificate("c1", days=100)
        values = dict(Settings().values)
        values[("expiry", "low_days")] = 120
        with mock.patch.object(posture, "settings",
                               return_value=Settings(values)):
            found = self.findings(snapshot([item], dict([parsed])),
                                  rule="core.cert-expiring")
        self.assertEqual([f[1] for f in found], ["low"])

    def test_a_disabled_certificate_is_left_out(self):
        (key, item), parsed = certificate("off", days=-3)
        item["admin_state"] = "disabled"
        self.assertEqual(self.findings(snapshot([(key, item)], dict([parsed])),
                                       rule="core.cert-expired"), [])

    def test_short_rsa_key(self):
        weak, weak_cert = certificate("weak", key_bits=1024)
        ec, ec_cert = certificate("ec", key_alg="EC", key_bits=256, sha="b")
        found = self.findings(snapshot([weak, ec], dict([weak_cert, ec_cert])),
                              rule="core.weak-rsa-key")
        self.assertEqual(found, [("core.weak-rsa-key", "high",
                                  D + "/CryptoCertificate/weak")])

    def test_sha1_or_md5_signature(self):
        sha1, sha1_cert = certificate("sha1", sig_alg="sha1WithRSAEncryption")
        md5, md5_cert = certificate("md5", sig_alg="md5WithRSAEncryption",
                                    sha="b")
        ecdsa, ecdsa_cert = certificate("ecdsa", sig_alg="ecdsa-with-SHA1",
                                        sha="c")
        # A trust anchor's own signature is not checked by anybody
        root, root_cert = certificate("root", sig_alg="sha1WithRSAEncryption",
                                      self_signed=True, sha="d")
        found = self.findings(snapshot(
            [sha1, md5, ecdsa, root],
            dict([sha1_cert, md5_cert, ecdsa_cert, root_cert])),
            rule="core.weak-signature")
        self.assertEqual([f[2].rsplit("/", 1)[1] for f in found],
                         ["ecdsa", "md5", "sha1"])

    def test_self_signed_on_production(self):
        own, own_cert = certificate("own", self_signed=True)
        ca, ca_cert = certificate("ca", self_signed=True, sha="b")
        objects = [own, ca, obj("CryptoIdentCred", "idcred"),
                   obj("CryptoValCred", "valcred")]
        edges = {(D, "CryptoIdentCred", "idcred", "CryptoCertificate", "own",
                  "Certificate"),
                 (D, "CryptoValCred", "valcred", "CryptoCertificate", "ca",
                  "Certificate")}
        collected = snapshot(objects, dict([own_cert, ca_cert]), edges=edges)
        self.assertEqual(self.findings(collected,
                                       rule="core.self-signed-production"), [])
        registry.fleet_add("prod", "datapower", production=True, members=["dp2"])
        self.assertEqual(
            self.findings(collected, appliance="dp2",
                          rule="core.self-signed-production"),
            [("core.self-signed-production", "medium",
              D + "/CryptoCertificate/own")])


class TestTLS(PostureCase):

    def profile(self, name, state="enabled", **protocols):
        values = {"SSLv3": "off", "TLSv1d0": "off", "TLSv1d1": "off",
                  "TLSv1d2": "on", "TLSv1d3": "on"}
        values.update(protocols)
        return obj("SSLServerProfile", name, {"Protocols": values},
                   state=state)

    def test_old_protocols(self):
        found = self.findings(snapshot([
            self.profile("good"), self.profile("tls10", TLSv1d0="on"),
            self.profile("ssl3", SSLv3="on", TLSv1d1="on"),
            self.profile("off", TLSv1d0="on", state="disabled"),
            # An SNI server profile has its own protocols
            obj("SSLSNIServerProfile", "sni", {"Protocols": {
                "TLSv1d1": "on", "TLSv1d2": "on", "TLSv1d3": "on"}}),
            obj("CryptoProfile", "legacy", {"SSLOptions": {
                "Disable-SSLv2": "on", "Disable-SSLv3": "on",
                "Disable-TLSv1": "off", "Disable-TLSv1d1": "on"}}),
            obj("CryptoProfile", "strict", {"SSLOptions": {
                "Disable-SSLv2": "on", "Disable-SSLv3": "on",
                "Disable-TLSv1": "on", "Disable-TLSv1d1": "on"}})]),
            rule=("core.tls-old-protocol", "datapower.tls-old-protocol"))
        # A crypto profile is DataPower's: its rule reads SSLOptions
        self.assertEqual(
            [(f[0], f[1], f[2].rsplit("/", 1)[1]) for f in found],
            [("core.tls-old-protocol", "critical", "ssl3"),
             ("core.tls-old-protocol", "high", "sni"),
             ("core.tls-old-protocol", "high", "tls10"),
             ("datapower.tls-old-protocol", "high", "legacy")])
        message = [f for f in posture.findings_of(
            [s.id for s in TestCertificates.snapshots(self)])
            if f["name"] == "ssl3"][0]["message"]
        self.assertEqual(message, "SSL 3.0 and TLS 1.1 are enabled in "
                                  "Protocols.")

    def test_tls13_off_where_the_firmware_has_it(self):
        older = obj("SSLClientProfile", "older", {"Protocols": {
            "SSLv3": "off", "TLSv1d0": "off", "TLSv1d1": "off",
            "TLSv1d2": "on"}})
        found = self.findings(snapshot([
            self.profile("on"), self.profile("off13", TLSv1d3="off"), older,
            obj("SSLSNIServerProfile", "sni", {"Protocols": {
                "TLSv1d2": "on", "TLSv1d3": "off"}})]),
            rule="core.tls13-off")
        self.assertEqual(found, [("core.tls13-off", "low",
                                  D + "/SSLSNIServerProfile/sni"),
                                 ("core.tls13-off", "low",
                                  D + "/SSLServerProfile/off13")])


class TestPasswords(PostureCase):

    def test_in_use_and_left_over(self):
        found = self.findings(snapshot([
            obj("CryptoKey", "plain", {"PasswordAlias": "off"},
                plaintext=True),
            obj("CryptoKey", "both", {"PasswordAlias": "on", "Alias": {
                "class": "PasswordAlias", "name": "alias1"}}, plaintext=True),
            obj("CryptoKey", "alias", {"PasswordAlias": "on", "Alias": {
                "class": "PasswordAlias", "name": "alias1"}}),
            obj("CryptoCertificate", "pcert", {"PasswordAlias": "off"},
                plaintext=True),
            obj("CryptoKey", "nopass", {"PasswordAlias": "off"})]),
            rule=("datapower.plaintext-password",
                  "datapower.plaintext-password-unused"))
        self.assertEqual(found, [
            ("datapower.plaintext-password", "high", D + "/CryptoCertificate/pcert"),
            ("datapower.plaintext-password", "high", D + "/CryptoKey/plain"),
            ("datapower.plaintext-password-unused", "medium", D + "/CryptoKey/both")])
        leftover = [f for f in posture.findings_of(
            [s.id for s in TestCertificates.snapshots(self)])
            if f["rule_id"] == "datapower.plaintext-password-unused"][0]
        self.assertIn("alias1", leftover["message"])


class TestFiles(PostureCase):

    def file(self, name, location="cert:", domain=D):
        return {"domain": domain, "location": location, "name": name,
                "size": 1, "modified": None}

    def test_unused_files(self):
        objects = [
            obj("CryptoCertificate", "used", {"Filename": "cert:///used.pem"}),
            obj("CryptoKey", "shared", {"Filename": "sharedcert:///s.pem"},
                domain="other")]
        files = [self.file("cert:///used.pem"), self.file("cert:///old.pem"),
                 # Another domain's cert: does not count for app1
                 self.file("cert:///used.pem", domain="other"),
                 self.file("sharedcert:///s.pem", "sharedcert:", "default"),
                 self.file("sharedcert:///t.pem", "sharedcert:", "default"),
                 self.file("pubcert:///Root.pem", "pubcert:", "default"),
                 # The firmware's own, for the WebGUI
                 self.file("cert:///webgui-privkey.pem", domain="default"),
                 self.file("cert:///webgui-sscert.pem", domain="default")]
        found = self.findings(snapshot(objects, files=files),
                              rule="datapower.unused-file")
        self.assertEqual([f[2] for f in found], [
            "app1/cert:///old.pem", "default/sharedcert:///t.pem",
            "other/cert:///used.pem"])

    def test_any_object_that_names_a_file_uses_it(self):
        # An AAA policy with an LTPA key: not a crypto object, but it
        # uses the file
        files = [self.file("cert:///ltpa.key"), self.file("cert:///old.pem"),
                 self.file("sharedcert:///s.pem", "sharedcert:", "default")]
        users = {"cert:///ltpa.key": {D + "/AAAPolicy/sso"},
                 # The same name in another domain does not count
                 "cert:///old.pem": {"other/AAAPolicy/x"},
                 "sharedcert:///s.pem": {"other/CryptoKey/k"}}
        found = self.findings(snapshot(files=files, file_users=users),
                              rule="datapower.unused-file")
        self.assertEqual([f[2] for f in found], ["app1/cert:///old.pem"])

    def test_an_object_only_saved_does_not_use_a_file(self):
        # In the saved configuration only: the running one names nothing
        objects = [obj("CryptoCertificate", "gone",
                       {"Filename": "cert:///gone.pem"}, running=False)]
        found = self.findings(snapshot(
            objects, files=[self.file("cert:///gone.pem")], file_users={}),
            rule="datapower.unused-file")
        self.assertEqual([f[2] for f in found], ["app1/cert:///gone.pem"])

    def test_nothing_is_said_about_a_domain_not_read(self):
        files = [self.file("cert:///a.pem"),
                 self.file("cert:///b.pem", domain="other"),
                 self.file("sharedcert:///t.pem", "sharedcert:", "default")]
        found = self.findings(snapshot(files=files, problems=[
            {"domain": D, "problem": "AuthenticationFailure"}]),
            rule="datapower.unused-file")
        self.assertEqual([f[2] for f in found], ["other/cert:///b.pem"])


class TestConfiguration(PostureCase):

    def test_running_and_saved_differ(self):
        found = self.findings(snapshot([
            obj("CryptoKey", "same"),
            obj("CryptoKey", "changed", saved=False),
            obj("CryptoKey", "gone", running=False),
            obj("CryptoKey", "elsewhere", saved=False, domain="other")]),
            rule="datapower.not-saved")
        # One finding for each domain
        self.assertEqual([f[2] for f in found], [D, "other"])
        message = [f["message"] for f in posture.findings_of(
            [s.id for s in TestCertificates.snapshots(self)])
            if f["subject"] == D][0]
        self.assertEqual(message, "2 objects of the domain app1 differ from "
                                  "the saved configuration: CryptoKey "
                                  "changed, CryptoKey gone (saved, not "
                                  "running).")

    def test_a_disabled_object_still_referenced(self):
        objects = [obj("CryptoCertificate", "off", state="disabled"),
                   obj("CryptoCertificate", "off2", state="disabled"),
                   obj("CryptoIdentCred", "idcred"),
                   obj("CryptoIdentCred", "idcred-off", state="disabled")]
        edges = {(D, "CryptoIdentCred", "idcred", "CryptoCertificate", "off",
                  "Certificate"),
                 (D, "CryptoIdentCred", "idcred-off", "CryptoCertificate",
                  "off2", "Certificate")}
        found = self.findings(snapshot(objects, edges=edges),
                              rule="core.disabled-in-use")
        self.assertEqual(found, [("core.disabled-in-use", "medium",
                                  D + "/CryptoCertificate/off")])


class TestSelfChecks(PostureCase):

    def setUp(self):
        super().setUp()
        key_file = os.path.join(tempfile.mkdtemp(dir=self.tmp), "k")
        patcher = mock.patch("mast.jobs.config.credentials_key_file",
                             return_value=key_file)
        patcher.start()
        self.addCleanup(patcher.stop)

    def checks(self, now=None):
        return sorted((f["rule_id"], f["subject"])
                      for f in posture.self_check_findings(now=now))

    def test_the_setup_of_mast(self):
        registry.set_trust("dp2", "soma", "none")
        credentials.create("collector", "reader", "Read-0nly-pass", "collect",
                           ["dp1"], principal=ADMIN)
        credentials.create("changer", "admin", "Ch4nge-the-pass", "change",
                           ["dp1"], principal=ADMIN)
        # A collect credential that was never tested: MAST cannot know
        # whether it can write (a change credential is not asked)
        self.assertEqual(self.checks(), [("core.mast-collect-untested", "collector"),
                                         ("core.mast-tls-none", "dp2")])
        # A test that did not work does not tell either
        credentials.record_test("collector", False, principal=ADMIN)
        found = posture.self_check_findings()
        self.assertIn("its last test did not work", [
            f["message"] for f in found
            if f["rule_id"] == "core.mast-collect-untested"][0])
        # Nor does a test that worked but could not tell; it says so
        credentials.record_test("collector", True, principal=ADMIN)
        found = posture.self_check_findings()
        self.assertIn("its last test worked but could not tell", [
            f["message"] for f in found
            if f["rule_id"] == "core.mast-collect-untested"][0])
        credentials.record_test("collector", True, can_write=True,
                                principal=ADMIN)
        credentials.record_test("changer", True, can_write=True,
                                principal=ADMIN)
        self.assertEqual(self.checks(), [("core.mast-collect-can-write",
                                          "collector"),
                                         ("core.mast-tls-none", "dp2")])
        later = datetime.now(timezone.utc) + timedelta(days=181)
        self.assertEqual(
            [f for f in self.checks(later) if f[0] == "core.mast-credential-unused"],
            [("core.mast-credential-unused", "changer"),
             ("core.mast-credential-unused", "collector")])

    def test_a_tls_endpoint_of_any_kind(self):
        # Not only the XML management of an appliance: every TLS
        # endpoint that MAST connects to, of any kind of target
        registry.add("db1", "endpoint", "10.0.0.9",
                     attributes={"port": 5432})
        registry.set_trust("db1", "tls", "none")
        found = [f for f in posture.self_check_findings()
                 if f["rule_id"] == "core.mast-tls-none"]
        self.assertEqual([f["subject"] for f in found], ["db1"])
        self.assertIn("The TLS port of db1", found[0]["message"])

    def test_a_self_check_counts_in_the_score_of_its_appliance(self):
        self.keep(snapshot([obj("CryptoKey", "k")]), appliance="dp2")
        posture.evaluate(self.latest("dp2"))
        self.assertEqual(posture.summary()[registry.by_name("dp2").id]["score"],
                         100)
        registry.set_trust("dp2", "soma", "none")
        found = posture.summary()[registry.by_name("dp2").id]
        self.assertEqual((found["score"], found["counts"]["high"]), (85, 1))

    def latest(self, name):
        with db.session(write=False) as session:
            return posture.latest_snapshots(
                session, [registry.by_name(name).id])[registry.by_name(name).id]


class TestEvaluate(PostureCase):

    def test_a_failed_snapshot_has_no_findings(self):
        snapshot_id = inventory.save(registry.by_name("dp1").id, None, T0,
                                     error="RuntimeError: away")
        self.assertEqual(posture.evaluate(snapshot_id), 0)

    def test_again_replaces_what_was_found(self):
        item, parsed = certificate("old", days=-3)
        snapshot_id = self.keep(snapshot([item], dict([parsed])))
        posture.evaluate(snapshot_id, now=T0)
        posture.evaluate(snapshot_id, now=T0)
        self.assertEqual(len(posture.findings_of([snapshot_id])), 1)

    def test_a_rule_that_fails_does_not_stop_the_others(self):
        item, parsed = certificate("old", days=-3)
        snapshot_id = self.keep(snapshot([item], dict([parsed])))
        broken = rules.RULES["core.weak-rsa-key"]
        with mock.patch.object(broken, "function", side_effect=RuntimeError):
            with self.assertLogs("mast.crypto", "ERROR"):
                posture.evaluate(snapshot_id, now=T0)
        self.assertEqual([f["rule_id"] for f in posture.findings_of(
            [snapshot_id])], ["core.cert-expired"])

    def test_a_rule_turned_off(self):
        item, parsed = certificate("old", days=-3)
        with mock.patch.object(posture, "settings", return_value=Settings(
                disabled=frozenset({"core.cert-expired"}),
                disabled_packs=frozenset({"pqc", "cnsa"}))):
            self.assertEqual(self.findings(snapshot([item], dict([parsed]))),
                             [])

    def test_every_rule_has_a_title_and_a_description(self):
        rules._load()
        self.assertGreaterEqual(len(rules.RULES), 15)
        for item in rules.RULES.values():
            self.assertTrue(item.title and item.doc, item.id)
            self.assertIn(item.severity, rules.SEVERITIES)


class TestExceptions(PostureCase):

    def setUp(self):
        super().setUp()
        item, parsed = certificate("old", days=-3)
        self.snapshot_id = self.keep(snapshot(
            [item, obj("CryptoKey", "plain", {"PasswordAlias": "off"},
                       plaintext=True)], dict([parsed])))
        posture.evaluate(self.snapshot_id)

    def open_findings(self):
        return sorted(f["rule_id"] for f in posture.findings_of(
            [self.snapshot_id]) if not f["exception"])

    def test_an_exception_covers_its_findings(self):
        self.assertEqual(self.open_findings(),
                         ["core.cert-expired", "datapower.plaintext-password"])
        score = posture.summary()[registry.by_name("dp1").id]["score"]
        self.assertEqual(score, 100 - 40 - 15)
        found = posture.add_exception(
            "core.cert-expired", "ol*", "Replaced in the change of next week",
            "30d", ADMIN, appliance="dp1", domain=D)
        self.assertEqual((found["created_by"], found["expired"]),
                         (ADMIN.name, False))
        self.assertEqual(self.open_findings(), ["datapower.plaintext-password"])
        summary = posture.summary()[registry.by_name("dp1").id]
        self.assertEqual((summary["score"], summary["counts"]["excepted"]),
                         (85, 1))
        # Another appliance, domain or pattern: not covered
        for kwargs in ({"appliance": "dp2"}, {"domain": "other"},
                       {"pattern": "new*"}):
            posture.remove_exception(found["id"], ADMIN)
            values = dict({"appliance": "dp1", "domain": D, "pattern": "ol*"},
                          **kwargs)
            found = posture.add_exception(
                "core.cert-expired", values["pattern"],
                "Replaced in the change of next week", "30d", ADMIN,
                appliance=values["appliance"], domain=values["domain"])
            self.assertEqual(self.open_findings(),
                             ["core.cert-expired", "datapower.plaintext-password"], kwargs)

    def test_an_expired_exception_no_longer_applies(self):
        found = posture.add_exception(
            "datapower.plaintext-password", "*", "Being moved to an alias this week",
            "7d", ADMIN)
        self.assertEqual(self.open_findings(), ["core.cert-expired"])
        later = datetime.now(timezone.utc) + timedelta(days=8)
        self.assertEqual(sorted(f["rule_id"] for f in posture.findings_of(
            [self.snapshot_id], now=later) if not f["exception"]),
            ["core.cert-expired", "datapower.plaintext-password"])
        self.assertTrue([e for e in posture.list_exceptions(now=later)
                         if e["id"] == found["id"]][0]["expired"])
        # A new snapshot after the expiry is not covered either
        posture.evaluate(self.snapshot_id, now=later)
        with db.session(write=False) as session:
            self.assertIsNone(session.scalars(select(CryptoFinding).where(
                CryptoFinding.rule_id == "datapower.plaintext-password")).one()
                .exception_id)

    def test_removing_it_uncovers_the_findings(self):
        found = posture.add_exception(
            "datapower.plaintext-password", "plain", "Being moved to an alias this week",
            "2027-01-31", ADMIN)
        self.assertEqual(self.open_findings(), ["core.cert-expired"])
        posture.remove_exception(found["id"], ADMIN)
        self.assertEqual(self.open_findings(),
                         ["core.cert-expired", "datapower.plaintext-password"])
        with db.session(write=False) as session:
            self.assertEqual(session.scalars(select(CryptoException)).all(), [])

    def test_what_an_exception_needs(self):
        good = {"rule_id": "core.cert-expired", "object_pattern": "old",
                "reason": "Replaced in the change of next week",
                "expires": "30d", "principal": ADMIN}
        for change, text in (
                ({"principal": OPERATOR}, None),
                ({"rule_id": "nothing"}, "no rule"),
                ({"object_pattern": " "}, "pattern"),
                ({"reason": "because"}, "reason"),
                ({"expires": ""}, "expiry"),
                ({"expires": "soon"}, "expiry is a date"),
                ({"expires": "2020-01-01"}, "future"),
                ({"expires": "400d"}, "at most 365 days"),
                ({"expires": "2027-01-01T00:00:00"}, "time zone")):
            kwargs = dict(good, **change)
            expected = Forbidden if text is None else posture.ExceptionError
            with self.assertRaises(expected) as caught:
                posture.add_exception(**kwargs)
            if text:
                self.assertIn(text, str(caught.exception), change)
        with self.assertRaises(posture.ExceptionError):
            posture.add_exception(**dict(good, appliance="nothing"))
        with self.assertRaises(Forbidden):
            posture.remove_exception(1, OPERATOR)
        with self.assertRaises(posture.ExceptionError):
            posture.remove_exception(99, ADMIN)

    def test_a_date_ends_at_the_end_of_that_day(self):
        self.assertEqual(posture.expiry_of("2027-03-31"),
                         datetime(2027, 3, 31, 23, 59, 59, tzinfo=timezone.utc))
        self.assertEqual(posture.expiry_of("90d", now=T0),
                         T0 + timedelta(days=90))


class TestSummary(PostureCase):

    def test_score_and_nearest_expiry(self):
        soon, soon_cert = certificate("soon", days=20)
        late, late_cert = certificate("late", days=300, sha="b")
        off = obj("CryptoCertificate", "off", state="disabled")
        snapshot_id = self.keep(snapshot(
            [soon, late, off],
            dict([soon_cert, late_cert, ((D, "off"), cert(days=1, sha="c"))])))
        posture.evaluate(snapshot_id, now=T0)
        found = posture.summary(now=T0)
        self.assertEqual(list(found), [registry.by_name("dp1").id])
        mine = found[registry.by_name("dp1").id]
        self.assertEqual(mine["nearest_expiry"]["name"], "soon")
        self.assertEqual((mine["score"], mine["counts"]["high"]), (85, 1))
        # A newer snapshot that failed does not hide the last good one
        inventory.save(registry.by_name("dp1").id, None, T0, error="away")
        self.assertEqual(posture.summary(now=T0)[registry.by_name("dp1").id]
                         ["snapshot_id"], snapshot_id)


class TestCommands(PostureCase):

    def setUp(self):
        super().setUp()
        item, parsed = certificate("old", days=-3)
        self.snapshot_id = self.keep(snapshot([item], dict([parsed])))

    def test_posture_runs_the_rules(self):
        result = posture.posture()
        rows = result.data()["rows"]
        self.assertEqual([r[:4] for r in rows],
                         [["dp1", "critical", "core.cert-expired",
                           D + "/CryptoCertificate/old"]])
        with self.assertRaises(Exception):
            posture.posture(snapshot=self.snapshot_id, appliances=["dp1"])
        with self.assertRaises(ValueError):
            posture.posture(appliances=["nothing"])

    def test_posture_and_export_read_only_the_targets_of_the_scope(self):
        from mast import permissions
        from mast.auth import users
        from mast.crypto import export
        users.add("dana", "a-long-password-3", [])
        permissions.add_set("dp2-crypto", [
            {"path": "mast/core/crypto-*", "allow": ["x"],
             "scope": {"all": True}},
            {"path": "mast/core/crypto-inventory", "allow": ["r"],
             "scope": {"targets": ["dp2"]}}])
        permissions.add_group("dp2-crypto", sets=["dp2-crypto"])
        permissions.add_member("dp2-crypto", "dana")
        dana = Principal("dana")
        out = self.tmp + "/x.csv"
        for command, params, said in (
                ("core.crypto-posture", {}, "no snapshot"),
                ("core.crypto-posture", {"snapshot": self.snapshot_id},
                 "no snapshot"),
                # Named, it is not there either (from the Codex review)
                ("core.crypto-posture", {"appliances": ["dp1"]},
                 "no appliance dp1"),
                ("core.crypto-export", {"format": "csv", "out_file": out},
                 "no snapshot"),
                ("core.crypto-export", {"format": "csv", "out_file": out,
                                        "snapshot": self.snapshot_id},
                 "no snapshot")):
            with self.subTest(command=command, params=params):
                job = jobs.submit(command, params, principal=dana)
                jobs.run_next("w1")
                info = jobs.get(job)
                self.assertEqual(info.status, jobs.FAILED, info.error)
                self.assertIn(said, info.error)
        self.assertEqual(export.load(readable=set()), [])
        self.assertEqual(len(export.load()), 1)

    def test_exceptions_through_the_queue(self):
        self.as_user("ada", ["admin"])
        self.as_user("otto", OPERATOR_GROUPS, roles=["operator"])
        from mast.jobs.auth import Forbidden
        posture.evaluate(self.snapshot_id)
        job = jobs.submit("core.crypto-exception-add", {
            "rule": "core.cert-expired", "pattern": "old", "expires": "30d",
            "reason": "Replaced in the change of next week"},
            principal=Principal("ada"))
        jobs.run_next("w1")
        self.assertEqual(jobs.get(job).status, jobs.SUCCEEDED, jobs.get(job).error)
        self.assertEqual(jobs.result(job).data["rows"][0][1], "core.cert-expired")
        self.assertTrue(posture.findings_of([self.snapshot_id])[0]["exception"])
        # An operator may not: it is refused before it is queued
        with self.assertRaisesRegex(Forbidden, "crypto-exception-add"):
            jobs.submit("core.crypto-exception-add", {
                "rule": "core.cert-expired", "pattern": "x", "expires": "30d",
                "reason": "Replaced in the change of next week"},
                principal=OPERATOR)
        listed = posture.exceptions()
        self.assertEqual(len(listed.data()["rows"]), 1)
        removed = posture.exception_remove(id=int(listed.data()["rows"][0][0]))
        self.assertEqual(removed.data()["rows"], [])

    def test_the_rules(self):
        rows = posture.list_rules().data()["rows"]
        self.assertIn(["core.cert-expired", "baseline", "critical"],
                      [r[:3] for r in rows])
        # Here the pqc pack is off (baseline_only); the cnsa pack is off
        # by default
        self.assertEqual({r[1] for r in rows if r[4] == "no"},
                         {"pqc", "cnsa"})
        self.assertTrue(all(r[4] == "yes" for r in rows
                            if r[1] in ("baseline", "mast")))

    def test_the_inventory_runs_the_rules(self):
        # mast crypto inventory evaluates each snapshot it keeps
        with mock.patch.object(posture, "evaluate", return_value=4) as run:
            from mast_datapower.tests.unit.test_mast_datapower_crypto_inventory import (
                FakeEnvironment)
            with mock.patch("mast_datapower.plugin_utils.params.Environment",
                            FakeEnvironment):
                result = inventory.inventory_appliance(appliances=["dp1"],
                                                       credentials=["u:p"],
                                                       request_delay=0)
        run.assert_called_once()
        self.assertEqual(result.data()["rows"][0][8], "4")


class TestExport(PostureCase):

    def test_the_findings_sheet(self):
        from mast.crypto import export
        item, parsed = certificate("old", days=-3)
        snapshot_id = self.keep(snapshot([item], dict([parsed])))
        posture.evaluate(snapshot_id)
        posture.add_exception("core.cert-expired", "old",
                              "Replaced in the change of next week", "30d",
                              ADMIN)
        found = export.rows(export.load())["Findings"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0][:5], ["dp1", D, D + "/CryptoCertificate/old",
                                        "core.cert-expired", "critical"])
        self.assertIn("Replaced in the change", found[0][7])


class TestExceptionsPostgres(PostgresMixin, TestExceptions):
    pass


class TestCryptoPage(WebCase):
    """The Crypto page and its API, as each role."""

    def setUp(self):
        super().setUp()
        role_users(self)
        baseline_only(self)
        self.key_file = os.path.join(tempfile.mkdtemp(dir=self.tmp), "k")
        patcher = mock.patch("mast.jobs.config.credentials_key_file",
                             return_value=self.key_file)
        patcher.start()
        self.addCleanup(patcher.stop)
        registry.add("dp1", "datapower", "10.0.0.1")
        registry.add("dp2", "datapower", "10.0.0.2")
        credentials.create("collector", "reader", "Read-0nly-pass", "collect",
                           ["dp1", "dp2"], principal=ADMIN)
        # Tested, and it can only read: no self-check finding
        credentials.record_test("collector", True, can_write=False,
                                principal=ADMIN)
        # The pages evaluate at the real time: the certificates expire
        # from it, not from T0
        now = datetime.now(timezone.utc)
        old, old_cert = certificate("old", days=-3, at=now)
        soon, soon_cert = certificate("soon", days=20, sha="b", at=now)
        objects = [old, soon, obj("CryptoIdentCred", "idcred"),
                   obj("SSLServerProfile", "server", {"Protocols": {
                       "TLSv1d0": "on", "TLSv1d2": "on", "TLSv1d3": "on"},
                       "Idcred": {"class": "CryptoIdentCred",
                                  "name": "idcred"}}),
                   obj("HTTPSSourceProtocolHandler", "https")]
        objects[-1][1]["attrs"] = None
        edges = {(D, "CryptoIdentCred", "idcred", "CryptoCertificate", "soon",
                  "Certificate"),
                 (D, "SSLServerProfile", "server", "CryptoIdentCred", "idcred",
                  "Idcred"),
                 (D, "HTTPSSourceProtocolHandler", "https", "SSLServerProfile",
                  "server", "SSLServerProfile")}
        files = [{"domain": D, "location": "cert:", "name": "cert:///x.pem",
                  "size": 10, "modified": None}]
        self.first = inventory.save(registry.by_name("dp1").id, snapshot(
            [old], dict([old_cert])), now - timedelta(days=1))
        posture.evaluate(self.first)
        self.second = inventory.save(registry.by_name("dp1").id, snapshot(
            objects, dict([old_cert, soon_cert]), files=files, edges=edges,
            file_users={}), now)
        posture.evaluate(self.second)

    def call(self, method, path, body=None, client=None):
        client = client or self.client
        return client.open("/api/v1" + path, method=method, json=body,
                           headers={"X-CSRF-Token": self.token(client)})

    def as_role(self, role):
        if role == "viewer":
            # These tests ask what a viewer of core alone may not do: the
            # viewer of every plugin runs the commands of DataPower that read
            from mast import permissions
            permissions.grant("viewer", "mast-viewer", providers=[])
        client = self.app.test_client()
        self.login(role, client=client)
        return client

    def asset_id(self, name):
        with db.session(write=False) as session:
            from mast.crypto.models import CryptoAsset
            return session.scalars(select(CryptoAsset.id).where(
                CryptoAsset.snapshot_id == self.second,
                CryptoAsset.name == name)).one()

    def test_a_user_reads_the_crypto_data_of_the_targets_of_its_scope(self):
        # A review found every view open to whoever may see the page
        from mast import permissions
        from mast.auth import users
        from mast.testsuite.unit.web_helpers import PASSWORD
        users.add("dana", PASSWORD, [])
        users.set_password("dana", PASSWORD, False)
        permissions.add_set("dp2-crypto", [
            {"path": "mast/core/crypto-posture", "allow": ["r", "x"]},
            {"path": "mast/core/crypto-inventory", "allow": ["r"],
             "scope": {"targets": ["dp2"]}}])
        permissions.add_group("dp2-crypto", sets=["dp2-crypto"])
        permissions.add_member("dp2-crypto", "dana")
        dana = self.as_role("dana")
        overview = self.call("GET", "/crypto/overview", client=dana).get_json()
        self.assertEqual([a["name"] for a in overview["appliances"]], ["dp2"])
        self.assertEqual((overview["expiring"], overview["exportable"]),
                         ([], False))
        self.assertEqual(self.call("GET", "/crypto/inventory",
                                   client=dana).get_json()["rows"], [])
        self.assertEqual(self.call("GET", "/crypto/findings",
                                   client=dana).get_json()["findings"], [])
        for path in ("/crypto/assets/{}".format(self.asset_id("soon")),
                     "/crypto/snapshots?appliance=dp1",
                     "/crypto/diff?from={}&to={}".format(self.first,
                                                         self.second),
                     "/crypto/export?format=csv"):
            with self.subTest(path=path):
                self.assertEqual(self.call("GET", path,
                                           client=dana).status_code, 404)
        # A viewer reads every target, as before
        viewer = self.as_role("viewer")
        self.assertEqual(self.call("GET", "/crypto/snapshots?appliance=dp1",
                                   client=viewer).status_code, 200)
        self.assertEqual(posture.readable_targets(Principal("dana")),
                         {registry.by_name("dp2").id})

    def test_the_page_and_its_files(self):
        self.login("viewer")
        page = self.client.get("/crypto").get_data(as_text=True)
        self.assertIn('href="/crypto"', page)
        for name, kind in (("crypto.js", "javascript"),
                           ("crypto.css", "text/css")):
            self.assertIn("/static/crypto/" + name, page)
            answer = self.client.get("/static/crypto/" + name)
            self.assertEqual(answer.status_code, 200, name)
            self.assertIn(kind, answer.content_type)

    def test_export_downloads_the_newest_snapshots(self):
        import csv
        import io
        import json
        import openpyxl
        self.login("viewer")
        page = self.client.get("/crypto").get_data(as_text=True)
        self.assertRegex(page, r"data-export-button>Export")
        self.assertIn('class="small text-body-secondary d-none" data-export-why', page)
        self.assertTrue(self.call("GET", "/crypto/overview").get_json()["exportable"])
        answer = self.client.get("/api/v1/crypto/export?format=cbom")
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.mimetype, "application/vnd.cyclonedx+json")
        self.assertRegex(answer.headers["Content-Disposition"],
                         r'^attachment; filename="crypto-inventory-\d{14}\.cdx\.json"$')
        names = {c["name"] for c in json.loads(answer.data)["components"]}
        # The newest snapshot, not the first one
        self.assertIn("soon", names)
        answer = self.client.get("/api/v1/crypto/export?format=xlsx")
        book = openpyxl.load_workbook(io.BytesIO(answer.data))
        self.assertEqual(book.sheetnames[:2], ["Summary", "Certificates"])
        answer = self.client.get("/api/v1/crypto/export?format=csv")
        found = list(csv.reader(io.StringIO(answer.get_data(as_text=True))))
        self.assertEqual(sorted(r[2] for r in found[1:]), ["old", "soon"])
        self.assertEqual(self.client.get("/api/v1/crypto/export?format=pdf").status_code, 400)

    def test_no_export_before_a_snapshot(self):
        from mast.crypto.models import CryptoSnapshot
        with db.session() as session:
            for row in session.scalars(select(CryptoSnapshot)):
                row.ok = False
        self.login("viewer")
        page = self.client.get("/crypto").get_data(as_text=True)
        self.assertRegex(page, r"data-export-button disabled>Export")
        self.assertIn('class="small text-body-secondary" data-export-why', page)
        self.assertFalse(self.call("GET", "/crypto/overview").get_json()["exportable"])
        answer = self.client.get("/api/v1/crypto/export?format=csv")
        self.assertEqual(answer.status_code, 404)
        self.assertIn("run the inventory", answer.get_json()["error"])

    def test_the_overview(self):
        self.as_role("viewer")    # a viewer of core alone
        self.login("viewer")
        answer = self.call("GET", "/crypto/overview").get_json()
        rows = {a["name"]: a for a in answer["appliances"]}
        self.assertIsNone(rows["dp2"]["last"])
        mine = rows["dp1"]
        self.assertEqual(mine["last"]["id"], self.second)
        self.assertEqual(mine["posture"]["nearest_expiry"]["name"], "old")
        # cert-expired (40), cert-expiring high (15), TLS 1.0 (15),
        # unused file (1)
        self.assertEqual(mine["posture"]["score"], 100 - 40 - 15 - 15 - 1)
        self.assertEqual([e["name"] for e in answer["expiring"]],
                         ["old", "soon"])
        self.assertEqual(answer["may"], {"run": False, "schedule": False,
                                         "exceptions": False})
        self.assertEqual(self.call("GET", "/crypto/overview",
                                   client=self.as_role("admin"))
                         .get_json()["may"],
                         {"run": True, "schedule": True, "exceptions": True})

    def test_the_inventory_and_one_object(self):
        self.login("viewer")
        rows = self.call("GET", "/crypto/inventory").get_json()["rows"]
        by_name = {r["name"]: r for r in rows}
        # The HTTPS handler only refers: not a row of the inventory
        self.assertNotIn("https", by_name)
        self.assertEqual(by_name["cert:///x.pem"]["kind"], "file")
        self.assertEqual(by_name["cert:///x.pem"]["used_by"], 0)
        self.assertEqual(by_name["server"]["detail"],
                         "TLS 1.0, TLS 1.2, TLS 1.3 · idcred")
        self.assertEqual(by_name["old"]["findings"], 1)
        found = self.call("GET", "/crypto/assets/{}".format(
            self.asset_id("soon"))).get_json()
        self.assertEqual(found["cert"]["subject"], "CN=test")
        self.assertEqual([u["name"] for u in found["used_by"]], ["idcred"])
        # What breaks: the idcred, its profile, the handler that uses it
        tree = found["breaks"]
        self.assertEqual(tree[0]["name"], "idcred")
        self.assertEqual(tree[0]["children"][0]["name"], "server")
        self.assertEqual(tree[0]["children"][0]["children"][0]["name"], "https")
        self.assertEqual([f["rule_id"] for f in found["findings"]],
                         ["core.cert-expiring"])
        self.assertEqual(self.call("GET", "/crypto/assets/999999")
                         .status_code, 404)
        # A TLS profile: its facts, and its configuration as it is
        server = self.call("GET", "/crypto/assets/{}".format(
            self.asset_id("server"))).get_json()
        self.assertEqual((server["role"], server["class"]),
                         ("tls-server", "SSLServerProfile"))
        self.assertEqual(server["tls"]["protocols"],
                         ["TLSv1.0", "TLSv1.2", "TLSv1.3"])
        self.assertIn("Protocols", server["native"])
        self.assertEqual(server["facts_missing"],
                         {"signature_algorithms": "unsupported"})

    def test_two_users_of_one_name_are_two(self):
        # A certificate named server in two domains, from one shared file
        shared = "sharedcert:///shared.pem"
        inventory.save(registry.by_name("dp2").id, snapshot(
            [obj("CryptoCertificate", "server", {"Filename": shared}),
             obj("CryptoCertificate", "server", {"Filename": shared},
                 domain="other")],
            files=[{"domain": "default", "location": "sharedcert:",
                    "name": shared, "size": 10, "modified": None}],
            file_users={}), datetime.now(timezone.utc))
        self.login("viewer")
        row, = [r for r in self.call("GET", "/crypto/inventory").get_json()[
            "rows"] if r["name"] == shared]
        self.assertEqual(row["used_by"], 2)
        self.assertEqual(row["users"], [
            "{}/CryptoCertificate/server".format(D),
            "other/CryptoCertificate/server"])

    def test_findings_and_exceptions(self):
        self.login("viewer")
        answer = self.call("GET", "/crypto/findings").get_json()
        self.assertEqual(sorted({f["rule_id"] for f in answer["findings"]}),
                         ["core.cert-expired", "core.cert-expiring", "core.tls-old-protocol",
                          "datapower.unused-file"])
        self.assertFalse(answer["may_manage"])
        body = {"rule_id": "datapower.unused-file", "object_pattern": "cert:///x.pem",
                "reason": "Kept for the rollback of next week",
                "expires": "30d", "appliance": "dp1", "domain": D}
        for role in ("viewer", "operator"):
            self.assertEqual(self.call("POST", "/crypto/exceptions", body,
                                       client=self.as_role(role))
                             .status_code, 403, role)
        admin = self.as_role("admin")
        self.assertEqual(self.call("POST", "/crypto/exceptions",
                                   dict(body, reason="no"), client=admin)
                         .status_code, 422)
        added = self.call("POST", "/crypto/exceptions", body, client=admin)
        self.assertEqual(added.status_code, 201, added.get_json())
        found = {f["rule_id"]: f for f in self.call(
            "GET", "/crypto/findings").get_json()["findings"]}
        self.assertEqual(found["datapower.unused-file"]["exception"]["created_by"],
                         "admin")
        listed = self.call("GET", "/crypto/exceptions").get_json()
        self.assertEqual(len(listed["exceptions"]), 1)
        exception_id = added.get_json()["id"]
        self.assertEqual(self.call("DELETE", "/crypto/exceptions/{}".format(
            exception_id)).status_code, 403)
        self.assertEqual(self.call("DELETE", "/crypto/exceptions/{}".format(
            exception_id), client=admin).status_code, 204)
        self.assertEqual(self.call("DELETE", "/crypto/exceptions/{}".format(
            exception_id), client=admin).status_code, 404)

    def test_the_history(self):
        self.login("viewer")
        answer = self.call("GET", "/crypto/snapshots?appliance=dp1").get_json()
        self.assertEqual([s["id"] for s in answer["snapshots"]],
                         [self.second, self.first])
        self.assertEqual(answer["snapshots"][0]["findings"]["critical"], 1)
        self.assertEqual(self.call("GET", "/crypto/snapshots?appliance=x")
                         .status_code, 404)
        diff = self.call("GET", "/crypto/diff?from={}&to={}".format(
            self.first, self.second)).get_json()
        self.assertEqual(sorted(a["name"] for a in diff["added"]),
                         ["idcred", "server", "soon"])
        self.assertEqual(diff["removed"], [])
        self.assertEqual(sorted(f["rule_id"] for f in diff["opened"]),
                         ["core.cert-expiring", "core.tls-old-protocol", "datapower.unused-file"])
        self.assertEqual(diff["closed"], [])
        other = inventory.save(registry.by_name("dp2").id, snapshot(), T0)
        self.assertEqual(self.call("GET", "/crypto/diff?from={}&to={}".format(
            self.first, other)).status_code, 422)
        self.assertEqual(self.call("GET", "/crypto/diff?from=x&to=1")
                         .status_code, 422)

    def test_running_and_scheduling_the_inventory(self):
        self.assertEqual(self.call("POST", "/crypto/run",
                                   {"credential": "collector"},
                                   client=self.as_role("viewer")).status_code,
                         403)
        operator = self.as_role("operator")
        self.assertEqual(self.call("POST", "/crypto/run", {},
                                   client=operator).status_code, 422)
        answer = self.call("POST", "/crypto/run", {"credential": "collector"},
                           client=operator)
        self.assertEqual(answer.status_code, 202, answer.get_json())
        job = jobs.get(answer.get_json()["job_id"])
        self.assertEqual((job.command, job.params["targets"]),
                         ("core.crypto-inventory", ["dp1", "dp2"]))
        self.assertEqual(self.call("POST", "/crypto/schedule",
                                   {"credential": "collector"},
                                   client=operator).status_code, 403)
        admin = self.as_role("admin")
        answer = self.call("POST", "/crypto/schedule",
                           {"credential": "collector", "hour": 3},
                           client=admin)
        self.assertEqual({k: answer.get_json()[k]
                          for k in ("schedule", "cron", "enabled")},
                         {"schedule": "crypto-inventory",
                          "cron": "0 3 * * *", "enabled": True})
        self.assertEqual(self.call("POST", "/crypto/schedule",
                                   {"credential": "collector", "hour": 30},
                                   client=admin).status_code, 422)
        schedules = self.call("GET", "/crypto/overview", client=operator) \
            .get_json()["schedules"]
        self.assertEqual([(s["name"], s["credential"]) for s in schedules],
                         [("crypto-inventory", "collector")])
        # A viewer does not see the name of the credential
        self.assertIsNone(self.call("GET", "/crypto/overview",
                                    client=self.as_role("viewer"))
                          .get_json()["schedules"][0]["credential"])

    def test_an_endpoint_is_read_without_a_credential(self):
        registry.add("port1", "endpoint", "10.0.0.9",
                     attributes={"port": 8443})
        operator = self.as_role("operator")
        rows = {row["name"]: row for row in self.call(
            "GET", "/crypto/overview", client=operator)
            .get_json()["appliances"]}
        self.assertFalse(rows["port1"]["needs_credential"])
        self.assertEqual(rows["port1"]["credential"], "-")
        self.assertTrue(rows["dp1"]["needs_credential"])
        # "-": a job of its own, with no credential
        answer = self.call("POST", "/crypto/run", {"targets": {
            "dp1": "collector", "port1": "-"}}, client=operator)
        self.assertEqual(answer.status_code, 202, answer.get_json())
        found = {jobs.get(i).params["targets"][0]:
                 jobs.get(i).params.get("credential")
                 for i in answer.get_json()["job_ids"]}
        self.assertEqual(found, {"dp1": "collector", "port1": None})
        # Every day: the endpoints have a schedule of their own, by name
        answer = self.call("POST", "/crypto/schedule", {"targets": {
            "dp1": "collector", "port1": "-"}}, client=self.as_role("admin"))
        self.assertEqual(answer.status_code, 200, answer.get_json())
        from mast.jobs import schedules
        # Every endpoint was chosen: the schedule names none, so one that
        # is added later is read too
        self.assertEqual(
            schedules.get("crypto-endpoint-inventory").params["targets"], [])
        # A credential called endpoints has its own schedule, apart
        credentials.create("endpoints", "reader", "Read-0nly-pass",
                           "collect", ["dp1"], principal=ADMIN)
        answer = self.call("POST", "/crypto/schedule", {"targets": {
            "dp1": "endpoints", "port1": "-"}}, client=self.as_role("admin"))
        self.assertEqual(answer.status_code, 200, answer.get_json())
        self.assertEqual(schedules.get("crypto-inventory-endpoints").command,
                         "core.crypto-inventory")
        self.assertEqual(schedules.get("crypto-endpoint-inventory").command,
                         "core.crypto-collect-endpoint")

    def test_each_target_is_read_with_its_own_credential(self):
        # dp2 has a second credential, bound to it only (as a fleet of
        # another kind would have its own)
        credentials.create("dp2-reader", "reader", "Read-0nly-pass",
                           "collect", ["dp2"], principal=ADMIN)
        credentials.create("changer", "admin", "Ch4nge-pass-1", "change",
                           ["dp1", "dp2"], principal=ADMIN)
        operator = self.as_role("operator")
        rows = {row["name"]: row for row in self.call(
            "GET", "/crypto/overview", client=operator)
            .get_json()["appliances"]}
        # Only the credentials for collecting that are bound to it; the
        # only one is chosen, two are left to the user
        self.assertEqual((rows["dp1"]["credentials"],
                          rows["dp1"]["credential"]),
                         (["collector"], "collector"))
        self.assertEqual((rows["dp2"]["credentials"],
                          rows["dp2"]["credential"]),
                         (["collector", "dp2-reader"], None))
        self.assertEqual(rows["dp1"]["kind"], "datapower")
        # A viewer is not offered any
        self.assertIsNone(self.call("GET", "/crypto/overview",
                                    client=self.as_role("viewer"))
                          .get_json()["appliances"][0]["credentials"])
        # One job for each credential, with its targets
        answer = self.call("POST", "/crypto/run", {"targets": {
            "dp1": "collector", "dp2": "dp2-reader"}}, client=operator)
        self.assertEqual(answer.status_code, 202, answer.get_json())
        found = sorted((jobs.get(i).params["credential"],
                        jobs.get(i).params["targets"])
                       for i in answer.get_json()["job_ids"])
        self.assertEqual(found, [("collector", ["dp1"]),
                                 ("dp2-reader", ["dp2"])])
        # A target left without a credential is not read; none at all is
        # refused, and so is a credential that is not bound to it
        answer = self.call("POST", "/crypto/run", {"targets": {
            "dp1": "", "dp2": "collector"}}, client=operator)
        self.assertEqual(len(answer.get_json()["job_ids"]), 1)
        self.assertEqual(self.call("POST", "/crypto/run", {"targets": {
            "dp1": ""}}, client=operator).status_code, 422)
        self.assertEqual(self.call("POST", "/crypto/run", {"targets": [
            "dp1"]}, client=operator).status_code, 422)
        self.assertIn(self.call("POST", "/crypto/run", {"targets": {
            "dp1": "dp2-reader"}}, client=operator).status_code,
            (403, 422))
        # Every day: a schedule for each credential; the old one of every
        # target is turned off
        admin = self.as_role("admin")
        self.call("POST", "/crypto/schedule", {"credential": "collector"},
                  client=admin)
        answer = self.call("POST", "/crypto/schedule", {"targets": {
            "dp1": "collector", "dp2": "dp2-reader"}}, client=admin)
        self.assertEqual(answer.status_code, 200, answer.get_json())
        found = {s["name"]: s for s in self.call(
            "GET", "/crypto/overview", client=admin).get_json()["schedules"]}
        self.assertEqual(
            {name: (s["enabled"], s["credential"], s["targets"])
             for name, s in found.items()},
            {"crypto-inventory": (False, "collector", ["dp1", "dp2"]),
             "crypto-inventory-collector": (True, "collector", ["dp1"]),
             "crypto-inventory-dp2-reader": (True, "dp2-reader", ["dp2"])})
        # The schedule's choice comes back as the choice of each target
        rows = {row["name"]: row for row in self.call(
            "GET", "/crypto/overview", client=operator)
            .get_json()["appliances"]}
        self.assertEqual(rows["dp2"]["credential"], "dp2-reader")
        # Moving dp2 to the other credential turns its old schedule off
        self.call("POST", "/crypto/schedule", {"targets": {
            "dp1": "collector", "dp2": "collector"}}, client=admin)
        found = {s["name"]: s for s in self.call(
            "GET", "/crypto/overview", client=admin).get_json()["schedules"]}
        self.assertEqual(found["crypto-inventory-collector"]["targets"],
                         ["dp1", "dp2"])
        self.assertFalse(found["crypto-inventory-dp2-reader"]["enabled"])

    def test_a_daily_inventory_reads_the_targets_added_later(self):
        """A schedule of the page holds no list of targets: it reads the
        targets that its credential is bound to on the day it runs, but
        not those that the user read with another credential."""
        from mast.crypto.inventory import Inventory
        from mast.jobs import schedules
        credentials.create("dp2-reader", "reader", "Read-0nly-pass",
                           "collect", ["dp2"], principal=ADMIN)
        admin = self.as_role("admin")
        answer = self.call("POST", "/crypto/schedule", {"targets": {
            "dp1": "collector", "dp2": "dp2-reader"}}, client=admin)
        self.assertEqual(answer.status_code, 200, answer.get_json())
        params = schedules.get("crypto-inventory-collector").params
        self.assertEqual((params["targets"], params["exclude"]),
                         ([], ["dp2"]))
        # Next month: dp3, bound to the credential
        registry.add("dp3", "datapower", "10.0.0.3")
        credentials.rebind("collector", ["dp1", "dp2", "dp3"],
                           principal=ADMIN)
        self.assertEqual(Inventory(**params).targets, ["dp1", "dp3"])
        found = {s["name"]: s for s in self.call(
            "GET", "/crypto/overview", client=admin).get_json()["schedules"]}
        self.assertEqual(found["crypto-inventory-collector"]["targets"],
                         ["dp1", "dp3"])
        self.assertEqual(found["crypto-inventory-dp2-reader"]["targets"],
                         ["dp2"])
        # Its job reads dp3 too
        fired = schedules.fire_due([datetime(2026, 12, 5, 2, 0,
                                             tzinfo=timezone.utc)])
        job = jobs.get(fired["crypto-inventory-collector"])
        self.assertEqual(job.params["targets"], ["dp1", "dp3"])
        # One name to exclude, given as a string
        self.assertEqual(Inventory(credential="collector",
                                   exclude="dp1").targets, ["dp2", "dp3"])
        # A chosen target that the credential is no longer bound to is
        # refused, not left out without a word
        credentials.rebind("collector", ["dp1", "dp2"], principal=ADMIN)
        answer = self.call("POST", "/crypto/schedule", {"targets": {
            "dp1": "collector", "dp3": "collector"}}, client=admin)
        self.assertEqual(answer.status_code, 422)
        self.assertIn("not bound to the appliance dp3",
                      answer.get_json()["error"])
        credentials.rebind("collector", ["dp1", "dp2", "dp3"],
                           principal=ADMIN)
        # Of every target, with the credential alone: those it is bound to
        self.call("POST", "/crypto/schedule", {"credential": "collector"},
                  client=admin)
        params = schedules.get("crypto-inventory").params
        self.assertEqual(params["targets"], [])
        self.assertEqual(Inventory(**params).targets, ["dp1", "dp2", "dp3"])

    def test_the_pqc_readiness_of_the_overview(self):
        from mast.crypto import probe
        dp1 = registry.by_name("dp1").id
        probe.save(dp1, self.second, "10.0.0.1", 443, {
            "ok": True, "offers": {"X25519MLKEM768": True}}, T0)
        probe.save(dp1, self.second, "10.0.0.1", 5550, {
            "ok": True, "offers": {"X25519MLKEM768": None}}, T0)
        probe.save(dp1, self.second, "10.0.0.1", 9090, {"ok": False}, T0)
        found = self.call("GET", "/crypto/overview",
                          client=self.as_role("viewer")).get_json()["pqc"]
        self.assertEqual(len(found), 1)
        item = found[0]
        self.assertEqual((item["appliance"], item["support"]),
                         ("dp1", "control"))
        # The server profile has TLS 1.0 and 1.2 on and no KEMAlgs: the
        # default of 11.0.0.3 negotiates the hybrid
        self.assertEqual(item["profiles"], {"total": 1, "hybrid": 1, "down": 0})
        self.assertEqual({k: item["peers"][k] for k in
                          ("probed", "hybrid", "unknown")},
                         {"probed": 2, "hybrid": 1, "unknown": 1})

    def test_the_support_of_a_kind_without_a_hook(self):
        # A collector that says nothing of the software: not known
        from mast.crypto import inventory as core_inventory
        from mast.plugins import Collector
        quiet = ("acme", Collector("acme.c", ("datapower",), "acme.collect"))
        with mock.patch.object(core_inventory, "collector_of",
                               return_value=quiet):
            found = self.call("GET", "/crypto/overview",
                              client=self.as_role("viewer")).get_json()["pqc"]
        self.assertEqual({(i["support"], i["support_text"]) for i in found},
                         {("unknown", "not known for this kind of target")})
        # A hook that fails, or says a level that is not one: not known
        for hook in (mock.Mock(side_effect=ValueError("no")),
                     mock.Mock(return_value=("all", "everything"))):
            with mock.patch.object(core_inventory, "collector_of",
                                   return_value=("acme", Collector(
                                       "acme.c", ("datapower",),
                                       "acme.collect", support="x:y"))), \
                    mock.patch("mast.roots.load", return_value=hook):
                found = self.call("GET", "/crypto/overview",
                                  client=self.as_role("viewer")).get_json()
            self.assertEqual({i["support"] for i in found["pqc"]},
                             {"unknown"})

    def test_a_profile_whose_groups_are_not_known_is_not_counted(self):
        # A proxy profile: its groups are not read (a JSON null)
        inventory.save(registry.by_name("dp2").id, snapshot([
            obj("SSLServerProfile", "server", {"Protocols": {
                "TLSv1d2": "on", "TLSv1d3": "on"}}),
            obj("SSLProxyProfile", "proxy", {"Direction": "forward"})]),
            datetime.now(timezone.utc))
        found = {i["appliance"]: i for i in self.call(
            "GET", "/crypto/overview",
            client=self.as_role("viewer")).get_json()["pqc"]}
        self.assertEqual(found["dp2"]["profiles"],
                         {"total": 1, "hybrid": 1, "down": 0})

    def test_the_key_exchange_of_a_profile(self):
        self.login("viewer")
        item = self.client.get("/api/v1/crypto/assets/{}".format(
            self.asset_id("server"))).get_json()
        # 11.0.0.3 with no KEMAlgs: the hybrid group and the classical ones
        self.assertEqual(item["tls"]["groups"],
                         ["X25519MLKEM768", "classical"])
        self.assertIsNone(self.client.get("/api/v1/crypto/assets/{}".format(
            self.asset_id("soon"))).get_json()["tls"])

    def test_probing_and_scheduling_the_probe(self):
        from mast.crypto import probe
        probe.save(registry.by_name("dp1").id, self.second, "10.0.0.1", 443, {
            "ok": True, "protocol": "TLSv1.3", "group": "X25519MLKEM768",
            "offers": {"X25519MLKEM768": True}, "notes": {}, "chain": [],
            "target": {"kind": "management", "name": "XML management"}}, T0)
        viewer = self.as_role("viewer")
        answer = self.call("GET", "/crypto/probes", client=viewer).get_json()
        self.assertEqual([(r["appliance"], r["port"], r["group"])
                          for r in answer["results"]],
                         [("dp1", 443, "X25519MLKEM768")])
        self.assertEqual(answer["may"], {"run": False, "schedule": False})
        self.assertEqual(self.call("POST", "/crypto/probe", {},
                                   client=viewer).status_code, 403)
        operator = self.as_role("operator")
        answer = self.call("POST", "/crypto/probe", {}, client=operator)
        self.assertEqual(answer.status_code, 202, answer.get_json())
        job = jobs.get(answer.get_json()["job_id"])
        self.assertEqual((job.command, job.params["appliances"]),
                         ("core.crypto-probe", ["dp1", "dp2"]))
        self.assertEqual(self.call("POST", "/crypto/probe-schedule", {},
                                   client=operator).status_code, 403)
        answer = self.call("POST", "/crypto/probe-schedule", {},
                           client=self.as_role("admin"))
        self.assertEqual(answer.get_json(), {"schedule": "crypto-probe",
                                             "cron": "0 3 * * 0",
                                             "enabled": True})
        self.assertEqual([s["name"] for s in self.call(
            "GET", "/crypto/probes", client=operator).get_json()["schedules"]],
            ["crypto-probe"])
        # It probes the targets of the day it runs
        from mast.jobs import schedules
        self.assertEqual(schedules.get("crypto-probe").params["appliances"],
                         [])
        # One of an earlier version, with the targets of its day, gets
        # them back when it is turned on again
        db_params = dict(schedules.get("crypto-probe").params,
                         appliances=["dp1"])
        from mast.jobs.models import Schedule
        with db.session() as session:
            session.scalars(select(Schedule).where(
                Schedule.name == "crypto-probe")).one().params = db_params
        self.call("POST", "/crypto/probe-schedule", {},
                  client=self.as_role("admin"))
        self.assertEqual(schedules.get("crypto-probe").params["appliances"],
                         [])

    def test_the_status_shows_the_posture(self):
        """The Targets page and the page of a target show the posture
        next to the health, to the users who may read the crypto
        inventory of the target."""
        self.login("viewer")
        rows = {s["target"]: s for s in self.client.get(
            "/api/v1/status").get_json()["statuses"]}
        self.assertIsNone(rows["dp2"]["crypto"])
        self.assertEqual(rows["dp1"]["crypto"]["score"], 29)
        self.assertEqual(rows["dp1"]["crypto"]["nearest_expiry"]["name"],
                         "old")
        one = self.client.get("/api/v1/status/dp1").get_json()
        self.assertEqual(one["crypto"]["score"], 29)
        page = self.client.get("/targets/dp1").get_data(as_text=True)
        self.assertIn("<dt>Crypto posture</dt>", page)
        # The status, but not the crypto inventory
        from mast import permissions
        from mast.auth import users
        from mast.testsuite.unit.web_helpers import PASSWORD
        users.add("status-only", PASSWORD, [])
        users.set_password("status-only", PASSWORD, False)
        permissions.add_set("status-only", [
            {"path": "mast/core/list-status", "allow": ["r", "x"]},
            {"path": "mast/core/show-status", "allow": ["r", "x"]},
            {"path": "mast/core/read-status", "allow": ["r"],
             "scope": {"all": True}},
            {"path": "mast/core/list-targets", "allow": ["x"],
             "scope": {"all": True}}])
        permissions.add_group("status-only", sets=["status-only"])
        permissions.add_member("status-only", "status-only")
        self.login("status-only")
        rows = {s["target"]: s for s in self.client.get(
            "/api/v1/status").get_json()["statuses"]}
        self.assertIsNone(rows["dp1"]["crypto"])
        page = self.client.get("/targets/dp1").get_data(as_text=True)
        self.assertIn("mast-health-", page)
        self.assertNotIn("<dt>Crypto posture</dt>", page)

