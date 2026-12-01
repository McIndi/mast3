# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the rules of the crypto inventory on the normalized
records (step 8b): qualified ids, core rules on every kind of target,
product rules on their kinds only, the rule packs of the plugins, the
advice of a plugin, the missing facts, and the ids from before.
"""
import importlib
import inspect
import sys
import types
from datetime import datetime, timezone
from unittest import mock

from sqlalchemy import select, text

from mast import registry
from mast.crypto import rules, writer
from mast.crypto.rules import (
    ALIASES, RULES, Settings, baseline, cnsa, facts, pqc, qualified)
from mast.crypto import posture
from mast.crypto.models import CryptoException, CryptoFinding
from mast.jobs import db
from mast.testsuite.unit.test_mast_crypto_records import SHA, collected
from mast.testsuite.unit.test_mast_credentials import ADMIN, role_users
from mast.testsuite.unit.test_mast_jobs import SqliteCase

T0 = datetime(2026, 11, 23, 18, 0, tzinfo=timezone.utc)
ALL = Settings(disabled_packs=frozenset())


def linux(**kwargs):
    """A host (of the conformance plugin) with an expired certificate
    that its identity presents, a TLS server with TLS 1.0 on and no
    hybrid group, and a key file that is not read."""
    found = collected(collected_at=T0.isoformat(), **kwargs)
    found["kind"], found["collector"] = "host", "conformance.config"
    found["certificates"] = [{
        "asset": "c", "sha256": SHA, "key_alg": "RSA", "key_bits": 1024,
        "not_after": "2026-01-01T00:00:00+00:00",
        "subject": "CN=host.example"}]
    found["tls"] = [{"asset": "t", "protocols": ["TLSv1.0", "TLSv1.3"],
                     "groups": ["classical"], "source": "configured"}]
    found["relations"] = [r if r["target"] != "c" else
                          dict(r, type="presents")
                          for r in found["relations"]]
    return found


class RulesCase(SqliteCase):

    def setUp(self):
        super().setUp()
        role_users(self)
        rules.load()
        self.host = registry.add("h1", "host", "10.0.0.9").id

    def evaluate(self, found, settings=ALL):
        snapshot = writer.write(self.host, found)
        with mock.patch("mast.crypto.posture.settings",
                        return_value=settings):
            posture.evaluate(snapshot, now=T0, settings_=settings)
        return posture.findings_of([snapshot], now=T0)


class TestIds(RulesCase):

    def test_every_id_is_qualified_by_its_provider(self):
        from mast import plugins
        manifests = plugins.manifests()
        self.assertIn("conformance.weak-key", RULES)
        for rule_id, item in RULES.items():
            with self.subTest(rule=rule_id):
                provider, _, name = rule_id.partition(".")
                self.assertTrue(name)
                self.assertIn(provider, ("core",) + tuple(manifests))
                module = item.function.__module__
                if provider == "core":
                    self.assertTrue(module.startswith("mast.crypto.rules."))
                    self.assertIsNone(item.kinds)
                else:
                    # A rule of a plugin is in one of its rule packs, and
                    # applies to its kinds
                    manifest = manifests[provider]
                    self.assertIn(module, manifest.rule_packs)
                    self.assertTrue(item.kinds)
                    self.assertLessEqual(
                        set(item.kinds), {k.name for k in manifest.kinds})

    def test_the_ids_from_before(self):
        self.assertEqual(qualified("cert-expired"), "core.cert-expired")
        self.assertEqual(qualified(" not-saved "), "datapower.not-saved")
        self.assertEqual(qualified("core.tls13-off"), "core.tls13-off")
        # The new ids of core are rules; those of a plugin when it is
        # installed (DataPower's are checked in its tests)
        from mast import plugins
        for old, new in ALIASES.items():
            if new.partition(".")[0] in ("core",) + tuple(plugins.manifests()):
                self.assertIn(new, RULES, old)

    def test_the_core_rules_read_no_native_record(self):
        # The records of DataPower until step 8c, and the native columns
        native = (".objects", ".by_key", ".certs", ".files", ".uses",
                  ".used_by", ".crypto(", ".users(", "native", "attrs",
                  "class_", "object_of")
        for module in (baseline, pqc, cnsa, facts):
            source = inspect.getsource(module)
            for word in native:
                with self.subTest(module=module.__name__, word=word):
                    self.assertNotIn(word, source)

    def test_crypto_conf_and_exceptions_take_the_ids_from_before(self):
        conf = mock.MagicMock()
        conf.has_option.side_effect = lambda s, o: (s, o) == (
            "rules", "disabled")
        conf.get.return_value = "cert-expired, datapower.not-saved, " \
            "tls-old-protocol"
        with mock.patch("mast.config.get_config", return_value=conf):
            found = rules.settings()
        # The findings of tls-old-protocol are now of two rules
        self.assertEqual(found.disabled, frozenset(
            ("core.cert-expired", "datapower.not-saved",
             "core.tls-old-protocol", "datapower.tls-old-protocol")))
        exception = posture.add_exception(
            "tls13-off", "*", "Accepted until the upgrade", "30d", ADMIN, now=T0)
        self.assertEqual(exception["rule_id"], "core.tls13-off")


class TestKinds(RulesCase):

    def test_core_rules_run_on_a_linux_host(self):
        found = {(f["rule_id"], f["subject"]) for f in self.evaluate(linux())}
        for expected in [
                ("core.cert-expired", "/certificate/server.pem"),
                ("core.weak-rsa-key", "/certificate/server.pem"),
                ("core.tls-old-protocol", "/tls-server/nginx"),
                ("core.pqc-no-hybrid", "/tls-server/nginx"),
                ("core.pqc-classical-certificate",
                 "/certificate/server.pem"),
                ("core.cnsa-signature", "/certificate/server.pem")]:
            self.assertIn(expected, found)

    def test_no_rule_of_another_kind_runs_on_it(self):
        for finding in self.evaluate(linux()):
            self.assertTrue(finding["rule_id"].startswith("core."),
                            finding["rule_id"])

    def test_the_advice_of_another_kind_is_not_given_to_it(self):
        found = {f["rule_id"]: f for f in self.evaluate(linux())}
        self.assertNotIn("Protocols", found["core.tls-old-protocol"]["message"])
        self.assertNotIn("KEMAlgs",
                         found["core.pqc-no-hybrid"]["remediation"])

    def test_a_finding_points_to_its_asset(self):
        self.evaluate(linux())
        with db.session(write=False) as session:
            rows = session.scalars(select(CryptoFinding).where(
                CryptoFinding.rule_id == "core.cert-expired")).all()
        self.assertEqual(len(rows), 1)
        self.assertIsNotNone(rows[0].asset_id)

    def test_a_disabled_asset_still_used(self):
        found = linux()
        for asset in found["assets"]:
            if asset["key"] == "b":
                asset["state"] = "disabled"
        rule_ids = [f["rule_id"] for f in self.evaluate(found)]
        self.assertIn("core.disabled-in-use", rule_ids)


class TestFactsMissing(RulesCase):

    def missing(self, found):
        return [f for f in self.evaluate(found)
                if f["rule_id"] == "core.facts-missing"]

    def test_a_fact_that_a_rule_needs(self):
        found = linux()
        found["certificates"] = []
        for asset in found["assets"]:
            if asset["key"] == "c":
                asset["facts_missing"] = {"certificate": "unavailable"}
            if asset["key"] == "t":
                asset["facts_missing"] = {"groups": "unsupported"}
        found["tls"] = [{"asset": "t", "protocols": ["TLSv1.3"]}]
        missing = sorted((f["subject"], f["severity"], f["message"])
                         for f in self.missing(found))
        self.assertEqual(missing, [
            ("/certificate/server.pem", "info",
             "Not known for certificate server.pem: certificate (it could "
             "not be read)."),
            ("/tls-server/nginx", "info",
             "Not known for tls-server nginx: groups (the target does not "
             "give it).")])
        # It does not count against the score
        self.assertEqual(posture.score(self.missing(found), ALL),
                         posture.score([], ALL))

    def test_what_is_not_collected_or_not_needed(self):
        # The key file's algorithm is not collected on purpose, and no
        # rule needs the signature algorithms
        found = linux()
        for asset in found["assets"]:
            if asset["key"] == "t":
                asset["facts_missing"] = {
                    "signature_algorithms": "unsupported"}
        self.assertEqual(self.missing(found), [])

    def test_a_fact_of_a_rule_that_is_off(self):
        found = linux()
        for asset in found["assets"]:
            if asset["key"] == "t":
                asset["facts_missing"] = {"groups": "unsupported"}
        found["tls"] = [{"asset": "t", "protocols": ["TLSv1.3"]}]
        off = Settings(disabled_packs=frozenset(("pqc", "cnsa")))
        self.assertEqual([f for f in self.evaluate(found, off)
                          if f["rule_id"] == "core.facts-missing"], [])


class TestPacks(RulesCase):

    def test_a_rule_pack_of_a_plugin(self):
        module = types.ModuleType("mast_test_rule_pack")

        def define():
            @rules.rule("widgets.too-old", "low", "Too old", kinds=("widget",))
            def too_old(view):
                return ()
        module.__dict__["define"] = define
        manifest = mock.Mock(rule_packs=("mast_test_rule_pack",))
        self.addCleanup(RULES.pop, "widgets.too-old", None)
        self.addCleanup(rules._loaded.discard, "mast_test_rule_pack")
        real = importlib.import_module

        def imported(name):
            if name == "mast_test_rule_pack":
                return define()
            return real(name)
        with mock.patch.dict(sys.modules, {"mast_test_rule_pack": module}), \
                mock.patch("mast.plugins.manifests",
                           return_value={"widgets": manifest}), \
                mock.patch("importlib.import_module", side_effect=imported):
            rules.load()
        self.assertEqual(RULES["widgets.too-old"].kinds, ("widget",))
        self.assertFalse(RULES["widgets.too-old"].applies("host"))

    def test_a_rule_pack_that_names_another_provider(self):
        manifest = mock.Mock(rule_packs=("mast_test_rogue_pack",))

        real = importlib.import_module

        def define(name):
            if name != "mast_test_rogue_pack":
                return real(name)

            @rules.rule("core.not-mine", "low", "Not mine")
            def not_mine(view):
                return ()
        self.addCleanup(rules._loaded.discard, "mast_test_rogue_pack")
        with mock.patch("mast.plugins.manifests",
                        return_value={"rogue": manifest}), \
                mock.patch("importlib.import_module", side_effect=define):
            with self.assertRaises(ValueError) as caught:
                rules.load()
        self.assertIn("does not start with rogue", str(caught.exception))
        self.assertNotIn("core.not-mine", RULES)

    def test_the_manifest_checks_its_rule_packs(self):
        from mast import plugins
        self.assertIn("rule_packs", plugins._check.__code__.co_names +
                      tuple(inspect.getsource(plugins._check).split()))
        from mast.testsuite.conformance.plugin import manifest
        self.assertEqual(manifest.rule_packs,
                         ("mast.testsuite.conformance.rules",))


class TestMigration(SqliteCase):

    def test_the_ids_are_renamed_both_ways(self):
        with db.session() as session:
            session.add(CryptoException(
                rule_id="core.cert-expired", object_pattern="*",
                reason="r", expires_at=T0, created_by="a", created_at=T0))
        plain = db._create_engine(str(db.engine().url))
        self.addCleanup(plain.dispose)

        def rule_id():
            with plain.connect() as connection:
                return connection.execute(text(
                    "SELECT rule_id FROM crypto_exceptions")).scalar()
        db.downgrade("0002", plain)
        self.assertEqual(rule_id(), "cert-expired")
        db.upgrade(plain)
        self.assertEqual(rule_id(), "core.cert-expired")
