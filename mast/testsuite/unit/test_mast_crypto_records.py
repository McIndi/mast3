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
Unit tests for the normalized records of the crypto inventory (step 8a):
`mast.crypto.records`, core's writer (`mast.crypto.writer`) and the
records of DataPower (`mast.datapower.crypto.normalize`), on what the
DataPower 11.0.0.3 container of `mast/testsuite/data/crypto` answered.
"""
import os
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy import inspect as sa_inspect, select, text

from mast import registry
from mast.crypto import writer
from mast.crypto.models import (
    CryptoAsset, CryptoCertificate, CryptoEndpoint, CryptoKeyDetails,
    CryptoRelation, CryptoTLS)
from mast.crypto.records import Collected
from mast.datapower.crypto import inventory, normalize
from mast.crypto.models import CryptoSnapshot
from mast.jobs import db, schemas
from mast.testsuite.integration.crypto_lab import (
    ALIAS_PASSWORD, PLAINTEXT_PASSWORD)
from mast.testsuite.unit.test_mast_datapower_crypto_inventory import (
    DOMAIN, T0, FakeAppliance)
from mast.testsuite.unit.test_mast_jobs import PostgresMixin, SqliteCase

SHA = "a" * 64


def collected(**kwargs):
    """A small Collected of a Linux host: a listener, its TLS server, an
    identity of a certificate and a key file, and a CA bundle."""
    found = {
        "kind": "linux", "collector": "linux.files",
        "collector_version": "4.0.0",
        "assets": [
            {"key": "l", "role": "listener", "name": "nginx:443",
             "state": "up"},
            {"key": "t", "role": "tls-server", "name": "nginx"},
            {"key": "i", "role": "identity", "name": "server"},
            {"key": "c", "role": "certificate", "name": "server.pem"},
            {"key": "k", "role": "private-key", "name": "server.key",
             "facts_missing": {"algorithm": "not collected"}},
            {"key": "b", "role": "trust-store", "name": "ca-bundle.crt",
             "native_class": "pem-bundle", "native": {"certificates": 140}},
        ],
        "certificates": [{"asset": "c", "sha256": SHA, "key_alg": "RSA",
                          "key_bits": 2048,
                          "not_after": "2027-01-01T00:00:00+00:00"}],
        "keys": [{"asset": "k", "location": "file", "certificate": "c",
                  "path": "/etc/ssl/server.key", "owner": "root",
                  "group": "root", "mode": "0640", "size": 1704}],
        "tls": [{"asset": "t", "protocols": ["TLSv1.3"],
                 "source": "observed"}],
        "endpoints": [{"asset": "l", "address": "0.0.0.0", "port": 443,
                       "tls": "t"}],
        "relations": [
            {"source": "l", "target": "t", "type": "uses"},
            {"source": "t", "target": "i", "type": "presents"},
            {"source": "i", "target": "c", "type": "contains"},
            {"source": "i", "target": "k", "type": "contains"},
            {"source": "t", "target": "b", "type": "trusts"},
        ],
    }
    found.update(kwargs)
    return found


class TestCollected(SqliteCase):

    def refused(self, **kwargs):
        with self.assertRaises(ValidationError) as caught:
            Collected.model_validate(collected(**kwargs))
        return str(caught.exception)

    def test_a_good_one(self):
        found = Collected.model_validate(collected())
        self.assertEqual(found.completeness(), "complete")
        partial = Collected.model_validate(collected(problems=[
            {"scope": "/etc/pki", "reason": "Permission denied"}]))
        self.assertEqual(partial.completeness(), "partial")

    def test_what_is_refused(self):
        assets = collected()["assets"]
        cases = {
            "Two assets have the key": dict(assets=assets + [assets[0]]),
            "not a role": dict(assets=assets + [
                {"key": "x", "role": "credential", "name": "x"}]),
            "not a state": dict(assets=assets + [
                {"key": "x", "role": "file", "name": "x", "state": "on"}]),
            "is missing": dict(assets=assets + [
                {"key": "x", "role": "file", "name": "x",
                 "facts_missing": {"size": "secret"}}]),
            "it has no certificates": dict(certificates=[
                {"asset": "k", "sha256": SHA}]),
            "which is not there": dict(relations=[
                {"source": "l", "target": "nowhere", "type": "uses"}]),
            "not a relation": dict(relations=[
                {"source": "l", "target": "t", "type": "likes"}]),
            "not a tls-server": dict(endpoints=[
                {"asset": "l", "port": 443, "tls": "c"}]),
            "not a certificate": dict(keys=[
                {"asset": "k", "certificate": "b"}]),
            "has two tls": dict(tls=[{"asset": "t"}, {"asset": "t"}]),
            "where a key lives": dict(keys=[
                {"asset": "k", "location": "safe"}]),
            "pattern": dict(keys=[{"asset": "k", "mode": "rw-r-----"}]),
            "Extra inputs": dict(passwords=["x"]),
        }
        for words, kwargs in cases.items():
            with self.subTest(words=words):
                self.assertIn(words, self.refused(**kwargs))


class TestWriter(SqliteCase):

    def setUp(self):
        super().setUp()
        self.target = registry.add("h1", "datapower", "10.0.0.1").id

    def rows(self, model, snapshot):
        with db.session(write=False) as session:
            return list(session.scalars(select(model).where(
                model.snapshot_id == snapshot)))

    def test_a_snapshot_is_kept(self):
        snapshot = writer.write(self.target, collected(), job_id="j1")
        with db.session(write=False) as session:
            row = session.get(CryptoSnapshot, snapshot)
            self.assertEqual(
                (row.kind, row.collector, row.collector_version,
                 row.completeness, row.ok, row.job_id),
                ("linux", "linux.files", "4.0.0", "complete", True, "j1"))
        assets = {a.name: a for a in self.rows(CryptoAsset, snapshot)}
        self.assertEqual(len(assets), 6)
        self.assertEqual(assets["ca-bundle.crt"].native,
                         {"certificates": 140})
        self.assertEqual(assets["server.key"].facts_missing,
                         {"algorithm": "not collected"})
        key, = self.rows(CryptoKeyDetails, snapshot)
        self.assertEqual((key.mode, key.owner, key.group, key.certificate_id),
                         ("0640", "root", "root", assets["server.pem"].id))
        endpoint, = self.rows(CryptoEndpoint, snapshot)
        self.assertEqual((endpoint.port, endpoint.tls_id),
                         (443, assets["nginx"].id))
        tls, = self.rows(CryptoTLS, snapshot)
        self.assertEqual((tls.protocols, tls.source),
                         (["TLSv1.3"], "observed"))
        certificate, = self.rows(CryptoCertificate, snapshot)
        self.assertEqual(certificate.not_after.year, 2027)
        self.assertEqual(sorted(r.type for r in
                                self.rows(CryptoRelation, snapshot)),
                         ["contains", "contains", "presents", "trusts",
                          "uses"])

    def test_partial_and_failed(self):
        partial = writer.write(self.target, collected(problems=[
            {"scope": "/etc/pki", "reason": "Permission denied"}]))
        failed = writer.write(self.target, None, error="SSH: refused",
                              kind="linux", collector="linux.files", at=T0)
        with db.session(write=False) as session:
            row = session.get(CryptoSnapshot, partial)
            self.assertEqual((row.completeness, row.problems), (
                "partial", [{"scope": "/etc/pki", "object": None,
                             "reason": "Permission denied"}]))
            row = session.get(CryptoSnapshot, failed)
            self.assertEqual(
                (row.completeness, row.ok, row.error, row.kind,
                 row.collected_at),
                ("failed", False, "SSH: refused", "linux", T0))
        self.assertEqual(self.rows(CryptoAsset, failed), [])

    def test_a_bad_one_keeps_nothing(self):
        with self.assertRaises(ValidationError):
            writer.write(self.target, collected(relations=[
                {"source": "l", "target": "x", "type": "uses"}]))
        with self.assertRaises(ValueError):
            writer.write(self.target, None)
        with db.session(write=False) as session:
            self.assertEqual(session.scalars(select(CryptoSnapshot)).all(), [])
            self.assertEqual(session.scalars(select(CryptoAsset)).all(), [])


class TestProbeTargets(SqliteCase):
    """The ports that the probe takes from a snapshot without a collector
    of the kind: each listener with a TLS server, and the TLS endpoints
    of the kind."""

    def test_the_listeners_and_the_endpoints_of_the_kind(self):
        from mast.crypto import probe
        target = registry.add("db1", "endpoint", "10.0.0.9",
                              attributes={"port": 5432})
        # Before a snapshot: the endpoint of the kind only
        found, snapshot = probe.targets_of(target)
        self.assertIsNone(snapshot)
        self.assertEqual([(h, p) for h, p, _ in found], [("10.0.0.9", 5432)])
        kept = writer.write(target.id, collected(
            assets=collected()["assets"] + [
                {"key": "p", "role": "listener", "name": "plain:80"},
                {"key": "o", "role": "listener", "name": "own:8443"},
                {"key": "d", "role": "listener", "name": "off:9443",
                 "state": "disabled"}],
            endpoints=[
                {"asset": "l", "address": "0.0.0.0", "port": 443,
                 "tls": "t"},
                # No TLS: not probed
                {"asset": "p", "address": "0.0.0.0", "port": 80},
                {"asset": "o", "address": "10.9.9.9", "port": 8443,
                 "tls": "t"},
                {"asset": "d", "address": "0.0.0.0", "port": 9443,
                 "tls": "t"}]))
        found, snapshot = probe.targets_of(target)
        self.assertEqual(snapshot, kept)
        self.assertEqual(sorted((h, p, w["kind"], w.get("name"))
                                for h, p, w in found), [
            ("10.0.0.9", 443, "listener", "nginx:443"),
            ("10.0.0.9", 5432, "management", "The TLS port"),
            ("10.9.9.9", 8443, "listener", "own:8443")])


class TestWriterPostgres(PostgresMixin, TestWriter):
    pass


class TestOlderTables(SqliteCase):
    """Core migration 0004 (step 8c): the snapshots from before the
    normalized records go, with their findings; the older tables go; the
    exceptions stay. The downgrade makes the tables again, empty."""

    def test_the_upgrade_and_the_downgrade(self):
        target = registry.add("dp1", "datapower", "10.0.0.1").id
        new = writer.write(target, collected(), at=T0)
        plain = db._create_engine(
            db.engine().url.render_as_string(hide_password=False))
        self.addCleanup(plain.dispose)
        db.downgrade("0003", plain)

        def run(sql, **values):
            if plain.dialect.name == "sqlite":
                # Without the datetime adapter of sqlite3, which is
                # deprecated
                values = {k: v.isoformat(" ") if hasattr(v, "isoformat")
                          else v for k, v in values.items()}
            with plain.begin() as connection:
                return connection.execute(text(sql), values)
        run("INSERT INTO crypto_snapshots (appliance_id, collected_at, ok) "
            "VALUES (:t, :at, :yes)", t=target, at=T0, yes=True)
        old = run("SELECT id FROM crypto_snapshots WHERE kind IS NULL"
                  ).scalar()
        run("INSERT INTO crypto_objects (snapshot_id, domain, class, name, "
            "running, saved, has_plaintext_password) VALUES "
            "(:s, 'd', 'CryptoKey', 'k', :yes, :yes, :no)", s=old, yes=True,
            no=False)
        run("INSERT INTO crypto_findings (snapshot_id, rule_id, severity, "
            "subject, message, remediation) VALUES "
            "(:s, 'core.cert-expired', 'critical', 'x', 'm', 'r')", s=old)
        run("INSERT INTO crypto_probe_results (snapshot_id, appliance_id, "
            "host, port, probed_at, result) VALUES "
            "(:s, :t, 'h', 443, :at, '{}')", s=old, t=target, at=T0)
        run("INSERT INTO crypto_exceptions (rule_id, object_pattern, reason, "
            "expires_at, created_by, created_at) VALUES ('core.cert-expired', "
            "'*', 'kept for the test', :at, 'a', :at)", at=T0)
        db.upgrade(plain)
        self.assertEqual(
            [r[0] for r in run("SELECT id FROM crypto_snapshots")], [new])
        self.assertEqual(run("SELECT COUNT(*) FROM crypto_findings").scalar(),
                         0)
        self.assertIsNone(run("SELECT snapshot_id FROM crypto_probe_results"
                              ).scalar())
        self.assertEqual(run("SELECT COUNT(*) FROM crypto_exceptions"
                             ).scalar(), 1)
        names = set(sa_inspect(plain).get_table_names())
        self.assertFalse(names & {"crypto_objects", "crypto_certs",
                                  "crypto_files", "crypto_edges"})
        self.assertNotIn("object_id", {c["name"] for c in sa_inspect(
            plain).get_columns("crypto_findings")})
        # Back: the tables are there again, empty
        db.downgrade("0003", plain)
        self.assertEqual(run("SELECT COUNT(*) FROM crypto_objects").scalar(),
                         0)
        self.assertIn("object_id", {c["name"] for c in sa_inspect(
            plain).get_columns("crypto_findings")})
        db.upgrade(plain)


    def test_the_cert_cache_is_datapower_s(self):
        # Core 0006 drops crypto_cert_cache, DataPower 0002 makes it;
        # each looks whether it is there, in either order, both ways
        plain = db._create_engine(
            db.engine().url.render_as_string(hide_password=False))
        self.addCleanup(plain.dispose)

        def there():
            return "crypto_cert_cache" in sa_inspect(plain).get_table_names()
        self.assertTrue(there())
        self.assertEqual(schemas.owners(plain)["datapower"][0],
                         "crypto_cert_cache")
        # Core back to 0005: the plugin keeps it (no second table); and
        # core up again does not drop the plugin's table
        db.downgrade("0005", plain)
        self.assertTrue(there())
        db.upgrade(plain)
        self.assertTrue(there())
        db.downgrade("0005", plain)
        # The plugin back to 0001: core at 0005 had it, but the
        # plugin's downgrade drops it
        db.downgrade("0001", plain, owner="datapower")
        self.assertFalse(there())
        # Core 0006 with no table, then the plugin makes it again
        db.upgrade(plain)
        self.assertTrue(there())
        self.assertEqual(schemas.revisions(plain),
                         {"core": "0006", "datapower": "0002"})

    def test_target_id_both_ways(self):
        # Core migration 0005: appliance_id is target_id, with its
        # foreign key and its index, and back
        plain = db._create_engine(
            db.engine().url.render_as_string(hide_password=False))
        self.addCleanup(plain.dispose)

        def shape(column):
            found = {}
            for table in ("crypto_snapshots", "crypto_probe_results"):
                inspector = sa_inspect(plain)
                found[table] = (
                    [f["name"] for f in inspector.get_foreign_keys(table)
                     if f["referred_table"] == "targets"],
                    [i["name"] for i in inspector.get_indexes(table)
                     if column in i["column_names"]])
            return found
        self.assertEqual(shape("target_id"), {
            "crypto_snapshots": (["fk_crypto_snapshots_target_id_targets"],
                                 ["ix_crypto_snapshots_target_at"]),
            "crypto_probe_results": (
                ["fk_crypto_probe_results_target_id_targets"],
                ["ix_crypto_probe_results_target_at"])})
        db.downgrade("0004", plain)
        self.assertEqual(shape("appliance_id")["crypto_snapshots"], (
            ["fk_crypto_snapshots_appliance_id_targets"],
            ["ix_crypto_snapshots_appliance_at"]))
        db.upgrade(plain)
        self.assertEqual(
            shape("target_id")["crypto_probe_results"][0],
            ["fk_crypto_probe_results_target_id_targets"])


class TestOlderTablesPostgres(PostgresMixin, TestOlderTables):
    pass


class TestDataPower(SqliteCase):
    """The records of the lab domain, as the collector keeps them."""

    def setUp(self):
        super().setUp()
        registry.add("dp1", "datapower", "10.0.0.1")
        etc = Path(os.environ["MAST_HOME"]) / "etc"
        self.found = inventory.collect(FakeAppliance(), delay=0,
                                       etc_dir=str(etc))
        self.snapshot = inventory.save(registry.by_name("dp1").id,
                                       self.found, T0, job_id="j1",
                                       started_at=T0)

    def assets(self):
        with db.session(write=False) as session:
            return {(a.scope, a.native_class, a.name): a for a in
                    session.scalars(select(CryptoAsset).where(
                        CryptoAsset.snapshot_id == self.snapshot))}

    def test_every_role_of_a_class_is_a_role(self):
        from mast.crypto.records import ROLES
        self.assertLessEqual(set(normalize.ROLES), set(inventory.CLASSES))
        self.assertLessEqual(set(normalize.ROLES.values()), set(ROLES))

    def test_the_snapshot(self):
        with db.session(write=False) as session:
            row = session.get(CryptoSnapshot, self.snapshot)
            self.assertEqual(
                (row.kind, row.collector, row.completeness, row.started_at,
                 row.facts["firmware"]),
                ("datapower", "datapower.config", "complete", T0,
                 "IDG.11.0.0.3"))
            # The older tables of DataPower are gone (step 8c): each
            # object is its asset, with its configuration as its native
            # record
            self.assertFalse(db.engine().dialect.has_table(
                session.connection(), "crypto_objects"))

    def test_the_roles(self):
        roles = {key[1:]: a.role for key, a in self.assets().items()
                 if key[0] == DOMAIN}
        for (native, name), role in {
                ("CryptoCertificate", "lab-ca"): "certificate",
                ("CryptoKey", "lab-server-key"): "private-key",
                ("CryptoIdentCred", "lab-idcred"): "identity",
                ("CryptoValCred", "lab-valcred"): "trust-store",
                ("PasswordAlias", "lab-alias"): "password",
                ("SSLServerProfile", "lab-server-profile"): "tls-server",
                ("SSLClientProfile", "lab-client-profile"): "tls-client",
                ("HTTPSSourceProtocolHandler", "lab-https"): "listener",
                ("File", "cert:///lab-server.crt"): "file"}.items():
            with self.subTest(name=name):
                self.assertEqual(roles[(native, name)], role)

    def test_the_relations(self):
        assets = self.assets()
        names = {a.id: "{}/{}".format(a.native_class, a.name)
                 for a in assets.values()}
        with db.session(write=False) as session:
            found = {(names[r.source_id], r.type, names[r.target_id], r.via)
                     for r in session.scalars(select(CryptoRelation).where(
                         CryptoRelation.snapshot_id == self.snapshot))}
        for relation in [
                ("HTTPSSourceProtocolHandler/lab-https", "uses",
                 "SSLServerProfile/lab-server-profile", "SSLServer"),
                ("SSLServerProfile/lab-server-profile", "presents",
                 "CryptoIdentCred/lab-idcred", "Idcred"),
                ("SSLClientProfile/lab-client-profile", "trusts",
                 "CryptoValCred/lab-valcred", "Valcred"),
                ("CryptoIdentCred/lab-idcred", "contains",
                 "CryptoKey/lab-server-key", "Key"),
                ("CryptoValCred/lab-valcred", "contains",
                 "CryptoCertificate/lab-ca", "Certificate"),
                ("CryptoCertificate/lab-server-cert", "stored-in",
                 "File/cert:///lab-server.crt", "Filename")]:
            with self.subTest(relation=relation):
                self.assertIn(relation, found)

    def test_the_details(self):
        assets = self.assets()
        key = assets[(DOMAIN, "CryptoKey", "lab-server-key")]
        cert = assets[(DOMAIN, "CryptoCertificate", "lab-server-cert")]
        server = assets[(DOMAIN, "SSLServerProfile", "lab-server-profile")]
        listener = assets[(DOMAIN, "HTTPSSourceProtocolHandler", "lab-https")]
        with db.session(write=False) as session:
            details = session.get(CryptoKeyDetails, key.id)
            parsed = session.get(CryptoCertificate, cert.id)
            tls = session.get(CryptoTLS, server.id)
            endpoint = session.get(CryptoEndpoint, listener.id)
        # The key of an identity is that of its certificate
        self.assertEqual(
            (details.location, details.certificate_id, details.algorithm,
             details.bits),
            ("file", cert.id, parsed.key_alg, parsed.key_bits))
        # The key that no identity pairs with a certificate
        old = assets[(DOMAIN, "CryptoKey", "lab-old-key")]
        self.assertEqual(old.facts_missing, {"algorithm": "unavailable"})
        self.assertEqual(tls.protocols, ["TLSv1.2", "TLSv1.3"])
        self.assertIn("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", tls.ciphers)
        self.assertIn("TLS_AES_256_GCM_SHA384", tls.ciphers)
        # 11.0.0.3 with no KEMAlgs: the hybrid group and the classical ones
        self.assertEqual(tls.groups, ["X25519MLKEM768", "classical"])
        self.assertTrue(tls.peer_authenticated)
        self.assertEqual(server.facts_missing,
                         {"signature_algorithms": "unsupported"})
        self.assertEqual((endpoint.address, endpoint.port, endpoint.tls_id),
                         ("0.0.0.0", 18443, server.id))
        self.assertEqual(server.native["attrs"]["Idcred"],
                         {"class": "CryptoIdentCred", "name": "lab-idcred"})

    def test_what_names_an_object_or_a_file(self):
        from mast.datapower.crypto.normalize import normalize
        found = dict(self.found, objects=dict(self.found["objects"]))
        key = (DOMAIN, "SSLServerProfile", "lab-server-profile")
        found["objects"][key] = dict(found["objects"][key], attrs=dict(
            found["objects"][key]["attrs"],
            Valcred={"class": "CryptoValCred", "name": "system-valcred"}))
        name = "cert:///lab-server.crt"
        found["file_users"] = {name: {DOMAIN + "/AAAPolicy/lab-aaa"}}
        collected = normalize(found)
        by_key = {a.key: a for a in collected.assets}
        # An object that the configuration names but has not
        missing = by_key[DOMAIN + "/CryptoValCred/system-valcred"]
        self.assertEqual((missing.role, missing.state, missing.state_reason),
                         ("trust-store", "unknown", "not in the configuration"))
        links = {(r.source, r.type, r.target) for r in collected.relations}
        self.assertIn((DOMAIN + "/SSLServerProfile/lab-server-profile",
                       "trusts", missing.key), links)
        # A certificate or a key that is named but not there is not read
        found["objects"][key]["attrs"]["Idcred"] = {
            "class": "CryptoIdentCred", "name": "gone-idcred"}
        idcred = (DOMAIN, "CryptoIdentCred", "lab-idcred")
        found["objects"][idcred] = dict(found["objects"][idcred], attrs=dict(
            found["objects"][idcred]["attrs"],
            Certificate={"class": "CryptoCertificate", "name": "gone-cert"},
            Key={"class": "CryptoKey", "name": "gone-key"}))
        by_key = {a.key: a for a in normalize(found).assets}
        self.assertEqual(by_key[DOMAIN + "/CryptoCertificate/gone-cert"]
                         .facts_missing, {"certificate": "unavailable"})
        self.assertEqual(by_key[DOMAIN + "/CryptoKey/gone-key"].facts_missing,
                         {"algorithm": "unavailable"})
        collected = normalize(found)
        links = {(r.source, r.type, r.target) for r in collected.relations}
        # Whatever names a file uses it
        self.assertEqual(by_key[DOMAIN + "/AAAPolicy/lab-aaa"].role, "service")
        self.assertIn((DOMAIN + "/AAAPolicy/lab-aaa", "uses",
                       "{}/file/{}".format(DOMAIN, name)), links)
        self.assertEqual(by_key["{}/file/{}".format(DOMAIN, name)]
                         .facts_missing, {})
        # Without the users of the files, whether one is used is not known
        del found["file_users"]
        collected = normalize(found)
        self.assertEqual({a.key: a for a in collected.assets}[
            "{}/file/{}".format(DOMAIN, name)].facts_missing,
            {"users": "unavailable"})

    def test_no_secret_is_kept(self):
        with db.engine().connect() as connection:
            for table in ("crypto_assets", "crypto_certificates",
                          "crypto_keys", "crypto_tls", "crypto_endpoints",
                          "crypto_relations", "crypto_snapshots"):
                dump = repr(connection.execute(
                    text("SELECT * FROM " + table)).fetchall())
                for secret in (PLAINTEXT_PASSWORD, ALIAS_PASSWORD,
                               "EncryptedPassword"):
                    self.assertNotIn(secret, dump, table)

    def test_a_domain_not_read_makes_it_partial(self):
        found = dict(self.found, problems=[
            {"domain": DOMAIN, "problem": "AuthenticationFailure"},
            {"location": "pubcert:", "problem": "away"}])
        snapshot = inventory.save(registry.by_name("dp1").id, found, T0)
        with db.session(write=False) as session:
            row = session.get(CryptoSnapshot, snapshot)
        self.assertEqual(row.completeness, "partial")
        self.assertEqual(row.problems, [
            {"scope": DOMAIN, "object": None,
             "reason": "AuthenticationFailure"},
            {"scope": "default", "object": "pubcert:", "reason": "away"}])


class TestDataPowerPostgres(PostgresMixin, TestDataPower):
    pass
