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
Unit tests of the records that the DataPower collector keeps
(mast_datapower.crypto.normalize, through core's writer), from the
crypto lab: moved from core's tests (step 14).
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
from mast_datapower.crypto import inventory, normalize
from mast.crypto.models import CryptoSnapshot
from mast.jobs import db, schemas
from mast_datapower.tests.integration.crypto_lab import (
    ALIAS_PASSWORD, PLAINTEXT_PASSWORD)
from mast_datapower.tests.unit.test_mast_datapower_crypto_inventory import (
    DOMAIN, T0, FakeAppliance)
from mast.testsuite.unit.test_mast_jobs import PostgresMixin, SqliteCase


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
        from mast_datapower.crypto.normalize import normalize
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


class TestOlderTables(SqliteCase):
    """The table crypto_cert_cache, which DataPower's migrations keep."""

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
        found = schemas.revisions(plain)
        self.assertEqual((found["core"], found["datapower"]), (schemas.CORE_HEAD, "0002"))


class TestOlderTablesPostgres(PostgresMixin, TestOlderTables):
    pass
