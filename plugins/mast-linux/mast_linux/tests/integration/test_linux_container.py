# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Integration tests of the Linux plugin against a real Linux host: an
Alpine container with OpenSSH and NGINX (`linux_container`), all open
source. They are skipped when no container runtime is found.

The host has valid, expired and weak certificates, key files with safe
and unsafe modes, a malformed certificate, a source that the user of
MAST cannot read, and NGINX on TLS with two SNI names. The tests read
it with `mast linux collect-crypto` and `mast crypto inventory`, as a
user with no privilege, and check wrong credentials, a host key that is
not the pin, and a host without openssl.
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from mast.testsuite.integration.runtime import (
    ContainerUnavailable, integration_unavailable)
from mast_linux.tests.integration.linux_container import (
    PASSWORD, USERNAME, LinuxContainer)

NOW = datetime.now(timezone.utc)
TLS = "/etc/nginx/tls"
EXTRA = "/etc/ssl/mast-test"
LOCKED = "/etc/ssl/mast-locked"

NGINX = """
server {{
    listen 8443 ssl default_server;
    server_name shop.example;
    ssl_certificate {tls}/server.crt;
    ssl_certificate_key {tls}/server.key;
    return 200 "shop\\n";
}}
server {{
    listen 8443 ssl;
    server_name blog.example;
    ssl_certificate {tls}/blog.crt;
    ssl_certificate_key {tls}/blog.key;
    return 200 "blog\\n";
}}
""".format(tls=TLS)


def certificate(name, days=365, bits=2048):
    """`(pem of a self-signed certificate, pem of its RSA key)`."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject)
            .issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=400))
            .not_valid_after(NOW + timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName(name)]), critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption()))


class LinuxHostCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        try:
            cls.host = LinuxContainer()
            cls.host.start()
        except (ContainerUnavailable, OSError, subprocess.TimeoutExpired) as exc:
            integration_unavailable(exc)
        cls.addClassCleanup(cls.host.stop)
        server, server_key = certificate("shop.example")
        old, _ = certificate("old.example", days=-10)
        # A weak key: OpenSSL 3 will not serve it, so it is only in a
        # source
        weak, weak_key = certificate("weak.example", bits=1024)
        blog, blog_key = certificate("blog.example")
        cls.server_pem = server
        put = cls.host.put
        put(TLS + "/server.crt", server)
        # Safe: root and the group of NGINX only
        put(TLS + "/server.key", server_key, "0640", "root:nginx")
        put(TLS + "/old.crt", old)
        put(TLS + "/weak.crt", weak)
        # Unsafe: every user can read it
        put(TLS + "/weak.key", weak_key, "0644")
        put(TLS + "/blog.crt", blog)
        put(TLS + "/blog.key", blog_key, "0600")
        put(EXTRA + "/broken.crt", b"-----BEGIN CERTIFICATE-----\n"
                                   b"not base64\n-----END CERTIFICATE-----\n")
        put(LOCKED + "/hidden.crt", server, "0600")
        cls.host.root("chmod 0700 " + LOCKED)
        put("/etc/nginx/http.d/tls.conf", NGINX.encode())
        cls.host.root("nginx")

    def setUp(self):
        from mast import registry
        from mast.jobs import db
        self.workdir = tempfile.mkdtemp(prefix="mast-test-linux-")
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)
        db.configure("sqlite:///" + os.path.join(self.workdir, "t.sqlite"))
        self.addCleanup(db.configure, None)
        registry.add("web1", "linux", "127.0.0.1", attributes={
            "ssh_port": self.host.ssh_port, "connect_timeout": 10,
            "cert_sources": "\n".join([TLS, EXTRA, LOCKED]),
            "tls_endpoints": "\n".join([
                "{} shop.example".format(self.host.tls_port),
                "{} blog.example".format(self.host.tls_port)])})
        registry.pin("web1", "ssh", self.host.host_key(), "test")

    def collect(self, credential=PASSWORD):
        from mast_linux import commands
        return commands.collect_crypto(
            targets=["web1"],
            credentials=["{}:{}".format(USERNAME, credential)])

    def snapshot(self, result):
        from mast.crypto.models import (
            CryptoAsset, CryptoFinding, CryptoKeyDetails, CryptoRelation,
            CryptoSnapshot)
        from mast.jobs import db
        snapshot_id = int(result.data()["rows"][0][1])
        with db.session(write=False) as session:
            snap = session.get(CryptoSnapshot, snapshot_id)
            assets = {(a.scope, a.role, a.name): a for a in session.scalars(
                select(CryptoAsset).where(
                    CryptoAsset.snapshot_id == snapshot_id))}
            names = {a.id: a.name for a in assets.values()}
            keys = {k.path: k for k in session.scalars(
                select(CryptoKeyDetails).where(
                    CryptoKeyDetails.snapshot_id == snapshot_id))}
            relations = {(r.source_id, r.type, r.target_id)
                         for r in session.scalars(select(CryptoRelation).where(
                             CryptoRelation.snapshot_id == snapshot_id))}
            findings = {(f.rule_id, names.get(f.asset_id))
                        for f in session.scalars(select(CryptoFinding).where(
                            CryptoFinding.snapshot_id == snapshot_id))}
            session.expunge_all()
        return snap, assets, keys, relations, findings


class TestTheHost(LinuxHostCase):

    def test_the_inventory(self):
        result = self.collect()
        self.assertEqual(result.outcomes(), [True], result.data())
        snap, assets, keys, relations, findings = self.snapshot(result)
        self.assertEqual((snap.kind, snap.collector), ("linux", "linux.files"))
        self.assertIn("Alpine", snap.firmware or "")
        roles = {(s, r, n) for s, r, n in assets}
        for item in ((TLS, "certificate", "server.crt"),
                     (TLS, "certificate", "old.crt"),
                     (TLS, "certificate", "weak.crt"),
                     (TLS, "private-key", "server.key"),
                     (TLS, "private-key", "weak.key")):
            self.assertIn(item, roles)
        # The safe key: its metadata, and MAST cannot read it
        server_key = keys[TLS + "/server.key"]
        self.assertEqual((server_key.owner, server_key.group, server_key.mode),
                         ("root", "nginx", "640"))
        self.assertFalse(assets[(TLS, "private-key", "server.key")]
                         .native["readable"])
        # A malformed certificate and a source that cannot be listed
        self.assertEqual(snap.completeness, "partial")
        problems = {(p["scope"], p["object"]) for p in snap.problems}
        self.assertIn((EXTRA, EXTRA + "/broken.crt"), problems)
        self.assertIn((LOCKED, None), problems)
        # NGINX presents the certificates of the sources, by SNI name
        port = self.host.tls_port
        for name, cert in (("shop.example", "server.crt"),
                           ("blog.example", "blog.crt")):
            server = assets[("", "tls-server",
                             "127.0.0.1:{} ({})".format(port, name))]
            self.assertIn((server.id, "presents",
                           assets[(TLS, "certificate", cert)].id), relations)
        self.assertIn(("core.cert-expired", "old.crt"), findings)
        self.assertIn(("core.weak-rsa-key", "weak.crt"), findings)
        self.assertIn(("linux.key-file-exposed", "weak.key"), findings)
        self.assertNotIn(("linux.key-file-exposed", "server.key"), findings)

    def test_no_key_leaves_the_host(self):
        # Every answer of the host, as the collector reads it
        from mast_linux import host as hosts
        answers = []
        real = hosts.Host.run_on_many

        def keep(self, operation, paths):
            status, out = real(self, operation, paths)
            answers.append(out)
            return status, out
        from unittest import mock
        with mock.patch.object(hosts.Host, "run_on_many", keep):
            self.collect()
        text = "".join(answers)
        self.assertIn("BEGIN CERTIFICATE", text)
        self.assertNotIn("PRIVATE KEY", text)

    def test_the_inventory_and_the_probe(self):
        from mast.crypto import inventory, probe
        from mast import registry
        result = inventory.inventory(
            targets=["web1"],
            credentials=["{}:{}".format(USERNAME, PASSWORD)])
        row = result.data()["rows"][0]
        self.assertEqual(row[:4], ["web1", "linux", "linux.files",
                                   "succeeded"])
        found = probe.probe(appliances=["web1"], timeout=5)
        # One probe for each SNI name of the port
        shop = [r for r in found.rows if "(shop.example)" in r[3]]
        self.assertEqual(len(shop), 1, found.rows)
        self.assertTrue(shop[0][4].startswith("TLSv1."), shop)
        results = probe.latest_results([registry.by_name("web1").id])
        subjects = {r["result"]["target"].get("server_name"):
                    r["result"]["chain"][0]["subject"] for r in results
                    if r["result"].get("chain")}
        self.assertEqual(subjects, {"shop.example": "CN=shop.example",
                                    "blog.example": "CN=blog.example"})

    def test_a_wrong_password(self):
        result = self.collect(credential="not-the-password")
        self.assertEqual(result.outcomes(), [False])
        snap = self.snapshot(result)[0]
        self.assertEqual(snap.completeness, "failed")

    def test_a_host_key_that_is_not_the_pin(self):
        from mast import registry
        registry.pin("web1", "ssh", "ssh-ed25519 " + "A" * 68, "test")
        result = self.collect()
        self.assertEqual(result.outcomes(), [False])
        self.assertIn("key", result.data()["rows"][0][5].lower())


class TestTheStatus(LinuxHostCase):
    """The status monitoring of core on a real host (step 15b)."""

    def poll(self, credential=PASSWORD):
        from mast.status import commands
        return commands.collect(commands.Collect(
            targets=["web1"],
            credentials=["{}:{}".format(USERNAME, credential)]))

    def test_a_poll_reads_every_metric_and_fact(self):
        from mast.status import store
        result = self.poll()
        self.assertEqual(result.outcomes(), [True], result.rows)
        found = store.statuses()[0]
        values = {m["name"]: m["value"] for m in found["metrics"]}
        for name in ("load_per_cpu", "load_1m", "load_5m", "load_15m",
                     "mem_used_pct", "root_free_pct"):
            self.assertIsInstance(values[name], float, name)
        self.assertTrue(0 < values["root_free_pct"] <= 100)
        self.assertTrue(0 < values["mem_used_pct"] <= 100)
        self.assertGreaterEqual(found["facts"]["cpus"], 1)
        self.assertIn("Alpine", found["facts"]["os"])
        self.assertIn(found["health"], ("ok", "warn", "critical"))

    def test_a_wrong_password_is_unreachable(self):
        from mast.status import store
        result = self.poll("not-the-password")
        self.assertEqual(result.outcomes(), [False])
        self.assertEqual(store.statuses()[0]["health"], "unreachable")


class TestWithoutOpenSSL(LinuxHostCase):

    def test_the_keys_are_still_known(self):
        self.host.root("mv /usr/bin/openssl /usr/bin/openssl.off")
        self.addCleanup(self.host.root,
                        "mv /usr/bin/openssl.off /usr/bin/openssl")
        result = self.collect()
        snap, assets, keys, _, _ = self.snapshot(result)
        self.assertEqual(snap.completeness, "partial")
        self.assertIn(TLS + "/weak.key", keys)
        self.assertNotIn((TLS, "certificate", "server.crt"), assets)
        self.assertIn("openssl is not installed",
                      " ".join(p["reason"] for p in snap.problems))
