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
Unit tests for the crypto collector of the Linux plugin (mast.linux.crypto,
`mast linux collect-crypto`): against the SSH server of
test_mast_linux, which runs the fixed operations for real (find, openssl,
grep, test) on files in a temporary folder. Only certificates leave the
host; a key file is known by its metadata.
"""
import os
import shlex
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sqlalchemy import select

from mast import registry
from mast.crypto.models import (
    CryptoAsset, CryptoCertificate, CryptoFinding, CryptoKeyDetails,
    CryptoRelation, CryptoSnapshot)
from mast.jobs import db
from mast.linux import commands, crypto, host as hosts
from mast.testsuite.unit.test_mast_linux import LinuxCase, SSHServer

NOW = datetime.now(timezone.utc)


def make_cert(name, days=365, key=None):
    """`(pem of the certificate, pem of its key)`."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = key or ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject)
            .issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=400))
            .not_valid_after(NOW + timedelta(days=days))
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def write(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    os.chmod(path, mode)


def shell(missing=()):
    """What the SSH server runs: the command in a shell, as a host does.
    A command of `missing` is not installed."""
    def run(command):
        for tool in missing:
            if command.startswith(tool + " "):
                return 127, b""
        done = subprocess.run(["sh", "-c", command], capture_output=True,
                              timeout=30)
        return done.returncode, done.stdout
    return run


class CollectCase(LinuxCase):

    missing = ()

    def setUp(self):
        super().setUp()
        self.server.stop()
        self.server = SSHServer(run=shell(self.missing))
        self.addCleanup(self.server.stop)
        self.root = tempfile.mkdtemp(dir=self.tmp)
        certs = os.path.join(self.root, "certs")
        server, server_key = make_cert("server.example")
        expired, _ = make_cert("old.example", days=-3)
        ca1, _ = make_cert("CA one", days=3000)
        ca2, _ = make_cert("CA two", days=3000)
        self.server_pem = server
        write(os.path.join(certs, "server.pem"), server)
        write(os.path.join(certs, "expired.pem"), expired)
        write(os.path.join(certs, "bundle.pem"), ca1 + ca2)
        # A key and its certificate in one file, that every user can read
        write(os.path.join(certs, "combined.pem"), server_key + server)
        write(os.path.join(certs, "README"), b"not a certificate\n")
        # It looks like a certificate, but none can be read
        write(os.path.join(certs, "broken.crt"),
              b"-----BEGIN CERTIFICATE-----\nnot base64\n"
              b"-----END CERTIFICATE-----\n")
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        write(os.path.join(certs, "ca.der"), x509.load_pem_x509_certificate(
            ca1).public_bytes(serialization.Encoding.DER))
        private = os.path.join(self.root, "private")
        _, key = make_cert("x")
        write(os.path.join(private, "app.key"), key, 0o600)
        # A key that the user of MAST cannot read: known by its name
        write(os.path.join(private, "locked.key"), key, 0o000)
        self.addCleanup(os.chmod, os.path.join(private, "locked.key"), 0o600)
        registry.update("web1", attributes={
            "ssh_port": self.server.port, "connect_timeout": 5,
            "cert_roots": self.root,
            # The directory and a file of it: the file is read once
            "cert_sources": "\n".join([
                certs, private, os.path.join(certs, "server.pem"),
                os.path.join(self.root, "missing"), "/etc/shadow"])})
        self.certs, self.private = certs, private
        self.pin()

    def collect(self):
        result = commands.collect_crypto(targets=["web1"],
                                         credentials=["ops:secret"])
        row = result.data()["rows"][0]
        self.assertEqual(row[5], "", row)
        return int(row[1]), result

    def assets(self, snapshot):
        with db.session(write=False) as session:
            return {(a.scope, a.role, a.name): a for a in session.scalars(
                select(CryptoAsset).where(
                    CryptoAsset.snapshot_id == snapshot))}


class TestCollect(CollectCase):

    def test_what_is_kept(self):
        snapshot, _ = self.collect()
        assets = self.assets(snapshot)
        certs, private = self.certs, self.private
        roles = sorted((s, r, n) for s, r, n in assets)
        self.assertEqual(roles, sorted([
            (certs, "file", certs),
            (certs, "certificate", "server.pem"),
            (certs, "certificate", "expired.pem"),
            (certs, "certificate", "combined.pem"),
            (certs, "certificate", "ca.der"),
            (certs, "trust-store", "bundle.pem"),
            (certs, "certificate", "bundle.pem #1"),
            (certs, "certificate", "bundle.pem #2"),
            (certs, "private-key", "combined.pem"),
            (private, "file", private),
            # The file named as a source of its own: read in the first
            (os.path.join(certs, "server.pem"), "file",
             os.path.join(certs, "server.pem")),
            (private, "private-key", "app.key")]
            + ([(private, "private-key", "locked.key")]
               if os.geteuid() != 0 else [])))
        self.assertEqual(assets[(certs, "certificate", "ca.der")].native_class,
                         "der-file")
        with db.session(write=False) as session:
            snap = session.get(CryptoSnapshot, snapshot)
            keys = {k.path: k for k in session.scalars(
                select(CryptoKeyDetails).where(
                    CryptoKeyDetails.snapshot_id == snapshot))}
            relations = {(r.source_id, r.target_id, r.type)
                         for r in session.scalars(select(CryptoRelation).where(
                             CryptoRelation.snapshot_id == snapshot))}
            subjects = {c.subject for c in session.scalars(
                select(CryptoCertificate).where(
                    CryptoCertificate.snapshot_id == snapshot))}
        # Partial: a source that is missing, one outside the roots
        self.assertEqual(snap.completeness, "partial")
        self.assertEqual((snap.kind, snap.collector), ("linux", "linux.files"))
        reasons = {(p["scope"], p["reason"].split(":")[0])
                   for p in snap.problems}
        self.assertIn((os.path.join(self.root, "missing"), "not read"), reasons)
        self.assertIn(("/etc/shadow", "not read"), reasons)
        self.assertIn((certs, "no certificate could be read from it "
                              "(malformed?)"),
                      {(p["scope"], p["reason"]) for p in snap.problems})
        self.assertEqual([p["object"] for p in snap.problems
                          if "malformed" in p["reason"]],
                         [os.path.join(certs, "broken.crt")])
        self.assertIn("CN=CA two", subjects)
        # The key of a file that holds its certificate has its algorithm
        combined = keys[os.path.join(certs, "combined.pem")]
        self.assertEqual((combined.algorithm, combined.mode), ("EC", "644"))
        app = keys[os.path.join(private, "app.key")]
        self.assertEqual((app.algorithm, app.mode, app.location),
                         (None, "600", "file"))
        self.assertEqual(
            assets[(private, "private-key", "app.key")].facts_missing,
            {"algorithm": "not collected", "size": "not collected"})
        bundle = assets[(certs, "trust-store", "bundle.pem")].id
        self.assertIn((bundle, assets[(certs, "certificate",
                                        "bundle.pem #2")].id, "contains"),
                      relations)
        self.assertIn((assets[(certs, "certificate", "server.pem")].id,
                       assets[(certs, "file", certs)].id, "stored-in"),
                      relations)

    def test_no_key_leaves_the_host(self):
        self.collect()
        sent = b"".join(self.server.sent)
        self.assertIn(b"BEGIN CERTIFICATE", sent)
        self.assertNotIn(b"PRIVATE KEY", sent)
        # Only the fixed operations, each on a quoted path
        for command in self.server.commands:
            if command in hosts.OPERATIONS.values():
                continue
            matched = [op for op, text in hosts.PATH_OPERATIONS.items()
                       if command.startswith(text.split("{path}")[0])]
            self.assertTrue(matched, command)

    def test_the_findings(self):
        snapshot, result = self.collect()
        with db.session(write=False) as session:
            names = {a.id: a.name for a in session.scalars(
                select(CryptoAsset).where(
                    CryptoAsset.snapshot_id == snapshot))}
            found = {(f.rule_id, names.get(f.asset_id)) for f in
                     session.scalars(select(CryptoFinding).where(
                         CryptoFinding.snapshot_id == snapshot))}
        self.assertIn(("core.cert-expired", "expired.pem"), found)
        # Every user can read it; MAST can read app.key
        self.assertIn(("linux.key-file-exposed", "combined.pem"), found)
        self.assertIn(("linux.key-file-exposed", "app.key"), found)
        self.assertNotIn(("linux.key-file-exposed", "locked.key"), found)

    def test_the_inventory_runs_it(self):
        from mast.crypto import inventory
        result = inventory.inventory(targets=["web1"],
                                     credentials=["ops:secret"])
        row = result.data()["rows"][0]
        self.assertEqual(row[:4], ["web1", "linux", "linux.files",
                                   "succeeded"])
        self.assertEqual(row[6], "partial")

    def test_a_host_that_cannot_be_reached(self):
        self.server.stop()
        result = commands.collect_crypto(targets=["web1"],
                                         credentials=["ops:secret"])
        row = result.data()["rows"][0]
        self.assertTrue(row[5])
        self.assertEqual(result.outcomes(), [False])
        with db.session(write=False) as session:
            snap = session.get(CryptoSnapshot, int(row[1]))
        self.assertEqual(snap.completeness, "failed")


class TestWithoutOpenSSL(CollectCase):

    missing = ("openssl",)

    def test_the_keys_are_still_known(self):
        snapshot, _ = self.collect()
        assets = self.assets(snapshot)
        self.assertNotIn("certificate", {r for _, r, _ in assets})
        self.assertIn((self.private, "private-key", "app.key"), assets)
        with db.session(write=False) as session:
            snap = session.get(CryptoSnapshot, snapshot)
        self.assertIn("openssl is not installed",
                      " ".join(p["reason"] for p in snap.problems))


class TestPaths(unittest.TestCase):

    def test_a_path_must_be_under_a_root(self):
        roots = ["/etc/ssl"]
        self.assertEqual(hosts.checked_path("/etc/ssl/certs", roots),
                         "/etc/ssl/certs")
        for path in ("/etc/ssl/../shadow", "etc/ssl", "/etc/sslx",
                     "/etc/ssl/a\nb", "/etc//ssl", None):
            with self.subTest(path=path), self.assertRaises(ValueError):
                hosts.checked_path(path, roots)

    def test_a_path_is_quoted(self):
        quoted = hosts.PATH_OPERATIONS["readable"].format(
            path=shlex.quote("/etc/ssl/$(touch x); y"))
        self.assertEqual(quoted, "test -r '/etc/ssl/$(touch x); y'")

    def test_sources_and_roots(self):
        target = mock.Mock(attr=lambda name: {
            "cert_sources": "/a\n# a comment\n\n/b\n/a\n",
            "cert_roots": ""}[name])
        self.assertEqual(crypto.sources_of(target), ["/a", "/b"])
        self.assertEqual(crypto.roots_of(target), list(crypto.DEFAULT_ROOTS))
