# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the crypto collector of the Linux plugin (mast_linux.crypto,
`mast linux collect-crypto`): against the SSH server of
test_mast_linux, which runs the fixed operations for real (find, openssl,
grep, test) on files in a temporary folder. Only certificates leave the
host; a key file is known by its metadata.
"""
import os
import shlex
import shutil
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
from mast_linux import commands, crypto, host as hosts
from mast_linux.tests.unit.test_mast_linux import LinuxCase, SSHServer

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


def shell(folder, missing=()):
    """What the SSH server runs: the command in a shell, as a host does.
    A command of `missing` is not installed (a stub that exits 127 comes
    first in PATH, from a new folder in `folder`)."""
    stubs = tempfile.mkdtemp(dir=folder)
    for tool in missing:
        stub = os.path.join(stubs, tool)
        with open(stub, "w") as handle:
            handle.write("#!/bin/sh\nexit 127\n")
        os.chmod(stub, 0o755)
    env = dict(os.environ, PATH=stubs + os.pathsep + os.environ["PATH"])

    def run(command):
        for tool in missing:
            if command.startswith(tool + " "):
                return 127, b""
        done = subprocess.run(["sh", "-c", command], capture_output=True,
                              timeout=60, env=env)
        return done.returncode, done.stdout
    return run


class CollectCase(LinuxCase):

    missing = ()

    def setUp(self):
        # The fake host runs the operations for real, in a POSIX shell:
        # an installation on Windows, or a minimal image with no find or
        # openssl (a build container), cannot run them
        if os.name != "posix":
            self.skipTest("the operations of a host need a POSIX shell")
        absent = [tool for tool in ("sh", "find", "grep", "openssl")
                  if tool not in self.missing and not shutil.which(tool)]
        if absent:
            self.skipTest("not installed here: " + ", ".join(absent))
        super().setUp()
        self.server.stop()
        self.server = SSHServer(run=shell(self.tmp, self.missing))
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

    def test_a_link_out_of_the_roots_is_not_read(self):
        # From a review: find -L followed links anywhere on the host
        outside = tempfile.mkdtemp(dir=self.tmp)
        elsewhere, _ = make_cert("elsewhere.example")
        write(os.path.join(outside, "secret.pem"), elsewhere)
        os.symlink(os.path.join(outside, "secret.pem"),
                   os.path.join(self.certs, "out.pem"))
        # A link that stays in the roots is read
        os.symlink("server.pem", os.path.join(self.certs, "in.pem"))
        snapshot, _ = self.collect()
        assets = self.assets(snapshot)
        self.assertNotIn((self.certs, "certificate", "out.pem"), assets)
        self.assertIn((self.certs, "certificate", "in.pem"), assets)
        with db.session(write=False) as session:
            problems = session.get(CryptoSnapshot, snapshot).problems
        self.assertIn(("{}/out.pem".format(self.certs),
                       "not read: a link to {}, outside the permitted "
                       "roots".format(os.path.realpath(os.path.join(
                           outside, "secret.pem")))),
                      [(p["object"], p["reason"]) for p in problems])
        self.assertNotIn(b"elsewhere.example", b"".join(self.server.sent))

    def test_a_few_commands_for_many_files(self):
        # From a review: three SSH commands for each file
        for n in range(30):
            write(os.path.join(self.certs, "many-{}.pem".format(n)),
                  self.server_pem)
        self.collect()
        # 40 files in 5 sources: a scan and an inspect for each source,
        # and the status of the host, not one or more for each file
        self.assertLess(len(self.server.commands), 20,
                        [c[:40] for c in self.server.commands])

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
            matched += [op for op, text in hosts.BATCH_OPERATIONS.items()
                        if command.startswith("sh -c {} sh ".format(
                            shlex.quote(text)))]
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


class TLSServer(object):
    """A TLS server on 127.0.0.1 that presents `cert` (PEM, with its
    `key`) and keeps the SNI names that it was sent."""

    def __init__(self, folder, cert, key):
        import socket
        import ssl
        import threading
        path = tempfile.mkdtemp(dir=folder)
        write(os.path.join(path, "c.pem"), cert)
        write(os.path.join(path, "k.pem"), key, 0o600)
        self.names = []
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(os.path.join(path, "c.pem"),
                                     os.path.join(path, "k.pem"))
        self.context.sni_callback = \
            lambda sock, name, ctx: self.names.append(name)
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.stopped = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self.stopped:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            try:
                with self.context.wrap_socket(raw, server_side=True) as tls:
                    tls.recv(1)
            except Exception:
                pass

    def stop(self):
        self.stopped = True
        self.sock.close()


class TestEndpoints(CollectCase):

    def setUp(self):
        super().setUp()
        with open(os.path.join(self.certs, "combined.pem"), "rb") as f:
            text = f.read()
        key = text[:text.index(b"-----END PRIVATE KEY-----") + 26]
        # It presents the certificate of the sources (server.pem)
        self.known = TLSServer(self.tmp, self.server_pem, key)
        self.addCleanup(self.known.stop)
        other, other_key = make_cert("elsewhere.example")
        self.other = TLSServer(self.tmp, other, other_key)
        self.addCleanup(self.other.stop)
        import socket
        free = socket.create_server(("127.0.0.1", 0))
        self.closed = free.getsockname()[1]
        free.close()
        registry.update("web1", attributes={"tls_endpoints": "\n".join([
            "{} shop.example".format(self.known.port),
            "127.0.0.1:{}".format(self.other.port),
            "127.0.0.1:{}".format(self.closed)])})

    def test_what_the_endpoints_present(self):
        snapshot, _ = self.collect()
        assets = self.assets(snapshot)
        known = "127.0.0.1:{} (shop.example)".format(self.known.port)
        other = "127.0.0.1:{}".format(self.other.port)
        closed = "127.0.0.1:{}".format(self.closed)
        self.assertEqual(self.known.names, ["shop.example"])
        self.assertEqual(assets[("", "listener", known)].state, "up")
        self.assertEqual(assets[("", "listener", closed)].state, "down")
        server = assets[("", "tls-server", known)]
        self.assertEqual(server.facts_missing["protocols"], "not collected")
        self.assertTrue(server.native["negotiated"]["protocol"])
        with db.session(write=False) as session:
            presents = {(r.source_id, r.target_id) for r in session.scalars(
                select(CryptoRelation).where(
                    CryptoRelation.snapshot_id == snapshot,
                    CryptoRelation.type == "presents"))}
            snap = session.get(CryptoSnapshot, snapshot)
        # Matched by fingerprint: each copy in the sources
        for name in ("server.pem", "combined.pem"):
            self.assertIn((server.id, assets[(self.certs, "certificate",
                                              name)].id), presents)
        # Not in a source: the certificate seen on the wire
        seen = assets[("", "certificate", "CN=elsewhere.example")]
        self.assertEqual(seen.native_class, "observed")
        self.assertIn((assets[("", "tls-server", other)].id, seen.id),
                      presents)
        self.assertIn(("", closed), {(p["scope"], p["object"])
                                     for p in snap.problems})

    def test_the_probe_sends_the_server_name(self):
        from mast.crypto import probe
        ports, _ = probe.targets_of(registry.by_name("web1"))
        found = {(p, w.get("server_name")) for _, p, w in ports}
        self.assertIn((self.known.port, "shop.example"), found)
        # The SSH port is not TLS: not probed
        self.assertNotIn(self.server.port, {p for p, _ in found})

    def test_two_names_of_one_port_are_two_probes(self):
        from mast.crypto import probe
        registry.update("web1", attributes={"tls_endpoints": "\n".join([
            "{} shop.example".format(self.known.port),
            "{} blog.example".format(self.known.port)])})
        result = probe.probe(appliances=["web1"], timeout=3)
        # Each offer is a handshake, with its name
        self.assertEqual(set(self.known.names),
                         {"blog.example", "shop.example"})
        latest = probe.latest_results([registry.by_name("web1").id])
        self.assertEqual(sorted(r["result"]["target"].get("server_name")
                                for r in latest if r["port"] ==
                                self.known.port),
                         ["blog.example", "shop.example"])
        self.assertEqual(len([r for r in result.rows
                              if r[2] == str(self.known.port)]), 2)

    def test_the_export_tells_each_part_apart(self):
        # The listener and the server of one endpoint, and two SNI names
        # of one port, are each a component of their own
        from mast.crypto import export, probe
        from mast.testsuite.cyclonedx import cyclonedx_errors
        registry.update("web1", attributes={"tls_endpoints": "\n".join([
            "{} shop.example".format(self.known.port),
            "{} blog.example".format(self.known.port)])})
        snapshot, _ = self.collect()
        probe.probe(appliances=["web1"], timeout=3)
        document = export.cbom(export.load(snapshot))
        refs = [c["bom-ref"] for c in document["components"]]
        self.assertEqual(len(refs), len(set(refs)), sorted(refs))
        probes = [r for r in refs if "/probe/" in r]
        self.assertEqual(len(probes), 2, probes)
        depends = {d["ref"]: d.get("dependsOn", [])
                   for d in document.get("dependencies", [])}
        listener = [r for r in refs if "tls-listener" in r
                    and "shop.example" in r]
        server = [r for r in refs if "tls-server" in r
                  and "shop.example" in r]
        self.assertEqual(len(listener), 1, refs)
        self.assertIn(server[0], depends[listener[0]])
        self.assertNotIn(listener[0], depends[listener[0]])
        self.assertEqual(cyclonedx_errors(document), [])

    def test_an_endpoint_that_is_not_one(self):
        target = mock.Mock(address="10.0.0.7", attr=lambda name: {
            "tls_endpoints": "443\n[::1]:8443 a.example\nweb:443\n443"}[name])
        self.assertEqual(crypto.endpoints_of(target), [
            ("10.0.0.7", 443, None), ("::1", 8443, "a.example"),
            ("web", 443, None)])
        for text in ("web", "web:0", "web:443 a b", ":443"):
            target = mock.Mock(address="h", attr=lambda name, t=text: t)
            with self.subTest(text=text), self.assertRaises(ValueError):
                crypto.endpoints_of(target)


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

    def test_the_scan_keeps_the_roots(self):
        # From the lab: splitlines() broke each root line at \036, so
        # every host was partial, with 2 lines "not read" for each root
        out = ("\036ROOT\t/etc/ssl\t/etc/ssl\n"
               "\036ROOT\t/etc/pki\t/usr/share/pki\n"
               "/etc/ssl/a.crt\t/etc/ssl/a.crt\troot\troot\t644\t1900\n"
               "/etc/ssl/b\x0bc.crt\t/etc/ssl/b\x0bc.crt\troot\troot\t644\t9\n"
               "a name\twith a line break\n")
        roots, files, skipped = crypto._scan(out)
        self.assertEqual(roots, {"/etc/ssl": "/etc/ssl",
                                 "/etc/pki": "/usr/share/pki"})
        # A vertical tab is a character of a name, not a line break
        self.assertEqual([f[0] for f in files],
                         ["/etc/ssl/a.crt", "/etc/ssl/b\x0bc.crt"])
        self.assertEqual(skipped, 1)

    def test_sources_and_roots(self):
        target = mock.Mock(attr=lambda name: {
            "cert_sources": "/a\n# a comment\n\n/b\n/a\n",
            "cert_roots": ""}[name])
        self.assertEqual(crypto.sources_of(target), ["/a", "/b"])
        self.assertEqual(crypto.roots_of(target), list(crypto.DEFAULT_ROOTS))
