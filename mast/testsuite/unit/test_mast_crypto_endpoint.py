# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for core's crypto collector of an endpoint target
(`mast.crypto.endpoint`): a TLS handshake to the port, the snapshot, its
findings, and the inventory that runs it without a credential.
"""
import os
import socket
import ssl
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from mast import plugins, registry
from mast.crypto import endpoint, inventory
from mast.crypto.models import (
    CryptoAsset, CryptoCertificate, CryptoSnapshot, CryptoTLS)
from mast.jobs import db
from mast.testsuite.unit.test_mast_jobs import SqliteCase

NOW = datetime.now(timezone.utc)


def _cert(folder, days):
    """The paths of a self-signed certificate that expires in `days`
    days (before now if negative), and of its key."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "port.test")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=400))
            .not_valid_after(NOW + timedelta(days=days))
            .sign(key, hashes.SHA256()))
    paths = os.path.join(folder, "c.pem"), os.path.join(folder, "k.pem")
    with open(paths[0], "wb") as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(paths[1], "wb") as handle:
        handle.write(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    return paths


class TLSServer(object):
    """A TLS server on 127.0.0.1 with a certificate that expires in
    `days` days."""

    def __init__(self, folder, days=365):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(*_cert(folder, days))
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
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
        # A close alone leaves the accept of the thread listening
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


class EndpointCase(SqliteCase):

    def setUp(self):
        super().setUp()
        self.server = TLSServer(tempfile.mkdtemp(dir=self.tmp), days=-3)
        self.addCleanup(self.server.stop)
        # The test server is on loopback, which an endpoint target may
        # use only when [probe] allow of crypto.conf names it
        import ipaddress
        patcher = mock.patch("mast.crypto.probe.allowed_networks",
                             return_value=[(ipaddress.ip_network(
                                 "127.0.0.0/8"), None)])
        patcher.start()
        self.addCleanup(patcher.stop)
        registry.add("port1", "endpoint", "127.0.0.1",
                     attributes={"port": self.server.port})

    def snapshot(self):
        with db.session() as session:
            return session.scalars(select(CryptoSnapshot).order_by(
                CryptoSnapshot.id.desc())).first()


class TestCollector(EndpointCase):

    def test_core_has_a_collector_for_endpoints(self):
        target = registry.get("port1")
        provider, collector = inventory.collector_of(target)
        self.assertEqual((provider, collector.name),
                         ("core", "core.tls-endpoint"))
        self.assertFalse(inventory.needs_credential(target))
        self.assertIn(plugins.COLLECT_CRYPTO,
                      plugins.capabilities("endpoint"))

    def test_it_keeps_the_tls_and_the_certificate(self):
        result = endpoint.collect_endpoint(targets=["port1"])
        self.assertEqual(result.outcomes(), [True])
        snapshot = self.snapshot()
        self.assertTrue(snapshot.ok)
        self.assertEqual(snapshot.kind, "endpoint")
        with db.session() as session:
            roles = sorted(a.role for a in session.scalars(
                select(CryptoAsset).where(
                    CryptoAsset.snapshot_id == snapshot.id)))
            cert = session.scalars(select(CryptoCertificate).where(
                CryptoCertificate.snapshot_id == snapshot.id)).one()
            tls = session.scalars(select(CryptoTLS).where(
                CryptoTLS.snapshot_id == snapshot.id)).one()
            self.assertEqual(roles, ["certificate", "listener",
                                     "tls-server"])
            self.assertIn("port.test", cert.subject)
            # A default server: TLS 1.2 and 1.3, never 1.0
            self.assertIn("TLSv1.3", tls.protocols)
            self.assertNotIn("TLSv1.0", tls.protocols)
        # The certificate expired three days ago: a finding at once
        self.assertIn("core.cert-expired", self.findings(snapshot.id))

    def findings(self, snapshot_id):
        from mast.crypto.models import CryptoFinding
        with db.session() as session:
            return {f.rule_id for f in session.scalars(select(CryptoFinding)
                    .where(CryptoFinding.snapshot_id == snapshot_id))}

    def test_a_closed_port_is_a_failed_snapshot(self):
        self.server.stop()
        # Windows tries a refused connection again for about 2 seconds
        # before it gives up: a timeout of 2 can end first ("timed out")
        result = endpoint.collect_endpoint(targets=["port1"], timeout=10)
        self.assertEqual(result.outcomes(), [False])
        snapshot = self.snapshot()
        self.assertFalse(snapshot.ok)
        self.assertIn("ConnectionRefusedError", snapshot.error)

    def test_with_no_targets_it_reads_every_endpoint(self):
        result = endpoint.collect_endpoint()
        self.assertEqual(result.outcomes(), [True])

    def test_with_no_targets_a_job_reads_only_what_it_may(self):
        # The job was checked with no target, which a rule scoped to one
        # endpoint allows: it reads only the endpoints of its principal
        registry.add("port2", "endpoint", "127.0.0.1",
                     attributes={"port": 1})
        who = SimpleNamespace(name="alice")
        with mock.patch("mast.jobs.queue.get", return_value=SimpleNamespace(
                submitted_by="alice", run_as=None)), \
                mock.patch("mast.jobs.auth.job_principal", return_value=who), \
                mock.patch("mast.jobs.auth.may",
                           side_effect=lambda who, action, command, targets:
                           targets == ["port1"]):
            found = endpoint._allowed_endpoints("job1")
        self.assertEqual([t.name for t in found], ["port1"])

    def test_the_inventory_reads_it_without_a_credential(self):
        result = inventory.inventory(targets=["port1"])
        self.assertEqual(result.outcomes(), [True])
        self.assertTrue(self.snapshot().ok)


if __name__ == "__main__":
    unittest.main()
