# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the normalized records of the crypto inventory (step 8a):
`mast.crypto.records`, core's writer (`mast.crypto.writer`) and
the tables of older versions (DataPower's records are in its own tests,
test_mast_datapower_crypto_records).
"""
import os
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy import inspect as sa_inspect, select, text

from mast import registry
from mast.crypto import writer
from mast.crypto.models import (
    CryptoAsset, CryptoCertificate, CryptoEndpoint, CryptoKeyDetails,
    CryptoRelation, CryptoTLS)
from mast.crypto.records import Collected
from mast.crypto.models import CryptoSnapshot
from mast.jobs import db
from mast.testsuite.unit.test_mast_schemas import downgrade_core
from mast.testsuite.unit.test_mast_jobs import PostgresMixin, SqliteCase

SHA = "a" * 64
T0 = datetime(2026, 11, 23, 18, 0, tzinfo=timezone.utc)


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
        self.target = registry.add("h1", "device", "10.0.0.1").id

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

    def test_a_listener_that_does_not_listen_is_not_probed(self):
        from mast.crypto import probe
        from mast.jobs import db
        from mast.status import network
        from mast.status.models import MonitorLatest
        target = registry.add("db2", "endpoint", "10.0.0.8",
                              attributes={"port": 5432})
        writer.write(target.id, collected(
            assets=collected()["assets"] + [
                {"key": "down", "role": "listener", "name": "down:9443",
                 "state": "down",
                 "state_reason": "Cannot install without a service."},
                {"key": "gone", "role": "listener", "name": "gone:7443"}],
            endpoints=[
                {"asset": "l", "address": "0.0.0.0", "port": 443,
                 "tls": "t"},
                {"asset": "down", "address": "0.0.0.0", "port": 9443,
                 "tls": "t"},
                {"asset": "gone", "address": "0.0.0.0", "port": 7443,
                 "tls": "t"}]))
        ports = sorted(p for _, p, _ in probe.targets_of(target)[0])
        # Down: not probed; not known (no network): probed
        self.assertEqual(ports, [443, 5432, 7443])
        # The network of its status says that nothing listens on 7443
        with db.session() as session:
            session.add(MonitorLatest(
                target_id=target.id, ok=True, values={},
                collected_at=datetime.now(timezone.utc),
                detail={"network": network.made(listening=[
                    {"port": 443}, {"port": 5432}])}))
        ports = sorted(p for _, p, _ in probe.targets_of(target)[0])
        self.assertEqual(ports, [443, 5432])


class TestWriterPostgres(PostgresMixin, TestWriter):
    pass


class TestOlderTables(SqliteCase):
    """Core migration 0004 (step 8c): the snapshots from before the
    normalized records go, with their findings; the older tables go; the
    exceptions stay. The downgrade makes the tables again, empty."""

    def test_the_upgrade_and_the_downgrade(self):
        target = registry.add("dp1", "device", "10.0.0.1").id
        new = writer.write(target, collected(), at=T0)
        plain = db._create_engine(
            db.engine().url.render_as_string(hide_password=False))
        self.addCleanup(plain.dispose)
        downgrade_core("0003", plain)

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
        downgrade_core("0003", plain)
        self.assertEqual(run("SELECT COUNT(*) FROM crypto_objects").scalar(),
                         0)
        self.assertIn("object_id", {c["name"] for c in sa_inspect(
            plain).get_columns("crypto_findings")})
        db.upgrade(plain)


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
        downgrade_core("0004", plain)
        self.assertEqual(shape("appliance_id")["crypto_snapshots"], (
            ["fk_crypto_snapshots_appliance_id_targets"],
            ["ix_crypto_snapshots_appliance_at"]))
        db.upgrade(plain)
        self.assertEqual(
            shape("target_id")["crypto_probe_results"][0],
            ["fk_crypto_probe_results_target_id_targets"])


class TestOlderTablesPostgres(PostgresMixin, TestOlderTables):
    pass
