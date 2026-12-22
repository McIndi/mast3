# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The tests of the audit trail (`mast.audit`)."""
import threading
import time
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sqlalchemy import delete, select, text, update

from mast import audit, jobs
from mast.audit.models import AuditEvent, AuditHead
from mast.cli import Cli, Params
from mast.jobs import db
from mast.jobs import registry as commands
from mast.jobs.auth import Principal
from mast.testsuite.unit.test_mast_jobs import PostgresMixin, SqliteCase


def events():
    with db.session(write=False) as session:
        return session.scalars(select(AuditEvent).order_by(AuditEvent.id)) \
            .all()


class AuditCase(SqliteCase):
    def setUp(self):
        super().setUp()
        db.engine()


class TestRecord(AuditCase):
    def test_an_event_is_of_the_actor_of_the_context(self):
        with audit.acting("alice", source="web", address="10.0.0.9"):
            event_id = audit.record("core.user.add", "user:bob",
                                    groups=["viewer"])
        event, = events()
        self.assertEqual(event.id, event_id)
        self.assertEqual(
            (event.principal, event.source, event.address, event.action,
             event.object, event.outcome, event.detail),
            ("alice", "web", "10.0.0.9", "core.user.add", "user:bob", "ok",
             {"groups": ["viewer"]}))

    def test_secrets_by_their_name_and_too_deep(self):
        deep = {"password": "hunter2"}
        for _ in range(12):
            deep = {"inner": deep}
        audit.record("core.user.add", "user:bob",
                     access_token="opaque-sensitive-value",
                     refresh_token="another-opaque-value",
                     authorization="Basic abc", session_id="s-123",
                     token_id=7, deep=deep)
        event, = events()
        detail = event.detail
        for key in ("access_token", "refresh_token", "authorization",
                    "session_id"):
            self.assertEqual(detail[key], "**REDACTED**", key)
        self.assertEqual(detail["token_id"], 7)
        self.assertNotIn("hunter2", json.dumps(detail))
        self.assertIn("nested too deep", json.dumps(detail))

    def test_without_an_actor_it_is_mast_itself(self):
        audit.record("core.config.set", "config:jobs")
        event, = events()
        self.assertEqual((event.principal, event.source), ("mast", "system"))

    def test_a_principal_given_wins(self):
        with audit.acting("alice", source="cli"):
            audit.record("core.login", "user:bob", "failed",
                         principal=Principal("bob"))
        event, = events()
        self.assertEqual((event.principal, event.source, event.outcome),
                         ("bob", "cli", "failed"))

    def test_the_principal_is_found_only_when_needed(self):
        asked = []

        def resolve():
            asked.append(1)
            return Principal("carol")
        with audit.acting(source="cli", resolve=resolve):
            self.assertEqual(asked, [])
            audit.record("core.user.add", "user:x")
        self.assertEqual(asked, [1])
        self.assertEqual(events()[0].principal, "carol")

    def test_finding_the_user_writes_before_the_lock(self):
        # The command line finds its user with its token, which writes
        # (its last use). Inside the transaction of an event, on SQLite,
        # that waited for the lock of the transaction itself (mast logout
        # took 30 seconds and recorded "unknown")
        from sqlalchemy import text
        asked = []

        def resolve():
            asked.append(1)
            with db.session() as session:
                session.execute(text("SELECT 1"))
            return Principal("carol")
        started = time.monotonic()
        with audit.acting(source="cli", resolve=resolve):
            for name in ("x", "y"):
                with db.session() as session:
                    # The change, then its event
                    session.execute(text("SELECT 1"))
                    audit.record("core.user.add", "user:" + name,
                                 session=session)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual([e.principal for e in events()], ["carol", "carol"])
        self.assertEqual(asked, [1])

    def test_a_user_that_is_not_found_does_not_wait_for_the_lock(self):
        # A saved token of a home that was made again: to look it up
        # writes, and fails. mast users add-first-admin waited 30 seconds
        # for each of its events
        from sqlalchemy import text

        def resolve():
            with db.session() as session:
                session.execute(text("SELECT 1"))
                raise RuntimeError("The token is not known.")
        started = time.monotonic()
        with audit.acting(source="cli", resolve=resolve):
            with db.session() as session:
                session.execute(text("SELECT 1"))
                audit.record("core.user.add", "user:x", session=session)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(events()[0].principal, "unknown")

    def test_a_failure_to_find_the_user_is_not_kept(self):
        answers = [RuntimeError("no token"), Principal("dora")]

        def resolve():
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        with audit.acting(source="cli", resolve=resolve):
            audit.settle()
            audit.record("core.user.add", "user:x")
        self.assertEqual(events()[0].principal, "dora")

    def test_a_principal_that_cannot_be_found_is_unknown(self):
        def resolve():
            raise RuntimeError("no token")
        with audit.acting(source="cli", resolve=resolve):
            audit.record("core.user.add", "user:x")
        self.assertEqual(events()[0].principal, "unknown")

    def test_the_actor_comes_back_after_the_block(self):
        with audit.acting("alice", source="web"):
            with audit.acting(source="worker", job="j1"):
                self.assertEqual(audit.actor().principal, "alice")
                self.assertEqual(audit.actor().source, "worker")
            self.assertEqual(audit.actor().source, "web")
        self.assertEqual(audit.actor(), audit.Actor())

    def test_the_job_is_in_the_detail(self):
        with audit.acting("alice", source="worker", job="abc"):
            audit.record("core.target.add", "target:dp1")
        self.assertEqual(events()[0].detail, {"job": "abc"})

    def test_no_secret_is_kept(self):
        audit.record("core.credential.create", "credential:c",
                     password="hunter2", api_key="k", token="t",
                     token_id=7, note="password=hunter2 and more",
                     nested={"secret": "s", "url": "https://u:pw@host/"},
                     empty_password="")
        detail = events()[0].detail
        self.assertEqual(detail["password"], "**REDACTED**")
        self.assertEqual(detail["api_key"], "**REDACTED**")
        self.assertEqual(detail["token"], "**REDACTED**")
        self.assertEqual(detail["token_id"], 7)
        self.assertEqual(detail["nested"]["secret"], "**REDACTED**")
        self.assertNotIn("hunter2", str(detail))
        self.assertNotIn("pw@", str(detail))
        # Nothing to hide: that it was empty may matter
        self.assertEqual(detail["empty_password"], "")

    def test_values_that_are_not_json_are_text(self):
        audit.record("core.target.add", "target:dp1", kinds={"b", "a"},
                     pair=(1, 2), other=object)
        detail = events()[0].detail
        self.assertEqual(detail["kinds"], ["a", "b"])
        self.assertEqual(detail["pair"], [1, 2])
        self.assertIsInstance(detail["other"], str)

    def test_an_action_must_be_of_core_or_of_a_plugin(self):
        for action in ("user.add", "Core.user.add", "core", "core..x",
                       "nosuchplugin.widget.reset", "core.a b", "x" * 65):
            with self.subTest(action=action):
                with self.assertRaises(audit.InvalidEvent):
                    audit.record(action, "x:y")
        # The conformance plugin of the tests is installed
        audit.record("conformance.widget.reset", "widget:1")
        self.assertEqual(len(events()), 1)

    def test_an_outcome_must_be_known(self):
        with self.assertRaises(audit.InvalidEvent):
            audit.record("core.user.add", "user:x", "maybe")

    def test_a_source_must_be_known(self):
        with self.assertRaises(ValueError):
            with audit.acting(source="moon"):
                pass


class TestTransaction(AuditCase):
    def test_the_event_is_rolled_back_with_its_change(self):
        audit.record("core.user.add", "user:a")
        with self.assertRaises(RuntimeError):
            with db.session() as session:
                audit.record("core.user.add", "user:b", session=session)
                raise RuntimeError("the change failed")
        self.assertEqual([e.object for e in events()], ["user:a"])
        audit.record("core.user.add", "user:c")
        self.assertTrue(audit.verify().ok)

    def test_several_events_in_one_transaction_are_chained(self):
        with db.session() as session:
            for name in ("a", "b", "c"):
                audit.record("core.user.add", "user:" + name,
                             session=session)
        found = events()
        self.assertEqual(found[0].prev_hash, audit.GENESIS)
        self.assertEqual(found[1].prev_hash, found[0].hash)
        self.assertEqual(found[2].prev_hash, found[1].hash)
        with db.session(write=False) as session:
            head = session.get(AuditHead, 1)
        self.assertEqual((head.hash, head.event_id),
                         (found[2].hash, found[2].id))


class TestVerify(AuditCase):
    def setUp(self):
        super().setUp()
        for name in ("a", "b", "c", "d"):
            audit.record("core.user.add", "user:" + name, groups=[name])

    def test_an_untouched_trail_is_ok(self):
        self.assertEqual(audit.verify(), audit.Verification(True, 4))
        self.assertEqual(audit.verify(batch=1).checked, 4)

    def test_an_empty_trail_is_ok(self):
        with db.session() as session:
            session.execute(delete(AuditEvent))
            session.execute(update(AuditHead).values(
                hash=audit.GENESIS, event_id=None))
        self.assertEqual(audit.verify(), audit.Verification(True, 0))

    def test_a_changed_event_is_found(self):
        second = events()[1].id
        with db.session() as session:
            session.execute(update(AuditEvent).where(
                AuditEvent.id == second).values(detail={"groups": ["admin"]}))
        found = audit.verify()
        self.assertFalse(found.ok)
        self.assertEqual((found.broken_at, found.checked), (second, 1))
        self.assertIn("changed", found.reason)

    def test_a_removed_event_is_found(self):
        second, third = events()[1].id, events()[2].id
        with db.session() as session:
            session.execute(delete(AuditEvent).where(
                AuditEvent.id == second))
        found = audit.verify()
        self.assertFalse(found.ok)
        self.assertEqual(found.broken_at, third)

    def test_a_removed_newest_event_is_found(self):
        last = events()[-1].id
        with db.session() as session:
            session.execute(delete(AuditEvent).where(AuditEvent.id == last))
        found = audit.verify()
        self.assertFalse(found.ok)
        self.assertIn("newest", found.reason)

    def test_a_chain_calculated_again_is_not_found(self):
        # What the documentation says: who can write to the database can
        # calculate the whole chain again. The copy outside is the witness
        second = events()[1].id
        with db.session() as session:
            session.execute(update(AuditEvent).where(
                AuditEvent.id == second).values(detail={"groups": ["admin"]}))
        prev = audit.GENESIS
        with db.session() as session:
            for event in session.scalars(
                    select(AuditEvent).order_by(AuditEvent.id)):
                event.prev_hash = prev
                event.hash = prev = audit.digest(prev, event)
            session.get(AuditHead, 1).hash = prev
        self.assertTrue(audit.verify().ok)


class TestPrune(AuditCase):
    def setUp(self):
        super().setUp()
        self.now = datetime.now(timezone.utc)
        for days in (500, 450, 410, 10, 1):
            with mock.patch.object(audit, "_now", return_value=(
                    self.now - timedelta(days=days))):
                audit.record("core.user.add", "user:{}".format(days))
        self.cutoff = self.now - timedelta(days=400)

    def test_the_oldest_go_and_the_chain_still_verifies(self):
        self.assertEqual(audit.prune(self.cutoff), 3)
        found = events()
        self.assertEqual([e.object for e in found],
                         ["user:10", "user:1", "audit:events"])
        prune = found[-1]
        self.assertEqual((prune.action, prune.principal, prune.detail["removed"]),
                         (audit.PRUNE, "mast", 3))
        self.assertEqual(prune.detail["last_hash"], found[0].prev_hash)
        self.assertEqual(audit.verify(), audit.Verification(True, 3))

    def test_in_batches(self):
        self.assertEqual(audit.prune(self.cutoff, batch=2), 3)
        self.assertEqual([e.object for e in events()],
                         ["user:10", "user:1", "audit:events", "audit:events"])
        self.assertTrue(audit.verify().ok)
        # Again later: the prunes of before go too, and it still verifies
        self.assertEqual(audit.prune(self.now + timedelta(seconds=5)), 4)
        self.assertEqual([e.object for e in events()], ["audit:events"])
        self.assertTrue(audit.verify().ok)

    def test_the_last_event_one_at_a_time_ends(self):
        later = self.now + timedelta(days=1)
        with mock.patch.object(audit, "_now", return_value=later):
            audit.prune(self.now + timedelta(seconds=5))
        self.assertEqual(len(events()), 1)
        # The table is empty after the delete: SQLite gives the prune the
        # id 1 again, which the run must not remove in turn
        with mock.patch.object(audit, "_now", return_value=(
                later + timedelta(days=1))):
            self.assertEqual(audit.prune(later + timedelta(seconds=5),
                                         batch=1), 1)
        self.assertEqual([e.action for e in events()], [audit.PRUNE])
        self.assertTrue(audit.verify().ok)

    def test_a_dry_run_counts(self):
        self.assertEqual(audit.prune(self.cutoff, dry_run=True), 3)
        self.assertEqual(len(events()), 5)

    def test_nothing_to_prune(self):
        self.assertEqual(audit.prune(self.now - timedelta(days=900)), 0)
        self.assertEqual(len(events()), 5)

    def test_an_event_removed_without_a_prune_is_found(self):
        with db.session() as session:
            session.execute(delete(AuditEvent).where(
                AuditEvent.object == "user:500"))
        self.assertFalse(audit.verify().ok)

    def test_the_retention_of_mast_prunes_them(self):
        from mast.jobs import retention
        counts = retention.prune(dry_run=False, root=self.tmp)
        self.assertEqual(counts["audit_events_days"], 3)
        self.assertTrue(audit.verify().ok)


class TestTheUpgradeTo0010(AuditCase):
    """Revision 0010 chains the events of the credential store that are
    there, and gives their actions the prefix core."""

    def test_the_events_from_before_start_the_chain(self):
        from mast.jobs import schemas
        from mast.testsuite.unit.test_mast_schemas import downgrade_core
        downgrade_core("0009", db.engine())
        self.addCleanup(schemas.upgrade, db.engine())
        with db.engine().begin() as connection:
            for action, name in (("credential.create", "c1"),
                                 ("credential.delete", "c1")):
                connection.execute(text(
                    "INSERT INTO audit_events (at, principal, action, "
                    "object, detail) VALUES ('2026-11-01 10:00:00.123456', "
                    "'alice', :a, :o, :d)"),
                    {"a": action, "o": "credential:" + name,
                     "d": '{"purpose": "collect"}'})
        schemas.upgrade(db.engine())
        found = events()
        self.assertEqual([e.action for e in found],
                         ["core.credential.create", "core.credential.delete"])
        self.assertEqual({(e.source, e.outcome) for e in found},
                         {("system", "ok")})
        self.assertEqual(audit.verify(), audit.Verification(True, 2))
        # The new events follow them
        audit.record("core.user.add", "user:x")
        self.assertEqual(audit.verify(), audit.Verification(True, 3))
        # And the way back
        downgrade_core("0009", db.engine())
        with db.engine().connect() as connection:
            self.assertEqual(
                [r[0] for r in connection.execute(text(
                    "SELECT action FROM audit_events ORDER BY id"))],
                ["credential.create", "credential.delete", "core.user.add"])


class Nothing(Params):
    pass


def _cli():
    cli = Cli(provider="auditing", targets=())

    @cli.command("change", effect="change")
    def change(params: Nothing):
        """Record an event."""
        audit.record("core.target.add", "target:from-a-job")
    return cli


class TestTheJobRunner(AuditCase):
    def setUp(self):
        super().setUp()
        commands.register("auditing", _cli())
        self.addCleanup(commands.unregister, "auditing")

    def test_the_events_of_a_job_are_of_its_principal(self):
        job_id = jobs.submit("auditing.change", {},
                             principal=Principal("bob", system=True))
        jobs.run_next("w1")
        self.assertEqual(jobs.get(job_id).status, jobs.SUCCEEDED,
                         jobs.get(job_id).error)
        event, = [e for e in events() if e.action == "core.target.add"]
        self.assertEqual((event.principal, event.source, event.detail),
                         ("bob", "worker", {"job": job_id}))


class TestConcurrentWriters(AuditCase):
    def test_writers_at_the_same_time_keep_one_chain(self):
        errors = []

        def write(name):
            try:
                for index in range(10):
                    audit.record("core.user.add",
                                 "user:{}{}".format(name, index))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)
        threads = [threading.Thread(target=write, args=(n,))
                   for n in "abcd"]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(audit.verify(), audit.Verification(True, 40))


class TestRecordPostgres(PostgresMixin, TestRecord):
    pass


class TestVerifyPostgres(PostgresMixin, TestVerify):
    pass


class TestConcurrentWritersPostgres(PostgresMixin, TestConcurrentWriters):
    pass


class TestPrunePostgres(PostgresMixin, TestPrune):
    pass


class TestTheUpgradeTo0010Postgres(PostgresMixin, TestTheUpgradeTo0010):
    pass


if __name__ == "__main__":
    unittest.main()
