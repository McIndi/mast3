# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""What the audit trail records of the registry, schedules, the
configuration, jobs and support bundles (A2b of
docs/design/mast-4.1.md)."""
import io
import os
import unittest
from unittest import mock

from sqlalchemy import select

from mast import audit, jobs, registry, support
from mast.audit.models import AuditEvent
from mast.config import settings
from mast.jobs import db, schedules
from mast.jobs.auth import SYSTEM, Principal
from mast.testsuite.unit.test_mast_config_settings import HomeCase
from mast.testsuite.unit.test_mast_jobs import SqliteCase


def trail(prefix):
    with db.session(write=False) as session:
        return [(e.action, e.object, e.outcome, e.principal, e.detail)
                for e in session.scalars(
                    select(AuditEvent).order_by(AuditEvent.id))
                if e.action.startswith(prefix)]


class Case(SqliteCase):
    def setUp(self):
        super().setUp()
        db.engine()


class TestRegistry(Case):
    def test_targets_and_fleets(self):
        with audit.acting("alice", source="web"):
            # Not loopback: an endpoint target there needs [probe] allow
            registry.add("t1", "endpoint", "10.0.0.1",
                         attributes={"port": 1})
            registry.update("t1", address="10.0.0.2")
            registry.rename("t1", "t2")
            registry.fleet_add("f", "endpoint", members=["t2"])
            registry.fleet_update("f", production=True)
            registry.fleet_set_members("f", [])
            registry.fleet_remove("f")
            registry.remove("t2")
        found = trail("core.target") + trail("core.fleet")
        self.assertEqual(sorted(e[:2] for e in found), sorted([
            ("core.target.add", "target:t1"),
            ("core.target.update", "target:t1"),
            ("core.target.rename", "target:t2"),
            ("core.target.remove", "target:t2"),
            ("core.fleet.add", "fleet:f"),
            ("core.fleet.update", "fleet:f"),
            ("core.fleet.set-members", "fleet:f"),
            ("core.fleet.remove", "fleet:f")]))
        self.assertEqual({e[3] for e in found}, {"alice"})
        members = [e for e in found if e[0] == "core.fleet.set-members"][0]
        self.assertEqual(members[4], {"before": ["t2"], "members": []})

    def test_trust(self):
        registry.add("t1", "endpoint", "10.0.0.1", attributes={"port": 1})
        endpoint = registry.get("t1").trust[0].endpoint
        registry.pin("t1", endpoint, "a" * 64, "alice")
        registry.flag_mismatch("t1", endpoint, "b" * 64)
        # The same identity again: once is enough
        registry.flag_mismatch("t1", endpoint, "b" * 64)
        registry.unpin("t1", endpoint)
        self.assertEqual([e[:3] for e in trail("core.target.")][1:], [
            ("core.target.pin", "target:t1", "ok"),
            ("core.target.trust-mismatch", "target:t1", "failed"),
            ("core.target.unpin", "target:t1", "ok")])


class TestSchedules(Case):
    def setUp(self):
        super().setUp()
        from mast.jobs import registry as commands
        from mast.testsuite.unit.test_mast_audit import _cli
        commands.register("auditing", _cli())
        self.addCleanup(commands.unregister, "auditing")

    def test_the_life_of_a_schedule(self):
        with audit.acting("alice", source="cli"):
            schedules.add("s", "auditing.change", {}, "0 2 * * *",
                          principal=SYSTEM)
            schedules.update("s", principal=SYSTEM, enabled=False)
            # Enabling checks the parameters again: it is still enable
            schedules.update("s", principal=SYSTEM, enabled=True)
            schedules.update("s", principal=SYSTEM, cron_text="0 3 * * *")
            # Nothing asked: nothing recorded
            schedules.update("s", principal=SYSTEM)
            schedules.remove("s", principal=SYSTEM)
        found = trail("core.schedule.")
        self.assertEqual([e[:2] for e in found], [
            ("core.schedule.add", "schedule:s"),
            ("core.schedule.disable", "schedule:s"),
            ("core.schedule.enable", "schedule:s"),
            ("core.schedule.update", "schedule:s"),
            ("core.schedule.remove", "schedule:s")])
        # SYSTEM is the default: the actor is who asked
        self.assertEqual({e[3] for e in found}, {"alice"})
        self.assertEqual(found[3][4], {"cron": "0 3 * * *"})


class TestJobs(Case):
    known_targets = ("dp1",)

    def test_a_job_that_changes(self):
        with audit.acting(source="cli"):
            job_id = jobs.submit("test.work", {
                "appliances": ["dp1"], "credentials": ["u:secret-pass"]},
                principal=Principal("bob", system=True))
        jobs.run_next("w1")
        found = trail("core.job.")
        self.assertEqual([e[:4] for e in found], [
            ("core.job.submit", "job:" + job_id, "ok", "bob"),
            ("core.job.end", "job:" + job_id, "ok", "bob")])
        self.assertEqual(found[0][4]["targets"], ["dp1"])
        self.assertNotIn("secret-pass", str(found))

    def test_a_failed_and_a_cancelled_job(self):
        failed = jobs.submit("test.work", {"appliances": ["dp1"],
                                           "fail": True})
        jobs.run_next("w1")
        waiting = jobs.submit("test.work", {"appliances": ["dp1"]})
        jobs.cancel(waiting)
        found = trail("core.job.")
        self.assertIn(("core.job.end", "job:" + failed, "failed"),
                      [e[:3] for e in found])
        self.assertIn(("core.job.cancel", "job:" + waiting, "ok"),
                      [e[:3] for e in found])

    def test_a_job_that_the_reaper_ends(self):
        clock = self.use_clock()
        lost = jobs.submit("test.work", {"appliances": ["dp1"]})
        jobs.claim("w1", lease_seconds=60)
        deserted = jobs.submit("test.work", {"appliances": ["dp1"]},
                               attached=True)
        clock.advance(3600)
        self.assertEqual(jobs.reap(), [lost])
        ends = {e[1]: e for e in trail("core.job.end")}
        self.assertEqual(ends["job:" + lost][2], "failed")
        self.assertEqual(ends["job:" + lost][4]["status"], "lost")
        self.assertEqual(ends["job:" + deserted][4]["status"], "cancelled")

    def test_a_job_of_a_schedule_that_reads_is_not_recorded(self):
        self.assertFalse(jobs.queue._audited("read", "schedule:poll", False))
        self.assertFalse(jobs.queue._audited("read", "mast", True))
        self.assertTrue(jobs.queue._audited("read", "alice", False))
        self.assertTrue(jobs.queue._audited("change", "schedule:x", False))
        self.assertTrue(jobs.queue._audited("change", "mast", True))


class TestSupport(Case):
    def test_a_bundle_is_recorded(self):
        with mock.patch.object(support, "_logs", lambda bundle, days: None):
            support.build(io.BytesIO(), logs=False, by="alice")
        found = trail("core.support.")
        self.assertEqual(found[0][:4], ("core.support.export",
                                        "support:bundle", "ok", "alice"))


class TestConfig(HomeCase):
    def setUp(self):
        super().setUp()
        tmp = os.path.join(self.home, "jobs.db")
        db.configure("sqlite:///" + tmp)
        self.addCleanup(db.configure, None)
        db.engine()

    def test_set_and_unset_with_the_secret_hidden(self):
        with audit.acting("alice", source="web"):
            settings.set_option("jobs", "worker", "concurrency", "4",
                                web=True)
            settings.set_option("jobs", "database", "url",
                                "postgresql://u:pw@db/mast", new=True)
            settings.unset_option("jobs", "worker", "concurrency")
        found = trail("core.config.")
        self.assertEqual([e[:4] for e in found], [
            ("core.config.set", "config:jobs.conf", "ok", "alice"),
            ("core.config.set", "config:jobs.conf", "ok", "alice"),
            ("core.config.unset", "config:jobs.conf", "ok", "alice")])
        self.assertEqual(found[0][4], {
            "section": "worker", "option": "concurrency", "value": "4",
            "before": "2", "web": True})
        self.assertNotIn("pw@", str(found))


if __name__ == "__main__":
    unittest.main()
