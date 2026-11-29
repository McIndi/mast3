# -*- coding: utf-8 -*-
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
Unit tests for the identity of jobs and schedules (MAST 4.0 step 6c):
what a job records, the views filtered per target, the checks again
before and while a job runs (revocation), `run_as` of a schedule and
its delegation, and migration 4007.
"""
import threading
import time

from sqlalchemy import text

from mast import jobs, permissions, registry
from mast.auth import users
from mast.jobs import db, queue, schedules
from mast.jobs.auth import SYSTEM, Denied, Forbidden, Principal
from mast.jobs.models import Schedule
from mast.testsuite.unit.test_mast_auth import GOOD, as_role, fast_hashes
from mast.testsuite.unit.test_mast_credentials import ADMIN, OPERATOR
from mast.testsuite.unit.test_mast_jobs import (
    JobsCase, PostgresMixin, blocked, sent, wait_for)
from mast.testsuite.unit.test_mast_jobs_schedules import ScheduleCase

OTTO = Principal("otto")


def grant(user, name, rules, groups=()):
    """Put `user` in a new group `name` with one set of `rules`."""
    permissions.add_set(name, rules)
    permissions.add_group(name, sets=[name])
    permissions.add_member(name, user)
    for group in groups:
        permissions.add_member(group, user)


class IdentityCase(JobsCase):

    def setUp(self):
        super().setUp()
        fast_hashes(self)
        users.add("otto", GOOD, as_role("operator"))


class TestWhatAJobRecords(IdentityCase):

    def test_the_identity_path_and_effect(self):
        job_id = jobs.submit("test.work", {"appliances": ["dp1"]},
                             principal=OTTO)
        info = jobs.get(job_id)
        self.assertEqual((info.submitted_by, info.run_as), ("otto", "otto"))
        self.assertEqual(info.permission_path, "mast/test/work")
        self.assertEqual(info.effect, "change")
        look = jobs.get(jobs.submit("test.look", {"appliances": ["dp1"]}))
        self.assertEqual((look.submitted_by, look.run_as), ("mast", "mast"))
        self.assertEqual(look.effect, "read")

    def test_a_job_of_a_principal_that_acts_for_a_user(self):
        who = Principal("schedule:nightly", user="otto")
        info = jobs.get(jobs.submit("test.work", {"appliances": ["dp1"]},
                                    principal=who))
        self.assertEqual((info.submitted_by, info.run_as),
                         ("schedule:nightly", "otto"))

    def test_mast_is_not_a_user_name(self):
        with self.assertRaises(users.InvalidName):
            users.add("mast", GOOD, as_role("viewer"))


class TestReading(IdentityCase):
    """A job is read only by those who may read it on each of its
    targets."""

    def setUp(self):
        super().setUp()
        registry.fleet_add("east", "endpoint", members=["dp1"])
        users.add("rita", GOOD, ["viewer"])
        grant("rita", "east-readers", [
            {"path": "mast/test/*", "allow": ["r"],
             "scope": {"fleets": ["east"]}}])
        self.rita = Principal("rita")
        self.on_dp1 = jobs.submit("test.work", {"appliances": ["dp1"]})
        self.on_dp2 = jobs.submit("test.work", {"appliances": ["dp2"]})
        self.on_both = jobs.submit("test.work",
                                   {"appliances": ["dp1", "dp2"]})

    def test_lists_and_counts_are_filtered(self):
        self.assertEqual([j.id for j in jobs.list_jobs(principal=self.rita)],
                         [self.on_dp1])
        self.assertEqual(queue.count_jobs(principal=self.rita), 1)
        self.assertEqual(queue.count_jobs(), 3)
        self.assertEqual(len(jobs.list_jobs()), 3)

    def test_a_job_of_several_targets_needs_each(self):
        self.assertEqual(jobs.get(self.on_dp1, self.rita).id, self.on_dp1)
        for job_id in (self.on_dp2, self.on_both):
            for read in (jobs.get, jobs.events, jobs.result):
                with self.subTest(job=job_id, read=read.__name__), \
                        self.assertRaises(Denied):
                    read(job_id, principal=self.rita)

    def test_a_fleet_scope_follows_the_fleet_now(self):
        registry.fleet_set_members("east", ["dp1", "dp2"])
        self.assertEqual(queue.count_jobs(principal=self.rita), 3)

    def test_the_limit_counts_only_what_is_shown(self):
        for _ in range(4):
            jobs.submit("test.work", {"appliances": ["dp2"]})
        self.assertEqual([j.id for j in jobs.list_jobs(
            limit=1, principal=self.rita)], [self.on_dp1])

    def test_submitting_does_not_give_read(self):
        # otto runs the commands of the tests (test-operators gives r too)
        permissions.remove_member("test-operators", "otto")
        grant("otto", "runner", [{"path": "mast/test/*", "allow": ["w", "x"],
                                  "scope": {"all": True}}])
        mine = jobs.submit("test.work", {"appliances": ["dp1"]},
                           principal=OTTO)
        with self.assertRaises(Denied):
            jobs.get(mine, OTTO)
        self.assertEqual(jobs.list_jobs(principal=OTTO), [])
        # It may still cancel it
        self.assertEqual(jobs.cancel(mine, OTTO).status, jobs.CANCELLED)

    def test_read_all_jobs(self):
        grant("rita", "auditor", [{"path": "mast/core/read-all-jobs",
                                   "allow": ["r"]}])
        self.assertEqual(queue.count_jobs(principal=self.rita), 3)
        self.assertEqual(jobs.get(self.on_both, self.rita).id, self.on_both)

    def test_admin_reads_every_job(self):
        users.add("ada", GOOD, ["admin"])
        self.assertEqual(queue.count_jobs(principal=Principal("ada")), 3)


class TestReadingPostgres(PostgresMixin, TestReading):
    pass


class TestRecheck(IdentityCase):
    """A job runs only while the user that it runs as may run it."""

    def queued(self, command="test.work", appliances=("dp1",)):
        return jobs.submit(command, {"appliances": list(appliances)},
                           principal=OTTO)

    def execute(self, job_id):
        self.assertEqual(jobs.claim("w1", job_id=job_id), job_id)
        return jobs.run_job(job_id, "w1")

    def test_a_queued_job_whose_rights_were_revoked(self):
        job_id = self.queued()
        permissions.remove_member("test-operators", "otto")
        self.assertEqual(self.execute(job_id), jobs.FAILED)
        info = jobs.get(job_id)
        self.assertIn("may no longer run", info.error)
        self.assertIn("mast/test/work", info.error)
        self.assertIsNone(jobs.result(job_id).data)

    def test_a_queued_job_of_a_disabled_or_removed_user(self):
        disabled = self.queued()
        removed = self.queued(appliances=("dp2",))
        users.disable("otto")
        self.assertEqual(self.execute(disabled), jobs.FAILED)
        self.assertIn("disabled", jobs.get(disabled).error)
        users.delete("otto")
        self.assertEqual(self.execute(removed), jobs.FAILED)
        self.assertIn("not a user", jobs.get(removed).error)

    def test_a_denial_on_one_target(self):
        job_id = self.queued(appliances=("dp1", "dp2"))
        grant("otto", "not-dp2", [{"path": "mast/test/*", "deny": ["x"],
                                   "scope": {"targets": ["dp2"]}}])
        self.assertEqual(self.execute(job_id), jobs.FAILED)
        self.assertIn("dp2", jobs.get(job_id).error)

    def test_a_job_that_still_may_run(self):
        self.assertEqual(self.execute(self.queued()), jobs.SUCCEEDED)

    def test_a_job_of_mast_itself(self):
        job_id = jobs.submit("test.work", {"appliances": ["dp1"]})
        self.assertEqual(self.execute(job_id), jobs.SUCCEEDED)

    def test_a_running_job_stops_before_its_next_request(self):
        del sent[:]
        blocked["dp1"] = threading.Event()
        self.addCleanup(blocked.clear)
        self.addCleanup(blocked["dp1"].set)
        job_id = self.queued("test.requests", ("dp1", "dp2"))
        jobs.claim("w1", job_id=job_id)
        outcome = []
        thread = threading.Thread(target=lambda: outcome.append(
            jobs.run_job(job_id, "w1", cancel_poll_seconds=0.05,
                         recheck_seconds=0.1)))
        thread.start()
        self.addCleanup(thread.join, 15)
        self.assertTrue(wait_for(lambda: sent == ["dp1"]))
        permissions.remove_member("test-operators", "otto")
        time.sleep(0.5)
        blocked["dp1"].set()
        thread.join(5)
        self.assertEqual(sent, ["dp1"])
        self.assertEqual(outcome, [jobs.FAILED])
        self.assertIn("stopped while it ran", jobs.get(job_id).error)

    def test_a_job_queued_before_4007(self):
        job_id = self.queued()
        with db.session() as session:
            session.execute(text(
                "UPDATE jobs SET run_as = NULL, permission_path = NULL, "
                "effect = NULL WHERE id = :id"), {"id": job_id})
        self.assertIsNone(queue.recheck(job_id))
        permissions.remove_member("test-operators", "otto")
        self.assertIn("may no longer run", queue.recheck(job_id))


class TestRecheckPostgres(PostgresMixin, TestRecheck):
    pass


class TestRecheckCredential(ScheduleCase):
    """The use of the stored credential is checked again too."""

    def test_a_credential_that_may_no_longer_be_used(self):
        job_id = jobs.submit("credtest.look", {"appliances": ["dp1"],
                                               "credential": "ro"},
                             principal=OPERATOR)
        self.assertIsNone(queue.recheck(job_id, "ro"))
        permissions.add_set("no-ro", [{"path": "mast/credentials/ro",
                                       "deny": ["x"]}])
        permissions.add_group("no-ro", sets=["no-ro"])
        permissions.add_member("no-ro", "olga")
        problem = queue.recheck(job_id, "ro")
        self.assertIn("mast/credentials/ro", problem)
        self.assertEqual(jobs.claim("w1", job_id=job_id), job_id)
        self.assertEqual(jobs.run_job(job_id, "w1"), jobs.FAILED)
        self.assertIn("may no longer run", jobs.get(job_id).error)


class TestScheduleRunAs(ScheduleCase):

    def setUp(self):
        super().setUp()
        # sam manages schedules, and runs nothing himself
        users.add("sam", GOOD, ["viewer"])
        grant("sam", "scheduler", [
            {"path": "mast/core/" + name, "allow": ["w", "x"]}
            for name in ("add-schedule", "update-schedule",
                         "list-schedules", "run-schedule")])
        self.sam = Principal("sam")

    def make(self, principal, run_as=None, name="look"):
        return schedules.add(name, "credtest.look",
                             {"appliances": ["lab"], "credential": "ro"},
                             "0 2 * * *", principal=principal, run_as=run_as)

    def test_it_runs_as_its_maker_by_default(self):
        info = self.make(ADMIN)
        self.assertEqual((info.created_by, info.updated_by, info.run_as),
                         ("alice", "alice", "alice"))
        job = jobs.get(schedules.run_now("look", principal=ADMIN))
        self.assertEqual((job.submitted_by, job.run_as, job.schedule_id),
                         ("schedule:look", "alice", info.id))

    def test_another_user_needs_a_delegation(self):
        with self.assertRaises(Denied) as caught:
            self.make(self.sam, run_as="olga")
        self.assertIn("mast/users/olga", str(caught.exception))
        permissions.add_rule("scheduler", {"path": "mast/users/olga",
                                           "allow": ["x"]})
        info = self.make(self.sam, run_as="olga")
        self.assertEqual((info.created_by, info.run_as), ("sam", "olga"))
        with self.assertRaises(Denied):
            self.make(self.sam, run_as="alice", name="other")
        job = jobs.get(schedules.run_now("look", principal=self.sam))
        self.assertEqual(job.run_as, "olga")

    def test_its_rights_are_those_of_the_user_it_runs_as(self):
        # sam may not run credtest.look: a schedule of his own cannot
        with self.assertRaises(schedules.ScheduleError):
            self.make(self.sam)
        # Only an existing user
        with self.assertRaises(Forbidden):
            self.make(ADMIN, run_as="nobody")
        self.make(ADMIN, run_as="olga")
        permissions.remove_member("test-operators", "olga")
        with self.assertRaises(schedules.ScheduleError):
            schedules.run_now("look", principal=ADMIN)
        info = schedules.get("look")
        self.assertFalse(info.enabled)
        self.assertIn("olga", info.last_skip_reason)

    def test_changing_what_another_user_runs_is_a_delegation(self):
        self.make(ADMIN, run_as="olga")
        # When it runs is not what it does
        info = schedules.update("look", principal=self.sam,
                                cron_text="0 3 * * *")
        self.assertEqual(info.updated_by, "sam")
        with self.assertRaises(Denied):
            schedules.update("look", principal=self.sam,
                             params={"appliances": ["dp1"],
                                     "credential": "ro"})
        with self.assertRaises(Denied):
            schedules.update("look", principal=self.sam, run_as="alice")
        info = schedules.update("look", principal=ADMIN, run_as="alice")
        self.assertEqual(info.run_as, "alice")

    def test_only_mast_runs_as_mast(self):
        with self.assertRaises(Denied):
            self.make(ADMIN, run_as="mast")
        self.assertEqual(self.make(SYSTEM).run_as, "mast")

    def test_the_command_line(self):
        from mast.testsuite.unit.test_mast_identity import act_as
        import contextlib
        import io
        from mast.jobs.cli import schedules_cli
        act_as(self, "alice")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            schedules_cli.run([
                "add", "-n", "look", "-c", "credtest.look", "-t", "0 2 * * *",
                "-s", 'appliances=["lab"]', "-s", "credential=ro",
                "--run-as", "olga"])
        self.assertIn("Runs as:   olga", out.getvalue())
        self.assertEqual(schedules.get("look").run_as, "olga")


class TestScheduleRunAsPostgres(PostgresMixin, TestScheduleRunAs):
    pass


class TestMigration(ScheduleCase):

    def test_up_and_down(self):
        schedules.add("mine", "credtest.look",
                      {"appliances": ["lab"], "credential": "ro"},
                      "0 2 * * *", principal=ADMIN)
        schedules.add("theirs", "credtest.look",
                      {"appliances": ["lab"], "credential": "ro"},
                      "0 2 * * *", principal=ADMIN, run_as="olga")
        db.downgrade("4006")
        engine = db._create_engine(self.url)
        self.addCleanup(engine.dispose)
        with engine.connect() as connection:
            rows = dict(connection.execute(text(
                "SELECT name, enabled FROM schedules")).all())
        self.assertEqual(rows, {"mine": True, "theirs": False})
        db.upgrade()
        self.assertEqual(db.revision(), db.HEAD)
        with db.session() as session:
            found = {row.name: (row.run_as, row.updated_by)
                     for row in session.query(Schedule)}
        # Back at 4007, each runs as its maker
        self.assertEqual(found, {"mine": ("alice", "alice"),
                                 "theirs": ("alice", "alice")})


class TestMigrationPostgres(PostgresMixin, TestMigration):
    pass
