# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Tests for the backups that MAST keeps (mast.backups), their routes and
the Restore of the page of a target, with the kinds of the conformance
plugin: a device backs up (conformance.backup) and restores
(conformance.put-file, whose file_in is an upload).
"""
import os
import tempfile
from unittest import mock

from mast.jobs.auth import Principal
from mast import audit, backups, permissions, registry
from mast.auth import users
from mast.testsuite.unit.test_mast_jobs import SqliteCase
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase

ALL = {"all": True}


def _file(directory, name, text="a backup\n"):
    path = os.path.join(directory, name)
    # newline="": the same bytes on Windows (no \r\n)
    with open(path, "w", newline="") as fout:
        fout.write(text)
    return path


def _runs_conformance(name, *extra):
    """A user who may list the targets and run every command of the
    conformance plugin, or only those of `extra` rules."""
    rules = [{"path": "mast/core/list-targets", "allow": ["x"],
              "scope": ALL}] + list(extra)
    permissions.add_set(name + "-set", rules)
    permissions.add_group(name + "-group", sets=[name + "-set"])
    users.add(name, PASSWORD, [name + "-group"], temporary=False)


CONFORMANCE = {"path": "mast/conformance/*", "allow": ["r", "w", "x"],
               "scope": ALL}


class BackupsCase(SqliteCase):

    def setUp(self):
        super().setUp()
        registry.add("dp1", "device", "10.0.0.1")
        registry.add("dp2", "device", "10.0.0.2")
        directory = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(directory))
        self.dir = directory


class TestRecord(BackupsCase):

    def test_a_backup_is_kept_with_its_job(self):
        path = _file(self.dir, "dp1.txt")
        with audit.acting(principal="alice", job="job1"):
            kept = backups.record("dp1", path, "conformance.backup",
                                  label="one line", values={"a": 1})
        found = backups.list_for("dp1")
        self.assertEqual([b.id for b in found], [kept])
        backup = found[0]
        self.assertEqual((backup.target, backup.command, backup.job_id,
                          backup.path, backup.size, backup.label,
                          backup.values),
                         ("dp1", "conformance.backup", "job1",
                          os.path.realpath(path), 9, "one line", {"a": 1}))
        self.assertEqual(backups.list_for("dp2"), [])
        self.assertEqual([b.id for b in backups.of_job("job1")], [kept])
        self.assertEqual(backups.get(kept).name, "dp1.txt")

    def test_the_newest_first_and_only_those_that_are_there(self):
        first = backups.record("dp1", _file(self.dir, "a.txt"),
                               "conformance.backup")
        second = backups.record("dp1", _file(self.dir, "b.txt"),
                                "conformance.backup")
        self.assertEqual([b.id for b in backups.list_for("dp1")],
                         [second, first])
        os.remove(os.path.join(self.dir, "b.txt"))
        self.assertEqual([b.id for b in backups.list_for("dp1")], [first])
        with self.assertRaises(backups.UnknownBackup):
            backups.get(second)

    def test_a_renamed_target_keeps_its_backups(self):
        kept = backups.record("dp1", _file(self.dir, "a.txt"),
                              "conformance.backup")
        registry.rename("dp1", "dp-one")
        self.assertEqual([b.id for b in backups.list_for("dp-one")], [kept])
        self.assertEqual(backups.get(kept).target, "dp-one")

    def test_a_removed_target_has_none(self):
        kept = backups.record("dp1", _file(self.dir, "a.txt"),
                              "conformance.backup")
        registry.remove("dp1")
        with self.assertRaises(backups.UnknownBackup):
            backups.get(kept)
        self.assertEqual(backups.of_job(None), [])

    def test_a_new_target_with_the_id_of_a_removed_one_has_none(self):
        # SQLite may give the id of the last target removed to the next
        kept = backups.record("dp2", _file(self.dir, "a.txt"),
                              "conformance.backup")
        old = registry.get("dp2").id
        registry.remove("dp2")
        registry.add("dp3", "device", "10.0.0.3")
        self.assertEqual(registry.get("dp3").id, old)
        self.assertEqual(backups.list_for("dp3"), [])
        with self.assertRaises(backups.UnknownBackup):
            backups.get(kept)

    def test_what_cannot_be_kept_does_not_fail_the_backup(self):
        # Not a registered target: logged, and None
        self.assertIsNone(backups.record(
            "10.0.0.9", _file(self.dir, "a.txt"), "conformance.backup"))
        self.assertIsNone(backups.record(
            "dp1", os.path.join(self.dir, "missing"), "conformance.backup"))

    def test_bad_ids(self):
        for bad in ("x", None, 999):
            with self.subTest(bad=bad):
                with self.assertRaises(backups.UnknownBackup):
                    backups.get(bad)


class TestWhoSees(BackupsCase):

    def test_who_may_run_the_command_on_the_target(self):
        kept = backups.record("dp1", _file(self.dir, "a.txt"),
                              "conformance.backup")
        _runs_conformance("alice", CONFORMANCE)
        _runs_conformance("bob")
        _runs_conformance("carol", {"path": "mast/conformance/backup",
                                    "allow": ["x"],
                                    "scope": {"targets": ["dp2"]}})
        self.assertEqual([b.id for b in backups.list_for("dp1", "alice")],
                         [kept])
        for name in ("bob", "carol"):
            with self.subTest(user=name):
                self.assertEqual(backups.list_for("dp1", name), [])
                with self.assertRaises(backups.UnknownBackup):
                    backups.get(kept, name)


class TestRestore(BackupsCase):

    def test_the_restore_task_and_its_values(self):
        task = backups.restore_task("dp1")
        self.assertEqual(task.command, "conformance.put-file")
        self.assertIsNone(backups.restore_task("nothing"))
        kept = backups.record(
            "dp1", _file(self.dir, "a.txt"), "conformance.backup",
            values={"timeout": 30, "unknown": 1, "file_in": "/etc/passwd"})
        values = backups.restore_values(backups.get(kept), task)
        # Only options of the command; the file is always the backup
        self.assertEqual(values, {"timeout": 30,
                                  "file_in": "backup:{}".format(kept)})

    def test_a_value_fits_the_option_as_it_is_now(self):
        # A list option (appliances) gets a list, a one-value option
        # (timeout) one value; a list of more than one for it is left out
        task = backups.restore_task("dp1")
        for kept_values, expected in (
                ({"appliances": "dp1", "timeout": [30]},
                 {"appliances": ["dp1"], "timeout": 30}),
                ({"timeout": [30, 40]}, {})):
            with self.subTest(values=kept_values):
                kept = backups.record(
                    "dp1", _file(self.dir, "b.txt"), "conformance.backup",
                    values=kept_values)
                values = backups.restore_values(backups.get(kept), task)
                values.pop("file_in")
                self.assertEqual(
                    {k: v for k, v in values.items() if k in kept_values},
                    expected)

    def test_the_conformance_backup_records_each_file(self):
        from mast.testsuite.conformance import commands
        from mast.testsuite.conformance.commands import PASSWORD as DEVICE
        with mock.patch.object(commands, "BACKUPS_DIR", self.dir):
            commands.backup(commands.Backup(
                appliances=["dp1", "dp2"], out_dir=self.dir,
                credentials=["admin:" + DEVICE]))
        for name in ("dp1", "dp2"):
            with self.subTest(target=name):
                found = backups.list_for(name)
                self.assertEqual([b.name for b in found], [name + ".txt"])
                self.assertEqual(found[0].command, "conformance.backup")


class TestRoutes(WebCase):

    def setUp(self):
        super().setUp()
        registry.add("dp1", "device", "10.0.0.1")
        registry.add("web1", "host", "10.0.0.7")
        directory = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(directory))
        with audit.acting(principal="alice", job="job1"):
            self.kept = backups.record(
                "dp1", _file(directory, "dp1.txt", "the backup of dp1\n"),
                "conformance.backup", label="one line")
        _runs_conformance("alice", CONFORMANCE)
        # bob may take backups, not restore them
        _runs_conformance("bob", {"path": "mast/conformance/backup",
                                  "allow": ["x"], "scope": ALL})
        # carol sees the targets only
        _runs_conformance("carol")
        patcher = mock.patch("mast.jobs.client.start")
        self.start = patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_backups_of_a_target(self):
        self.login("alice")
        answer = self.client.get("/api/v1/targets/dp1/backups").get_json()
        self.assertEqual(answer["restore"], "conformance.put-file")
        [backup] = answer["backups"]
        self.assertEqual((backup["id"], backup["name"], backup["job"],
                          backup["label"]),
                         (self.kept, "dp1.txt", "job1", "one line"))
        self.assertEqual(backup["restore"], {
            "command": "conformance.put-file",
            "values": {"file_in": "backup:{}".format(self.kept)}})
        page = self.client.get("/api/v1/backups/{}/file".format(self.kept))
        self.assertEqual(page.get_data(as_text=True), "the backup of dp1\n")
        self.assertEqual(
            self.client.get("/api/v1/backups/{}".format(self.kept))
            .get_json()["name"], "dp1.txt")
        # A host has no backup task here, and none is kept
        self.assertEqual(self.client.get("/api/v1/targets/web1/backups")
                         .get_json()["backups"], [])
        self.assertEqual(self.client.get("/api/v1/targets/nothing/backups")
                         .status_code, 404)

    def test_who_may_not_restore_sees_no_restore(self):
        self.login("bob")
        [backup] = self.client.get("/api/v1/targets/dp1/backups") \
            .get_json()["backups"]
        self.assertIsNone(backup["restore"])

    def test_who_may_not_see_it(self):
        self.login("carol")
        self.assertEqual(self.client.get("/api/v1/targets/dp1/backups")
                         .get_json()["backups"], [])
        for path in ("/api/v1/backups/{}", "/api/v1/backups/{}/file"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path.format(self.kept))
                                 .status_code, 404)

    def test_restore_runs_with_the_file_of_the_backup(self):
        self.login("alice")
        answer = self.post("/api/v1/jobs", json={
            "command": "conformance.put-file",
            "params": {"appliances": ["dp1"], "credentials": ["a:b"],
                       "file_in": "backup:{}".format(self.kept)}})
        self.assertEqual(answer.status_code, 201, answer.get_json())
        params = self.start.call_args[0][1]
        self.assertEqual(params.file_in, backups.get(self.kept).path)

    def test_a_backup_goes_to_its_own_target_only(self):
        registry.add("dp2", "device", "10.0.0.2")
        self.login("alice")

        def restore(targets, **more):
            return self.post("/api/v1/jobs", json=dict({
                "command": "conformance.put-file",
                "params": {"appliances": targets, "credentials": ["a:b"],
                           "file_in": "backup:{}".format(self.kept)}},
                **more))
        for targets in (["dp2"], ["dp1", "dp2"]):
            with self.subTest(targets=targets):
                answer = restore(targets)
                self.assertEqual(answer.status_code, 422)
                found = answer.get_json()
                self.assertTrue(found["restore_elsewhere"])
                self.assertIn("is of dp1", found["error"])
                self.assertIn("appliances", found["fields"])
        self.start.assert_not_called()
        # Only true, not any value, says yes
        self.assertEqual(restore(["dp2"], restore_elsewhere="yes")
                         .status_code, 422)
        answer = restore(["dp1", "dp2"], restore_elsewhere=True)
        self.assertEqual(answer.status_code, 201, answer.get_json())
        self.assertEqual(self.start.call_args.kwargs["audit_detail"], {
            "restore_elsewhere": True,
            "backups": [{"id": self.kept, "target": "dp1"}]})
        self.start.reset_mock()
        answer = restore(["dp1"])
        self.assertEqual(answer.status_code, 201, answer.get_json())
        self.assertNotIn("audit_detail", self.start.call_args.kwargs)

    def test_the_audit_trail_says_restore_elsewhere(self):
        from mast.jobs import queue
        registry.add("dp2", "device", "10.0.0.2")
        job_id = queue.submit(
            "conformance.put-file", {"appliances": ["dp2"],
                                     "credentials": ["a:b"],
                                     "file_in": backups.get(self.kept).path},
            principal=Principal("alice"),
            audit_detail={"restore_elsewhere": True})
        [event] = audit.find(action="core.job.submit",
                             object="job:" + job_id)
        self.assertTrue(event.detail["restore_elsewhere"])

    def test_a_backup_that_one_may_not_see_is_not_restored(self):
        permissions.add_set("put-only", [
            {"path": "mast/core/list-targets", "allow": ["x"],
             "scope": ALL},
            {"path": "mast/conformance/put-file", "allow": ["w", "x"],
             "scope": ALL}])
        permissions.add_group("put-only", sets=["put-only"])
        users.add("dave", PASSWORD, ["put-only"], temporary=False)
        self.login("dave")
        answer = self.post("/api/v1/jobs", json={
            "command": "conformance.put-file",
            "params": {"appliances": ["dp1"], "credentials": ["a:b"],
                       "file_in": "backup:{}".format(self.kept)}})
        self.assertEqual(answer.status_code, 422)
        self.assertIn("file_in", answer.get_json()["fields"])
        self.start.assert_not_called()

    def test_the_backups_of_a_job(self):
        self.login("alice")
        from mast.jobs import queue
        with mock.patch.object(queue, "get") as get:
            get.return_value = mock.Mock(id="job1", finished=True,
                                         params={})
            answer = self.client.get("/api/v1/jobs/job1/files").get_json()
        self.assertEqual([b["id"] for b in answer["backups"]], [self.kept])
        self.assertIsNotNone(answer["backups"][0]["restore"])

    def test_the_backups_tab(self):
        self.login("alice")
        page = self.client.get("/targets/dp1").get_data(as_text=True)
        self.assertIn('data-backups data-name="dp1"', page)
        self.assertIn("target-backups.js", page)
        self.assertIn('data-run-command="conformance.backup"', page)
        page = self.client.get("/targets/web1").get_data(as_text=True)
        self.assertNotIn("data-backups", page)
