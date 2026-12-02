# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The command line and the API make the same decisions (step 14 of
docs/design/mast-4.0.md): for each user and each thing that it asks,
both allow it or both refuse it, and that is what the permission sets
say (`mast.permissions.check_command`).

The users have only the sets of their scenario, with the commands of
the conformance plugin on its devices dp1, dp2 and dp3 (dp1 and dp2 are
the fleet lab): unions, denials, wildcards, target and fleet scopes, a
rule without a scope, a change without `w`, and the commands of core.

And a plugin that is uninstalled leaves its data: its targets, its jobs
and their results, its crypto inventory and its tables stay, and are
its own again when it is installed again.
"""
import contextlib
import importlib.metadata
import io
import os
import unittest
from unittest import mock

from sqlalchemy import func, select, text

from mast import permissions, plugins, registry
from mast.auth import tokens, users
from mast.auth import identity
from mast.jobs import db, queue, run_next, schemas
from mast.jobs import registry as commands
from mast.jobs.models import SUCCEEDED
from mast.testsuite.unit.test_mast_jobs import SqliteCase
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase
from mast.web import security

# The rules of each user
SCENARIOS = {
    "nobody": [],
    # list-* on the fleet lab
    "lab-reader": [{"path": "mast/conformance/list-*", "allow": ["r", "x"],
                    "scope": {"fleets": ["lab"]}}],
    # A change on dp1 only
    "dp1-adder": [{"path": "mast/conformance/add-item",
                   "allow": ["x", "w"], "scope": {"targets": ["dp1"]}}],
    # x without w: no change
    "x-only": [{"path": "mast/conformance/add-item", "allow": ["x"],
                "scope": {"all": True}}],
    # Everything, but add-item on dp2 (a denial wins)
    "all-but": [{"path": "mast/conformance/*", "allow": ["r", "w", "x"],
                 "scope": {"all": True}},
                {"path": "mast/conformance/add-item", "deny": ["x"],
                 "scope": {"targets": ["dp2"]}}],
    # The commands, but no target (a rule without a scope)
    "no-scope": [{"path": "mast/conformance/*", "allow": ["r", "w", "x"]}],
    # A wildcard stops at the end of its segment
    "wild-list": [{"path": "mast/conformance/list*", "allow": ["r", "x"],
                   "scope": {"all": True}}],
    # The targets of core: list, not add
    "target-lister": [{"path": "mast/core/list-targets", "allow": ["x"]}],
    "target-adder": [{"path": "mast/core/add-target", "allow": ["x", "w"]},
                     {"path": "mast/core/list-targets", "allow": ["x"]}],
}

# What each user asks: (command id, targets)
COMMANDS = (
    ("conformance.list-items", ["dp1"]),
    ("conformance.list-items", ["lab"]),
    ("conformance.list-items", ["dp3"]),
    ("conformance.list-items", ["dp1", "dp3"]),
    ("conformance.get-status", ["dp1"]),
    ("conformance.add-item", ["dp1"]),
    ("conformance.add-item", ["dp2"]),
    ("conformance.add-item", ["lab"]),
    ("conformance.greet", []),
    ("conformance.echo", []),
)


def _quiet(function, *args):
    """Return the exit status of `function(*args)`, and what it printed
    on standard error."""
    out, err = io.StringIO(), io.StringIO()
    status = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            function(*args)
        except SystemExit as exc:
            status = exc.code or 0
    return status, err.getvalue()


class TestCliAndApiDecideAlike(WebCase):

    def setUp(self):
        super().setUp()
        for name in ("dp1", "dp2", "dp3"):
            registry.add(name, "device")
        registry.fleet_add("lab", "device", members=["dp1", "dp2"])
        for user, rules in SCENARIOS.items():
            users.add(user, PASSWORD, [])
            users.set_password(user, PASSWORD, False)
            if rules:
                permissions.add_set(user, rules)
                permissions.add_group(user, sets=[user])
                permissions.add_member(user, user)
        self.addCleanup(identity.reset)

    # The command line, with a token of the user (as mast login gives)

    def cli(self, user, cli, *argv):
        _, token = tokens.issue(user, "test")
        identity.reset()
        with mock.patch.dict(os.environ, {"MAST_TOKEN": token}):
            try:
                status, err = _quiet(cli.run, list(argv))
            finally:
                identity.reset()
        return status, err

    def cli_allows(self, user, command, targets):
        from mast.testsuite.conformance.commands import cli
        name = command.partition(".")[2]
        argv = [name]
        if name == "echo":
            argv += ["-s", "hi"]
        else:
            for target in targets:
                argv += ["-a", target]
            if name == "add-item":
                argv += ["--item", "x"]
            argv.append("--detach")
        status, err = self.cli(user, cli, *argv)
        self.assertIn(status, (0, 1), err)
        if status:
            self.assertIn("may not", err)
        return status == 0

    # The API, with a session of the user (as the web UI)

    def api(self, user):
        client = self.app.test_client()
        answer = self.login(user, client=client)
        self.assertEqual(answer.status_code, 302)
        token = self.token(client)

        def call(method, path, body=None):
            return client.open("/api/v1" + path, method=method, json=body,
                               headers={security.CSRF_HEADER: token})
        return call

    def api_allows(self, call, command, targets):
        params = {}
        if command != "conformance.echo" and command != "conformance.greet":
            params["appliances"] = targets
        if command == "conformance.add-item":
            params["item"] = "x"
        answer = call("POST", "/jobs", {"command": command,
                                        "params": params})
        self.assertIn(answer.status_code, (200, 201, 403),
                      answer.get_json())
        return answer.status_code != 403

    def test_the_commands_of_a_plugin(self):
        for user in SCENARIOS:
            call = self.api(user)
            for command, targets in COMMANDS:
                with self.subTest(user=user, command=command,
                                  targets=targets):
                    expected = all(d.allowed for d in
                                   permissions.check_command(
                                       user, command, targets))
                    self.assertEqual(self.api_allows(call, command, targets),
                                     expected, "API")
                    self.assertEqual(self.cli_allows(user, command, targets),
                                     expected, "CLI")

    def test_the_decisions_are_the_expected_ones(self):
        """A check of the scenarios themselves, so that the comparison
        above is not between two answers that are always no."""
        def allowed(user, command, targets):
            return all(d.allowed for d in permissions.check_command(
                user, command, targets))
        self.assertTrue(allowed("lab-reader", "conformance.list-items",
                                ["lab"]))
        self.assertFalse(allowed("lab-reader", "conformance.list-items",
                                 ["dp3"]))
        self.assertTrue(allowed("dp1-adder", "conformance.add-item", ["dp1"]))
        self.assertFalse(allowed("dp1-adder", "conformance.add-item",
                                 ["lab"]))
        self.assertFalse(allowed("x-only", "conformance.add-item", ["dp1"]))
        self.assertTrue(allowed("all-but", "conformance.add-item", ["dp1"]))
        self.assertFalse(allowed("all-but", "conformance.add-item", ["dp2"]))
        self.assertTrue(allowed("no-scope", "conformance.greet", []))
        self.assertFalse(allowed("no-scope", "conformance.list-items",
                                 ["dp1"]))
        self.assertTrue(allowed("wild-list", "conformance.list-items",
                                ["dp3"]))
        self.assertFalse(allowed("wild-list", "conformance.get-status",
                                 ["dp1"]))

    def test_the_targets_of_core(self):
        from mast.registry.cli import targets
        for user in SCENARIOS:
            call = self.api(user)
            with self.subTest(user=user):
                listed = call("GET", "/targets").status_code
                status, _ = self.cli(user, targets, "list")
                self.assertEqual(listed == 200, status == 0)
                self.assertEqual(status == 0,
                                 user in ("target-lister", "target-adder"))
                name = "new-" + user
                added = call("POST", "/targets", {"name": name + "-api",
                                                  "kind": "device"})
                status, _ = self.cli(user, targets, "add", "-n",
                                     name + "-cli", "-k", "device")
                self.assertEqual(added.status_code == 201, status == 0)
                self.assertEqual(status == 0, user == "target-adder")

    def test_one_follows_the_job_that_one_ran(self):
        # all-but runs the commands, and may not read jobs: a review
        # found the command line saying "may not" while the job ran
        from mast.jobs.auth import user_principal
        from mast.testsuite.conformance.commands import cli
        status, err = self.cli("all-but", cli, "list-items", "-a", "dp1")
        self.assertEqual(status, 0, err)
        mine, = queue.list_jobs(principal=user_principal("all-but"))
        self.assertEqual(mine.status, "succeeded")
        call = self.api("all-but")
        answer = call("POST", "/jobs", {"command": "conformance.list-items",
                                        "params": {"appliances": ["dp1"]}})
        self.assertEqual(answer.status_code, 201, answer.get_json())
        job_id = answer.get_json()["job_id"]
        self.assertEqual(call("GET", "/jobs/" + job_id).status_code, 200)
        self.assertEqual(call("GET", "/jobs/{}/events".format(job_id))
                         .status_code, 200)
        listed = call("GET", "/jobs").get_json()["jobs"]
        self.assertEqual({j["id"] for j in listed}, {mine.id, job_id})
        client = self.app.test_client()
        self.login("all-but", client=client)
        self.assertEqual(client.get("/jobs/" + job_id).status_code, 200)
        self.assertEqual(client.get("/jobs").status_code, 200)

    def test_cancelling_a_job(self):
        """Cancelling one's own job, and the job of another."""
        from mast.jobs.cli import jobs_cli
        permissions.add_set("own-cancel", [
            {"path": "mast/core/cancel-own-job", "allow": ["x"]},
            {"path": "mast/conformance/*", "allow": ["r", "w", "x"],
             "scope": {"all": True}}])
        permissions.add_group("own-cancel", sets=["own-cancel"])
        permissions.add_member("own-cancel", "all-but")
        from mast.jobs.auth import user_principal
        for owner, user, expected in (("all-but", "all-but", True),
                                      ("lab-reader", "all-but", False),
                                      ("all-but", "nobody", False)):
            with self.subTest(owner=owner, user=user):
                by_api = queue.submit(
                    "conformance.list-items", {"appliances": ["dp1"]},
                    principal=user_principal(owner))
                by_cli = queue.submit(
                    "conformance.list-items", {"appliances": ["dp1"]},
                    principal=user_principal(owner))
                answer = self.api(user)("POST",
                                        "/jobs/{}/cancel".format(by_api))
                status, err = self.cli(user, jobs_cli, "cancel", "-j", by_cli)
                self.assertEqual(answer.status_code == 200, expected,
                                 answer.get_json())
                self.assertEqual(status == 0, expected, err)
                if expected:
                    # The answer says what became of the job (one that may
                    # not read it gets only that)
                    found = answer.get_json()
                    self.assertEqual((found["id"], found["status"]),
                                     (by_api, "cancelled"))


class TestAPluginUninstalled(SqliteCase):

    def setUp(self):
        super().setUp()
        registry.add("dev1", "device")
        self.addCleanup(commands.reset)

    def uninstall(self):
        """No plugin is installed from now on, not even the conformance
        plugin: a new program sees only core."""
        patcher = mock.patch.object(
            importlib.metadata, "entry_points",
            lambda group=None: [])
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(plugins.CONFORMANCE, None)
        commands.reset()
        db.configure(self.url)

    def install_again(self):
        mock.patch.stopall()
        os.environ[plugins.CONFORMANCE] = "1"
        commands.reset()
        db.configure(self.url)

    def counts(self):
        from mast.crypto.models import CryptoSnapshot
        with db.session(write=False) as session:
            readings = session.scalar(text(
                "SELECT count(*) FROM conformance_readings"))
            snapshots = session.scalar(
                select(func.count()).select_from(CryptoSnapshot))
        return readings, snapshots

    def test_its_data_stays(self):
        status = queue.submit("conformance.get-status",
                              {"appliances": ["dev1"]})
        crypto = queue.submit("conformance.collect-crypto",
                              {"appliances": ["dev1"]})
        for job_id in (status, crypto):
            self.assertEqual(run_next("w1"), job_id)
            self.assertEqual(queue.get(job_id).status, SUCCEEDED)
        result = queue.result(status)
        counts = self.counts()
        self.assertEqual(counts, (1, 1))

        self.uninstall()
        self.assertNotIn("conformance", plugins.manifests())
        # Its target, and the kind that the target had
        self.assertEqual(registry.by_name("dev1").kind, "device")
        # Its jobs and their results: a job is read without its plugin
        self.assertEqual(queue.get(status).status, SUCCEEDED)
        self.assertEqual(queue.get(status).command, "conformance.get-status")
        self.assertEqual(queue.result(status), result)
        # Its rows and its crypto inventory, and the revision of its tables
        self.assertEqual(self.counts(), counts)
        self.assertIn("conformance", schemas.revisions(db.engine()))
        # But it runs no more
        with self.assertRaises(commands.UnknownCommand):
            queue.submit("conformance.get-status", {"appliances": ["dev1"]})

        self.install_again()
        self.assertIn("conformance", plugins.manifests())
        self.assertEqual(self.counts(), counts)
        again = queue.submit("conformance.get-status",
                             {"appliances": ["dev1"]})
        self.assertEqual(run_next("w1"), again)
        self.assertEqual(queue.get(again).status, SUCCEEDED)
        self.assertEqual(self.counts(), (2, 1))


if __name__ == "__main__":
    unittest.main()
