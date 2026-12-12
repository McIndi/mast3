# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
`w` on the paths of targets, fleets and credentials
(`mast.permissions.decide_resource`, `mast.registry.auth`): a change
needs the command and `w` on every resource that it touches.
"""
import contextlib
import io
import os
import tempfile
from unittest import mock

from mast import permissions, registry
from mast.auth import users
from mast.credentials import store
from mast.jobs.auth import Denied, Principal
from mast.registry import auth
from mast.testsuite.unit.test_mast_credentials import (
    PASSWORD as CREDENTIAL_PASSWORD, CredentialsCase)
from mast.testsuite.unit.test_mast_schemas import SqliteCase
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase


def _decide(rules, kind, name, where=None):
    matches = [permissions.Match(set="s", groups=("g",), index=i,
                                 rule=permissions.Rule(**r))
               for i, r in enumerate(rules)]
    return permissions.decide_resource("u", "w", kind, name, where,
                                       matches).allowed


class TestDecideResource(SqliteCase):

    def rule(self, path="mast/targets/*", allow=("w",), deny=(), scope=None):
        return {"path": path, "allow": list(allow), "deny": list(deny),
                "scope": scope}

    def test_the_truth_table(self):
        # Target 7 is in fleets 3 and 4
        where = (7, [3, 4])
        cases = [
            ([self.rule()], True),
            ([self.rule(path="mast/targets/dp1")], True),
            ([self.rule(path="mast/targets/dp2")], False),
            ([self.rule(scope={"fleets": [3]})], True),
            ([self.rule(scope={"fleets": [9]})], False),
            ([self.rule(scope={"targets": [7]})], True),
            ([self.rule(scope={"all": True})], True),
            ([self.rule(allow=("r", "x"))], False),
            ([self.rule(), self.rule(allow=(), deny=("w",))], False),
            ([self.rule(), self.rule(allow=(), deny=("w",),
                                     scope={"fleets": [9]})], True),
            ([self.rule(), self.rule(allow=(), deny=("w",),
                                     scope={"fleets": [4]})], False),
            ([], False),
        ]
        for rules, expected in cases:
            with self.subTest(rules=rules):
                self.assertEqual(_decide(rules, "targets", "dp1", where),
                                 expected)

    def test_a_new_target_is_scoped_by_the_fleets_that_it_joins(self):
        rule = self.rule(scope={"fleets": [3]})
        self.assertTrue(_decide([rule], "targets", "new", (None, [3])))
        self.assertFalse(_decide([rule], "targets", "new", (None, [])))

    def test_fleets(self):
        rule = self.rule(path="mast/fleets/*", scope={"fleets": [3]})
        self.assertTrue(_decide([rule], "fleets", "lab", 3))
        self.assertFalse(_decide([rule], "fleets", "prod", 4))
        # A new fleet: only a rule without a scope, or of all, covers it
        self.assertFalse(_decide([rule], "fleets", "new", None))
        self.assertTrue(_decide([self.rule(path="mast/fleets/*")], "fleets",
                                "new", None))

    def test_credentials_ignore_the_scope(self):
        rule = self.rule(path="mast/credentials/team-*",
                         scope={"fleets": [3]})
        self.assertTrue(_decide([rule], "credentials", "team-db"))
        self.assertFalse(_decide([rule], "credentials", "prod-db"))

    def test_the_seeds(self):
        users.add("ann", PASSWORD, ["admin"], temporary=False)
        users.add("vic", PASSWORD, ["viewer"], temporary=False)
        for kind in ("targets", "fleets", "credentials"):
            with self.subTest(kind=kind):
                self.assertTrue(permissions.decide_resource(
                    "ann", "w", kind, "x", (None, []) if kind == "targets"
                    else None).allowed)
                self.assertFalse(permissions.decide_resource(
                    "vic", "w", kind, "x", (None, []) if kind == "targets"
                    else None).allowed)

    def test_unused_capabilities(self):
        self.assertEqual(permissions.unused_capabilities(
            {"path": "mast/targets/*", "allow": "rwx"}), ["r", "x"])
        self.assertEqual(permissions.unused_capabilities(
            {"path": "mast/credentials/*", "allow": "rwx"}), [])
        self.assertEqual(permissions.unused_capabilities(
            {"path": "mast/fleets/lab", "allow": "w"}), [])


class Carol(object):
    """carol may update fleets and use DataPower commands on the fleet
    mine; dp-secret is not hers."""

    def make_carol(self, *rules):
        registry.add("dp-mine", "device", "10.0.0.1")
        registry.add("dp-secret", "device", "10.0.0.2")
        registry.add("dp-other", "device", "10.0.0.3")
        registry.fleet_add("mine", "device", members=["dp-mine"])
        permissions.add_set("fleet-keeper", rules=[
            {"path": "mast/core/update-fleet", "allow": ["r", "w", "x"]},
            {"path": "mast/core/set-fleet-members", "allow": ["r", "w", "x"]},
            {"path": "mast/core/update-target", "allow": ["r", "w", "x"]},
            {"path": "mast/core/trust-target", "allow": ["r", "w", "x"]},
            {"path": "mast/core/list-fleets", "allow": ["x"],
             "scope": {"fleets": ["mine"]}},
            {"path": "mast/core/list-targets", "allow": ["x"],
             "scope": {"targets": ["dp-mine", "dp-other"]}},
            {"path": "mast/device/*", "allow": ["r", "w", "x"],
             "scope": {"fleets": ["mine"]}},
        ] + list(rules))
        permissions.add_group("keepers", sets=["fleet-keeper"])
        users.add("carol", PASSWORD, ["keepers"], temporary=False)

    def reach(self):
        return permissions.decide("carol", "x", "mast/device/reboot",
                                  "dp-secret").allowed


class TestWeb(Carol, WebCase):

    def call(self, method, path, body=None):
        return self.client.open("/api/v1" + path, method=method, json=body,
                                headers={"X-CSRF-Token": self.token()})

    def test_the_fleet_escalation(self):
        self.make_carol()
        before = self.reach()
        self.login("carol")
        answer = self.call("patch", "/fleets/mine",
                           {"add_members": ["dp-secret"]})
        # dp-secret is hidden from carol: it is not there
        self.assertEqual(answer.status_code, 404, answer.get_data())
        self.assertEqual(self.reach(), before)
        self.assertEqual(registry.fleet_get("mine").members, ["dp-mine"])
        # A target that she sees, but may not change: 403
        answer = self.call("patch", "/fleets/mine",
                           {"add_members": ["dp-other"]})
        self.assertEqual(answer.status_code, 403, answer.get_data())
        self.assertIn("mast/targets/dp-other", answer.get_json()["error"])
        self.assertIn("mast/fleets/mine", answer.get_json()["error"])

    def test_scoped_resource_rules(self):
        self.make_carol(
            {"path": "mast/targets/*", "allow": ["w"],
             "scope": {"fleets": ["mine"]}},
            {"path": "mast/fleets/mine", "allow": ["w"]},
            {"path": "mast/targets/prod-*", "deny": ["w"]})
        self.login("carol")
        # dp-other is not in mine: she may not add it
        self.assertEqual(self.call("patch", "/fleets/mine", {
            "add_members": ["dp-other"]}).status_code, 403)
        # A rename to a name that a denial covers is refused
        answer = self.call("patch", "/targets/dp-mine",
                           {"rename": "prod-1"})
        self.assertEqual(answer.status_code, 403, answer.get_data())
        self.assertIsNotNone(registry.by_name("dp-mine"))
        self.assertEqual(self.call("patch", "/targets/dp-mine", {
            "rename": "dp-mine2"}).status_code, 200)
        # Trust is a change of the target too
        self.assertEqual(self.call("patch", "/targets/dp-other/trust", {
            "endpoint": "api", "mode": "none"}).status_code, 403)
        # She may take a member out of her fleet
        answer = self.call("patch", "/fleets/mine",
                           {"remove_members": ["dp-mine2"]})
        self.assertEqual(answer.status_code, 200, answer.get_data())
        self.assertEqual(registry.fleet_get("mine").members, [])

    def test_a_full_list_keeps_the_members_that_she_does_not_see(self):
        # From a review: a full members list without dp-secret, which an
        # admin put in her fleet, answered "There is no target dp-secret"
        self.make_carol({"path": "mast/fleets/mine", "allow": ["w"]},
                        {"path": "mast/targets/dp-mine", "allow": ["w"]},
                        {"path": "mast/targets/dp-other", "allow": ["w"]})
        registry.fleet_set_members("mine", ["dp-mine", "dp-secret"])
        self.login("carol")
        listed = [f for f in self.client.get("/api/v1/fleets").get_json()[
            "fleets"] if f["name"] == "mine"][0]
        self.assertEqual(listed["members"], ["dp-mine"])
        # She sends back what she sees, with one more
        answer = self.call("patch", "/fleets/mine",
                           {"members": ["dp-mine", "dp-other"]})
        self.assertEqual(answer.status_code, 200, answer.get_data())
        self.assertNotIn(b"dp-secret", answer.get_data())
        self.assertEqual(answer.get_json()["members"], ["dp-mine", "dp-other"])
        self.assertEqual(sorted(registry.fleet_get("mine").members),
                         ["dp-mine", "dp-other", "dp-secret"])
        # The add and remove lists answer with what she sees too
        answer = self.call("patch", "/fleets/mine",
                           {"remove_members": ["dp-other"]})
        self.assertEqual(answer.get_json()["members"], ["dp-mine"])
        # Naming it still answers as for a target that is not there
        answer = self.call("patch", "/fleets/mine",
                           {"remove_members": ["dp-secret"]})
        self.assertEqual(answer.status_code, 404)

    def test_the_fleets_say_which_one_may_change(self):
        self.make_carol({"path": "mast/fleets/mine", "allow": ["w"]},
                        {"path": "mast/core/list-fleets", "allow": ["x"],
                         "scope": {"all": True}})
        registry.fleet_add("other", "device")
        self.login("carol")

        def calls():
            with mock.patch.object(permissions, "rules_of",
                                   wraps=permissions.rules_of) as rules_of:
                found = self.client.get("/api/v1/fleets").get_json()
            return found["fleets"], rules_of.call_count
        found, before = calls()
        self.assertEqual({f["name"]: f["may_change"] for f in found},
                         {"mine": True, "other": False})
        # The rules are read once for the list, not once for each fleet
        for n in range(5):
            registry.fleet_add("more{}".format(n), "device")
        found, after = calls()
        self.assertEqual(len(found), 7)
        self.assertEqual(after, before)

    def test_an_admin_changes_everything(self):
        registry.add("dp1", "device", "10.0.0.1")
        self.login("admin")
        self.assertEqual(self.call("post", "/fleets", {
            "name": "new", "kind": "device",
            "members": ["dp1"]}).status_code, 201)
        self.assertEqual(self.call("patch", "/targets/dp1", {
            "rename": "dp9"}).status_code, 200)
        self.assertEqual(self.call("delete", "/fleets/new").status_code, 204)


class TestCommandLine(Carol, SqliteCase):

    def run_cli(self, *args, user="carol"):
        from mast.registry.cli import fleets, targets
        cli = targets
        if args and args[0] == "fleets":
            cli, args = fleets, args[1:]
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch("mast.auth.identity.cli_principal",
                        return_value=Principal(user)), \
                mock.patch("mast.jobs.auth.cli_principal",
                           return_value=Principal(user)), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            try:
                cli.run(list(args))
            except SystemExit as exc:
                code = exc.code or 0
        return code, out.getvalue(), err.getvalue()

    def test_set_members(self):
        self.make_carol({"path": "mast/fleets/mine", "allow": ["w"]},
                        {"path": "mast/targets/dp-mine", "allow": ["w"]})
        code, _, err = self.run_cli("fleets", "set-members", "-n", "mine",
                                    "-m", "dp-mine", "-m", "dp-other")
        self.assertEqual(code, 1)
        self.assertIn("mast/targets/dp-other", err)
        code, _, err = self.run_cli("fleets", "set-members", "-n", "mine",
                                    "-m", "dp-mine", "-m", "dp-secret")
        self.assertEqual(code, 1)
        self.assertIn("There is no target dp-secret", err)
        self.assertEqual(registry.fleet_get("mine").members, ["dp-mine"])
        code, _, err = self.run_cli("fleets", "set-members", "-n", "mine")
        self.assertEqual(code, 0, err)
        self.assertEqual(registry.fleet_get("mine").members, [])

    def test_set_members_keeps_the_members_that_she_does_not_see(self):
        self.make_carol({"path": "mast/fleets/mine", "allow": ["w"]},
                        {"path": "mast/targets/dp-mine", "allow": ["w"]})
        registry.fleet_set_members("mine", ["dp-mine", "dp-secret"])
        code, out, err = self.run_cli("fleets", "set-members", "-n", "mine")
        self.assertEqual(code, 0, err)
        self.assertNotIn("dp-secret", out + err)
        self.assertEqual(registry.fleet_get("mine").members, ["dp-secret"])

    def test_update_and_rename(self):
        self.make_carol({"path": "mast/targets/dp-mine", "allow": ["w"]})
        code, _, err = self.run_cli("update", "-n", "dp-mine", "--rename",
                                    "dp-new")
        self.assertEqual(code, 1)
        self.assertIn("mast/targets/dp-new", err)
        code, _, err = self.run_cli("update", "-n", "dp-mine", "--notes",
                                    "mine")
        self.assertEqual(code, 0, err)
        code, _, err = self.run_cli("trust", "-n", "dp-other", "-e", "api",
                                    "--mode", "none")
        self.assertEqual(code, 1)
        self.assertIn("mast/targets/dp-other", err)

    def test_import_is_all_or_nothing(self):
        from mast.registry import files
        self.make_carol({"path": "mast/targets/ok-*", "allow": ["w"]})
        folder = tempfile.mkdtemp(dir=self.tmp)
        hosts = os.path.join(folder, "hosts.conf")
        with open(hosts, "w") as handle:
            handle.write("[hosts]\nok-1 = 10.1.0.1\nbad-1 = 10.1.0.2\n")
        empty = os.path.join(folder, "empty.conf")
        open(empty, "w").close()
        with self.assertRaises(Denied) as caught:
            files.import_files(hosts, empty, empty,
                               principal=Principal("carol"))
        self.assertIn("bad-1", str(caught.exception))
        self.assertNotIn("ok-1", str(caught.exception))
        self.assertIsNone(registry.by_name("ok-1"))


class TestCredentials(CredentialsCase):

    def setUp(self):
        super().setUp()
        permissions.add_set("team", rules=[
            {"path": "mast/core/update-credential", "allow": ["r", "w", "x"]},
            {"path": "mast/core/rebind-credential", "allow": ["r", "w", "x"]},
            {"path": "mast/core/list-targets", "allow": ["x"],
             "scope": {"all": True}},
            {"path": "mast/credentials/team-*", "allow": ["w"]},
            {"path": "mast/targets/dp1", "allow": ["w"]}])
        permissions.add_group("team", sets=["team"])
        users.add("tess", PASSWORD, ["team"], temporary=False)
        self.tess = Principal("tess")
        for name in ("team-db", "prod-db"):
            self.add(name, bindings=["dp2"], password=CREDENTIAL_PASSWORD)

    def test_update(self):
        store.update("team-db", principal=self.tess, description="ours")
        with self.assertRaises(Denied):
            store.update("prod-db", principal=self.tess, description="x")

    def test_rebind(self):
        with self.assertRaises(Denied) as caught:
            store.rebind("team-db", ["dp2", "dp3"], principal=self.tess)
        self.assertIn("mast/targets/dp3", str(caught.exception))
        found = store.rebind("team-db", ["dp2", "dp1"], principal=self.tess)
        self.assertEqual(sorted(b.name for b in found.bindings),
                         ["dp1", "dp2"])
        # Removing a binding needs w on the credential only
        found = store.rebind("team-db", ["dp1"], principal=self.tess)
        self.assertEqual([b.name for b in found.bindings], ["dp1"])


class TestMayChange(Carol, SqliteCase):

    def test_may_change(self):
        self.make_carol({"path": "mast/fleets/mine", "allow": ["w"]})
        carol = Principal("carol")
        self.assertTrue(auth.may_change(carol, "core.update-fleet",
                                        fleets=["mine"]))
        self.assertFalse(auth.may_change(carol, "core.update-fleet",
                                         fleets=["mine"],
                                         targets=["dp-other"]))
        self.assertFalse(auth.may_change(carol, "core.update-fleet",
                                         targets=["dp-secret"]))
        self.assertTrue(auth.may_change(auth.jobs_auth.SYSTEM,
                                        targets=["dp-secret"]))
