# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests for mast.permissions.relevant: which permissions matter for
a target or a fleet, the groups that grant each, whether a user may, the
commands that Run a command offers (P2 and P3 of the 4.0.0 plan), and
mast targets permissions, mast fleets permissions and their API."""
import contextlib
import io
import json
import time
import unittest
from unittest import mock

from mast import permissions, registry
from mast.auth import users
from mast.jobs import registry as commands_registry
from mast.jobs.auth import Forbidden, Principal
from mast.permissions import relevant
from mast.testsuite.unit.test_mast_permissions import PermissionsCase
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase

LAB = {"fleets": ["lab"]}


def by_path(needs):
    """The needs by path: the first of a path (mast/core/crypto-inventory
    is reading the inventory, r, then running mast crypto inventory, x)."""
    found = {}
    for need in needs:
        found.setdefault(need.path, need)
    return found


class TestRelevant(PermissionsCase):
    """alice is a viewer; dp1 and dp2 are in the fleet lab, dp3 in none."""

    def test_what_one_can_do_with_a_target(self):
        needs = relevant.for_target("dp1")
        found = by_path(needs)
        self.assertEqual(found["mast/core/list-targets"].capabilities, ("x",))
        self.assertEqual(found["mast/core/read-status"].capabilities, ("r",))
        self.assertEqual(found["mast/core/crypto-inventory"].capabilities,
                         ("r",))
        # Every command that takes a device, from the registry: x, and w
        # for one that changes
        device = registry.get("dp1")
        for command in commands_registry.commands("conformance"):
            if getattr(command, "internal", False) or not (
                    command.targets or command.needs):
                continue
            if not registry.accepts(device, command.targets, command.needs):
                self.assertNotIn(command.path, found)
                continue
            if command.path in ("mast/core/crypto-inventory",):
                continue
            with self.subTest(command=command.id):
                self.assertEqual(found[command.path].capabilities,
                                 ("w", "x") if command.effect == "change"
                                 else ("x",))
                self.assertEqual(found[command.path].command, command.id)
        # The shell of the Terminal page of its kind
        self.assertEqual(found["mast/conformance/terminal"].kind, "terminal")
        # Changing the target: w on its own path, which needs no scope
        change = found["mast/targets/dp1"]
        self.assertEqual((change.capabilities, change.scope),
                         (("w",), None))
        self.assertEqual(change.command_line("s"),
                         "mast permissions add-rule -n s -p mast/targets/dp1 "
                         "--allow w")
        for need in needs:
            if need is change:
                continue
            with self.subTest(path=need.path):
                self.assertEqual(need.scope, {"targets": ["dp1"]})
                self.assertIsNone(need.allowed)

    def test_the_groups_that_grant_each(self):
        found = by_path(relevant.for_target("dp1"))
        self.assertIn("viewer", found["mast/core/list-targets"].groups)
        # The roles nest: the operator and the auditor have the viewer's
        self.assertEqual(found["mast/core/read-status"].groups,
                         ("admin", "auditor", "operator", "viewer"))
        # The viewer of these tests has core alone; the auditor and the admin
        # have every plugin
        self.assertEqual(found["mast/conformance/list-items"].groups,
                         ("admin", "auditor"))
        permissions.grant("viewer", "mast-viewer", providers=["conformance"])
        permissions.grant("operator", "mast-operator",
                          providers=permissions.ALL_PLUGINS)
        found = by_path(relevant.for_target("dp1"))
        reader = found["mast/conformance/list-items"].groups
        for group in ("viewer", "operator", "admin"):
            self.assertIn(group, reader)
        # A command that changes: not the viewer
        change = found["mast/conformance/add-item"].groups
        self.assertIn("operator", change)
        self.assertNotIn("viewer", change)
        # A path that no set grants
        permissions.add_set("nothing", [])
        self.assertEqual(relevant.grants_of(
            "mast/conformance/list-items", ("x",), (999, []), "x",
            {"nothing": []}), ())

    def test_a_denial_in_a_group_takes_it_away(self):
        permissions.add_set("no-dp1", [
            {"path": "mast/core/list-targets", "allow": ["x"],
             "scope": {"all": True}},
            {"path": "mast/core/list-targets", "deny": ["x"],
             "scope": {"targets": ["dp1"]}}])
        permissions.add_group("blind", sets=["no-dp1"])
        self.assertNotIn("blind", by_path(relevant.for_target("dp1"))[
            "mast/core/list-targets"].groups)
        self.assertIn("blind", by_path(relevant.for_target("dp2"))[
            "mast/core/list-targets"].groups)

    def test_whether_a_user_may(self):
        found = by_path(relevant.for_target("dp1", user="alice"))
        self.assertTrue(found["mast/core/list-targets"].allowed)
        self.assertFalse(found["mast/conformance/list-items"].allowed)
        self.assertIn("no rule allows it",
                      found["mast/conformance/list-items"].reason)
        self.assertIn("is allowed", found["mast/core/list-targets"].reason)

    def test_the_copied_rule_grants_what_the_row_says(self):
        users.add("bob", PASSWORD, [])
        for need in relevant.for_target("dp3"):
            if need.path not in ("mast/core/list-targets",
                                 "mast/conformance/add-item"):
                continue
            with self.subTest(path=need.path):
                self.assertFalse(by_path(relevant.for_target(
                    "dp3", user="bob"))[need.path].allowed)
                name = "copied-" + need.path.rsplit("/", 1)[1]
                permissions.add_set(name, [need.rule()])
                permissions.add_group(name, sets=[name])
                permissions.add_member(name, "bob")
                self.assertTrue(by_path(relevant.for_target(
                    "dp3", user="bob"))[need.path].allowed)
                # Only that target
                self.assertFalse(by_path(relevant.for_target(
                    "dp1", user="bob"))[need.path].allowed)

    def test_the_command_line_of_a_rule(self):
        need = by_path(relevant.for_target("dp1"))[
            "mast/conformance/add-item"]
        self.assertEqual(need.command_line("ops"),
                         "mast permissions add-rule -n ops -p "
                         "mast/conformance/add-item --allow wx -t dp1")
        self.assertEqual(need.rule(), {
            "path": "mast/conformance/add-item", "allow": ["w", "x"],
            "scope": {"targets": ["dp1"]}})
        # The line works as it is
        from mast.permissions.cli import permissions_cli
        permissions.add_set("ops", [])
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            permissions_cli.run(need.command_line("ops").split()[2:])
        self.assertEqual(permissions.get_set("ops").rules[0],
                         permissions.check_rule(need.rule()))

    def test_a_fleet(self):
        found = by_path(relevant.for_fleet("lab", user="alice"))
        self.assertIn("mast/core/list-fleets", found)
        self.assertNotIn("mast/core/list-targets", found)
        self.assertEqual(found["mast/core/manage-monitoring"].capabilities,
                         ("w",))
        self.assertEqual(found["mast/core/manage-monitoring"].groups,
                         ("admin",))
        self.assertFalse(found["mast/core/manage-monitoring"].allowed)
        self.assertTrue(found["mast/core/list-fleets"].allowed)
        # Changing the fleet: w on its own path, which needs no scope
        change = found.pop("mast/fleets/lab")
        self.assertEqual((change.capabilities, change.scope, change.groups),
                         (("w",), None, ("admin",)))
        self.assertFalse(change.allowed)
        for need in found.values():
            self.assertEqual(need.scope, LAB)
        self.assertIn("--fleet lab", found[
            "mast/conformance/list-items"].command_line())
        # A rule scoped to the fleet covers each member
        users.add("bob", PASSWORD, [])
        self.user_in("lab-items", [found["mast/conformance/list-items"]
                                   .rule()], "bob")
        self.assertTrue(permissions.decide(
            "bob", "x", "mast/conformance/list-items", "dp2").allowed)
        self.assertFalse(permissions.decide(
            "bob", "x", "mast/conformance/list-items", "dp3").allowed)

    def test_unknown_names(self):
        with self.assertRaises(permissions.UnknownName):
            relevant.for_target("nothing")
        with self.assertRaises(permissions.UnknownName):
            relevant.for_fleet("nothing")

    def test_who_may_ask(self):
        users.add("bob", PASSWORD, [])
        self.user_in("dp3-only", [
            {"path": "mast/core/list-targets", "allow": ["x"],
             "scope": {"targets": ["dp3"]}}], "bob")
        bob = Principal("bob")
        # bob asks about himself, for a target that he sees
        found = by_path(relevant.asked(bob, "target", "dp3"))
        self.assertTrue(found["mast/core/list-targets"].allowed)
        # One that he does not see: as one that does not exist
        with self.assertRaises(permissions.UnknownName):
            relevant.asked(bob, "target", "dp1")
        with self.assertRaises(permissions.UnknownName):
            relevant.asked(bob, "fleet", "lab")
        # Another user needs the checker
        with self.assertRaises(Forbidden):
            relevant.asked(bob, "target", "dp3", user="alice")
        users.add("root", PASSWORD, ["admin"])
        permissions.add_member("admin", "root")
        found = by_path(relevant.asked(Principal("root"), "target", "dp3",
                                       user="bob"))
        self.assertFalse(found["mast/core/read-status"].allowed)

    def test_the_commands_that_run_a_command_offers(self):
        users.add("bob", PASSWORD, [])
        self.user_in("lab-reader", [
            {"path": "mast/conformance/list-*", "allow": ["x"],
             "scope": LAB}], "bob")
        on_dp1 = relevant.commands_for("bob", ["dp1"])
        self.assertTrue(on_dp1["conformance.list-items"][0])
        self.assertFalse(on_dp1["conformance.get-status"][0])
        self.assertFalse(relevant.commands_for("bob", ["dp3"])[
            "conformance.list-items"][0])
        # All of them, and a fleet is its members
        self.assertFalse(relevant.commands_for("bob", ["dp1", "dp3"])[
            "conformance.list-items"][0])
        self.assertTrue(relevant.commands_for("bob", ["lab"])[
            "conformance.list-items"][0])
        allowed, need = relevant.commands_for("bob", ["dp3"])[
            "conformance.list-items"]
        self.assertEqual(need.rule(), {
            "path": "mast/conformance/list-items", "allow": ["x"],
            "scope": {"targets": ["dp3"]}})
        # Without targets: whether some rule allows it somewhere
        anywhere = relevant.commands_for("bob", [])
        self.assertTrue(anywhere["conformance.list-items"][0])
        self.assertFalse(anywhere["conformance.add-item"][0])
        # x and w of a command that changes, from two rules
        self.user_in("add-items", [
            {"path": "mast/conformance/add-item", "allow": ["x"],
             "scope": LAB},
            {"path": "mast/conformance/*", "allow": ["w"], "scope": LAB}],
            "bob")
        self.assertTrue(relevant.commands_for("bob", [])[
            "conformance.add-item"][0])
        self.assertTrue(relevant.commands_for("bob", ["dp1"])[
            "conformance.add-item"][0])

    def test_may_run_any_counts_the_jobs_of_core(self):
        users.add("bob", PASSWORD, [])
        self.assertFalse(permissions.may_run_any("bob"))
        self.user_in("inventory", [
            {"path": "mast/core/crypto-inventory", "allow": ["x"],
             "scope": {"all": True}}], "bob")
        self.assertTrue(permissions.may_run_any("bob"))
        users.add("carol", PASSWORD, [])
        self.user_in("users", [{"path": "mast/core/add-user",
                                "allow": ["x"], "scope": {"all": True}}],
                     "carol")
        self.assertFalse(permissions.may_run_any("carol"))

    def test_one_function_decides_each_list(self):
        from mast.crypto import posture
        from mast.status import readable_targets
        users.add("bob", PASSWORD, [])
        self.user_in("lab-status", [
            {"path": "mast/core/read-status", "allow": ["r"], "scope": LAB},
            {"path": "mast/core/crypto-inventory", "allow": ["r"],
             "scope": {"targets": ["dp3"]}}], "bob")
        ids = {t.name: t.id for t in registry.list_targets()}
        bob = Principal("bob")
        self.assertEqual(readable_targets(bob), {ids["dp1"], ids["dp2"]})
        self.assertEqual(posture.readable_targets(bob), {ids["dp3"]})
        self.assertIsNone(readable_targets(None))

    def test_it_is_fast_enough(self):
        for n in range(300):
            registry.add("many{}".format(n), "device")
        start = time.monotonic()
        relevant.for_target("many1", user="alice")
        relevant.commands_for("alice", ["many{}".format(n)
                                        for n in range(50)])
        self.assertLess(time.monotonic() - start, 10)


class TestCommandLine(PermissionsCase):

    def run_cli(self, cli, *args, user="alice"):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch("mast.jobs.auth.cli_principal",
                        return_value=Principal(user)), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            try:
                cli.run(list(args))
            except SystemExit as exc:
                code = exc.code or 0
        return code, out.getvalue(), err.getvalue()

    def test_targets_and_fleets_permissions(self):
        from mast.registry.cli import fleets, targets
        code, out, err = self.run_cli(targets, "permissions", "-n", "dp1")
        self.assertEqual(code, 0, err)
        self.assertRegex(out, r"See it in the lists +mast/core/list-targets "
                              r"--allow x -t dp1 +.*viewer.* +yes")
        self.assertRegex(out, r"Run mast conformance add-item +"
                              r"mast/conformance/add-item --allow wx -t dp1 "
                              r"+admin +no")
        code, out, err = self.run_cli(fleets, "permissions", "-n", "lab",
                                      "-o", "json")
        self.assertEqual(code, 0, err)
        answer = json.loads(out)
        self.assertEqual(answer["fleet"], "lab")
        paths = [p["path"] for p in answer["permissions"]]
        self.assertIn("mast/core/manage-monitoring", paths)
        # Another user needs the checker; a name that one does not see
        code, _, err = self.run_cli(targets, "permissions", "-n", "dp1",
                                    "-u", "admin")
        self.assertEqual(code, 1)
        self.assertIn("may not", err)
        code, _, err = self.run_cli(targets, "permissions", "-n", "nothing")
        self.assertEqual(code, 1)
        self.assertIn("There is no target nothing", err)


class TestApi(WebCase):

    def setUp(self):
        super().setUp()
        registry.add("dp1", "device")
        registry.add("dp3", "device")
        registry.fleet_add("lab", "device", members=["dp1"])

    def get(self, path, client=None):
        return (client or self.client).get("/api/v1" + path)

    def test_the_permissions_of_a_target_and_a_fleet(self):
        self.login("viewer")
        answer = self.get("/targets/dp1/permissions")
        self.assertEqual(answer.status_code, 200)
        data = answer.get_json()
        self.assertEqual(data["user"], "viewer")
        rows = {row["path"]: row for row in data["permissions"]}
        self.assertTrue(rows["mast/core/list-targets"]["allowed"])
        self.assertIn("viewer", rows["mast/core/list-targets"]["groups"])
        self.assertEqual(rows["mast/conformance/list-items"]["rule"]["scope"],
                         {"targets": ["dp1"]})
        self.assertEqual(self.get("/fleets/lab/permissions").status_code,
                         200)
        self.assertEqual(self.get("/targets/nothing/permissions")
                         .status_code, 404)
        # Another user: only for the checker
        self.assertEqual(self.get("/targets/dp1/permissions?user=admin")
                         .status_code, 403)
        client = self.app.test_client()
        self.login("admin", client=client)
        answer = self.get("/targets/dp1/permissions?user=viewer",
                          client=client)
        self.assertEqual(answer.get_json()["user"], "viewer")

    def test_commands_say_what_one_may_run(self):
        users.add("bob", PASSWORD, [], temporary=False)
        permissions.add_set("lab-reader", [
            {"path": "mast/core/list-targets", "allow": ["x"], "scope": LAB},
            {"path": "mast/conformance/list-*", "allow": ["x"],
             "scope": LAB}])
        permissions.add_group("lab-reader", sets=["lab-reader"])
        permissions.add_member("lab-reader", "bob")
        self.login("bob", password=PASSWORD)
        commands = {c["id"]: c for c in self.get(
            "/commands?targets=dp1").get_json()["commands"]}
        self.assertTrue(commands["conformance.list-items"]["allowed"])
        self.assertFalse(commands["conformance.get-status"]["allowed"])
        self.assertIn("-t dp1", commands["conformance.get-status"]
                      ["command_line"])
        # dp3 is not one that bob sees: it is left out, as unknown
        commands = {c["id"]: c for c in self.get(
            "/commands?targets=dp3").get_json()["commands"]}
        self.assertEqual(commands["conformance.get-status"]["rule"]["scope"],
                         {"all": True})

    def test_the_pages_have_a_permissions_view(self):
        self.login("viewer")
        page = self.client.get("/targets/dp1").get_data(as_text=True)
        self.assertIn('data-relevant data-what="target" data-name="dp1"',
                      page)
        self.assertIn('data-may-check="0"', page)
        page = self.client.get("/fleets/lab").get_data(as_text=True)
        self.assertIn('data-what="fleet"', page)


if __name__ == "__main__":
    unittest.main()
