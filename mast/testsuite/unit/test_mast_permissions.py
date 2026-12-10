# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests for mast.permissions: paths, rules, permission sets,
groups, decisions, mast permissions and mast groups, and the API (step 5
of docs/design/mast-4.0.md)."""
import contextlib
import io
import json
import os
import unittest

from sqlalchemy import select

from mast import audit, permissions, registry
from mast.auth import users
from mast.jobs import db
from mast.permissions import InvalidRule, check_path, path_matches
from mast.testsuite.unit.test_mast_auth import as_role, fast_hashes
from mast.testsuite.unit.test_mast_jobs import PostgresMixin, SqliteCase
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase

# The example of step 5 of the design
LAB_READER = [
    {"path": "mast/conformance/list-*", "allow": ["r", "x"],
     "scope": {"fleets": ["lab"]}},
    {"path": "mast/credentials/dp-reader", "allow": ["x"],
     "scope": {"fleets": ["lab"]}},
]


class TestPaths(unittest.TestCase):

    def test_good_and_bad_paths(self):
        for path in ("mast/conformance/get-status", "mast/conformance/list-*",
                     "mast/conformance/*", "mast/core/add-target",
                     "mast/credentials/dp-reader", "mast/targets/dp1",
                     "mast/fleets/*", "mast/linux/collect-crypto"):
            with self.subTest(path=path):
                self.assertEqual(check_path(path), path)
        for path in ("mast/*", "mast/datapower", "mast/conformance/*/x",
                     "mast/data*/get", "mast/data*power/get",
                     "mast/conformance/get*status", "other/datapower/get",
                     "mast/DataPower/get", "mast/conformance/", "mast//x",
                     "mast/conformance/**", "mast/conformance/a b", None):
            with self.subTest(path=path):
                with self.assertRaises(InvalidRule):
                    check_path(path)

    def test_a_wildcard_matches_within_the_last_segment(self):
        for pattern, path, matches in (
                ("mast/conformance/list-*", "mast/conformance/list-items",
                 True),
                ("mast/conformance/list-*", "mast/conformance/get-status", False),
                ("mast/conformance/*", "mast/conformance/add-item", True),
                ("mast/conformance/*", "mast/linux/save", False),
                ("mast/conformance/get-*", "mast/conformance/get-file", True),
                ("mast/conformance/add-item", "mast/conformance/add-item", True),
                ("mast/conformance/add-item", "mast/conformance/add-item-all", False)):
            with self.subTest(pattern=pattern, path=path):
                self.assertEqual(path_matches(pattern, path), matches)


class PermissionsCase(SqliteCase):

    def setUp(self):
        super().setUp()
        fast_hashes(self)
        registry.add("dp1", "device")
        registry.add("dp2", "device")
        registry.add("dp3", "device")
        registry.fleet_add("lab", "device", members=["dp1", "dp2"])
        users.add("alice", PASSWORD, as_role("viewer"))

    def user_in(self, set_name, rules, user="alice"):
        permissions.add_set(set_name, rules)
        permissions.add_group(set_name + "-group", sets=[set_name])
        permissions.add_member(set_name + "-group", user)


class TestRules(PermissionsCase):

    def test_a_rule_is_checked_and_its_scope_has_ids(self):
        found = permissions.add_set("lab-reader", LAB_READER,
                                    "Read the lab")
        rule = found.rules[0]
        self.assertEqual((rule.allow, rule.deny), (("r", "x"), ()))
        lab = registry.fleet_get("lab")
        self.assertEqual(rule.scope, {"fleets": [lab.id]})
        # Shown with names
        self.assertEqual(found.json()["rules"][0]["scope"],
                         {"fleets": ["lab"]})
        for bad in ({"path": "mast/conformance/*"},
                    {"path": "mast/conformance/*", "allow": ["z"]},
                    {"path": "mast/conformance/*", "allow": ["r"],
                     "scope": {"fleets": ["nowhere"]}},
                    {"path": "mast/conformance/*", "allow": ["r"],
                     "scope": {"all": "yes"}},
                    {"path": "mast/conformance/*", "allow": ["r"],
                     "scope": {"targets": [], "fleets": ["lab"]}},
                    {"path": "mast/conformance/*", "allow": ["r"],
                     "colour": "red"},
                    "mast/conformance/*"):
            with self.subTest(rule=bad):
                with self.assertRaises(InvalidRule):
                    permissions.check_rule(bad)

    def test_sets_rules_and_groups(self):
        permissions.add_set("lab-reader", LAB_READER[:1])
        found = permissions.add_rule("lab-reader", LAB_READER[1])
        self.assertEqual(len(found.rules), 2)
        found = permissions.remove_rule("lab-reader", 1)
        self.assertEqual([r.path for r in found.rules],
                         ["mast/credentials/dp-reader"])
        with self.assertRaises(InvalidRule):
            permissions.remove_rule("lab-reader", 5)
        with self.assertRaises(permissions.NameTaken):
            permissions.add_set("lab-reader")
        group = permissions.add_group("lab-ops", "The lab", ["lab-reader"])
        group = permissions.add_member("lab-ops", "alice")
        self.assertEqual((group.sets, group.members),
                         (("lab-reader",), ("alice",)))
        self.assertEqual(permissions.get_set("lab-reader").groups,
                         ("lab-ops",))
        self.assertIn("lab-ops", permissions.groups_of("alice"))
        permissions.revoke("lab-ops", "lab-reader")
        permissions.remove_member("lab-ops", "alice")
        self.assertEqual(permissions.get_group("lab-ops").members, ())
        permissions.remove_set("lab-reader")
        permissions.remove_group("lab-ops")
        for change in (lambda: permissions.get_set("lab-reader"),
                       lambda: permissions.add_member("viewer", "nobody"),
                       lambda: permissions.grant("viewer", "nothing")):
            with self.assertRaises(permissions.UnknownName):
                change()

    def test_the_seeded_groups(self):
        # The groups test-* are those of the tests (as_role)
        # Those of core, of the conformance plugin, and of any plugin that
        # is installed
        from mast import plugins
        others = [g.name for provider, manifest in plugins.manifests().items()
                  if provider != "conformance" for g in manifest.groups]
        self.assertEqual([g.name for g in permissions.list_groups()
                          if not g.name.startswith("test-")],
                         sorted(["admin", "auditor", "conformance-operator",
                                 "conformance-reader", "operator", "viewer"]
                                + others))
        self.assertEqual([g for g in permissions.groups_of("alice")
                          if not g.startswith("test-")], ["viewer"])
        permissions.set_groups("alice", ["admin", "viewer"])
        self.assertEqual(permissions.groups_of("alice"), ["admin", "viewer"])
        with self.assertRaises(permissions.UnknownName):
            permissions.set_groups("alice", ["operator", "nothing"])
        self.assertEqual(permissions.groups_of("alice"), ["admin", "viewer"])
        # Installing a plugin grants nothing: no seeded set names one,
        # and the groups of the plugin have no members
        for name in ("viewer", "operator", "admin"):
            for rule in permissions.get_set(name).rules:
                self.assertNotIn("device", rule.path)
        for name in ["conformance-reader", "conformance-operator"] + others:
            self.assertEqual(permissions.get_group(name).members, ())


class TestDecisions(PermissionsCase):

    def test_the_example_of_the_design(self):
        self.user_in("lab-reader", LAB_READER)
        cases = (
            ("conformance.list-items", ["dp1"], True),
            ("conformance.list-items", ["lab"], True),
            # Not in the fleet of the scope
            ("conformance.list-items", ["dp3"], False),
            # A command that changes needs w too, and not list-*
            ("conformance.add-item", ["dp1"], False),
            ("conformance.get-status", ["dp1"], False))
        for command, targets, allowed in cases:
            with self.subTest(command=command, targets=targets):
                decisions = permissions.check_command("alice", command,
                                                      targets)
                self.assertEqual(all(d.allowed for d in decisions), allowed,
                                 [d.reason for d in decisions])
        decision = permissions.decide("alice", "x",
                                      "mast/credentials/dp-reader", "dp2")
        self.assertTrue(decision.allowed)
        self.assertEqual([(m.set, m.groups, m.index)
                          for m in decision.allowed_by],
                         [("lab-reader", ("lab-reader-group",), 1)])

    def test_a_change_needs_w_and_x(self):
        self.user_in("savers", [{"path": "mast/conformance/add-item",
                                 "allow": ["x"], "scope": {"all": True}}])
        decisions = permissions.check_command("alice", "conformance.add-item",
                                              ["dp1"])
        self.assertEqual([(d.capability, d.allowed) for d in decisions],
                         [("x", True), ("w", False)])
        permissions.add_rule("savers", {"path": "mast/conformance/add-item",
                                        "allow": ["w"],
                                        "scope": {"targets": ["dp1"]}})
        self.assertTrue(all(d.allowed for d in permissions.check_command(
            "alice", "conformance.add-item", ["dp1"])))
        self.assertFalse(all(d.allowed for d in permissions.check_command(
            "alice", "conformance.add-item", ["dp2"])))

    def test_a_denial_wins_and_the_union_of_the_sets(self):
        self.user_in("all-datapower", [{"path": "mast/conformance/*",
                                        "allow": ["r", "w", "x"],
                                        "scope": {"all": True}}])
        self.user_in("no-reboot", [{"path": "mast/conformance/reboot-*",
                                    "deny": ["x"],
                                    "scope": {"fleets": ["lab"]}}])
        self.assertTrue(permissions.decide(
            "alice", "x", "mast/conformance/reboot-appliance", "dp3").allowed)
        decision = permissions.decide(
            "alice", "x", "mast/conformance/reboot-appliance", "dp1")
        self.assertFalse(decision.allowed)
        self.assertEqual([m.set for m in decision.denied_by], ["no-reboot"])
        self.assertIn("denied", decision.reason)
        # It denies only what it names
        self.assertTrue(permissions.decide(
            "alice", "r", "mast/conformance/reboot-appliance", "dp1").allowed)

    def test_scopes(self):
        self.user_in("unscoped", [{"path": "mast/conformance/get-status",
                                   "allow": ["r", "x"]}])
        # Without a scope: the command, but no target
        self.assertTrue(permissions.decide(
            "alice", "x", "mast/conformance/get-status").allowed)
        self.assertFalse(permissions.decide(
            "alice", "x", "mast/conformance/get-status", "dp1").allowed)
        self.user_in("dp2-only", [{"path": "mast/conformance/get-status",
                                   "allow": ["x"],
                                   "scope": {"targets": ["dp2"]}}])
        self.assertTrue(permissions.decide(
            "alice", "x", "mast/conformance/get-status", "dp2").allowed)
        self.assertFalse(permissions.decide(
            "alice", "x", "mast/conformance/get-status", "dp1").allowed)
        # A renamed target stays in scope: the scope has its id
        registry.rename("dp2", "dp-two")
        self.assertTrue(permissions.decide(
            "alice", "x", "mast/conformance/get-status", "dp-two").allowed)
        self.assertEqual(permissions.get_set("dp2-only").json()["rules"][0]
                         ["scope"], {"targets": ["dp-two"]})
        # A denial without a scope applies to every target
        self.user_in("never", [{"path": "mast/conformance/get-status",
                                "deny": ["x"]}])
        self.assertFalse(permissions.decide(
            "alice", "x", "mast/conformance/get-status", "dp-two").allowed)

    def test_bad_questions(self):
        for args in (("q", "mast/conformance/add-item"),
                     ("x", "mast/conformance/*"),
                     ("x", "nothing")):
            with self.subTest(args=args):
                with self.assertRaises(InvalidRule):
                    permissions.decide("alice", *args)
        with self.assertRaises(permissions.UnknownName):
            permissions.decide("nobody", "x", "mast/conformance/add-item")
        with self.assertRaises(permissions.UnknownName):
            permissions.decide("alice", "x", "mast/conformance/add-item", "dp9")

    def test_the_admin_set(self):
        users.add("root", PASSWORD, ["admin"])
        for path, target in (("mast/core/add-target", None),
                             ("mast/core/crypto-inventory", "dp1"),
                             ("mast/credentials/anything", None),
                             ("mast/targets/dp1", "dp1")):
            with self.subTest(path=path):
                self.assertTrue(permissions.decide(
                    "root", "w", path, target).allowed)
        # A plugin command is not core
        self.assertFalse(permissions.decide(
            "root", "x", "mast/conformance/add-item", "dp1").allowed)


class TestPluginGroups(PermissionsCase):
    """A plugin defines groups with the rules of their sets; MAST makes
    them without members, and an admin puts users in them."""

    def test_the_groups_of_a_plugin(self):
        reader = permissions.get_group("conformance-reader")
        self.assertEqual((reader.sets, reader.members),
                         (("conformance-reader",), ()))
        permissions.add_member("conformance-reader", "alice")
        for command, allowed in (("conformance.list-items", True),
                                 ("conformance.get-status", True),
                                 ("conformance.add-item", False)):
            with self.subTest(command=command):
                self.assertEqual(all(d.allowed for d in
                                     permissions.check_command(
                                         "alice", command, ["lab"])),
                                 allowed)
        permissions.add_member("conformance-operator", "alice")
        self.assertTrue(all(d.allowed for d in permissions.check_command(
            "alice", "conformance.add-item", ["dp3"])))

    def test_the_reader_has_exactly_the_commands_that_read(self):
        from mast.testsuite.conformance.plugin import READ_COMMANDS
        from mast.jobs import registry as commands
        self.assertEqual(
            sorted(READ_COMMANDS),
            sorted(c.name for c in commands.commands("conformance")
                   if c.effect == "read"))

    def test_what_an_admin_does_stays(self):
        # Removed: not made again
        permissions.remove_group("conformance-reader")
        permissions.remove_set("conformance-reader")
        permissions._synced.clear()
        self.assertEqual(permissions.sync_plugin_groups(), [])
        with self.assertRaises(permissions.UnknownName):
            permissions.get_group("conformance-reader")
        # Changed: a newer version of the plugin does not undo it
        permissions.update_set("conformance-operator", [
            {"path": "mast/conformance/*", "allow": ["r", "x"],
             "scope": {"all": True}}], principal="alice")
        permissions._synced.clear()
        permissions.sync_plugin_groups()
        self.assertEqual(permissions.get_set("conformance-operator")
                         .rules[0].allow, ("r", "x"))

    def test_a_newer_version_of_the_plugin(self):
        from mast.plugins import Group
        from mast.testsuite.unit.test_mast_commands import (
            PluginsCase, fake_plugin)
        first, name = fake_plugin("acme", ("look", "reboot"))
        import sys
        sys.modules[name].manifest = permissions_manifest(
            sys.modules[name].manifest, Group(
                "acme-users", "Look",
                ({"path": "mast/acme/look", "allow": ["x"]},)))
        PluginsCase.use(self, first)
        self.assertIn("acme-users", [g.name for g in
                                     permissions.list_groups()])
        # The plugin grants more in its next version
        sys.modules[name].manifest = permissions_manifest(
            sys.modules[name].manifest, Group(
                "acme-users", "Look and reboot",
                ({"path": "mast/acme/*", "allow": ["x"]},)))
        from mast import plugins
        plugins.reset()
        found = permissions.get_set("acme-users")
        self.assertEqual((found.description, found.rules[0].path),
                         ("Look and reboot", "mast/acme/*"))

    def acme(self, description):
        # Install, or update, a plugin acme with the group acme-users
        import sys
        from mast import plugins
        from mast.plugins import Group
        from mast.testsuite.unit.test_mast_commands import (
            PluginsCase, fake_plugin)
        if not hasattr(self, "_acme"):
            self._acme = fake_plugin("acme", ("look", "reboot"))
            first, name = self._acme
            sys.modules[name].manifest = permissions_manifest(
                sys.modules[name].manifest, Group(
                    "acme-users", description,
                    ({"path": "mast/acme/look", "allow": ["x"]},)))
            PluginsCase.use(self, first)
        else:
            name = self._acme[1]
            sys.modules[name].manifest = permissions_manifest(
                sys.modules[name].manifest, Group(
                    "acme-users", description,
                    ({"path": "mast/acme/look", "allow": ["x"]},)))
            plugins.reset()
        return permissions.get_group("acme-users").description

    def test_the_group_follows_a_newer_version(self):
        self.assertEqual(self.acme("Look"), "Look")
        self.assertEqual(self.acme("Look at the widgets"),
                         "Look at the widgets")
        self.assertEqual(permissions.get_set("acme-users").description,
                         "Look at the widgets")
        events = [e for e in audit.find(action="core.group.update")
                  if e.object == "group:acme-users"]
        self.assertEqual(events[0].detail.get("description"),
                         "Look at the widgets")

    def test_what_an_admin_writes_on_a_group_stays(self):
        self.acme("Look")
        permissions.update_group("acme-users", "Our lookers")
        self.assertEqual(self.acme("Look at the widgets"), "Our lookers")
        # The set still follows the plugin
        self.assertEqual(permissions.get_set("acme-users").description,
                         "Look at the widgets")
        self.assertEqual(self.acme("Look at everything"), "Our lookers")

    def stale(self):
        # A home older than revision 0016: the plugin's text on the
        # group is not known, and the set has the newer text already
        from mast.permissions.models import PluginGroup
        with db.session() as session:
            row = session.get(PluginGroup, "acme-users")
            row.description = None
            row.kept_by_admin = False

    def test_a_stale_group_of_an_older_home(self):
        self.acme("Look")
        self.stale()
        # A new process (the cache of the sync is per process)
        permissions._synced.clear()
        self.assertEqual(self.acme("Look at the widgets"),
                         "Look at the widgets")
        # Its set had the newer text before the group: still brought up
        self.acme("Look")
        self.stale()
        with db.session() as session:
            from mast.permissions.models import PermissionSet
            session.scalars(select(PermissionSet).where(
                PermissionSet.name == "acme-users")).one().description = \
                "Look at the widgets"
        permissions._synced.clear()
        self.assertEqual(self.acme("Look at the widgets"),
                         "Look at the widgets")

    def test_a_stale_group_that_an_admin_changed(self):
        self.acme("Look")
        permissions.update_group("acme-users", "Our lookers")
        self.stale()
        permissions._synced.clear()
        self.assertEqual(self.acme("Look at the widgets"), "Our lookers")
        # From now on the plugin's text is known: still the admin's
        self.assertEqual(self.acme("Look at everything"), "Our lookers")

    def test_an_admins_text_that_a_plugin_happens_to_use(self):
        self.acme("Look")
        permissions.update_group("acme-users", "Look at the widgets")
        self.assertEqual(self.acme("Look at the widgets"),
                         "Look at the widgets")
        self.assertEqual(self.acme("Look at everything"),
                         "Look at the widgets")

    def test_a_stale_admins_text_that_a_plugin_happens_to_use(self):
        self.acme("Look")
        permissions.update_group("acme-users", "Look at the widgets")
        self.stale()
        permissions._synced.clear()
        self.assertEqual(self.acme("Look at the widgets"),
                         "Look at the widgets")
        self.assertEqual(self.acme("Look at everything"),
                         "Look at the widgets")

    def test_a_stale_group_whose_history_was_pruned(self):
        # The audit trail no longer has the event that made the group:
        # an admin may have changed it in what was pruned, so it stays
        from sqlalchemy import delete
        from mast.audit.models import AuditEvent
        self.acme("Look")
        self.stale()
        with db.session() as session:
            session.execute(delete(AuditEvent).where(
                AuditEvent.action == "core.group.add",
                AuditEvent.object == "group:acme-users"))
        permissions._synced.clear()
        self.assertEqual(self.acme("Look at the widgets"), "Look")
        # From now on the plugin's text is known, and the group's differs
        self.assertEqual(self.acme("Look at everything"), "Look")

    def test_a_stale_group_that_an_admin_made_again(self):
        # Removed, and made again by an admin with their own text
        self.acme("Look")
        permissions.remove_group("acme-users")
        permissions.add_group("acme-users", "Our lookers",
                              sets=["acme-users"])
        self.stale()
        permissions._synced.clear()
        self.assertEqual(self.acme("Look at the widgets"), "Our lookers")

    keep_conformance = True

    def test_bad_groups_leave_the_plugin_out(self):
        from mast import plugins
        from mast.plugins import Group
        from mast.testsuite.unit.test_mast_commands import (
            PluginsCase, fake_plugin)
        import sys
        cases = {
            "acme": Group("other-users", "x",
                          ({"path": "mast/acme/look", "allow": ["x"]},)),
            "bolt": Group("bolt-users", "x",
                          ({"path": "mast/conformance/add-item", "allow": ["x"]},)),
            "coil": Group("coil-users", "x",
                          ({"path": "mast/coil/look", "allow": ["x"],
                            "scope": {"fleets": ["lab"]}},)),
            "dial": Group("dial-users", "x",
                          ({"path": "mast/dial/look", "allow": ["q"]},)),
        }
        entry_points = []
        for provider, group in cases.items():
            entry_point, name = fake_plugin(provider)
            sys.modules[name].manifest = permissions_manifest(
                sys.modules[name].manifest, group)
            entry_points.append(entry_point)
        PluginsCase.use(self, *entry_points)
        for provider in cases:
            with self.subTest(provider=provider):
                self.assertEqual(plugins.failure(provider).problem,
                                 plugins.INVALID)


def permissions_manifest(manifest, group):
    """The manifest with the groups (group,)."""
    import dataclasses
    return dataclasses.replace(manifest, groups=(group,))


class TestDecisionsPostgres(PostgresMixin, TestDecisions):
    pass


def _rule(path, allow="x", deny="", scope=None):
    rule = {"path": "mast/core/" + path, "allow": list(allow),
            "deny": list(deny)}
    if scope is not None:
        rule["scope"] = scope
    return rule


class TestWhoSeesWhat(PermissionsCase):
    """P1 of docs/design/mast-4.0.0-plan.md: a target shows in the lists
    for a rule on list-targets scoped to it, to one of its fleets or to
    all; a fleet for a rule on list-fleets scoped to it or to all."""

    def names(self, ids, fleets=False):
        found = registry.fleet_list() if fleets else registry.list_targets()
        return sorted(t.name for t in found if t.id in ids)

    def test_the_targets_that_a_user_sees(self):
        lab = {"fleets": ["lab"]}
        cases = (
            ("unscoped", [_rule("list-targets")], []),
            ("all", [_rule("list-targets", scope={"all": True})],
             ["dp1", "dp2", "dp3"]),
            ("a target", [_rule("list-targets", scope={"targets": ["dp3"]})],
             ["dp3"]),
            ("a fleet", [_rule("list-targets", scope=lab)], ["dp1", "dp2"]),
            ("a wildcard", [{"path": "mast/core/*", "allow": ["x"],
                             "scope": lab}], ["dp1", "dp2"]),
            ("a scoped denial", [
                _rule("list-targets", scope={"all": True}),
                _rule("list-targets", allow="", deny="x",
                      scope={"targets": ["dp1"]})], ["dp2", "dp3"]),
            ("an unscoped denial", [
                _rule("list-targets", scope={"all": True}),
                _rule("list-targets", allow="", deny="x")], []),
            ("r is not x", [_rule("list-targets", allow="r",
                                  scope={"all": True})], []),
            ("a command only", [{"path": "mast/conformance/*",
                                 "allow": ["x"], "scope": {"all": True}}],
             []),
            ("read-status only", [_rule("read-status", allow="r",
                                        scope={"all": True})], []))
        for n, (label, rules, expected) in enumerate(cases):
            with self.subTest(label):
                user = "user{}".format(n)
                users.add(user, PASSWORD, [])
                self.user_in("set{}".format(n), rules, user)
                self.assertEqual(self.names(
                    permissions.visible_targets(user)), expected)

    def test_the_fleets_that_a_user_sees(self):
        registry.fleet_add("other", "device", members=["dp3"])
        cases = (
            ("unscoped", [_rule("list-fleets")], []),
            ("all", [_rule("list-fleets", scope={"all": True})],
             ["lab", "other"]),
            ("a fleet", [_rule("list-fleets", scope={"fleets": ["lab"]})],
             ["lab"]),
            # A fleet is not seen through its targets
            ("a target", [_rule("list-fleets", scope={"targets": ["dp3"]})],
             []),
            ("a list of targets", [_rule("list-targets",
                                         scope={"all": True})], []),
            ("an unscoped denial", [
                _rule("list-fleets", scope={"all": True}),
                _rule("list-fleets", allow="", deny="x")], []))
        for n, (label, rules, expected) in enumerate(cases):
            with self.subTest(label):
                user = "user{}".format(n)
                users.add(user, PASSWORD, [])
                self.user_in("set{}".format(n), rules, user)
                self.assertEqual(self.names(
                    permissions.visible_fleets(user), fleets=True), expected)

    def test_the_seed_sets_and_mast_itself(self):
        # alice is a viewer: every target and fleet
        self.assertEqual(self.names(permissions.visible_targets("alice")),
                         ["dp1", "dp2", "dp3"])
        self.assertEqual(self.names(permissions.visible_fleets("alice"),
                                    fleets=True), ["lab"])
        self.assertIsNone(permissions.visible_target_ids(None))
        # The groups of a plugin see what they may run
        users.add("carol", PASSWORD, [])
        permissions.add_member("conformance-reader", "carol")
        self.assertEqual(self.names(permissions.visible_targets("carol")),
                         ["dp1", "dp2", "dp3"])

    def test_an_unscoped_list_rule(self):
        self.assertTrue(permissions.unscoped_listing(_rule("list-targets")))
        self.assertTrue(permissions.unscoped_listing(
            {"path": "mast/core/*", "allow": ["r", "x"]}))
        for rule in (_rule("list-fleets", scope={"all": True}),
                     _rule("list-targets", allow="r"),
                     _rule("list-jobs")):
            with self.subTest(rule=rule):
                self.assertFalse(permissions.unscoped_listing(rule))


class TestTheUpgradeTo0009(PermissionsCase):
    """Revision 0009 scopes the unscoped list rules to all, so that an
    upgraded home shows each user what it showed before."""

    def test_the_lists_stay_as_they_were(self):
        from mast.jobs import schemas
        from sqlalchemy import text
        schemas.downgrade(db.engine(), "0008")
        self.addCleanup(schemas.upgrade, db.engine())
        old = [
            ("viewer-like", [_rule("list-targets", allow="rx"),
                             _rule("list-fleets", allow="rx"),
                             _rule("read-status", allow="r")]),
            ("wild", [{"path": "mast/core/*", "allow": ["r", "x"]}]),
            ("prefix", [{"path": "mast/core/list-*", "allow": ["x"]}]),
            ("other-prefix", [{"path": "mast/core/list-j*",
                               "allow": ["x"]}]),
            ("runner", [{"path": "mast/conformance/*", "allow": ["x"],
                         "scope": {"fleets": [1]}}]),
            ("denier", [_rule("list-targets", allow="", deny="x")])]
        with db.engine().begin() as connection:
            for name, rules in old:
                connection.execute(text(
                    "INSERT INTO permission_sets (name, description, rules, "
                    "updated_by, updated_at) VALUES (:n, '', :r, 'alice', "
                    "CURRENT_TIMESTAMP)"), {"n": name, "r": json.dumps(rules)})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            schemas.upgrade(db.engine())
        out = out.getvalue()
        sets = {s.name: s for s in permissions.list_sets()}
        rules = [r.json(names=False) for r in sets["viewer-like"].rules]
        self.assertEqual([r.get("scope") for r in rules],
                         [{"all": True}, {"all": True}, None])
        self.assertIn("viewer-like: scoped to all targets and fleets: "
                      "mast/core/list-targets, mast/core/list-fleets", out)
        # The wildcard keeps no scope, and gets the two rules
        rules = [r.json(names=False) for r in sets["wild"].rules]
        self.assertEqual([(r["path"], r.get("scope")) for r in rules], [
            ("mast/core/*", None),
            ("mast/core/list-targets", {"all": True}),
            ("mast/core/list-fleets", {"all": True})])
        # So does a prefix that matches the two paths, and not one that
        # matches neither
        self.assertEqual([r.path for r in sets["prefix"].rules], [
            "mast/core/list-*", "mast/core/list-targets",
            "mast/core/list-fleets"])
        self.assertEqual(len(sets["other-prefix"].rules), 1)
        # A denial does not change
        self.assertEqual(sets["denier"].rules[0].scope, None)
        self.assertNotIn("denier", out)
        # A set that runs commands where it sees nothing is said
        self.assertIn("The permission set runner runs commands on fleets "
                      "#1", out)
        self.assertNotIn("conformance-reader", out)
        users.add("dave", PASSWORD, [])
        permissions.add_group("old", sets=["viewer-like", "wild"])
        permissions.add_member("old", "dave")
        self.assertEqual(self.names(permissions.visible_targets("dave")),
                         ["dp1", "dp2", "dp3"])

    names = TestWhoSeesWhat.names


class TestCommandLine(PermissionsCase):

    def run_cli(self, *args):
        from mast.permissions.cli import groups_cli, permissions_cli
        cli = permissions_cli
        if args and args[0] == "groups":
            cli, args = groups_cli, args[1:]
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                cli.run(list(args))
            except SystemExit as exc:
                code = exc.code or 0
        return code, out.getvalue(), err.getvalue()

    def test_sets_groups_and_checks(self):
        path = os.path.join(self.tmp, "lab-reader.json")
        with open(path, "w") as fout:
            json.dump({"description": "Read the lab", "rules": LAB_READER},
                      fout)
        code, out, err = self.run_cli("add", "-n", "lab-reader", "-f", path)
        self.assertEqual(code, 0, err)
        self.assertIn("1. mast/conformance/list-*, allow rx, fleets: lab", out)
        code, out, err = self.run_cli(
            "add-rule", "-n", "lab-reader", "-p", "mast/conformance/add-item",
            "--deny", "x", "--all-targets")
        self.assertIn("3. mast/conformance/add-item, deny x, all targets", out)
        self.run_cli("groups", "add", "-n", "lab-ops", "-s", "lab-reader")
        code, out, _ = self.run_cli("groups", "add-member", "-n", "lab-ops",
                                    "-u", "alice")
        self.assertIn("members: alice", out)
        code, out, _ = self.run_cli("check", "-u", "alice", "--command",
                                    "conformance.list-items", "-a", "lab")
        self.assertIn("allowed: alice is allowed x mast/conformance/"
                      "list-items on dp1 by mast/conformance/list-* (rule 1, "
                      "lab-reader of lab-ops)", out)
        self.assertIn("alice may.", out)
        code, out, _ = self.run_cli("check", "-u", "alice", "--command",
                                    "conformance.add-item", "-a", "dp1")
        self.assertIn("denied: alice is denied x mast/conformance/add-item on dp1",
                      out)
        self.assertIn("alice may not.", out)
        code, out, _ = self.run_cli("check", "-u", "alice", "-p",
                                    "mast/core/list-jobs", "-c", "x")
        self.assertIn("alice may.", out)
        code, out, _ = self.run_cli("effective", "-u", "alice")
        self.assertRegex(out, r"lab-reader +lab-ops +1 +mast/conformance/list-")
        self.assertRegex(out, r"viewer +viewer +1 +mast/core/list-jobs")
        for args, message in (
                (("add-rule", "-n", "lab-reader", "-p",
                  "mast/conformance/x*y", "--allow", "r"),
                 "may only end the path"),
                (("check", "-u", "alice"), "Give --path or --command"),
                (("show", "-n", "nothing"), "no permission set nothing")):
            with self.subTest(args=args):
                code, _, err = self.run_cli(*args)
                self.assertEqual(code, 1)
                self.assertIn(message, err)
        code, out, _ = self.run_cli("list")
        self.assertRegex(out, r"lab-reader +3 +lab-ops +Read the lab")

    def test_an_unscoped_list_rule_warns(self):
        self.run_cli("add", "-n", "lists")
        code, out, _ = self.run_cli("add-rule", "-n", "lists", "-p",
                                    "mast/core/list-targets", "--allow", "x")
        self.assertEqual(code, 0)
        self.assertIn("shows no target or fleet in it", out)
        code, out, _ = self.run_cli("add-rule", "-n", "lists", "-p",
                                    "mast/core/list-targets", "--allow", "x",
                                    "--fleet", "lab")
        self.assertNotIn("Warning", out)


class TestApi(WebCase):

    def call(self, method, path, body=None, client=None):
        from mast.web import security
        return (client or self.client).open(
            "/api/v1" + path, method=method, json=body,
            headers={security.CSRF_HEADER: self.token(client)})

    def test_an_admin_manages_and_checks(self):
        registry.add("dp1", "device")
        registry.fleet_add("lab", "device", members=["dp1"])
        self.login("admin")
        answer = self.call("POST", "/permission-sets", {
            "name": "lab-reader", "rules": LAB_READER})
        self.assertEqual(answer.status_code, 201, answer.get_json())
        self.assertEqual(answer.get_json()["rules"][0]["scope"],
                         {"fleets": ["lab"]})
        self.assertEqual(self.call("POST", "/permission-sets", {
            "name": "bad", "rules": [{"path": "mast/*"}]}).status_code, 422)
        self.assertEqual(self.call("POST", "/permission-sets", {
            "name": "lab-reader"}).status_code, 409)
        answer = self.call("POST", "/groups", {"name": "lab-ops",
                                               "sets": ["lab-reader"]})
        self.assertEqual(answer.status_code, 201)
        answer = self.call("PATCH", "/groups/lab-ops",
                           {"members": ["operator"]})
        self.assertEqual(answer.get_json()["members"], ["operator"])
        answer = self.call("POST", "/permissions/check", {
            "user": "operator", "command": "conformance.list-items",
            "targets": ["lab"]})
        self.assertTrue(answer.get_json()["allowed"])
        self.assertIn("lab-reader", [
            match["set"] for match in
            answer.get_json()["decisions"][0]["allowed_by"]])
        answer = self.get_json = self.call(
            "GET", "/users/operator/permissions").get_json()
        self.assertIn("lab-ops", answer["groups"])
        self.assertEqual(self.call("GET", "/permission-sets/nothing")
                         .status_code, 404)
        self.assertEqual(self.call("DELETE", "/groups/lab-ops").status_code,
                         204)
        self.assertEqual(self.call("DELETE", "/permission-sets/lab-reader")
                         .status_code, 204)

    def test_a_group_added_with_its_members(self):
        self.login("admin")
        answer = self.call("POST", "/groups", {
            "name": "auditors", "sets": ["viewer"],
            "members": ["viewer", "operator"]})
        self.assertEqual(answer.status_code, 201, answer.get_json())
        self.assertEqual(sorted(answer.get_json()["members"]),
                         ["operator", "viewer"])
        self.assertIn("auditors", permissions.groups_of("viewer"))
        # A user that does not exist: no group is made
        answer = self.call("POST", "/groups", {
            "name": "ghosts", "members": ["nobody"]})
        self.assertEqual(answer.status_code, 404)
        self.assertIn("no user nobody", answer.get_json()["error"])
        self.assertNotIn("ghosts",
                         [g.name for g in permissions.list_groups()])

    def test_only_an_admin(self):
        for role in ("operator", "viewer"):
            client = self.app.test_client()
            self.login(role, client=client)
            for method, path in (("GET", "/permission-sets"),
                                 ("POST", "/permission-sets"),
                                 ("GET", "/groups"),
                                 ("PATCH", "/groups/viewer"),
                                 ("POST", "/permissions/check"),
                                 ("GET", "/users/admin/permissions")):
                with self.subTest(role=role, path=path):
                    self.assertEqual(self.call(method, path, {},
                                               client=client).status_code,
                                     403)


if __name__ == "__main__":
    unittest.main()
