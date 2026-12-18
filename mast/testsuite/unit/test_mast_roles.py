# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests for the managed roles of MAST (`mast.permissions.roles`):
what `sync_roles` makes, how a group has a role (a scope, plugins), the
guards on the roles, the templates of the plugins, and what a user of
each role may do."""
import unittest

from sqlalchemy import select

from mast import audit, permissions, registry
from mast.auth import users
from mast.cli import Cli, Option, Params, Table
from mast.jobs import auth, db, registry as commands
from mast.jobs.auth import Denied, Principal
from mast.permissions import InvalidRule, PermissionError, UnknownName, roles
from mast.permissions.models import GroupPermissionSet, PermissionSet
from mast.testing import PluginCase
from mast.testsuite.unit.test_mast_auth import fast_hashes
from mast.testsuite.unit.test_mast_jobs import SqliteCase
from mast.testsuite.unit.web_helpers import PASSWORD

# Commands of the conformance plugin, by access
READ = "conformance.list-items"
SENSITIVE = "conformance.backup"
CHANGE = "conformance.add-item"
PRIVILEGED = "conformance.terminal"


def path(command_id):
    return commands.resolve(command_id).path


class Params1(Params):
    appliances: list[str] = Option(
        default_factory=list, short="a", widget="appliances", target=True,
        help="The targets.")


def acme_cli(access=None):
    """A plugin whose commands declare no access: a read and a change."""
    cli = Cli(provider="acme", targets=("device",))

    @cli.command("look", effect="read", access=access)
    def look(params: Params1):
        """Look."""
        return Table(("a",), [("b",)])

    @cli.command("poke", effect="change")
    def poke(params: Params1):
        """Poke."""
        return Table(("a",), [("b",)])

    return cli


class RolesCase(SqliteCase):

    def setUp(self):
        super().setUp()
        fast_hashes(self)
        registry.add("dp1", "device")
        registry.add("dp2", "device")
        registry.add("dp3", "device")
        registry.fleet_add("lab", "device", members=["dp1", "dp2"])

    def person(self, name, *groups):
        users.add(name, PASSWORD, list(groups), temporary=False)
        return name

    def group(self, name, role, **binding):
        permissions.add_group(name, "for a test")
        permissions.grant(name, role, **binding)
        return name

    def may(self, user, command, targets=(), capability=None):
        try:
            auth.authorize(Principal(user), command, targets=targets)
        except Denied:
            return False
        return True

    def can(self, user, capability, path, target=None):
        return permissions.decide(user, capability, path, target).allowed

    def events(self, action, **detail):
        return [e for e in audit.find(action=action, limit=1000)
                if all(e.detail.get(k) == v for k, v in detail.items())]


class TestTheRoles(RolesCase):

    def test_the_five_roles_are_made_and_managed(self):
        found = {s.name: s for s in permissions.list_sets()}
        for name in roles.ROLES:
            with self.subTest(role=name):
                self.assertTrue(found[name].managed)
                self.assertEqual(found[name].updated_by, "mast")
                self.assertTrue(found[name].rules)
                self.assertTrue(found[name].description)
        self.assertEqual(permissions.ROLES, roles.ROLES)
        self.assertEqual(
            roles.ROLES, ("mast-viewer", "mast-operator", "mast-privileged",
                          "mast-auditor", "mast-admin"))
        self.assertTrue(found[roles.ROLES[0]].json()["managed"])

    def test_the_groups_of_a_new_home_have_the_roles(self):
        found = {g.name: g for g in permissions.list_groups()}
        for group, role in (("viewer", "mast-viewer"),
                            ("operator", "mast-operator"),
                            ("privileged", "mast-privileged"),
                            ("auditor", "mast-auditor"),
                            ("admin", "mast-admin")):
            with self.subTest(group=group):
                self.assertEqual(found[group].sets, (role,))
        # The operator group has no plugin by itself: it keeps what the
        # operator had before the roles
        self.assertEqual(
            [b.json() for b in found["operator"].bindings],
            [{"set": "mast-operator", "scope": None, "providers": []}])
        self.assertEqual(found["viewer"].bindings, ())

    def test_the_viewer_reads_and_changes_nothing(self):
        viewer = self.person("vera", "viewer")
        self.assertTrue(self.can(viewer, "x", path(READ), "dp1"))
        self.assertTrue(self.can(viewer, "r", path(READ), "dp1"))
        for command in (SENSITIVE, CHANGE, PRIVILEGED):
            with self.subTest(command=command):
                self.assertFalse(self.can(viewer, "x", path(command), "dp1"))
        rules = permissions.rules_of(viewer)
        self.assertFalse(any("w" in m.rule.allow for m in rules))

    def test_the_operator_has_sensitive_reads_and_changes(self):
        operator = self.person(
            "otto", self.group("ops", "mast-operator"))
        for command in (READ, SENSITIVE):
            with self.subTest(command=command):
                self.assertTrue(self.can(operator, "x", path(command), "dp1"))
        self.assertTrue(self.can(operator, "w", path(CHANGE), "dp1"))
        self.assertTrue(self.can(operator, "x", path(CHANGE), "dp1"))
        # No shell
        self.assertFalse(self.can(operator, "x", path(PRIVILEGED), "dp1"))
        self.assertFalse(self.can(operator, "w", path(PRIVILEGED), "dp1"))

    def test_the_operator_of_core_may_cancel_and_take_the_inventory(self):
        operator = self.person("otto", "operator")
        self.assertTrue(self.can(operator, "x", "mast/core/cancel-own-job"))
        self.assertTrue(self.can(operator, "x", "mast/core/crypto-inventory",
                                 "dp1"))
        self.assertTrue(self.can(operator, "r", "mast/core/list-jobs"))
        self.assertFalse(self.can(operator, "x", "mast/core/add-target"))

    def test_the_privileged_role_has_only_the_privileged_commands(self):
        user = self.person("pat", "privileged")
        self.assertTrue(self.can(user, "x", path(PRIVILEGED), "dp1"))
        self.assertTrue(self.can(user, "w", path(PRIVILEGED), "dp1"))
        for command in (READ, SENSITIVE, CHANGE):
            with self.subTest(command=command):
                self.assertFalse(self.can(user, "x", path(command), "dp1"))
        # It sees the targets, to open a shell on one
        self.assertEqual(
            len(permissions.visible_targets(user)), 3)

    def test_the_privileged_commands_are_in_two_roles_only(self):
        have = {}
        for role in roles.ROLES:
            found = permissions.get_set(role)
            have[role] = any(
                permissions.path_matches(rule.path, path(PRIVILEGED))
                and "x" in rule.allow for rule in found.rules)
        self.assertEqual({r for r, yes in have.items() if yes},
                         {"mast-privileged", "mast-admin"})

    def test_the_admin_has_every_command_of_every_plugin(self):
        admin = self.person("ada", "admin")
        for provider in commands.providers():
            if provider == "core":
                continue
            for command in commands.commands(provider):
                with self.subTest(command=command.id):
                    self.assertTrue(self.can(admin, "x", command.path,
                                             "dp1"))
                    self.assertTrue(self.can(admin, "w", command.path,
                                             "dp1"))
        rules = [r.path for r in permissions.get_set("mast-admin").rules]
        for provider in ("conformance", "test"):
            self.assertIn("mast/{}/*".format(provider), rules)

    def test_the_auditor_reads_the_audit_and_has_the_viewer(self):
        auditor = self.person("aud", "auditor")
        self.assertTrue(self.can(auditor, "x", "mast/core/read-audit"))
        self.assertTrue(self.can(auditor, "r", "mast/core/read-all-jobs"))
        self.assertTrue(self.can(auditor, "x", "mast/core/list-users"))
        self.assertTrue(self.can(auditor, "x", path(READ), "dp1"))
        self.assertFalse(self.can(auditor, "x", path(CHANGE), "dp1"))
        self.assertFalse(self.can(auditor, "w", "mast/core/add-user"))

    def test_roles_nest(self):
        def allowed(role):
            return {(c, p.path) for p in self.all_commands()
                    for c in ("x", "w")
                    if self.role_allows(role, c, p.path)}
        viewer, operator, admin = (allowed(r) for r in (
            "mast-viewer", "mast-operator", "mast-admin"))
        self.assertTrue(viewer <= operator <= admin)
        self.assertEqual({c for c, _ in viewer}, {"x"})
        self.assertGreater(len(operator), len(viewer))

    def all_commands(self):
        return [c for p in commands.providers() for c in commands.commands(p)
                if p in ("core", "conformance")]

    def role_allows(self, role, capability, command_path):
        found = permissions.get_set(role)
        matches = [permissions.Match(set=role, groups=(), index=i, rule=r)
                   for i, r in enumerate(found.rules)]
        command = next(c for c in self.all_commands()
                       if c.path == command_path)
        where = (0, ()) if command.targets or command.needs else None
        return permissions.decide_at(
            "x", capability, command_path, where, matches).allowed

    def test_a_command_without_access_fails_closed(self):
        commands.register("acme", acme_cli())
        self.addCleanup(commands.unregister, "acme")
        look, poke = (commands.resolve("acme." + n) for n in ("look", "poke"))
        self.assertEqual((look.access, look.access_level),
                         (None, "sensitive"))
        self.assertEqual(poke.access_level, "change")
        viewer = self.person("vera", "viewer")
        operator = self.person("otto", self.group("ops", "mast-operator"))
        # A read that declares nothing is not for the viewer
        self.assertFalse(self.can(viewer, "x", look.path, "dp1"))
        self.assertTrue(self.can(operator, "x", look.path, "dp1"))
        self.assertTrue(self.can(operator, "w", poke.path, "dp1"))
        self.assertFalse(self.can(viewer, "x", poke.path, "dp1"))

    def test_a_declared_read_goes_to_the_viewer(self):
        commands.register("acme", acme_cli(access="read"))
        self.addCleanup(commands.unregister, "acme")
        viewer = self.person("vera", "viewer")
        self.assertTrue(self.can(viewer, "x", "mast/acme/look", "dp1"))


class TestSyncRoles(RolesCase):

    def test_a_second_sync_writes_nothing(self):
        permissions.sync_roles()
        before = len(self.events("core.role.sync"))
        permissions._synced.clear()
        self.assertEqual(permissions.sync_roles(), [])
        self.assertEqual(len(self.events("core.role.sync")), before)

    def test_the_first_sync_is_audited_by_path(self):
        permissions.list_sets()
        found = self.events("core.role.sync", )
        self.assertEqual(
            {e.object for e in found},
            {"permission-set:" + role for role in roles.ROLES})
        viewer = next(e for e in found
                      if e.object == "permission-set:mast-viewer")
        self.assertIn(path(READ), viewer.detail["added"])
        self.assertEqual(viewer.detail["removed"], [])
        self.assertEqual(viewer.principal, "mast")

    def test_an_installed_plugin_gives_its_commands_to_the_roles(self):
        permissions.list_sets()
        commands.register("acme", acme_cli(access="read"))
        self.addCleanup(commands.unregister, "acme")
        self.assertEqual(set(permissions.sync_roles()),
                         {"mast-viewer", "mast-operator", "mast-auditor",
                          "mast-admin"})
        news = [e for e in self.events("core.role.sync")
                if "mast/acme/look" in e.detail["added"]]
        self.assertEqual({e.object for e in news}, {
            "permission-set:mast-viewer", "permission-set:mast-operator",
            "permission-set:mast-auditor"})
        admin = [e for e in self.events("core.role.sync")
                 if "mast/acme/*" in e.detail["added"]]
        self.assertEqual(len(admin), 1)

    def test_a_plugin_that_goes_takes_its_rules_with_it(self):
        commands.register("acme", acme_cli(access="read"))
        permissions.list_sets()
        commands.unregister("acme")
        self.assertIn("mast-viewer", permissions.sync_roles())
        gone = [e for e in self.events("core.role.sync")
                if "mast/acme/look" in e.detail["removed"]]
        self.assertEqual({e.object for e in gone}, {
            "permission-set:mast-viewer", "permission-set:mast-operator",
            "permission-set:mast-auditor"})
        viewer = permissions.get_set("mast-viewer")
        self.assertNotIn("mast/acme/look", [r.path for r in viewer.rules])

    def test_a_tampered_role_is_repaired_and_audited(self):
        permissions.list_sets()
        with db.session() as session:
            record = session.scalars(select(PermissionSet).where(
                PermissionSet.name == "mast-viewer")).one()
            record.rules = [r for r in record.rules
                            if r["path"] != "mast/core/list-jobs"] + [
                {"path": "mast/core/add-user", "allow": ["r", "w", "x"]}]
        permissions._synced.clear()
        self.assertEqual(permissions.sync_roles(), ["mast-viewer"])
        paths = [r.path for r in permissions.get_set("mast-viewer").rules]
        self.assertIn("mast/core/list-jobs", paths)
        self.assertNotIn("mast/core/add-user", paths)
        newest = self.events("core.role.sync",
                             removed=["mast/core/add-user"])
        self.assertTrue(newest)
        self.assertEqual(newest[0].detail["added"], ["mast/core/list-jobs"])

    def test_the_audit_trail_stays_whole(self):
        permissions.list_sets()
        self.group("ops", "mast-operator")
        self.assertEqual(audit.verify().ok, True)


class TestTheGuards(RolesCase):

    def test_nobody_edits_a_role(self):
        for call in (
                lambda: permissions.update_set("mast-viewer", rules=[]),
                lambda: permissions.update_set("mast-viewer",
                                               description="mine"),
                lambda: permissions.add_rule(
                    "mast-viewer", {"path": "mast/core/add-user",
                                    "allow": ["x"]}),
                lambda: permissions.remove_rule("mast-viewer", 1),
                lambda: permissions.remove_set("mast-viewer")):
            with self.subTest():
                with self.assertRaises(PermissionError) as caught:
                    call()
                self.assertIn("role of MAST", str(caught.exception))
        self.assertTrue(permissions.get_set("mast-viewer").rules)

    def test_the_prefix_is_reserved(self):
        for name in ("mast-viewer", "mast-mine", "mast-"):
            with self.subTest(name=name):
                with self.assertRaises(InvalidRule):
                    permissions.add_set(name, [])

    def test_a_set_of_an_admin_is_edited_as_before(self):
        permissions.add_set("mine", [{"path": "mast/core/list-jobs",
                                      "allow": ["x"]}])
        permissions.add_rule("mine", {"path": "mast/core/list-workers",
                                      "allow": ["x"]})
        self.assertEqual(len(permissions.get_set("mine").rules), 2)
        permissions.remove_set("mine")
        self.assertFalse(permissions.get_set("mast-admin").groups == ())

    def test_a_scope_and_plugins_go_only_with_the_roles_that_act_on_targets(
            self):
        permissions.add_set("mine", [{"path": "mast/core/list-jobs",
                                      "allow": ["x"]}])
        permissions.add_group("g", "for a test")
        for role in ("mast-auditor", "mast-admin", "mine"):
            for binding in ({"scope": {"fleets": ["lab"]}},
                            {"providers": ["conformance"]},
                            {"providers": []}):
                with self.subTest(role=role, binding=binding):
                    with self.assertRaises(InvalidRule):
                        permissions.grant("g", role, **binding)
        for role in ("mast-viewer", "mast-operator", "mast-privileged"):
            with self.subTest(role=role):
                permissions.grant("g", role, scope={"fleets": ["lab"]},
                                  providers=["conformance"])

    def test_an_unknown_plugin_or_scope_is_refused(self):
        permissions.add_group("g", "for a test")
        with self.assertRaises(InvalidRule):
            permissions.grant("g", "mast-viewer", providers=["nothing"])
        with self.assertRaises(InvalidRule):
            permissions.grant("g", "mast-viewer", providers="conformance")
        with self.assertRaises(InvalidRule):
            permissions.grant("g", "mast-viewer",
                              scope={"fleets": ["nowhere"]})


class TestBindings(RolesCase):

    def test_a_scope_takes_the_place_of_all_targets(self):
        user = self.person("otto", self.group(
            "lab-ops", "mast-operator", scope={"fleets": ["lab"]}))
        self.assertTrue(self.can(user, "w", path(CHANGE), "dp1"))
        self.assertTrue(self.can(user, "w", path(CHANGE), "dp2"))
        self.assertFalse(self.can(user, "w", path(CHANGE), "dp3"))
        self.assertFalse(self.can(user, "x", path(READ), "dp3"))
        names = {registry.by_id(i).name
                 for i in permissions.visible_targets(user)}
        self.assertEqual(names, {"dp1", "dp2"})
        self.assertTrue(self.may(user, CHANGE, ["dp1"]))
        self.assertFalse(self.may(user, CHANGE, ["dp3"]))

    def test_a_scope_of_targets(self):
        user = self.person("otto", self.group(
            "one-ops", "mast-operator", scope={"targets": ["dp3"]}))
        self.assertTrue(self.can(user, "w", path(CHANGE), "dp3"))
        self.assertFalse(self.can(user, "w", path(CHANGE), "dp1"))
        self.assertEqual(
            [registry.by_id(i).name
             for i in permissions.visible_targets(user)], ["dp3"])

    def test_the_scope_of_a_viewer_limits_what_it_reads(self):
        user = self.person("vera", self.group(
            "lab-view", "mast-viewer", scope={"fleets": ["lab"]}))
        self.assertTrue(self.can(user, "x", path(READ), "dp1"))
        self.assertFalse(self.can(user, "x", path(READ), "dp3"))
        self.assertTrue(self.can(user, "r", "mast/core/read-status", "dp2"))
        self.assertFalse(self.can(user, "r", "mast/core/read-status", "dp3"))

    def test_plugins_limit_the_commands_of_a_role(self):
        user = self.person("otto", self.group(
            "ops", "mast-operator", providers=["conformance"]))
        self.assertTrue(self.can(user, "w", path(CHANGE), "dp1"))
        self.assertFalse(self.can(user, "x", "mast/test/work", "dp1"))
        self.assertTrue(self.can(user, "x", "mast/core/cancel-own-job"))

    def test_no_plugin_is_core_alone(self):
        user = self.person("otto", self.group(
            "core-ops", "mast-operator", providers=[]))
        self.assertFalse(self.can(user, "x", path(READ), "dp1"))
        self.assertFalse(self.can(user, "w", path(CHANGE), "dp1"))
        self.assertTrue(self.can(user, "x", "mast/core/crypto-probe", "dp1"))
        self.assertTrue(self.can(user, "r", "mast/core/list-jobs"))
        self.assertEqual(len(permissions.visible_targets(user)), 3)

    def test_the_numbers_of_the_rules_are_those_of_the_role(self):
        user = self.person("otto", self.group(
            "core-ops", "mast-operator", providers=[]))
        every = permissions.get_set("mast-operator").rules
        for match in permissions.rules_of(user):
            self.assertEqual(every[match.index].path, match.rule.path)

    def test_two_groups_give_two_bindings_and_the_user_has_both(self):
        one = self.group("one", "mast-operator", scope={"targets": ["dp1"]})
        two = self.group("two", "mast-operator", scope={"targets": ["dp3"]})
        user = self.person("otto", one, two)
        self.assertTrue(self.can(user, "w", path(CHANGE), "dp1"))
        self.assertTrue(self.can(user, "w", path(CHANGE), "dp3"))
        self.assertFalse(self.can(user, "w", path(CHANGE), "dp2"))
        found = permissions.decide(user, "w", path(CHANGE), "dp3")
        self.assertEqual({m.groups for m in found.allowed_by}, {("two",)})

    def test_a_group_alone_gives_its_rules(self):
        self.group("lab-ops", "mast-operator", scope={"fleets": ["lab"]},
                   providers=["conformance"])
        found = permissions.group_rules("lab-ops")
        add = [m for m in found if m.rule.path == path(CHANGE)]
        self.assertEqual(len(add), 1)
        self.assertEqual(add[0].groups, ("lab-ops",))
        self.assertEqual(add[0].rule.scope,
                         {"fleets": [registry.fleet_get("lab").id]})

    def test_a_group_shows_its_bindings_by_name(self):
        self.group("lab-ops", "mast-operator", scope={"fleets": ["lab"]},
                   providers=["conformance", "test"])
        found = permissions.get_group("lab-ops")
        self.assertEqual(found.json()["bindings"], [{
            "set": "mast-operator", "scope": {"fleets": ["lab"]},
            "providers": ["conformance", "test"]}])
        self.assertEqual(found.sets, ("mast-operator",))

    def test_granting_again_changes_only_what_is_given(self):
        self.group("ops", "mast-operator", scope={"fleets": ["lab"]})
        permissions.grant("ops", "mast-operator", providers=[])
        found = permissions.get_group("ops")
        self.assertEqual(found.json()["bindings"], [{
            "set": "mast-operator", "scope": {"fleets": ["lab"]},
            "providers": []}])
        self.assertEqual(found.sets, ("mast-operator",))
        again = len(self.events("core.group.grant"))
        permissions.grant("ops", "mast-operator", providers=[])
        self.assertEqual(len(self.events("core.group.grant")), again)

    def test_granting_again_with_nothing_given_does_not_widen(self):
        self.group("ops", "mast-operator", scope={"fleets": ["lab"]},
                   providers=["conformance"])
        user = self.person("otto", "ops")
        before = len(self.events("core.group.grant"))
        permissions.grant("ops", "mast-operator")
        self.assertEqual(permissions.get_group("ops").json()["bindings"], [{
            "set": "mast-operator", "scope": {"fleets": ["lab"]},
            "providers": ["conformance"]}])
        self.assertEqual(len(self.events("core.group.grant")), before)
        self.assertFalse(self.can(user, "w", path(CHANGE), "dp3"))
        # The same for a group that is changed with its sets
        permissions.change_group("ops", sets=["mast-operator"])
        self.assertEqual(permissions.get_group("ops").json()["bindings"], [{
            "set": "mast-operator", "scope": {"fleets": ["lab"]},
            "providers": ["conformance"]}])

    def test_granting_again_widens_only_when_it_says_so(self):
        self.group("ops", "mast-operator", scope={"fleets": ["lab"]},
                   providers=["conformance"])
        permissions.grant("ops", "mast-operator", scope={"all": True})
        self.assertEqual(permissions.get_group("ops").json()["bindings"], [{
            "set": "mast-operator", "scope": None,
            "providers": ["conformance"]}])
        permissions.grant("ops", "mast-operator",
                          providers=permissions.ALL_PLUGINS)
        found = permissions.get_group("ops")
        self.assertEqual(found.json()["bindings"], [])
        self.assertEqual(found.sets, ("mast-operator",))

    def test_a_first_grant_with_nothing_given_is_all(self):
        self.group("ops", "mast-operator")
        found = permissions.get_group("ops")
        self.assertEqual(found.json()["bindings"], [])
        self.assertEqual(found.sets, ("mast-operator",))

    def test_the_grant_is_audited_with_its_scope_and_plugins(self):
        self.group("ops", "mast-operator", scope={"fleets": ["lab"]},
                   providers=["conformance"])
        found = self.events("core.group.grant", set="mast-operator")
        self.assertEqual(found[0].object, "group:ops")
        self.assertEqual(found[0].detail["scope"], {"fleets": ["lab"]})
        self.assertEqual(found[0].detail["providers"], ["conformance"])
        permissions.grant("ops", "mast-operator", scope={"all": True})
        rebound = self.events("core.group.grant", rebound=True)
        self.assertEqual(len(rebound), 1)
        self.assertNotIn("scope", rebound[0].detail)
        self.assertEqual(rebound[0].detail["providers"], ["conformance"])

    def test_a_revoked_role_is_gone_with_its_binding(self):
        self.group("ops", "mast-operator", scope={"fleets": ["lab"]})
        permissions.revoke("ops", "mast-operator")
        self.assertEqual(permissions.get_group("ops").sets, ())
        with db.session(write=False) as session:
            self.assertEqual(session.scalars(select(GroupPermissionSet)
                             .where(GroupPermissionSet.scope.is_not(None))
                             ).all(), [])

    def test_a_group_that_is_removed_takes_its_bindings(self):
        self.group("ops", "mast-operator", scope={"fleets": ["lab"]})
        permissions.remove_group("ops")
        with self.assertRaises(UnknownName):
            permissions.get_group("ops")

    def test_a_change_that_is_refused_is_recorded(self):
        user = self.person("vera", "viewer")
        with self.assertRaises(Denied):
            auth.authorize(Principal(user), CHANGE, targets=["dp1"])
        found = self.events("core.permission.deny")
        self.assertEqual(found[0].object, "command:" + CHANGE)

    def test_nothing_is_granted_without_a_group(self):
        user = self.person("nobody")
        self.assertEqual(permissions.rules_of(user), [])
        self.assertFalse(self.may(user, READ, ["dp1"]))


class TestTemplates(RolesCase):

    def test_a_plugin_gives_templates_of_sets(self):
        found = {t.name: t for t in permissions.templates()}
        self.assertIn("conformance-reader", found)
        self.assertEqual(found["conformance-reader"].provider, "conformance")
        self.assertTrue(found["conformance-operator"].rules)
        self.assertEqual(
            permissions.template("conformance-operator").json()["name"],
            "conformance-operator")

    def test_an_unknown_template_is_refused(self):
        with self.assertRaises(UnknownName):
            permissions.template("nothing")

    def test_a_template_does_not_make_a_group(self):
        self.assertNotIn("conformance-operator",
                         [g.name for g in permissions.list_groups()])
        self.assertNotIn("conformance-operator",
                         [s.name for s in permissions.list_sets()])


class TestManifestTemplates(unittest.TestCase):

    def manifest(self, templates, provider="acme"):
        from mast.plugins import Manifest, _templates_problem
        return _templates_problem(Manifest(
            provider=provider, title="Acme", version="1", api=1, core=">=4",
            commands="x:y", templates=templates))

    def test_a_good_template(self):
        from mast.plugins import SetTemplate
        self.assertIsNone(self.manifest((SetTemplate(
            "acme-files", "Files", (
                {"path": "mast/acme/get-file", "allow": ["r", "x"],
                 "scope": {"all": True}},
                {"path": "mast/core/list-targets", "allow": ["x"],
                 "scope": {"all": True}})),)))

    def test_bad_templates(self):
        from mast.plugins import SetTemplate
        rule = {"path": "mast/acme/get-file", "allow": ["x"]}
        for what, found in (
                ("a name without the provider",
                 SetTemplate("files", "d", (rule,))),
                ("no rules", SetTemplate("acme-files", "d", ())),
                ("a path of another plugin", SetTemplate(
                    "acme-files", "d",
                    ({"path": "mast/linux/get-file", "allow": ["x"]},))),
                ("a path of core", SetTemplate(
                    "acme-files", "d",
                    ({"path": "mast/core/add-user", "allow": ["x"]},))),
                ("a scope of a target", SetTemplate(
                    "acme-files", "d",
                    ({"path": "mast/acme/get-file", "allow": ["x"],
                      "scope": {"targets": [1]}},))),
                ("a capability that is not one", SetTemplate(
                    "acme-files", "d",
                    ({"path": "mast/acme/get-file", "allow": ["q"]},)))):
            with self.subTest(what):
                self.assertTrue(self.manifest((found,)))
        self.assertTrue(self.manifest(
            (SetTemplate("acme-a", "d", (rule,)),
             SetTemplate("acme-a", "d", (rule,)))))
        self.assertTrue(self.manifest("acme-a"))


class TestAsUser(PluginCase):

    def test_a_user_with_a_role_for_some_plugins(self):
        from mast import registry as targets
        self.register_target("d1", "device")
        self.register_target("d2", "device")
        self.register_fleet("lab", "device", ["d1"])
        reader = self.as_user("rita", roles=["viewer"],
                              providers=["conformance"])
        result, job = self.run_command(READ, user=reader, appliances=["d1"])
        self.assertEqual(job.status, "succeeded")
        with self.assertRaises(self.Forbidden):
            self.run_command(CHANGE, user=reader, appliances=["d1"])
        operator = self.as_user("otto", roles=["operator"],
                                providers=["conformance"],
                                scope={"fleets": ["lab"]})
        self.run_command(CHANGE, user=operator, appliances=["d1"])
        with self.assertRaises(self.Forbidden):
            self.run_command(CHANGE, user=operator, appliances=["d2"])
        self.assertTrue(targets.by_name("d1"))

    def test_a_role_that_does_not_exist_is_refused(self):
        with self.assertRaises(ValueError):
            self.as_user("rita", roles=["mast-viewer"], providers=[])
        with self.assertRaises(ValueError):
            self.as_user("rita", roles=["boss"], providers=[])

    def test_the_role_of_a_group_is_the_same_group_every_time(self):
        self.as_user("a", roles=["operator"], providers=["conformance"])
        self.as_user("b", roles=["operator"], providers=["conformance"])
        from mast import permissions as p
        self.assertEqual(
            sorted(g for g in (x.name for x in p.list_groups())
                   if g.startswith("operator-")), [
                       self._role_group("operator", ["conformance"], None)])


if __name__ == "__main__":
    unittest.main()
