# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The upgrade of a home to the roles (revision 0018): a home at revision
0017 has users in the 12 groups that MAST made, a set that an admin
changed, a set and a group of the admin's own, and single sign-on
mappings. For each user, each command on each target, and each of `x`
and `w`, the answer before (the rules of the old sets) and after (the
roles, as `mast.permissions` answers) are computed. Nobody loses a
permission; what people gain is pinned in
`mast/testsuite/data/roles_upgrade_gains.json`, so that it is read in a
review. To make the file again after a change on purpose:

    MAST_WRITE_UPGRADE_GAINS=1 python -m pytest \\
        mast/testsuite/unit/test_mast_roles_upgrade.py
"""
import importlib.util
import json
import os
import unittest
from datetime import datetime, timezone

import sqlalchemy as sa

from mast import audit, permissions, plugins, registry
from mast.auth import users
from mast.jobs import db, registry as commands, schemas
from mast.permissions import roles
from mast.testsuite.unit.test_mast_auth import fast_hashes
from mast.testsuite.unit.test_mast_schemas import SchemaCase, downgrade_core
from mast.testsuite.unit.web_helpers import PASSWORD

HERE = os.path.dirname(os.path.abspath(__file__))
VERSIONS = os.path.join(os.path.dirname(os.path.dirname(HERE)), "jobs",
                        "migrations", "versions")
PINNED = os.path.join(os.path.dirname(HERE), "data", "roles_upgrade_gains.json")

ALL = {"all": True}


def _revision(name):
    spec = importlib.util.spec_from_file_location(
        "mast_test_" + name, os.path.join(VERSIONS, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# What the groups of MAST were at revision 0017: their sets, and what
# each set held (the revisions that made them)
SEED = _revision("0001_core").SEED
AUDITOR = _revision("0011_auditor")
MIGRATION = _revision("0018_roles")

CORE_SETS = {name: (SEED[name][0], SEED[name][1])
             for name in ("viewer", "operator", "admin")}
CORE_SETS["auditor"] = (AUDITOR.DESCRIPTION, AUDITOR.RULES)
OLD_GROUPS = {
    "viewer": ["viewer"], "operator": ["operator"], "admin": ["admin"],
    "auditor": ["viewer", "auditor"],
    "datapower-reader": ["datapower-reader"],
    "datapower-operator": ["datapower-operator"],
    "linux-reader": ["linux-reader"], "linux-operator": ["linux-operator"],
    "linux-files": ["linux-files"], "linux-accounts": ["linux-accounts"],
    "linux-packages": ["linux-packages"], "linux-network": ["linux-network"],
}
TARGETS = (("dp1", "datapower"), ("dp2", "datapower"), ("dp3", "datapower"),
           ("lx1", "linux"), ("lx2", "linux"), ("lx3", "linux"))
# The targets that are asked about: one of each fleet, and one of none
ASKED = ("dp1", "dp3", "lx1", "lx3")

SETS = sa.table(
    "permission_sets", sa.column("id"), sa.column("name"),
    sa.column("description"), sa.column("rules", sa.JSON),
    sa.column("updated_by"), sa.column("updated_at", sa.DateTime(True)))
GROUPS = sa.table("user_groups", sa.column("id"), sa.column("name"),
                  sa.column("description"))
LINKS = sa.table("group_permission_sets", sa.column("group_id"),
                 sa.column("set_id"))
MEMBERS = sa.table("group_members", sa.column("group_id"),
                   sa.column("user_id"))
MAPS = sa.table("sso_group_maps", sa.column("id"), sa.column("provider_group"),
                sa.column("group_id"))


class UpgradeCase(SchemaCase):
    """A home at revision 0017, with its users and its targets."""

    # The users and their groups; each group of MAST has a user, and the
    # others are those of the lab
    PEOPLE = dict(
        {"u-" + name: [name] for name in OLD_GROUPS},
        alice=["viewer", "operator", "admin", "datapower-operator",
               "linux-operator"],
        labops=["viewer", "operator", "admin", "datapower-operator",
                "linux-reader"],
        olga=["viewer", "operator", "datapower-operator"],
        cora=["deployers"], lone=["watchers"])

    def setUp(self):
        super().setUp()
        fast_hashes(self)
        self.write = bool(os.environ.get("MAST_WRITE_UPGRADE_GAINS"))

    def build(self, drop=(), edit=True, custom=False, approvers=False):
        """Make the home at 0017: the targets and the users first, at the
        newest revision, then the permissions of the old revision."""
        for name, kind in TARGETS:
            registry.add(name, kind, "192.0.2.1")
        registry.fleet_add("lab", "datapower", members=["dp1", "dp2"])
        registry.fleet_add("lab-linux", "linux", members=["lx1", "lx2"])
        self.fleet_id = registry.fleet_get("lab-linux").id
        self.lab_id = registry.fleet_get("lab").id
        for name in self.PEOPLE:
            users.add(name, PASSWORD, [], temporary=False)
        self.user_ids = {u.name: u.id for u in users.list_users()}
        # What to ask, from the commands and the targets as they are
        # now: the plugins are left out while the tables are old
        self.asked = self.questions()
        db.configure(None)
        engine = self.plain()
        downgrade_core("0017", engine)
        self.world(engine, drop, edit, custom, approvers)
        self.engine = engine

    def world(self, engine, drop, edit, custom=False, approvers=False):
        now = datetime.now(timezone.utc)
        plugin = {name: rules for name, (rules, _)
                  in MIGRATION.OLD_PLUGIN_GROUPS.items()}
        sets = {name: (description, rules, "mast")
                for name, (description, rules) in CORE_SETS.items()}
        for name, rules in plugin.items():
            sets[name] = ("The old " + name, rules,
                          "plugin:" + name.split("-")[0])
        if edit:
            # An admin gave datapower-reader the right to delete a file
            sets["datapower-reader"] = (
                "The old datapower-reader",
                plugin["datapower-reader"] + [
                    {"path": "mast/datapower/del-file", "allow": ["r", "w",
                     "x"], "scope": {"fleets": [self.lab_id]}}], "alice")
        sets["lab-deployers"] = (
            "Deploy on the Linux lab", [
                {"path": "mast/linux/deploy", "allow": ["r", "w", "x"],
                 "scope": {"fleets": [self.fleet_id]}},
                {"path": "mast/core/list-targets", "allow": ["x"],
                 "scope": {"fleets": [self.fleet_id]}}], "alice")
        groups = {name: list(found) for name, found in OLD_GROUPS.items()
                  if name not in drop}
        groups["deployers"] = ["lab-deployers"]
        if custom:
            # A set of the admin that has the name of a role (add_set
            # allowed it before the roles), with one narrow rule
            sets["mast-admin"] = ("Mine", [
                {"path": "mast/core/list-targets", "allow": ["x"],
                 "scope": {"all": True}}], "alice")
            groups["narrow"] = ["mast-admin"]
            sets["mast-admin-custom"] = ("Taken", [], "alice")
        # A group of the admin's own that has a set of MAST
        groups["watchers"] = ["viewer"]
        if approvers:
            # A group of the admin's own, with a name that is new
            groups["privileged"] = ["lab-deployers"]
        self.old = {"sets": {n: v[1] for n, v in sets.items()},
                    "groups": groups, "members": {
                        user: [g for g in found if g in groups]
                        for user, found in self.PEOPLE.items()}}
        with engine.begin() as connection:
            for table in (MEMBERS, LINKS, MAPS, GROUPS, SETS):
                connection.execute(table.delete())
            for name, (description, rules, by) in sets.items():
                connection.execute(SETS.insert().values(
                    name=name, description=description, rules=rules,
                    updated_by=by, updated_at=now))
            for name in groups:
                connection.execute(GROUPS.insert().values(
                    name=name, description=CORE_SETS[name][0]
                    if name in CORE_SETS else "The old " + name))
            ids = {n: connection.execute(sa.select(SETS.c.id).where(
                SETS.c.name == n)).scalar() for n in sets}
            gids = {n: connection.execute(sa.select(GROUPS.c.id).where(
                GROUPS.c.name == n)).scalar() for n in groups}
            for name, found in groups.items():
                for set_name in found:
                    connection.execute(LINKS.insert().values(
                        group_id=gids[name], set_id=ids[set_name]))
            for user, found in self.old["members"].items():
                for name in found:
                    connection.execute(MEMBERS.insert().values(
                        group_id=gids[name], user_id=self.user_ids[user]))
            # Single sign-on maps: the provider's groups give two of ours
            for number, name in enumerate(("datapower-reader", "admin")):
                if name in gids:
                    connection.execute(MAPS.insert().values(
                        id=number + 1, provider_group="idp-" + name,
                        group_id=gids[name]))
        self.maps = {"idp-datapower-reader": "datapower-reader",
                     "idp-admin": "admin"}

    def upgrade(self):
        schemas.upgrade(self.engine)
        db.configure(self.url)
        db.engine()

    def sso_maps(self):
        with db.session(write=False) as session:
            from mast.auth.models import SsoGroupMap
            from mast.permissions.models import UserGroup
            return dict(session.execute(
                sa.select(SsoGroupMap.provider_group, UserGroup.name)
                .join(UserGroup, UserGroup.id == SsoGroupMap.group_id)).all())

    # What each user may do

    def questions(self):
        """(command path, target or None, where, effect) to ask."""
        found = []
        fleets = {f.name: f.id for f in registry.fleet_list()}
        for provider in ("core", "datapower", "linux"):
            for command in commands.commands(provider):
                if command.targets or command.needs:
                    kinds = plugins.accepting(command.targets, command.needs)
                    for target in registry.list_targets():
                        if target.kind in kinds and target.name in ASKED:
                            found.append((command.path, target.name, (
                                target.id, [fleets[f] for f in target.fleets
                                            if f in fleets]),
                                command.effect))
                else:
                    found.append((command.path, None, None, command.effect))
        return found

    def answers(self, user, rules):
        found = {"x": {}, "w": {}}
        for path, target, where, effect in self.asked:
            for capability in ("x", "w") if effect == "change" else ("x",):
                if permissions.decide_at(user, capability, path, where,
                                         rules, target).allowed:
                    found[capability].setdefault(path, []).append(target)
        return found

    def before(self, user):
        rules = []
        seen = set()
        for group in self.old["members"][user]:
            for set_name in self.old["groups"][group]:
                if (group, set_name) in seen:
                    continue
                seen.add((group, set_name))
                for index, rule in enumerate(self.old["sets"][set_name]):
                    rules.append(permissions.Match(
                        set=set_name, groups=(group,), index=index,
                        rule=permissions.check_rule(rule)))
        return self.answers(user, rules)

    def after(self, user):
        return self.answers(user, permissions.rules_of(user))

    def gains(self, before, after):
        gained = {}
        for capability in ("x", "w"):
            for path, targets in after[capability].items():
                new = sorted(set(targets) - set(
                    before[capability].get(path, ())),
                    key=lambda name: name or "")
                if new:
                    gained.setdefault(capability, {})[path] = (
                        "*" if new == [None] else new)
        return gained

    def losses(self, before, after):
        lost = {}
        for capability in ("x", "w"):
            for path, targets in before[capability].items():
                gone = sorted(set(targets) - set(
                    after[capability].get(path, ())),
                    key=lambda name: name or "")
                if gone:
                    lost.setdefault(capability, {})[path] = gone
        return lost


@unittest.skipUnless(
    all(importlib.util.find_spec(m) for m in ("mast_datapower", "mast_linux")),
    "the upgrade acts on groups of both plugins")
class TestUpgradeToRoles(UpgradeCase):

    def run_upgrade(self, answers=False, **build):
        """Build the old home and upgrade it; with `answers`, ask what
        each user may do before and after."""
        self.build(**build)
        if answers:
            self.before_all = {u: self.before(u) for u in self.PEOPLE}
        self.upgrade()
        if answers:
            self.after_all = {u: self.after(u) for u in self.PEOPLE}

    def test_nobody_loses_a_permission(self):
        self.run_upgrade(answers=True)
        for user in self.PEOPLE:
            with self.subTest(user=user):
                self.assertEqual(self.losses(self.before_all[user],
                                             self.after_all[user]), {})

    def test_what_people_gain_is_what_is_pinned(self):
        self.run_upgrade(answers=True)
        found = {user: self.gains(self.before_all[user],
                                  self.after_all[user])
                 for user in sorted(self.PEOPLE)}
        found = {user: gained for user, gained in found.items() if gained}
        if self.write:
            with open(PINNED, "w", encoding="utf-8", newline="\n") as stream:
                json.dump(found, stream, indent=1, sort_keys=True)
                stream.write("\n")
        with open(PINNED, encoding="utf-8") as stream:
            pinned = json.load(stream)
        self.assertEqual(sorted(found), sorted(pinned))
        for user in found:
            with self.subTest(user=user):
                self.assertEqual(found[user], pinned[user])

    def test_the_gains_make_sense(self):
        self.run_upgrade(answers=True)
        gained = {u: self.gains(self.before_all[u], self.after_all[u])
                  for u in self.PEOPLE}
        # A viewer gets the plugin commands that only read, and nothing
        # that changes
        self.assertNotIn("w", gained["u-viewer"])
        self.assertIn("mast/linux/list-users", gained["u-viewer"]["x"])
        self.assertNotIn("mast/linux/get-file", gained["u-viewer"]["x"])
        # An admin gets every command of the plugins
        everything = {c.path for p in ("datapower", "linux")
                      for c in commands.commands(p)}
        self.assertTrue(everything <= set(gained["u-admin"]["x"]))
        changes = {c.path for p in ("datapower", "linux")
                   for c in commands.commands(p) if c.effect == "change"}
        self.assertTrue(changes <= set(gained["u-admin"]["w"]))
        # The operator of the old home had core alone, and has the viewer
        # of core now, and still no command of a plugin
        self.assertNotIn("w", gained["u-operator"])
        self.assertFalse([p for p in gained["u-operator"]["x"]
                          if not p.startswith("mast/core/")])
        # Nobody gets a shell by accident: the privileged commands come
        # only with an operator of the plugin, or an admin
        shells = {"mast/datapower/terminal", "mast/linux/terminal"}
        for user in ("u-viewer", "u-datapower-reader", "u-linux-files",
                     "u-auditor", "u-linux-reader"):
            with self.subTest(user=user):
                self.assertFalse(shells & set(
                    gained.get(user, {}).get("x", ())))

    def test_the_groups_of_the_roles(self):
        self.run_upgrade()
        found = {g.name: g for g in permissions.list_groups()}
        for group, role in (("viewer", "mast-viewer"),
                            ("operator", "mast-operator"),
                            ("privileged", "mast-privileged"),
                            ("auditor", "mast-auditor"),
                            ("admin", "mast-admin")):
            with self.subTest(group=group):
                self.assertEqual(found[group].sets, (role,))
        self.assertEqual(found["operator"].bindings[0].providers, ())
        self.assertEqual(found["privileged"].members, ())
        # The new group has the role for every plugin
        self.assertEqual(found["privileged"].bindings, ())

    def test_a_stock_group_has_the_description_of_its_role(self):
        self.run_upgrade()
        found = {g.name: g for g in permissions.list_groups()}
        self.assertNotIn("needs a set", found["operator"].description)
        self.assertIn("plugins that change targets",
                      found["operator"].description)
        self.assertIn("run every command of every plugin",
                      found["admin"].description)

    def test_the_groups_of_the_plugins_are_bound_to_their_plugin(self):
        self.run_upgrade()

        def bound(group):
            return {b.set: list(b.providers or ())
                    for b in permissions.get_group(group).bindings}
        self.assertEqual(bound("datapower-reader"),
                         {"mast-viewer": ["datapower"]})
        self.assertEqual(bound("linux-reader"), {"mast-viewer": ["linux"]})
        self.assertEqual(bound("datapower-operator"),
                         {"mast-operator": ["datapower"],
                          "mast-privileged": ["datapower"]})
        self.assertEqual(bound("linux-operator"),
                         {"mast-operator": ["linux"],
                          "mast-privileged": ["linux"]})
        for group in ("linux-files", "linux-accounts", "linux-packages",
                      "linux-network"):
            with self.subTest(group=group):
                self.assertEqual(bound(group), {"mast-viewer": ["linux"]})

    def test_the_old_sets_that_mast_made_are_replaced(self):
        self.run_upgrade()
        found = {s.name for s in permissions.list_sets()}
        for name in ("operator", "admin", "auditor", "datapower-operator",
                     "linux-operator"):
            with self.subTest(set=name):
                self.assertNotIn(name, found)
        # The viewer is still the set of a group of the admin's own
        self.assertIn("viewer", found)
        self.assertEqual(permissions.get_group("watchers").sets, ("viewer",))

    def test_the_old_sets_of_the_linux_groups_become_sets_of_the_admin(self):
        self.run_upgrade()
        # And the reader of Linux, whose set reads what the viewer does not
        for name in ("linux-reader", "linux-files", "linux-accounts",
                     "linux-packages", "linux-network"):
            with self.subTest(set=name):
                found = permissions.get_set(name)
                self.assertFalse(found.managed)
                self.assertEqual(found.updated_by, "mast")
                self.assertEqual(found.groups, (name,))

    def test_a_set_that_an_admin_changed_stays_as_it_is(self):
        self.run_upgrade()
        found = permissions.get_set("datapower-reader")
        self.assertEqual(found.groups, ("datapower-reader",))
        self.assertIn("mast/datapower/del-file",
                      [r.path for r in found.rules])
        self.assertEqual(found.updated_by, "alice")
        # What the admin gave still works, on the fleet that it names
        self.assertTrue(permissions.decide(
            "u-datapower-reader", "w", "mast/datapower/del-file",
            "dp1").allowed)
        self.assertFalse(permissions.decide(
            "u-datapower-reader", "w", "mast/datapower/del-file",
            "dp3").allowed)

    def test_a_custom_set_with_the_name_of_a_role_is_not_the_role(self):
        self.run_upgrade(custom=True)
        role = permissions.get_set("mast-admin")
        self.assertTrue(role.managed)
        self.assertGreater(len(role.rules), 1)
        self.assertEqual(role.groups, ("admin",))
        # The group has the narrow rules through the set under a free
        # name: mast-admin-custom was taken by another set of the admin
        self.assertEqual(permissions.get_group("narrow").sets,
                         ("mast-admin-custom-2",))
        mine = permissions.get_set("mast-admin-custom-2")
        self.assertFalse(mine.managed)
        self.assertEqual([r.path for r in mine.rules],
                         ["mast/core/list-targets"])
        self.assertEqual(mine.updated_by, "alice")
        self.assertEqual(permissions.get_set("mast-admin-custom").groups, ())
        # The audit trail says it
        found = [e for e in audit.find(action="core.roles.migrate",
                                       limit=1000)
                 if e.object == "permission-set:mast-admin"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].detail["renamed_to"],
                         "mast-admin-custom-2")
        self.assertTrue(audit.verify().ok)

    def test_a_group_of_the_admin_named_privileged_does_not_get_the_role(self):
        self.build(approvers=True)
        self.upgrade()
        mine = permissions.get_group("privileged")
        self.assertEqual(mine.sets, ("lab-deployers",))
        managed = permissions.get_group("privileged-managed")
        self.assertEqual(managed.sets, ("mast-privileged",))
        groups = permissions.get_set("mast-privileged").groups
        self.assertIn("privileged-managed", groups)
        self.assertNotIn("privileged", groups)
        self.assertTrue(audit.verify().ok)

    def test_the_migration_does_not_use_the_live_audit_code(self):
        from unittest import mock
        self.build(custom=True)
        with mock.patch("mast.audit.record", side_effect=AssertionError):
            self.upgrade()
        self.assertTrue(audit.find(action="core.roles.migrate", limit=5))
        self.assertTrue(audit.verify().ok)

    def test_the_set_and_the_group_of_the_admin_are_not_touched(self):
        self.run_upgrade()
        self.assertEqual(permissions.get_group("deployers").sets,
                         ("lab-deployers",))
        found = permissions.get_set("lab-deployers")
        self.assertEqual(found.updated_by, "alice")
        self.assertEqual(len(found.rules), 2)
        self.assertTrue(permissions.decide(
            "cora", "w", "mast/linux/deploy", "lx1").allowed)
        self.assertFalse(permissions.decide(
            "cora", "w", "mast/linux/deploy", "lx3").allowed)

    def test_the_single_sign_on_maps_are_as_they_were(self):
        self.run_upgrade()
        self.assertEqual(self.sso_maps(), self.maps)

    def test_the_members_stay_in_their_groups(self):
        self.run_upgrade()
        for user, groups in self.old["members"].items():
            with self.subTest(user=user):
                self.assertEqual(sorted(permissions.groups_of(user)),
                                 sorted(groups))

    def test_each_changed_group_is_audited(self):
        self.run_upgrade()
        found = audit.find(action="core.roles.migrate", limit=1000)
        by_group = {e.object: e for e in found}
        # 12 groups of MAST, the new group, but not the groups of the
        # admin
        self.assertEqual(
            sorted(by_group),
            sorted("group:" + g for g in list(OLD_GROUPS) + ["privileged"]))
        self.assertEqual(by_group["group:datapower-reader"].detail["kept"],
                         ["datapower-reader"])
        self.assertEqual(by_group["group:datapower-reader"].detail["bound"],
                         [{"set": "mast-viewer", "providers": ["datapower"]}])
        self.assertEqual(by_group["group:operator"].detail["detached"],
                         ["operator"])
        self.assertEqual(by_group["group:admin"].principal, "mast")

    def test_the_audit_trail_is_whole_after_the_upgrade(self):
        self.run_upgrade()
        self.assertTrue(audit.verify().ok)

    def test_the_roles_are_made_by_the_first_read(self):
        self.run_upgrade()
        self.assertEqual(audit.find(action="core.role.sync", limit=10), [])
        permissions.list_sets()
        self.assertTrue(audit.find(action="core.role.sync", limit=10))
        self.assertEqual(
            {s.name for s in permissions.list_sets() if s.managed},
            set(roles.ROLES))

    def test_a_plugin_group_with_no_member_is_removed(self):
        self.PEOPLE = dict(self.PEOPLE)
        self.PEOPLE.pop("u-linux-network")
        self.run_upgrade()
        names = {g.name for g in permissions.list_groups()}
        self.assertNotIn("linux-network", names)
        self.assertNotIn("linux-network",
                         {s.name for s in permissions.list_sets()})
        # A group of the plugin that has members stays
        self.assertIn("linux-packages", names)
        found = audit.find(action="core.roles.migrate",
                           object="group:linux-network", limit=10)
        self.assertEqual(found[0].detail["removed"], True)

    def test_a_plugin_group_that_single_sign_on_maps_stays(self):
        self.PEOPLE = dict(self.PEOPLE)
        self.PEOPLE.pop("u-datapower-reader")
        self.PEOPLE.pop("u-datapower-reader", None)
        self.run_upgrade()
        # Nobody is in it, but the provider's group gives it
        self.assertIn("datapower-reader",
                      {g.name for g in permissions.list_groups()})
        self.assertEqual(self.sso_maps(), self.maps)

    def test_an_admin_who_removed_a_group_does_not_get_it_back(self):
        self.PEOPLE = dict(self.PEOPLE)
        self.PEOPLE.pop("u-auditor")
        self.run_upgrade(drop=("auditor",))
        names = {g.name for g in permissions.list_groups()}
        self.assertNotIn("auditor", names)
        self.assertIn("privileged", names)

    def test_a_second_upgrade_changes_nothing(self):
        self.run_upgrade()
        before = len(audit.find(limit=10000))
        self.assertEqual(schemas.upgrade(self.engine), {})
        self.assertEqual(len(audit.find(limit=10000)), before)

    def test_the_downgrade_keeps_the_renamed_custom_set(self):
        self.run_upgrade(custom=True)
        permissions.list_sets()
        db.configure(None)
        downgrade_core("0017", self.plain())
        with self.plain().connect() as connection:
            names = {row[0] for row in connection.execute(
                sa.select(SETS.c.name))}
            linked = connection.execute(
                sa.select(sa.func.count()).select_from(LINKS.join(
                    SETS, SETS.c.id == LINKS.c.set_id)).where(
                    SETS.c.name == "mast-admin-custom-2")).scalar()
        self.assertIn("mast-admin-custom-2", names)
        self.assertNotIn("mast-admin", names)
        self.assertEqual(linked, 1)

    def test_the_downgrade_puts_the_old_sets_of_core_back(self):
        self.run_upgrade()
        permissions.list_sets()
        db.configure(None)
        downgrade_core("0017", self.plain())
        with self.plain().connect() as connection:
            names = {row[0] for row in connection.execute(
                sa.select(SETS.c.name))}
            tables = sa.inspect(connection).get_table_names()
        self.assertTrue({"viewer", "operator", "admin", "auditor"} <= names)
        self.assertFalse({n for n in names if n.startswith("mast-")})
        self.assertIn("plugin_groups", tables)
