# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The upgrade of a home of a released build (4.0.0-rc1 to rc3) to the
roles (revision 0018). There is no way back in place: it is refused. `test_mast_roles_upgrade` builds
its old home from the sets that the migration froze, so it cannot see a set
that a released build made differently. These tests start from the rows of
a real home of rc1 (core revision 0007) and of rc3 (0008), in
`data/released_stock_sets.json` (with the rules that revisions 0009 to
0017 leave in the stock sets), and upgrade through every revision to the
newest. What the upgrade takes away and gives, from the commands and the
rules of the release itself (`data/released_commands.json`), is pinned in
`data/released_upgrade_effects.json`; to make it again after a change on
purpose:

    MAST_WRITE_UPGRADE_EFFECTS=1 python -m pytest \\
        mast/testsuite/unit/test_mast_roles_upgrade_released.py
"""
import contextlib
import copy
import importlib.util
import io
import json
import os
import unittest
from datetime import datetime, timezone

import sqlalchemy as sa

from mast import permissions, plugins, registry
from mast.auth import users
from mast.jobs import db, registry as commands, schemas
from mast.testsuite.unit.test_mast_jobs import PostgresMixin
from mast.testsuite.unit.test_mast_roles_upgrade import (
    GROUPS, LINKS, MEMBERS, MIGRATION, PLUGIN_GROUPS, SETS, TARGETS,
    UpgradeCase)
from mast.testsuite.unit.test_mast_schemas import downgrade_core
from mast.testsuite.unit.web_helpers import PASSWORD

DATA = os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "data")
with open(os.path.join(DATA, "released_stock_sets.json"),
          encoding="utf-8") as stream:
    RELEASED = json.load(stream)
EFFECTS = os.path.join(DATA, "released_upgrade_effects.json")
with open(os.path.join(DATA, "released_commands.json"),
          encoding="utf-8") as stream:
    CATALOGS = json.load(stream)

# The groups of the released builds, each with the set of its name
STOCK = ("viewer", "operator", "admin", "datapower-reader",
         "datapower-operator", "linux-reader")
BUILDS = ("rc1", "rc3")
ASKED = (None, "dp1", "dp3", "lx1")


@unittest.skipUnless(
    all(importlib.util.find_spec(m) for m in ("mast_datapower", "mast_linux")),
    "the upgrade acts on groups of both plugins")
class TestUpgradeOfReleasedHomes(UpgradeCase):

    # One user in each stock group, and three who are in two groups
    PEOPLE = dict(
        {"u-" + name: [name] for name in STOCK},
        **{"u-admin-and-dpop": ["admin", "datapower-operator"],
           "u-viewer-and-dpreader": ["viewer", "datapower-reader"],
           "u-operator-and-viewer": ["operator", "viewer"]})

    def build_released(self, tag, saved=None, empty=(), mutate=None):
        """Make the home of the build `tag`, at its core revision, with the
        rows of its stock sets and groups, and one user in each group.
        `saved` is {set name: (rules to add, who saved it)}: a set that an
        admin saved (with no rules to add, saved again as it was). `empty`
        names the groups that have no user. `mutate(connection, ids)` may
        change the rows, as an admin did before the upgrade."""
        data = RELEASED[tag]
        for name, kind in TARGETS:
            registry.add(name, kind, "192.0.2.1")
        registry.fleet_add("lab", "datapower", members=["dp1", "dp2"])
        registry.fleet_add("lab-linux", "linux", members=["lx1", "lx2"])
        for name in self.PEOPLE:
            users.add(name, PASSWORD, [], temporary=False)
        self.user_ids = {u.name: u.id for u in users.list_users()}
        self.asked = self.questions()
        db.configure(None)
        engine = self.plain()
        downgrade_core(data["core_revision"], engine)
        now = datetime.now(timezone.utc)
        sets = copy.deepcopy(data["sets"])
        old_rules = copy.deepcopy(RELEASED["at_0017"])
        for name, (extra, who) in (saved or {}).items():
            sets[name]["rules"] += extra
            sets[name]["description"] += " (saved)"
            sets[name]["updated_by"] = who
            old_rules[name] += extra
        self.old = {"sets": old_rules, "groups": {n: [n] for n in STOCK},
                    "members": {user: [g for g in found if g not in empty]
                                for user, found in self.PEOPLE.items()}}
        with engine.begin() as connection:
            for table in (MEMBERS, LINKS, GROUPS, SETS, PLUGIN_GROUPS):
                connection.execute(table.delete())
            for name, found in sets.items():
                connection.execute(SETS.insert().values(
                    name=name, description=found["description"],
                    rules=found["rules"], updated_by=found["updated_by"],
                    updated_at=now))
            for name, description in data["groups"].items():
                connection.execute(GROUPS.insert().values(
                    name=name, description=description))
            ids = {
                "g": {n: connection.execute(sa.select(GROUPS.c.id).where(
                    GROUPS.c.name == n)).scalar() for n in data["groups"]},
                "s": {n: connection.execute(sa.select(SETS.c.id).where(
                    SETS.c.name == n)).scalar() for n in sets}}
            for group, set_name in data["links"]:
                connection.execute(LINKS.insert().values(
                    group_id=ids["g"][group], set_id=ids["s"][set_name]))
            for name, provider in data["plugin_groups"]:
                connection.execute(PLUGIN_GROUPS.insert().values(
                    name=name, provider=provider, made_at=now))
            for user, found in self.old["members"].items():
                for name in found:
                    connection.execute(MEMBERS.insert().values(
                        group_id=ids["g"][name], user_id=self.user_ids[user]))
            if mutate:
                mutate(connection, ids)
        self.engine = engine
        self.tag = tag

    def at_0017(self):
        """Bring the home to the revision before the roles."""
        schemas._migrate(self.engine, schemas.CORE, "upgrade", "0017")

    def sets_of(self, group):
        return set(permissions.get_group(group).sets)

    def each(self):
        for tag in BUILDS:
            with self.subTest(build=tag):
                self.setUp()
                yield tag

    # 1. Who saved a set last is read before its rules

    def test_a_set_that_an_admin_saved_is_never_detached_or_deleted(self):
        extra = [{"path": "mast/datapower/del-file", "allow": ["r", "w", "x"],
                  "scope": {"all": True}}]
        for tag in self.each():
            for name in STOCK:
                # With one more rule, and saved again as it was (the
                # description alone changes). Also the sets that MAST made
                # with the same rules as a later build, as the operator
                for rules in (extra, []):
                    with self.subTest(set=name, added=len(rules)):
                        self.setUp()
                        self.build_released(tag, {name: (rules, "alice")})
                        self.upgrade()
                        self.assertIn(name, self.sets_of(name))
                        self.assertEqual(
                            permissions.get_set(name).updated_by, "alice")

    def test_an_empty_group_with_a_saved_set_is_not_removed(self):
        for tag in self.each():
            self.build_released(tag, {"linux-reader": ([], "alice")},
                                empty=("linux-reader",))
            self.upgrade()
            self.assertEqual(self.sets_of("linux-reader"), {"linux-reader"})

    # 2. Forward only: the way back is refused, and changes nothing

    def whole(self):
        """Every row of every table, and so every revision."""
        with self.engine.connect() as c:
            found = {}
            for name in sorted(sa.inspect(c).get_table_names()):
                found[name] = sorted(repr(tuple(row)) for row in c.execute(
                    sa.text('SELECT * FROM "{}"'.format(name))))
            return found

    def permission_rows(self):
        """The rows of the sets, groups and links, without ids and times."""
        with self.engine.connect() as c:
            return [sorted(repr(tuple(row)) for row in c.execute(sa.text(
                query))) for query in (
                "SELECT name, description, rules, updated_by, managed "
                "FROM permission_sets",
                "SELECT name, description FROM user_groups",
                "SELECT g.name, s.name, l.scope, l.providers "
                "FROM group_permission_sets l "
                "JOIN user_groups g ON g.id = l.group_id "
                "JOIN permission_sets s ON s.id = l.set_id",
                "SELECT g.name, m.user_id FROM group_members m "
                "JOIN user_groups g ON g.id = m.group_id")]

    def test_the_way_back_across_0018_is_refused_and_changes_nothing(self):
        for tag in self.each():
            self.build_released(tag)
            self.upgrade()
            before = self.whole()
            self.assertEqual(
                schemas.revisions(self.engine)[schemas.CORE], "0018")
            for revision in ("0017", RELEASED[tag]["core_revision"],
                             "0001", "0000"):
                with self.subTest(to=revision):
                    with self.assertRaises(schemas.SchemaError) as raised:
                        db.downgrade(revision, self.plain())
                    self.assertIn("backup", str(raised.exception))
                    self.assertEqual(self.whole(), before)
            # The migration refuses by itself too, if it is asked to
            with self.assertRaises(RuntimeError):
                schemas._migrate(self.engine, schemas.CORE, "downgrade",
                                 "0017")
            self.assertEqual(self.whole(), before)

    def test_the_command_refuses_before_it_changes_any_table(self):
        self.build_released("rc3")
        self.upgrade()
        before = self.whole()
        for flags in (["-y"], []):
            status, out, err = self.mast_jobs(
                "downgrade-db", "-r", RELEASED["rc3"]["core_revision"],
                *flags)
            self.assertEqual(status, 1)
            self.assertIn("backup", err)
        self.assertEqual(self.whole(), before)

    # 5b. A second upgrade changes nothing

    def test_a_second_upgrade_changes_nothing(self):
        for tag in self.each():
            self.build_released(tag)
            self.upgrade()
            first = self.permission_rows()
            self.assertEqual(schemas.upgrade(self.engine), {})
            self.assertEqual(self.permission_rows(), first)

    def test_a_set_that_an_admin_named_like_a_role_is_kept_under_a_new_name(
            self):
        def mine(connection, ids):
            connection.execute(SETS.insert().values(
                id=902, name="mast-admin", description="Mine",
                rules=[{"path": "mast/core/list-jobs", "allow": ["x"]}],
                updated_by="alice", updated_at=datetime.now(timezone.utc)))
            connection.execute(LINKS.insert().values(
                group_id=ids["g"]["operator"], set_id=902))
        for tag in self.each():
            self.build_released(tag, mutate=mine)
            self.upgrade()
            self.assertIn("mast-admin-custom", self.sets_of("operator"))
            self.assertEqual(
                [r.path for r in permissions.get_set(
                    "mast-admin-custom").rules], ["mast/core/list-jobs"])
            self.assertTrue(permissions.get_set("mast-admin").managed)

    # 3. A group gets a role by its name only if MAST made it

    def test_a_group_is_not_shown_to_be_made_by_mast_without_its_record(self):
        def no_record(connection, ids):
            connection.execute(PLUGIN_GROUPS.delete().where(
                PLUGIN_GROUPS.c.name == "datapower-reader"))
        for tag in self.each():
            self.build_released(tag, mutate=no_record)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.upgrade()
            self.assertEqual(self.sets_of("datapower-reader"),
                             {"datapower-reader"})
            self.assertIn("group datapower-reader is left as it is",
                          out.getvalue())

    def test_a_set_that_an_admin_saved_leaves_its_group_without_a_role(self):
        for tag in self.each():
            for name in STOCK:
                with self.subTest(set=name):
                    self.setUp()
                    self.build_released(tag, {name: ([], "alice")})
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        self.upgrade()
                    self.assertEqual(self.sets_of(name), {name})
                    self.assertIn("group {} is left as it is".format(name),
                                  out.getvalue())

    # 4. The auditor does not get the viewer back

    def test_an_auditor_without_the_viewer_set_does_not_get_the_viewer(self):
        for tag in self.each():
            users.add("u-aud", PASSWORD, [], temporary=False)
            self.build_released(tag)
            self.at_0017()
            with self.engine.begin() as connection:
                group = connection.execute(sa.text(
                    "SELECT id FROM user_groups WHERE name = 'auditor'")
                ).scalar()
                self.assertIsNotNone(group)
                connection.execute(sa.text(
                    "DELETE FROM group_permission_sets WHERE group_id = :g "
                    "AND set_id = (SELECT id FROM permission_sets "
                    "WHERE name = 'viewer')"), {"g": group})
                connection.execute(sa.text(
                    "INSERT INTO group_members (group_id, user_id) "
                    "VALUES (:g, :u)"), {"g": group,
                                         "u": self.user_ids["u-aud"]})
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.upgrade()
            self.assertEqual(self.sets_of("auditor"), {"auditor"})
            self.assertIn("group auditor does not get mast-auditor",
                          out.getvalue())
            # What auditing needs, and no view of the viewer
            self.assertTrue(permissions.decide(
                "u-aud", "x", "mast/core/read-audit").allowed)
            self.assertFalse(permissions.decide(
                "u-aud", "x", "mast/core/list-jobs").allowed)

    # 5. A kept set does not give the commands that its release never had

    def test_the_kept_set_of_the_linux_reader_is_narrowed(self):
        for tag in self.each():
            self.build_released(tag)
            self.upgrade()
            rules = permissions.get_set("linux-reader").rules
            self.assertEqual(
                sorted(r.path for r in rules),
                ["mast/linux/" + n for n in (
                    "check-credentials", "collect-crypto", "get-status")])
            for command in ("get-file", "fetch-logs", "backup"):
                with self.subTest(command=command):
                    self.assertFalse(permissions.decide(
                        "u-linux-reader", "x", "mast/linux/" + command,
                        "lx1").allowed)

    def test_the_kept_set_that_an_admin_saved_is_not_narrowed(self):
        for tag in self.each():
            self.build_released(tag, {"linux-reader": ([], "alice")})
            self.upgrade()
            self.assertEqual(
                [r.path for r in permissions.get_set("linux-reader").rules],
                ["mast/linux/*"])

    # 5b. A stock set held by another group is bound by its release too

    NEW_DP = ("collect-index", "get-network", "enable-statistics",
              "disable-statistics")

    def held_by(self, set_name, how):
        """A group `ops` (with the user u-ops) that holds the stock set
        `set_name`, and the group of the name of the set as `how` says:
        "both" (it stays), "absent" (an admin removed it), "empty" (it has
        no member) or "skipped" (the plugin has no record of it)."""
        def mutate(connection, ids):
            connection.execute(GROUPS.insert().values(
                id=950, name="ops", description="Mine"))
            if set_name in ids["s"]:
                set_id = ids["s"][set_name]
            else:
                # A stock set that no released home has: as the plugin
                # made it
                rules, _ = MIGRATION.OLD_PLUGIN_GROUPS[set_name]
                connection.execute(SETS.insert().values(
                    id=951, name=set_name, description="Stock",
                    rules=rules, updated_by="plugin:linux",
                    updated_at=datetime.now(timezone.utc)))
                set_id = 951
            connection.execute(LINKS.insert().values(
                group_id=950, set_id=set_id))
            connection.execute(MEMBERS.insert().values(
                group_id=950, user_id=self.user_ids["u-ops"]))
            group = ids["g"].get(set_name)
            if how == "absent" and group:
                for table in (MEMBERS, LINKS):
                    connection.execute(table.delete().where(
                        table.c.group_id == group))
                connection.execute(PLUGIN_GROUPS.delete().where(
                    PLUGIN_GROUPS.c.name == set_name))
                connection.execute(GROUPS.delete().where(
                    GROUPS.c.id == group))
            elif how == "skipped":
                connection.execute(PLUGIN_GROUPS.delete().where(
                    PLUGIN_GROUPS.c.name == set_name))
        return mutate

    def test_a_stock_datapower_set_held_by_another_group_gives_no_new_command(
            self):
        for tag in self.each():
            for how in ("both", "absent"):
                with self.subTest(canonical=how):
                    self.setUp()
                    users.add("u-ops", PASSWORD, [], temporary=False)
                    self.build_released(
                        tag, mutate=self.held_by("datapower-operator", how))
                    self.upgrade()
                    self.assertTrue(permissions.decide(
                        "u-ops", "w", "mast/datapower/add-domain",
                        "dp1").allowed)
                    for command in self.NEW_DP:
                        self.assertFalse(permissions.decide(
                            "u-ops", "x", "mast/datapower/" + command,
                            "dp1").allowed, command)

    def test_a_stock_linux_set_held_by_another_group_gives_no_new_command(
            self):
        for tag in self.each():
            for name in ("linux-reader", "linux-operator"):
                for how in ("both", "absent", "empty", "skipped"):
                    if name == "linux-operator" and how != "absent":
                        continue
                    with self.subTest(set=name, canonical=how):
                        self.setUp()
                        users.add("u-ops", PASSWORD, [], temporary=False)
                        self.build_released(
                            tag, mutate=self.held_by(name, how),
                            empty=("linux-reader",) if how == "empty"
                            else ())
                        self.upgrade()
                        self.assertTrue(permissions.decide(
                            "u-ops", "x", "mast/linux/get-status",
                            "lx1").allowed)
                        for command in ("get-file", "fetch-logs", "backup"):
                            self.assertFalse(permissions.decide(
                                "u-ops", "x", "mast/linux/" + command,
                                "lx1").allowed, command)

    def test_a_stock_set_that_an_admin_saved_is_not_narrowed_anywhere(self):
        for tag in self.each():
            self.setUp()
            users.add("u-ops", PASSWORD, [], temporary=False)
            self.build_released(
                tag, {"datapower-operator": ([], "alice")},
                mutate=self.held_by("datapower-operator", "both"))
            self.upgrade()
            self.assertEqual(
                [r.path for r in permissions.get_set(
                    "datapower-operator").rules], ["mast/datapower/*"])

    # 4b. An auditor with a reduced viewer set is not converted

    def test_an_auditor_with_a_reduced_viewer_set_does_not_get_it_back(self):
        for tag in self.each():
            for saved_by in ("alice", "mast"):
                with self.subTest(saved_by=saved_by):
                    self.setUp()
                    users.add("u-aud", PASSWORD, [], temporary=False)
                    self.build_released(tag)
                    self.at_0017()
                    with self.engine.begin() as connection:
                        group = connection.execute(sa.text(
                            "SELECT id FROM user_groups WHERE "
                            "name = 'auditor'")).scalar()
                        connection.execute(MEMBERS.insert().values(
                            group_id=group, user_id=self.user_ids["u-aud"]))
                        rules = connection.execute(SETS.select().where(
                            SETS.c.name == "viewer")).first().rules
                        if isinstance(rules, str):
                            rules = json.loads(rules)
                        # An admin took the view of the jobs away
                        rules = [r for r in rules
                                 if r["path"] != "mast/core/list-jobs"]
                        connection.execute(SETS.update().where(
                            SETS.c.name == "viewer").values(
                            rules=rules, updated_by=saved_by))
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        self.upgrade()
                    self.assertEqual(self.sets_of("auditor"),
                                     {"auditor", "viewer"})
                    self.assertIn("group auditor does not get mast-auditor",
                                  out.getvalue())
                    self.assertTrue(permissions.decide(
                        "u-aud", "x", "mast/core/read-audit").allowed)
                    self.assertFalse(permissions.decide(
                        "u-aud", "x", "mast/core/list-jobs").allowed)

    # 3b. A group with a description that an admin changed stays

    def test_an_empty_group_with_a_changed_description_is_not_removed(self):
        def edit(connection, ids):
            connection.execute(GROUPS.update().where(
                GROUPS.c.id == ids["g"]["datapower-operator"]).values(
                description="Run it all, but ask Alice first."))
        for tag in self.each():
            for label, mutate in (("untouched", None), ("text", edit),
                                  ("kept", None)):
                with self.subTest(group=label):
                    self.setUp()
                    self.build_released(tag, empty=("datapower-operator",),
                                        mutate=mutate)
                    if label == "kept":
                        # The column is there from revision 0016 on
                        self.at_0017()
                        with self.engine.begin() as connection:
                            connection.execute(sa.text(
                                "UPDATE plugin_groups SET kept_by_admin = "
                                ":yes WHERE name = 'datapower-operator'"),
                                {"yes": True})
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        self.upgrade()
                    names = [g.name for g in permissions.list_groups()]
                    self.assertEqual("datapower-operator" in names,
                                     label != "untouched")
                    if label != "untouched":
                        self.assertIn("a description that an admin changed",
                                      out.getvalue())

    # 6. Groups that an admin made under a stock name

    def test_a_group_that_an_admin_made_under_a_stock_name_is_left_alone(self):
        def mine(connection, ids):
            # The plugin had its record of the name, and the admin the
            # group: no set of the plugin was made for it
            connection.execute(LINKS.delete().where(
                LINKS.c.group_id == ids["g"]["linux-reader"]))
            connection.execute(SETS.delete().where(
                SETS.c.id == ids["s"]["linux-reader"]))
            connection.execute(SETS.insert().values(
                id=901, name="ops-set", description="Mine",
                rules=[{"path": "mast/core/list-jobs", "allow": ["x"]}],
                updated_by="alice", updated_at=datetime.now(timezone.utc)))
            connection.execute(LINKS.insert().values(
                group_id=ids["g"]["linux-reader"], set_id=901))
        for tag in self.each():
            for members in ((), ("linux-reader",)):
                with self.subTest(empty=bool(members)):
                    self.setUp()
                    self.build_released(tag, empty=members, mutate=mine)
                    self.upgrade()
                    self.assertEqual(self.sets_of("linux-reader"),
                                     {"ops-set"})

    # The effects: what each stock group loses and gains, from the rules
    # and the commands of the release itself to those of this build

    def before_rules(self, user, tag):
        """The rules that the user had in the release: the stock sets at
        revision 0017 (what the release meant, with the scope that 0009
        gives), and for rc1 the viewer without the rules that 0008 added."""
        rules = []
        rc1_viewer = {r["path"] for r in RELEASED["rc1"]["sets"]["viewer"][
            "rules"]}
        for group in self.old["members"][user]:
            for set_name in self.old["groups"][group]:
                for index, rule in enumerate(self.old["sets"][set_name]):
                    if tag == "rc1" and set_name == "viewer" and \
                            rule["path"] not in rc1_viewer:
                        continue
                    rules.append(permissions.Match(
                        set=set_name, groups=(group,), index=index,
                        rule=permissions.check_rule(rule)))
        return rules

    def ask(self):
        """A function (user, rules, paths) -> the set of (capability, path)
        that the user may ask on some target."""
        fleets = {f.name: f for f in registry.fleet_list()}
        where = {t.name: (t.id, [fleets[f].id for f in t.fleets
                                 if f in fleets])
                 for t in registry.list_targets()}

        def asked(user, rules, paths):
            return {(c, p) for c in "rwx" for p in sorted(paths)
                    for t in ASKED if permissions.decide_at(
                        user, c, p, where.get(t), rules, t).allowed}
        return asked

    RESOURCES = {"mast/targets/dp1", "mast/targets/dp3", "mast/fleets/lab",
                 "mast/credentials/c1"}

    @staticmethod
    def paths_now():
        now = {c.path for p in ("core", "datapower", "linux")
               for c in commands.commands(p)}
        return now | {"mast/core/" + name
                      for name in permissions.CORE_ACTIONS}

    def measure(self, tag):
        """{user: (before, after, own)}: the sets of (capability, path)
        that the user may ask, before in the release (only its own
        commands), after in this build."""
        catalog = CATALOGS[tag]
        own = set(catalog["core"]) | set(catalog["datapower"]) \
            | set(catalog["linux"]) | set(catalog["actions"])
        asked = self.ask()
        found = {user: asked(user, self.before_rules(user, tag),
                             own | self.RESOURCES) for user in self.PEOPLE}
        self.upgrade()
        return {user: (before, asked(user, permissions.rules_of(user),
                                     self.paths_now() | self.RESOURCES), own)
                for user, before in found.items()}

    @staticmethod
    def summary(before, after, own):
        """What goes, what comes of the commands that the release had,
        and what comes of the commands that it had not (`new`): {path:
        capabilities}."""
        def fold(pairs):
            found = {}
            for cap, path in sorted(pairs):
                found[path] = found.get(path, "") + cap
            return found
        gained = after - before
        return {
            "lost": fold(before - after),
            "gained": fold({(c, p) for c, p in gained
                            if p in own or p.count("/") == 2
                            and p.split("/")[1] in ("targets", "fleets",
                                                    "credentials")}),
            "new": fold({(c, p) for c, p in gained if p not in own
                         and p.split("/")[1] not in (
                             "targets", "fleets", "credentials")})}

    def test_what_each_stock_group_loses_and_gains_is_what_is_pinned(self):
        found = {}
        for tag in self.each():
            self.build_released(tag)
            found[tag] = {
                user: self.summary(*pair)
                for user, pair in sorted(self.measure(tag).items())}
        if os.environ.get("MAST_WRITE_UPGRADE_EFFECTS"):
            # One line for each user
            rows = ['  "{}": {{\n{}\n  }}'.format(tag, ",\n".join(
                '    "{}": {}'.format(user, json.dumps(
                    found[tag][user], sort_keys=True, separators=(",", ":")))
                for user in sorted(found[tag]))) for tag in sorted(found)]
            with open(EFFECTS, "w", encoding="utf-8", newline="\n") as out:
                out.write("{\n" + ",\n".join(rows) + "\n}\n")
        with open(EFFECTS, encoding="utf-8") as stream:
            pinned = json.load(stream)
        for tag in found:
            for user in pinned[tag]:
                with self.subTest(build=tag, user=user):
                    self.assertEqual(found[tag][user], pinned[tag][user])
        # Gains as well as losses. The kept set gives no command that its
        # release never had: the files, logs and backups of Linux come
        # only with an admin or with the operator role
        for tag in found:
            for user in ("u-linux-reader", "u-viewer", "u-datapower-reader"):
                for command in ("get-file", "fetch-logs", "backup"):
                    self.assertNotIn("mast/linux/" + command,
                                     found[tag][user]["new"], (tag, user))
            self.assertIn("mast/linux/get-file",
                          found[tag]["u-admin"]["new"])
            self.assertIn("mast/datapower/terminal",
                          found[tag]["u-admin"]["new"] | found[tag][
                              "u-admin"]["gained"])
            self.assertEqual(
                sorted(found[tag]["u-viewer"]["lost"]),
                ["mast/core/list-fleets", "mast/core/list-targets"])
            for user in ("u-operator", "u-admin", "u-linux-reader"):
                self.assertEqual(found[tag][user]["lost"], {}, (tag, user))

    # The opt-outs: each takes away exactly what it says

    OPT_OUTS = {
        # group: (the steps, the roles that go)
        "viewer-plugins": [
            ("grant", "viewer", "mast-viewer", {"providers": []})],
        "admin": [("add", "admin-rc3", "admin"),
                  ("grant", "admin", "admin-rc3", {}),
                  ("revoke", "admin", "mast-admin")],
        "operator": [("add", "operator-rc3", "operator"),
                     ("grant", "operator", "operator-rc3", {}),
                     ("revoke", "operator", "mast-operator")],
        "datapower-operator": [
            ("add", "datapower-operator-rc3", "datapower-operator"),
            ("grant", "datapower-operator", "datapower-operator-rc3", {}),
            ("revoke", "datapower-operator", "mast-operator"),
            ("revoke", "datapower-operator", "mast-privileged")],
        "datapower-reader": [
            ("revoke", "datapower-reader", "mast-viewer")],
        "linux-reader": [("revoke", "linux-reader", "mast-viewer")]}

    def opt_out(self, name):
        for step in self.OPT_OUTS[name]:
            if step[0] == "add":
                permissions.add_set(step[1], self.old["sets"][step[2]])
            elif step[0] == "grant":
                permissions.grant(step[1], step[2], **step[3])
            else:
                permissions.revoke(step[1], step[2])

    def rights(self, tag):
        asked = self.ask()
        return {user: asked(user, permissions.rules_of(user),
                            self.paths_now() | self.RESOURCES)
                for user in self.PEOPLE}

    def test_each_opt_out_takes_away_exactly_what_it_says(self):
        plugin = ("mast/datapower/", "mast/linux/")
        for tag in self.each():
            for name in self.OPT_OUTS:
                with self.subTest(build=tag, opt_out=name):
                    self.setUp()
                    self.build_released(tag)
                    self.upgrade()
                    own = set(CATALOGS[tag]["core"]) \
                        | set(CATALOGS[tag]["datapower"]) \
                        | set(CATALOGS[tag]["linux"]) \
                        | set(CATALOGS[tag]["actions"])
                    asked = self.ask()
                    released = {u: asked(u, self.before_rules(u, tag),
                                         own | self.RESOURCES)
                                for u in self.PEOPLE}
                    before = self.rights(tag)
                    self.opt_out(name)
                    after = self.rights(tag)
                    group = "viewer" if name == "viewer-plugins" else name
                    members = {u for u, found in self.PEOPLE.items()
                               if group in found}
                    for user in self.PEOPLE:
                        # Nobody gets more, but what the release had
                        # (and the commands that its old wildcard
                        # covers, which are new: asserted below)
                        self.assertFalse(
                            {(c, p) for c, p in after[user] - before[user]
                             - released[user] if p in own}, user)
                    # A person of two groups has what each group gives
                    for user, groups in self.PEOPLE.items():
                        if len(groups) == 2:
                            self.assertEqual(after[user], after[
                                "u-" + groups[0]] | after["u-" + groups[1]],
                                user)
                    for user in self.PEOPLE:
                        if user not in members:
                            self.assertEqual(after[user], before[user], user)
                    single = "u-" + group
                    gone = before[single] - after[single]
                    if name in ("viewer-plugins", "admin"):
                        # Exactly the commands of the plugins
                        self.assertTrue(gone)
                        self.assertTrue(all(p.startswith(plugin)
                                            for c, p in gone), gone)
                        self.assertEqual(
                            gone, {(c, p) for c, p in before[single]
                                   if p.startswith(plugin)})
                    else:
                        # What the release had, and no command that it
                        # had not, but those that its wildcard gives
                        self.assertEqual({(c, p) for c, p in after[single]
                                          if p in own or p in self.RESOURCES},
                                         released[single])
                        new = {p for c, p in after[single]
                               if p not in own and p not in self.RESOURCES}
                        self.assertEqual(
                            new, {"mast/datapower/" + n for n in (
                                "collect-index", "get-network",
                                "disable-statistics", "enable-statistics")}
                            if name == "datapower-operator" else set())

    def test_a_role_limited_to_a_fleet_limits_its_group(self):
        for tag in self.each():
            self.build_released(tag)
            self.upgrade()
            scope = {"fleets": ["lab"]}
            permissions.grant("datapower-operator", "mast-operator",
                              scope=scope, providers=["datapower"])
            permissions.grant("datapower-operator", "mast-privileged",
                              scope=scope, providers=["datapower"])
            self.assertTrue(permissions.decide(
                "u-datapower-operator", "w", "mast/datapower/add-domain",
                "dp1").allowed)
            self.assertFalse(permissions.decide(
                "u-datapower-operator", "w", "mast/datapower/add-domain",
                "dp3").allowed)
            permissions.grant("viewer", "mast-viewer", scope=scope,
                              providers=[])
            self.assertTrue(permissions.decide(
                "u-viewer", "r", "mast/core/read-status", "dp1").allowed)
            self.assertFalse(permissions.decide(
                "u-viewer", "r", "mast/core/read-status", "dp3").allowed)


class TestUpgradeOfReleasedHomesPostgres(
        PostgresMixin, TestUpgradeOfReleasedHomes):
    pass
