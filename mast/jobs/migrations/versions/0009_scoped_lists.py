# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""One rule for who sees what (P1 of docs/design/mast-4.0.0-plan.md):
from 4.0.0, a target shows in the lists only for a rule on
mast/core/list-targets scoped to it, to one of its fleets or to all, and
a fleet only for a rule on mast/core/list-fleets scoped to it or to all.
Until now a rule with no scope on those paths showed every target and
every fleet.

So that nobody loses a target, in each permission set an allow rule of x
with no scope on one of those paths gets the scope {"all": true}; a rule
with a wildcard (mast/core/*) and no scope keeps its scope, and the set
gets a rule of its own on each of the two paths, scoped to all (giving
the wildcard the scope all would widen it on every other path). Rules on
read-status are not changed: one with no scope gave nothing before, and
gives nothing now. Each changed set is printed, and each set that runs
the commands of a plugin on targets that no rule on list-targets of it
shows (its users would no longer see those targets in the lists). The downgrade changes
nothing: before 4.0.0 a rule scoped to all on those paths showed every
target and fleet, as one with no scope did."""
import json

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

PATHS = ("mast/core/list-targets", "mast/core/list-fleets")
ALL = {"all": True}


def _matches(pattern, path):
    # As mast.permissions.path_matches: a segment * matches one segment,
    # a final * the rest
    left, right = pattern.split("/"), path.split("/")
    for n, segment in enumerate(left):
        if segment == "*" and n == len(left) - 1:
            return True
        if n >= len(right) or (segment != "*" and segment != right[n]):
            return False
    return len(left) == len(right)


def _rules(value):
    if isinstance(value, str):
        return json.loads(value)
    return list(value or [])


def _sets(connection):
    table = sa.table("permission_sets", sa.column("id"), sa.column("name"),
                     sa.column("rules", sa.JSON), sa.column("updated_by"))
    return table, list(connection.execute(sa.select(
        table.c.id, table.c.name, table.c.rules, table.c.updated_by)))


def upgrade():
    connection = op.get_bind()
    table, rows = _sets(connection)
    for set_id, name, stored, updated_by in rows:
        rules = _rules(stored)
        changed, added = [], []
        for rule in rules:
            if rule.get("scope") or "x" not in (rule.get("allow") or ()):
                continue
            if rule["path"] in PATHS:
                rule["scope"] = dict(ALL)
                changed.append(rule["path"])
                continue
            for path in PATHS:
                if _matches(rule["path"], path) and path not in added:
                    added.append(path)
        for path in added:
            if any(r["path"] == path and r.get("scope") == ALL
                   and "x" in (r.get("allow") or ()) for r in rules):
                continue
            rules.append({"path": path, "allow": ["x"], "scope": dict(ALL)})
            changed.append(path + " (added)")
        # The set of a plugin that nobody changed gets mast.plugins.SEE_ALL
        # from its plugin (mast.permissions.sync_plugin_groups)
        blind = [] if (updated_by or "").startswith("plugin:") \
            else _blind(rules)
        if blind:
            print("The permission set {} runs commands on {} but has no "
                  "rule on mast/core/list-targets for them: its users will "
                  "not see those targets in the lists. Add one with the "
                  "same scope (mast permissions add-rule).".format(
                      name, ", ".join(blind)))
        if not changed:
            continue
        connection.execute(table.update().where(table.c.id == set_id)
                           .values(rules=rules))
        print("The permission set {}: scoped to all targets and fleets: "
              "{}".format(name, ", ".join(changed)))


# The roots of paths that are not commands of a plugin
_NOT_COMMANDS = ("core", "credentials", "targets", "fleets", "users")


def _scope_text(scope):
    if scope.get("all"):
        return "all targets"
    (key, ids), = scope.items()
    return "{} {}".format(key, ", ".join("#{}".format(i) for i in ids))


def _blind(rules):
    """The scopes of the rules that allow a command of a plugin, which no
    rule on list-targets (scoped to all, or to the same scope) shows."""
    seen = [r.get("scope") for r in rules
            if _matches(r["path"], PATHS[0])
            and "x" in (r.get("allow") or ()) and r.get("scope")]
    found = []
    for rule in rules:
        scope = rule.get("scope")
        parts = rule["path"].split("/")
        if not scope or "x" not in (rule.get("allow") or ()) or \
                len(parts) < 2 or parts[1] in _NOT_COMMANDS:
            continue
        if ALL in seen or scope in seen:
            continue
        text = _scope_text(scope)
        if text not in found:
            found.append(text)
    return found


def downgrade():
    pass
