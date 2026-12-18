# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.permissions`

Who may do what: permission sets of rules over paths, given to groups
of users (step 5 of docs/design/mast-4.0.md).

**Paths.** Every command and every resource of MAST has a path of three
segments:

| Path | What |
|---|---|
| `mast/PROVIDER/COMMAND` | A command of a plugin: `mast/datapower/get-status` is `mast datapower get-status` |
| `mast/core/NAME` | A command of core (`mast/core/add-target` is `mast targets add`), or an action of core (`CORE_ACTIONS`) |
| `mast/credentials/NAME` | A stored credential |
| `mast/targets/NAME`, `mast/fleets/NAME` | A target, a fleet |

**Resources.** A change to a target, a fleet or a credential needs two
permissions, and both must allow it: the command (`x` and `w` on
`mast/core/update-fleet`), and `w` on the path of each resource that
the change touches (`decide_resource`, `mast.registry.auth`). Adding a
target to a fleet, or taking it out, touches the target and the fleet.
On `mast/targets/NAME` and `mast/fleets/NAME` only `w` is checked; `r`
and `x` have no effect there (who sees a target is decided by
`mast/core/list-targets`). On `mast/credentials/NAME`, `x` is "use" and
`w` is "change".

A path in a rule is exact, or ends in one `*`, which matches the rest of
the last segment: `mast/datapower/list-*` matches every command of
`mast datapower` whose name starts with `list-`, and `mast/datapower/*`
every command of it. A `*` matches within the last segment only, and
nowhere else.

**Capabilities.** `r` discovers commands and reads resources and
results, `w` changes a resource or permits the change effects of a
command, `x` executes a command or uses a resource (a credential).
Running a command needs `x`; one whose effect is `change` needs `w`
too.

**Rules.** A rule is `{"path", "allow": [...], "deny": [...],
"scope"}`. The default is deny: a capability is granted by a rule that
allows it and matches the path, and an explicit denial that applies
wins for the capability that it denies. A rule that concerns targets
has a scope: `{"all": true}`, `{"targets": [...]}` or `{"fleets":
[...]}`; names are resolved to ids when the set is saved, so a renamed
target stays in scope. A rule of a command without a scope grants no
target access, and a denial without a scope applies to every target.

A rule of a resource path is different: its path already names the
resource, so without a scope it applies by its path alone. With a scope,
it applies only to the resources that the scope covers: a target by its
id or its current fleets (a new target by the fleets that it joins), a
fleet by its id. `{"path": "mast/targets/*", "allow": ["w"], "scope":
{"fleets": ["team-a"]}}` lets a team change the targets of its fleet. A
scope on a rule of a credential is ignored.

**Groups and roles.** Users belong to groups, and groups have permission
sets. What a user may do is the union of the rules of the sets of all
their groups. MAST makes five roles, permission sets that are `managed`
(`mast.permissions.roles`): `mast-viewer`, `mast-operator`,
`mast-privileged`, `mast-auditor` and `mast-admin`. `sync_roles` writes
their rules from the commands that are installed, each command by its
`access` (`mast.cli.ACCESSES`), so that installing a plugin gives its
commands to the roles at once and nobody edits a role. The groups
`viewer`, `operator`, `privileged`, `auditor` and `admin` have the roles
of their names. For `mast-viewer`, `mast-operator` and `mast-privileged`
a group has a binding as well: a scope (targets or fleets, in place of all
targets) and the plugins whose commands it gets (`rules_of`). A group
that an admin adds has the roles and the sets of the admin; the prefix
`mast-` is the roles' alone. A plugin gives templates of sets
(`mast.plugins.SetTemplate`), which an admin copies into a set of their
own (`mast permissions add --template`).

These rules decide what every user may do: `mast.jobs.auth.authorize`
asks `decide` and `check_command` for every action of MAST.
"""
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import delete, select

from mast import audit
from mast.jobs import db
from mast.permissions import roles
from mast.permissions.models import (
    GroupMember, GroupPermissionSet, PermissionSet, UserGroup)

__all__ = [
    "CAPABILITIES", "CORE_ACTIONS", "PermissionError",
    "InvalidRule", "UnknownName", "NameTaken", "Rule", "PermissionSetInfo",
    "GroupInfo", "Binding", "Match", "Decision", "check_path", "path_matches",
    "check_rule", "add_set", "update_set", "add_rule", "remove_rule",
    "remove_set", "get_set", "list_sets", "add_group", "change_group", "update_group",
    "remove_group", "get_group", "list_groups", "grant", "revoke",
    "add_member", "remove_member", "groups_of", "rules_of", "decide",
    "check_command", "decide_at", "sync_roles", "may_run_any", "group_rules",
    "templates", "template", "SetTemplateInfo", "ROLES",
    "set_groups", "check_members", "LIST_TARGETS", "LIST_FLEETS", "visible_targets",
    "visible_fleets", "visible_target_ids", "visible_fleet_ids",
    "unscoped_listing", "allowed_targets",
    "allowed_target_ids", "decide_resource", "resource_of",
    "unused_capabilities", "TARGET_PATH",
    "FLEET_PATH", "CREDENTIAL_PATH", "RESOURCE_PATHS", "ALL_PLUGINS",
]

# The paths whose rules say which targets and which fleets a user sees in
# the lists (P1 of docs/design/mast-4.0.0-plan.md): only a rule scoped to
# a target, to one of its fleets or to all covers it
LIST_TARGETS = "mast/core/list-targets"
LIST_FLEETS = "mast/core/list-fleets"

CAPABILITIES = ("r", "w", "x")

# The value of `providers` (`grant`) that gives every plugin: None keeps
# the plugins that the group has
ALL_PLUGINS = "all"

# Actions of core that are not commands, and have a path mast/core/NAME
CORE_ACTIONS = {
    "cancel-own-job": "Cancel a job that one submitted oneself.",
    "read-all-jobs": "Read every job, its events and its result, whatever "
                     "its command and its targets (r).",
    "read-status": "Read the status of a target and its history (r, "
                   "scoped to targets or fleets).",
    "manage-monitoring": "Change how a fleet is polled (w, scoped to "
                         "fleets).",
    "export-support": "Download a support bundle on Admin → Support (r). "
                      "It has no secret, but the configuration and the "
                      "logs of MAST.",
}

# The roots of the paths that are resources, not commands. x on
# mast/users/NAME lets one schedule work that runs as the user NAME
RESOURCE_ROOTS = ("credentials", "targets", "fleets", "users")

# The paths of the resources that a change needs w on (decide_resource)
TARGET_PATH = "mast/targets/{}"
FLEET_PATH = "mast/fleets/{}"
CREDENTIAL_PATH = "mast/credentials/{}"
RESOURCE_PATHS = {"targets": TARGET_PATH, "fleets": FLEET_PATH,
                  "credentials": CREDENTIAL_PATH}

_NAME = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
_SEGMENT = re.compile(r"^[A-Za-z0-9_.:@\[\]-]+$")
_SET_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


ROLES = roles.ROLES


class PermissionError(ValueError):
    """A change to the permission sets or groups was refused."""


class InvalidRule(PermissionError):
    """A rule or a path is not valid. The message says why."""


class UnknownName(PermissionError, LookupError):
    """There is no permission set, group or user with that name."""


class NameTaken(PermissionError):
    """A permission set or a group already has that name."""


@dataclass(frozen=True)
class Rule(object):
    """
    _class_: `mast.permissions.Rule`

    One rule, as it is stored: `scope` is None, `{"all": True}`, or
    `{"targets": [ids]}` / `{"fleets": [ids]}`.
    """
    path: str
    allow: tuple = ()
    deny: tuple = ()
    scope: dict = None

    def json(self, names=True):
        """The rule as JSON types; with `names`, the ids of a scope are
        shown as names."""
        data = {"path": self.path}
        if self.allow:
            data["allow"] = list(self.allow)
        if self.deny:
            data["deny"] = list(self.deny)
        if self.scope is not None:
            data["scope"] = _scope_names(self.scope) if names \
                else dict(self.scope)
        return data


@dataclass(frozen=True)
class PermissionSetInfo(object):
    """
    _class_: `mast.permissions.PermissionSetInfo`

    A permission set: its `name`, `description`, `rules` (`Rule`s) and
    the `groups` that have it.
    """
    id: int
    name: str
    description: str
    rules: tuple
    groups: tuple
    updated_by: str
    updated_at: datetime
    managed: bool = False

    def json(self):
        return {"name": self.name, "description": self.description,
                "rules": [rule.json() for rule in self.rules],
                "groups": list(self.groups), "updated_by": self.updated_by,
                "updated_at": self.updated_at.isoformat(),
                "managed": self.managed}


@dataclass(frozen=True)
class GroupInfo(object):
    """
    _class_: `mast.permissions.GroupInfo`

    A group: its `name`, `description`, `sets` (names of permission
    sets), `members` (names of users) and the `bindings` of its roles to
    a scope or to plugins (`Binding`; the sets with none are not in it).
    """
    id: int
    name: str
    description: str
    sets: tuple
    members: tuple
    bindings: tuple = ()

    def json(self):
        return {"name": self.name, "description": self.description,
                "sets": list(self.sets), "members": list(self.members),
                "bindings": [binding.json() for binding in self.bindings]}


@dataclass(frozen=True)
class Binding(object):
    """
    _class_: `mast.permissions.Binding`

    What a group has of the role `set`: `scope` is None (all targets) or
    `{"targets": [names]}` / `{"fleets": [names]}`, and `providers` is
    None (the commands of every plugin) or the names of the plugins
    (`[]`: the commands of core alone).
    """
    set: str
    scope: dict = None
    providers: tuple = None

    def json(self):
        return {"set": self.set, "scope": self.scope,
                "providers": None if self.providers is None
                else list(self.providers)}


@dataclass(frozen=True)
class Match(object):
    """One rule that matched a question: of the set `set`, which the
    groups `groups` of the user have, at `index` in the set."""
    set: str
    groups: tuple
    index: int
    rule: Rule

    def json(self):
        return {"set": self.set, "groups": list(self.groups),
                "index": self.index, "rule": self.rule.json()}


@dataclass(frozen=True)
class Decision(object):
    """
    _class_: `mast.permissions.Decision`

    Whether `user` may use `capability` on `path` (for the target
    `target`, if any), and the rules that decided: `allowed_by`, and
    `denied_by`, which win.
    """
    user: str
    capability: str
    path: str
    target: str = None
    allowed: bool = False
    allowed_by: tuple = field(default=())
    denied_by: tuple = field(default=())

    @property
    def reason(self):
        what = "{} {} {}{}".format(
            self.capability, self.path,
            "" if self.target is None else "on " + self.target, "")
        if self.denied_by:
            return "{} is denied {} by {}".format(
                self.user, what.strip(), _sources(self.denied_by))
        if self.allowed:
            return "{} is allowed {} by {}".format(
                self.user, what.strip(), _sources(self.allowed_by))
        return "{} is not allowed {}: no rule allows it".format(
            self.user, what.strip())

    def json(self):
        return {"user": self.user, "capability": self.capability,
                "path": self.path, "target": self.target,
                "allowed": self.allowed, "reason": self.reason,
                "allowed_by": [m.json() for m in self.allowed_by],
                "denied_by": [m.json() for m in self.denied_by]}


def _sources(matches):
    return "; ".join("{} (rule {}, {} of {})".format(
        m.rule.path, m.index + 1, m.set, ", ".join(m.groups) or "no group")
        for m in matches)


def _now():
    return datetime.now(timezone.utc)


# Paths
# =====


def check_path(path):
    """
    _function_: `mast.permissions.check_path(path)`

    Return `path` if it is a valid path of a rule: `mast/ROOT/NAME`,
    where the last segment may end in one `*`. Raises `InvalidRule`.
    """
    if not isinstance(path, str):
        raise InvalidRule("A path is text: {!r}".format(path))
    parts = path.split("/")
    if len(parts) != 3 or parts[0] != "mast":
        raise InvalidRule(
            "A path is mast/ROOT/NAME (mast/datapower/get-status, "
            "mast/credentials/dp-reader), not {!r}".format(path))
    _, root, name = parts
    if root not in ("core",) + RESOURCE_ROOTS and not _NAME.match(root):
        raise InvalidRule("{!r}: {!r} is not core, a resource root or the "
                          "name of a plugin".format(path, root))
    stem = name[:-1] if name.endswith("*") else name
    if "*" in stem:
        raise InvalidRule(
            "{!r}: a * may only end the path, as in mast/datapower/list-*"
            .format(path))
    if stem and not _SEGMENT.match(stem):
        raise InvalidRule("{!r}: {!r} is not a name".format(path, stem))
    if not name:
        raise InvalidRule("{!r}: the name is missing".format(path))
    return path


def path_matches(pattern, path):
    """
    _function_: `mast.permissions.path_matches(pattern, path)`

    True if the path of a rule (`pattern`) matches `path`.
    """
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return path.startswith(prefix) and "/" not in path[len(prefix):]
    return pattern == path


# Rules
# =====


def _scope_ids(scope):
    """The scope of a rule with names, as it is stored: with ids."""
    if scope is None:
        return None
    if not isinstance(scope, dict) or len(scope) != 1:
        raise InvalidRule("A scope is {{\"all\": true}}, {{\"targets\": "
                          "[...]}} or {{\"fleets\": [...]}}, not {!r}".format(
                              scope))
    # Imported here: the registry uses the job database
    from mast import registry
    (key, value), = scope.items()
    if key == "all":
        if value is not True:
            raise InvalidRule("A scope of all targets is {\"all\": true}.")
        return {"all": True}
    if key not in ("targets", "fleets") or isinstance(value, str) \
            or not isinstance(value, (list, tuple)) or not value:
        raise InvalidRule("A scope names targets or fleets: {\"targets\": "
                          "[\"dp1\"]} or {\"fleets\": [\"lab\"]}.")
    ids = []
    for name in value:
        if isinstance(name, int):
            ids.append(name)
            continue
        found = registry.by_name(name) if key == "targets" \
            else registry.fleet_by_name(name)
        if found is None:
            raise InvalidRule("There is no {} {!r}.".format(key[:-1], name))
        ids.append(found.id)
    return {key: sorted(set(ids))}


def _scope_names(scope):
    """The scope of a stored rule, with names in place of ids."""
    if not scope or "all" in scope:
        return dict(scope or {})
    from mast import registry
    key, ids = next(iter(scope.items()))
    names = []
    for found_id in ids:
        if key == "targets":
            found = registry.by_id(found_id)
        else:
            found = next((f for f in registry.fleet_list()
                          if f.id == found_id), None)
        names.append(found.name if found else "#{} (removed)".format(found_id))
    return {key: names}


def _capabilities(value, what):
    if value is None:
        return ()
    if isinstance(value, str):
        value = list(value.replace(",", ""))
    found = []
    for capability in value:
        if capability not in CAPABILITIES:
            raise InvalidRule("{} is r, w or x, not {!r}".format(
                what, capability))
        if capability not in found:
            found.append(capability)
    return tuple(c for c in CAPABILITIES if c in found)


def check_rule(rule):
    """
    _function_: `mast.permissions.check_rule(rule)`

    Return a `Rule` from a dict `{"path", "allow", "deny", "scope"}`,
    with the names of its scope resolved to ids. Raises `InvalidRule`.
    """
    if isinstance(rule, Rule):
        return rule
    if not isinstance(rule, dict):
        raise InvalidRule("A rule is an object with a path, not {!r}".format(
            rule))
    unknown = set(rule) - {"path", "allow", "deny", "scope"}
    if unknown:
        raise InvalidRule("A rule has path, allow, deny and scope, not "
                          "{}".format(", ".join(sorted(unknown))))
    path = check_path(rule.get("path"))
    allow = _capabilities(rule.get("allow"), "allow")
    deny = _capabilities(rule.get("deny"), "deny")
    if not allow and not deny:
        raise InvalidRule("{}: a rule allows or denies something".format(
            path))
    return Rule(path=path, allow=allow, deny=deny,
                scope=_scope_ids(rule.get("scope")))


def _stored(rules):
    return [rule.json(names=False) for rule in rules]


def _loaded(rows):
    return tuple(Rule(path=r["path"], allow=tuple(r.get("allow", ())),
                      deny=tuple(r.get("deny", ())), scope=r.get("scope"))
                 for r in rows or ())


# Permission sets
# ===============


def _check_set_name(name):
    if not isinstance(name, str) or not _SET_NAME.match(name):
        raise InvalidRule("A name has 1 to 64 lower-case letters, digits or "
                          "_ . -: {!r}".format(name))
    return name


def _set(session, name):
    found = session.scalars(select(PermissionSet).where(
        PermissionSet.name == name)).first()
    if found is None:
        raise UnknownName("There is no permission set {}.".format(name))
    return found


def _editable(record):
    """Raise `PermissionError` for a role of MAST: its rules follow the
    commands that are installed, and nobody edits them."""
    if record.managed:
        raise PermissionError(
            "{} is a role of MAST: its rules follow the commands that are "
            "installed, and an admin cannot change them. Give a group the "
            "role (mast groups grant), and a set of your own for more or "
            "for less (mast permissions add).".format(record.name))


def _set_view(session, record):
    groups = session.scalars(
        select(UserGroup.name)
        .join(GroupPermissionSet, GroupPermissionSet.group_id == UserGroup.id)
        .where(GroupPermissionSet.set_id == record.id)
        .order_by(UserGroup.name)).all()
    return PermissionSetInfo(
        id=record.id, name=record.name, description=record.description,
        rules=_loaded(record.rules), groups=tuple(groups),
        updated_by=record.updated_by, updated_at=record.updated_at,
        managed=bool(record.managed))


def _who(principal):
    return getattr(principal, "name", None) or str(principal)


def add_set(name, rules=(), description="", principal="os:mast"):
    """
    _function_: `mast.permissions.add_set(name, rules=(),
    description="", principal="os:mast")`

    Add a permission set with these rules (dicts, see `check_rule`).
    """
    sync_roles()
    _check_set_name(name)
    if name.startswith(roles.PREFIX):
        raise InvalidRule(
            "The prefix {} is for the roles of MAST: choose another name "
            "for {}.".format(roles.PREFIX, name))
    checked = [check_rule(rule) for rule in rules]
    with db.session() as session:
        if session.scalars(select(PermissionSet.id).where(
                PermissionSet.name == name)).first():
            raise NameTaken("There is already a permission set {}.".format(
                name))
        record = PermissionSet(name=name, description=description or "",
                               rules=_stored(checked),
                               updated_by=_who(principal), updated_at=_now())
        session.add(record)
        session.flush()
        audit.record("core.permission-set.add", "permission-set:" + name,
                     session=session, rules=_stored(checked),
                     description=description or "")
        return _set_view(session, record)


def update_set(name, rules=None, description=None, principal="os:mast"):
    """
    _function_: `mast.permissions.update_set(name, rules=None,
    description=None, principal="os:mast")`

    Replace the rules and/or the description of a permission set.
    """
    sync_roles()
    checked = None if rules is None else [check_rule(rule) for rule in rules]
    with db.session() as session:
        record = _set(session, name)
        _editable(record)
        change = {}
        if checked is not None:
            change.update(before=list(record.rules or ()),
                          rules=_stored(checked))
            record.rules = _stored(checked)
        if description is not None:
            change["description"] = description
            record.description = description
        audit.record("core.permission-set.update", "permission-set:" + name,
                     session=session, **change)
        record.updated_by = _who(principal)
        record.updated_at = _now()
        session.flush()
        return _set_view(session, record)


def add_rule(name, rule, principal="os:mast"):
    """
    _function_: `mast.permissions.add_rule(name, rule,
    principal="os:mast")`

    Add one rule to the end of a permission set.
    """
    found = get_set(name)
    _editable(found)
    return update_set(name, list(found.rules) + [check_rule(rule)],
                      principal=principal)


def remove_rule(name, number, principal="os:mast"):
    """
    _function_: `mast.permissions.remove_rule(name, number,
    principal="os:mast")`

    Remove the rule `number` (from 1, as `show` numbers them).
    """
    found = get_set(name)
    _editable(found)
    rules = list(found.rules)
    if not 1 <= number <= len(rules):
        raise InvalidRule("{} has the rules 1 to {}.".format(name, len(rules)))
    del rules[number - 1]
    return update_set(name, rules, principal=principal)


def remove_set(name):
    """
    _function_: `mast.permissions.remove_set(name)`

    Remove a permission set. The groups that had it no longer do.
    """
    sync_roles()
    with db.session() as session:
        record = _set(session, name)
        _editable(record)
        audit.record("core.permission-set.remove", "permission-set:" + name,
                     session=session, rules=list(record.rules or ()))
        session.execute(delete(GroupPermissionSet).where(
            GroupPermissionSet.set_id == record.id))
        session.delete(record)


def get_set(name):
    """
    _function_: `mast.permissions.get_set(name)`

    Return the `PermissionSetInfo` called `name`. Raises `UnknownName`.
    """
    sync_roles()
    with db.session(write=False) as session:
        return _set_view(session, _set(session, name))


def list_sets():
    """
    _function_: `mast.permissions.list_sets()`

    Return every permission set, by name.
    """
    sync_roles()
    with db.session(write=False) as session:
        return [_set_view(session, record) for record in session.scalars(
            select(PermissionSet).order_by(PermissionSet.name))]


# Groups
# ======


def _group(session, name):
    found = session.scalars(select(UserGroup).where(
        UserGroup.name == name)).first()
    if found is None:
        raise UnknownName("There is no group {}.".format(name))
    return found


def _user_id(session, name):
    from mast.auth.models import User
    from mast.auth.users import normalize
    found = session.scalars(select(User.id).where(
        User.name == normalize(name))).first()
    if found is None:
        raise UnknownName("There is no user {}.".format(name))
    return found


def _group_view(session, record):
    from mast.auth.models import User
    sets = session.scalars(
        select(PermissionSet.name)
        .join(GroupPermissionSet, GroupPermissionSet.set_id == PermissionSet.id)
        .where(GroupPermissionSet.group_id == record.id)
        .order_by(PermissionSet.name)).all()
    members = session.scalars(
        select(User.name)
        .join(GroupMember, GroupMember.user_id == User.id)
        .where(GroupMember.group_id == record.id)
        .order_by(User.name)).all()
    bound = session.execute(
        select(PermissionSet.name, GroupPermissionSet.scope,
               GroupPermissionSet.providers)
        .join(GroupPermissionSet, GroupPermissionSet.set_id == PermissionSet.id)
        .where(GroupPermissionSet.group_id == record.id)
        .order_by(PermissionSet.name)).all()
    bindings = tuple(
        Binding(set=name, scope=_scope_names(scope) if scope else None,
                providers=None if providers is None else tuple(providers))
        for name, scope, providers in bound
        if scope is not None or providers is not None)
    return GroupInfo(id=record.id, name=record.name,
                     description=record.description, sets=tuple(sets),
                     members=tuple(members), bindings=bindings)


def add_group(name, description="", sets=(), bindings=()):
    """
    _function_: `mast.permissions.add_group(name, description="",
    sets=(), bindings=())`

    Add a group with these permission sets (names). `bindings` is a list
    of `{"set_name", "scope", "providers"}` (see `grant`): the group has
    that set as bound, and never without the binding. If one of the sets
    or the bindings is wrong, no group is added.
    """
    sync_roles()
    _check_set_name(name)
    bindings = list(bindings)
    bound = {b["set_name"] for b in bindings}
    with db.session() as session:
        if session.scalars(select(UserGroup.id).where(
                UserGroup.name == name)).first():
            raise NameTaken("There is already a group {}.".format(name))
        record = UserGroup(name=name, description=description or "")
        session.add(record)
        session.flush()
        for set_name in sets:
            if set_name not in bound:
                session.add(GroupPermissionSet(
                    group_id=record.id, set_id=_set(session, set_name).id))
        session.flush()
        audit.record("core.group.add", "group:" + name, session=session,
                     sets=[n for n in sets if n not in bound],
                     description=description or "")
        for binding in bindings:
            _grant(session, name, record, **binding)
        return _group_view(session, record)


def update_group(name, description=None):
    """
    _function_: `mast.permissions.update_group(name, description=None)`

    Change the description of a group.
    """
    sync_roles()
    with db.session() as session:
        record = _group(session, name)
        if description is not None:
            record.description = description
        audit.record("core.group.update", "group:" + name, session=session,
                     description=description)
        session.flush()
        return _group_view(session, record)


def change_group(name, description=None, sets=None, bindings=None,
                 members=None):
    """
    _function_: `mast.permissions.change_group(name, description=None,
    sets=None, bindings=(), members=None)`

    Change a group in one transaction: if anything is wrong (a set, a
    scope, a plugin or a user), the group stays as it was. A list of
    `sets` or `members` replaces what the group has; `bindings` (see
    `add_group`) gives a set as bound, or changes how the group has it. A
    set that has a binding is given once, with it. With `bindings` (even
    an empty list), they are all the bindings of the group: a set that the
    group keeps with a binding, and that is not in `bindings`, is unbound
    (the group has it for every target and plugin). With `bindings=None`,
    the bindings stay as they are.
    """
    sync_roles()
    unbind = bindings is not None
    bindings = list(bindings or ())
    bound = {b["set_name"] for b in bindings}
    if members is not None:
        # Before the transaction: it reads in its own
        current = set(get_group(name).members)
        check_members(current ^ set(members))
    with db.session() as session:
        record = _group(session, name)
        have = set(session.scalars(
            select(PermissionSet.name).join(
                GroupPermissionSet,
                GroupPermissionSet.set_id == PermissionSet.id)
            .where(GroupPermissionSet.group_id == record.id)))
        if description is not None:
            record.description = description
            audit.record("core.group.update", "group:" + name,
                         session=session, description=description)
        if sets is not None:
            for gone in have - set(sets) - bound:
                _revoke(session, name, record, gone)
            for new in set(sets) - have - bound:
                _grant(session, name, record, new)
        if unbind:
            kept = have if sets is None else have & set(sets)
            for set_name in sorted(kept - bound):
                row = session.get(GroupPermissionSet, (
                    record.id, _set(session, set_name).id))
                if row.scope is not None or row.providers is not None:
                    _grant(session, name, record, set_name,
                           scope={"all": True}, providers=ALL_PLUGINS)
        for binding in bindings:
            _grant(session, name, record, **binding)
        if members is not None:
            for gone in current - set(members):
                _remove_member(session, name, record, gone)
            for new in set(members) - current:
                _add_member(session, name, record, new)
        session.flush()
        return _group_view(session, record)


def remove_group(name):
    """
    _function_: `mast.permissions.remove_group(name)`

    Remove a group. Its users and permission sets stay.
    """
    sync_roles()
    with db.session() as session:
        record = _group(session, name)
        audit.record("core.group.remove", "group:" + name, session=session)
        from mast.auth.models import SsoGroupMap
        for model in (GroupMember, GroupPermissionSet, SsoGroupMap):
            session.execute(delete(model).where(
                model.group_id == record.id))
        session.delete(record)


def get_group(name):
    """
    _function_: `mast.permissions.get_group(name)`

    Return the `GroupInfo` called `name`. Raises `UnknownName`.
    """
    sync_roles()
    with db.session(write=False) as session:
        return _group_view(session, _group(session, name))


def list_groups():
    """
    _function_: `mast.permissions.list_groups()`

    Return every group, by name.
    """
    sync_roles()
    with db.session(write=False) as session:
        return [_group_view(session, record) for record in session.scalars(
            select(UserGroup).order_by(UserGroup.name))]


def _binding_scope(scope):
    """The scope of a binding as it is stored (with ids), or None for all
    targets."""
    if scope is None or scope == {"all": True}:
        return None
    return _scope_ids(scope)


def _binding_providers(providers):
    if providers is None or providers == ALL_PLUGINS:
        return None
    if isinstance(providers, str) or not all(
            isinstance(p, str) for p in providers):
        raise InvalidRule("The plugins of a binding are a list of names: "
                          "{!r}".format(providers))
    installed = _installed_providers()
    unknown = sorted(set(providers) - set(installed))
    if unknown:
        raise InvalidRule(
            "There is no installed plugin {} (the plugins are {}).".format(
                ", ".join(unknown), ", ".join(installed) or "none"))
    return sorted(set(providers))


def grant(group, set_name, scope=None, providers=None):
    """
    _function_: `mast.permissions.grant(group, set_name, scope=None,
    providers=None)`

    Give the group `group` the permission set `set_name`. For one of the
    roles that act on targets (`mast-viewer`, `mast-operator`,
    `mast-privileged`), `scope` (`{"targets": [names]}` or `{"fleets":
    [names]}`) is where the group has it, in place of every target, and
    `providers` (a list of the names of plugins; `[]` is core alone) are
    the plugins whose commands it has, in place of all. Granting a set
    that the group has already keeps how it has it, unless `scope` or
    `providers` is given: that one changes. To widen, give `scope` as
    `{"all": True}` (every target) or `providers` as `ALL_PLUGINS`
    (every plugin); None never widens.
    """
    sync_roles()
    with db.session() as session:
        record = _group(session, group)
        _grant(session, group, record, set_name, scope, providers)
        return _group_view(session, record)


def _grant(session, group, record, set_name, scope=None, providers=None):
    """`grant` in the transaction `session`: it checks the scope, the
    plugins and the set before it writes."""
    scope_ids = _binding_scope(scope)
    given_providers = _binding_providers(providers)
    found = _set(session, set_name)
    if (scope_ids is not None or given_providers is not None) and \
            set_name not in roles.BINDABLE:
        raise InvalidRule(
            "A scope and plugins go with {}, not with {}.".format(
                ", ".join(roles.BINDABLE), set_name))
    row = session.get(GroupPermissionSet, (record.id, found.id))
    if row is not None:
        # Not given is not "all": the group keeps what it has
        if scope is None:
            scope_ids = row.scope
        if providers is None:
            given_providers = row.providers
    detail = {"set": set_name}
    if scope_ids is not None:
        detail["scope"] = _scope_names(scope_ids)
    if given_providers is not None:
        detail["providers"] = given_providers
    if row is None:
        session.add(GroupPermissionSet(
            group_id=record.id, set_id=found.id, scope=scope_ids,
            providers=given_providers))
        audit.record("core.group.grant", "group:" + group,
                     session=session, **detail)
    elif (row.scope, row.providers) != (scope_ids, given_providers):
        row.scope, row.providers = scope_ids, given_providers
        audit.record("core.group.grant", "group:" + group,
                     session=session, rebound=True, **detail)
    session.flush()


def revoke(group, set_name):
    """
    _function_: `mast.permissions.revoke(group, set_name)`

    Take the permission set `set_name` from the group `group`.
    """
    sync_roles()
    with db.session() as session:
        record = _group(session, group)
        _revoke(session, group, record, set_name)
        return _group_view(session, record)


def _revoke(session, group, record, set_name):
    found = _set(session, set_name)
    if session.execute(delete(GroupPermissionSet).where(
            GroupPermissionSet.group_id == record.id,
            GroupPermissionSet.set_id == found.id)).rowcount:
        audit.record("core.group.revoke", "group:" + group,
                     session=session, set=set_name)
    session.flush()


def check_members(users):
    """
    _function_: `mast.permissions.check_members(users)`

    Raise `PermissionError` if the groups of one of `users` (names) are
    not changed by hand: those of a user of single sign-on come from the
    identity provider (`mast.auth.sso`).
    """
    from mast.auth.models import User
    from mast.auth.users import normalize
    with db.session(write=False) as session:
        found = session.scalars(select(User.name).where(
            User.name.in_([normalize(u) for u in users]),
            User.sso_issuer.is_not(None)).order_by(User.name)).all()
    if found:
        raise PermissionError(
            "The groups of {} come from the identity provider. Change them "
            "there, or change which group of the provider gives which group "
            "of MAST (mast sso map), or disable the user.".format(
                ", ".join(found)))


def add_member(group, user):
    """
    _function_: `mast.permissions.add_member(group, user)`

    Put the user `user` in the group `group`.
    """
    sync_roles()
    check_members([user])
    with db.session() as session:
        record = _group(session, group)
        _add_member(session, group, record, user)
        return _group_view(session, record)


def _add_member(session, group, record, user):
    user_id = _user_id(session, user)
    if session.get(GroupMember, (record.id, user_id)) is None:
        session.add(GroupMember(group_id=record.id, user_id=user_id))
        audit.record("core.group.add-member", "group:" + group,
                     session=session, user=user)
    session.flush()


def remove_member(group, user):
    """
    _function_: `mast.permissions.remove_member(group, user)`

    Take the user `user` out of the group `group`.
    """
    sync_roles()
    check_members([user])
    with db.session() as session:
        record = _group(session, group)
        _remove_member(session, group, record, user)
        return _group_view(session, record)


def _remove_member(session, group, record, user):
    user_id = _user_id(session, user)
    if session.execute(delete(GroupMember).where(
            GroupMember.group_id == record.id,
            GroupMember.user_id == user_id)).rowcount:
        audit.record("core.group.remove-member", "group:" + group,
                     session=session, user=user)
    session.flush()


def groups_of(user):
    """
    _function_: `mast.permissions.groups_of(user)`

    Return the names of the groups of the user `user`, by name.
    """
    sync_roles()
    with db.session(write=False) as session:
        user_id = _user_id(session, user)
        return list(session.scalars(
            select(UserGroup.name)
            .join(GroupMember, GroupMember.group_id == UserGroup.id)
            .where(GroupMember.user_id == user_id)
            .order_by(UserGroup.name)))


# The roles
# =========

# What sync_roles last made the database agree with, in this process
_synced = {}


def _installed_providers():
    from mast.jobs import registry
    return [p for p in registry.providers() if p != registry.CORE]


def _rule_paths(rules):
    return {rule["path"]: rule for rule in rules or ()}


def sync_roles():
    """
    _function_: `mast.permissions.sync_roles()`

    Make the roles (`mast.permissions.roles`) agree with the commands
    that are installed: make a role that is missing, and rewrite the
    rules of one that differs, each time with an event `core.role.sync`
    (what was added, removed and changed, by path). Return the names of
    the roles that were written now.

    The functions of this module call this before they read the groups
    and the sets, once in a process for each set of installed commands.
    Nobody else writes a role: `update_set` and the others refuse it.
    """
    from mast.jobs import registry
    key = (registry.generation(), tuple(registry.providers()))
    if _synced.get(db.engine()) == key:
        return []
    providers = _installed_providers()
    commands = [command for provider in providers
                for command in registry.commands(provider)]
    wanted = roles.desired(commands, providers)
    written = []
    with db.session() as session:
        for name, (description, rules) in wanted.items():
            stored = _stored([check_rule(rule) for rule in rules])
            record = session.scalars(select(PermissionSet).where(
                PermissionSet.name == name)).first()
            if record is None:
                record = PermissionSet(
                    name=name, description=description, rules=stored,
                    updated_by="mast", updated_at=_now(), managed=True)
                session.add(record)
                session.flush()
                before = []
            elif record.managed and record.rules == stored and \
                    record.description == description:
                continue
            else:
                before = list(record.rules or ())
                record.rules = stored
                record.description = description
                record.managed = True
                record.updated_by = "mast"
                record.updated_at = _now()
            old, new = _rule_paths(before), _rule_paths(stored)
            audit.record(
                "core.role.sync", "permission-set:" + name, session=session,
                principal="mast", rules=len(stored),
                added=sorted(set(new) - set(old)),
                removed=sorted(set(old) - set(new)),
                changed=sorted(path for path in set(old) & set(new)
                               if old[path] != new[path]))
            written.append(name)
    _synced[db.engine()] = key
    return written


# Decisions
# =========


def _in_providers(path, providers):
    """True if a rule at `path` is one of core, of a resource or of one of
    the plugins `providers`."""
    root = path.split("/")[1]
    return root == "core" or root in RESOURCE_ROOTS or root in providers


def _bound(record, scope, providers):
    """`(index, Rule)` for each rule of the set `record` that a group has
    with this binding (see `Binding`): without the rules of the plugins
    that it is not bound to, and with its scope in place of all targets."""
    found = []
    for index, rule in enumerate(_loaded(record.rules)):
        if providers is not None and not _in_providers(rule.path, providers):
            continue
        if scope is not None and rule.scope == {"all": True}:
            rule = Rule(path=rule.path, allow=rule.allow, deny=rule.deny,
                        scope=dict(scope))
        found.append((index, rule))
    return found


def _matches(rows):
    """The `Match`es of `rows`, `(PermissionSet, group name, scope,
    providers)` of the groups of a user (or of one group): the rules of
    each set with each binding once, with the groups that have it so."""
    by_binding = {}
    for record, group, scope, providers in rows:
        key = (record.name, json.dumps(scope, sort_keys=True),
               json.dumps(providers))
        entry = by_binding.setdefault(
            key, (record, scope, providers, []))
        entry[3].append(group)
    found = []
    for key, (record, scope, providers, groups) in sorted(
            by_binding.items(), key=lambda item: item[0]):
        for index, rule in _bound(record, scope, providers):
            found.append(Match(set=record.name, groups=tuple(groups),
                               index=index, rule=rule))
    return found


_ROWS = (select(PermissionSet, UserGroup.name, GroupPermissionSet.scope,
                GroupPermissionSet.providers)
         .join(GroupPermissionSet,
               GroupPermissionSet.set_id == PermissionSet.id)
         .join(UserGroup, UserGroup.id == GroupPermissionSet.group_id))


def rules_of(user):
    """
    _function_: `mast.permissions.rules_of(user)`

    Return every rule that applies to the user `user`, as `Match`es:
    the rules of the permission sets of all their groups, each once for
    each way that a group has the set: with the scope and the plugins of
    its binding (`grant`).
    """
    sync_roles()
    with db.session(write=False) as session:
        user_id = _user_id(session, user)
        rows = session.execute(
            _ROWS.join(GroupMember, GroupMember.group_id == UserGroup.id)
            .where(GroupMember.user_id == user_id)
            .order_by(PermissionSet.name, UserGroup.name)).all()
        return _matches(rows)


def group_rules(group):
    """
    _function_: `mast.permissions.group_rules(group)`

    The `Match`es of the group `group` alone: the rules of a user who is
    only in it (`rules_of`).
    """
    sync_roles()
    with db.session(write=False) as session:
        record = _group(session, group)
        rows = session.execute(
            _ROWS.where(UserGroup.id == record.id)
            .order_by(PermissionSet.name)).all()
        return _matches(rows)


def _covers(scope, target):
    """True if the scope of a rule covers the target (an id and the ids
    of its fleets)."""
    if target is None:
        return True
    if not scope:
        return False
    if scope.get("all"):
        return True
    target_id, fleet_ids = target
    if target_id in scope.get("targets", ()):
        return True
    return bool(set(fleet_ids) & set(scope.get("fleets", ())))


def _target(name):
    """(id, fleet ids) of the target `name`. Raises `UnknownName`."""
    from mast import registry
    found = registry.by_name(name)
    if found is None:
        raise UnknownName("There is no target {}.".format(name))
    fleets = {f.name: f.id for f in registry.fleet_list()}
    return found.id, [fleets[f] for f in found.fleets if f in fleets]


def decide(user, capability, path, target=None, rules=None):
    """
    _function_: `mast.permissions.decide(user, capability, path,
    target=None, rules=None)`

    Return the `Decision` whether the user `user` may use `capability`
    (`r`, `w` or `x`) on `path`, for the target called `target` if
    given. `rules` are the user's `Match`es (`rules_of`), to ask several
    questions at once.
    """
    rules = rules_of(user) if rules is None else rules
    where = None if target is None else _target(target)
    return decide_at(user, capability, path, where, rules, target)


def _covers_resource(kind, scope, where):
    """True if a rule of a resource path with `scope` covers the resource
    `where` of `kind` (see `decide_resource`)."""
    if scope is None or kind == "credentials":
        return True
    if kind == "fleets":
        return _covers_fleet(scope, where)
    return _covers(scope, where if where is not None else (None, ()))


def decide_at(user, capability, path, where, rules, label=None,
              resource=None):
    """
    _function_: `mast.permissions.decide_at(user, capability, path,
    where, rules, label=None, resource=None)`

    `decide` for a target given as `(id, fleet ids)` (or None for no
    target), without asking the registry: for a target that a job
    recorded, which may be gone. `label` is the name of the target in
    the `Decision`. With `resource` (`targets`, `fleets` or
    `credentials`), `path` is the path of that resource and `where` is
    what `decide_resource` says: a rule with no scope applies by its path.
    """
    if capability not in CAPABILITIES:
        raise InvalidRule("A capability is r, w or x, not {!r}".format(
            capability))
    check_path(path)
    if "*" in path:
        raise InvalidRule("A question is about one path, without *.")
    allowed, denied = [], []
    for match in rules:
        rule = match.rule
        if not path_matches(rule.path, path):
            continue
        if resource is not None:
            covers = _covers_resource(resource, rule.scope, where)
            if capability in rule.deny and covers:
                denied.append(match)
            if capability in rule.allow and covers:
                allowed.append(match)
            continue
        if capability in rule.deny and (
                where is None or rule.scope is None
                or _covers(rule.scope, where)):
            denied.append(match)
        if capability in rule.allow and _covers(rule.scope, where):
            allowed.append(match)
    if label is None and where is not None and resource is None:
        label = "target {}".format(where[0])
    return Decision(user=user, capability=capability, path=path,
                    target=label, allowed=bool(allowed) and not denied,
                    allowed_by=tuple(allowed), denied_by=tuple(denied))


def decide_resource(user, capability, kind, name, where=None,
                    rules=None):
    """
    _function_: `mast.permissions.decide_resource(user, capability, kind,
    name, where=None, rules=None)`

    The `Decision` whether `user` may use `capability` on the resource
    `name` of `kind` (`targets`, `fleets` or `credentials`), at
    `mast/KIND/NAME`. A rule with no scope applies by its path alone. A
    rule with a scope applies if it covers `where`: for a target, `(id,
    fleet ids)` of its fleets now (`(None, fleet ids)` for a new target,
    by the fleets that it joins); for a fleet, its id (None for a new
    fleet: only a scope of all covers it). A scope on a rule of a
    credential is ignored.
    """
    if kind not in RESOURCE_PATHS:
        raise ValueError("A resource is targets, fleets or credentials, "
                         "not {!r}".format(kind))
    rules = rules_of(user) if rules is None else rules
    return decide_at(user, capability, RESOURCE_PATHS[kind].format(name),
                     where, rules, label=None, resource=kind)


def resource_of(path):
    """`(kind, name)` if `path` is the path of one target, fleet or
    credential (`mast/targets/dp1`), else None."""
    parts = path.split("/")
    if len(parts) == 3 and parts[0] == "mast" and \
            parts[1] in RESOURCE_PATHS and "*" not in parts[2]:
        return parts[1], parts[2]
    return None


def allowed_targets(user, capability, path, rules=None):
    """
    _function_: `mast.permissions.allowed_targets(user, capability, path,
    rules=None)`

    The ids of the targets on which the user `user` may use `capability`
    on `path`: those that an allow rule scoped to the target, to one of
    its fleets or to all covers, and no denial covers. The one function
    behind who sees which target (`visible_targets`), whose status
    (`mast.status.readable_targets`) and whose crypto data
    (`mast.crypto.posture.readable_targets`) one may read.
    """
    from mast import registry
    rules = rules_of(user) if rules is None else rules
    fleets = {f.name: f.id for f in registry.fleet_list()}
    found = set()
    for target in registry.list_targets():
        where = (target.id, [fleets[f] for f in target.fleets
                             if f in fleets])
        if decide_at(user, capability, path, where, rules,
                     target.name).allowed:
            found.add(target.id)
    return found


def allowed_target_ids(principal, capability, path):
    """
    _function_: `mast.permissions.allowed_target_ids(principal,
    capability, path)`

    `allowed_targets` for the user that `principal` (a
    `mast.jobs.auth.Principal`) acts for; None (every target) for MAST
    itself or no principal.
    """
    if principal is None or getattr(principal, "system", False):
        return None
    return allowed_targets(principal.acts_for, capability, path)


def visible_targets(user, rules=None):
    """
    _function_: `mast.permissions.visible_targets(user, rules=None)`

    The ids of the targets that the user `user` sees in the lists: those
    that an allow rule of `x` on `LIST_TARGETS`, scoped to the target, to
    one of its fleets or to all, covers, and no denial covers (a denial
    with no scope covers every target). A rule with no scope allows
    nothing. Rules on other paths (read-status, commands) make no target
    visible.
    """
    return allowed_targets(user, "x", LIST_TARGETS, rules)


def _covers_fleet(scope, fleet_id):
    if not scope:
        return False
    return bool(scope.get("all")) or fleet_id in scope.get("fleets", ())


def visible_fleets(user, rules=None):
    """
    _function_: `mast.permissions.visible_fleets(user, rules=None)`

    The ids of the fleets that the user `user` sees in the lists: those
    that an allow rule of `x` on `LIST_FLEETS`, scoped to the fleet (by
    name) or to all, covers, and no denial covers (a denial with no scope
    covers every fleet). The members of a visible fleet that a user may
    see are those of `visible_targets`.
    """
    from mast import registry
    rules = rules_of(user) if rules is None else rules
    found = set()
    for fleet in registry.fleet_list():
        allowed = denied = False
        for match in rules:
            rule = match.rule
            if not path_matches(rule.path, LIST_FLEETS):
                continue
            if "x" in rule.deny and (rule.scope is None or _covers_fleet(
                    rule.scope, fleet.id)):
                denied = True
            if "x" in rule.allow and _covers_fleet(rule.scope, fleet.id):
                allowed = True
        if allowed and not denied:
            found.add(fleet.id)
    return found


def _principal_ids(principal, function):
    if principal is None or getattr(principal, "system", False):
        return None
    return function(principal.acts_for)


def visible_target_ids(principal):
    """
    _function_: `mast.permissions.visible_target_ids(principal)`

    `visible_targets` of the user that `principal` (a
    `mast.jobs.auth.Principal`) acts for; None (every target) for MAST
    itself.
    """
    return _principal_ids(principal, visible_targets)


def visible_fleet_ids(principal):
    """
    _function_: `mast.permissions.visible_fleet_ids(principal)`

    `visible_fleets` of the user that `principal` acts for; None (every
    fleet) for MAST itself.
    """
    return _principal_ids(principal, visible_fleets)


def unused_capabilities(rule):
    """
    _function_: `mast.permissions.unused_capabilities(rule)`

    The capabilities that `rule` (a dict or a `Rule`) allows on
    `mast/targets/...` or `mast/fleets/...` and that MAST never checks
    there: `r` and `x` (only `w` is checked on those paths). For a
    warning, not an error.
    """
    path = rule.get("path", "") if isinstance(rule, dict) else rule.path
    allow = rule.get("allow", "") if isinstance(rule, dict) else rule.allow
    parts = str(path).split("/")
    if len(parts) != 3 or parts[0] != "mast" or \
            parts[1] not in ("targets", "fleets"):
        return []
    return [c for c in ("r", "x") if c in (allow or ())]


def unscoped_listing(rule):
    """
    _function_: `mast.permissions.unscoped_listing(rule)`

    True when `rule` (a `Rule` or a dict) allows `x` on `LIST_TARGETS` or
    `LIST_FLEETS` with no scope: it lets one ask for the list, but shows
    nothing in it (`mast permissions add-rule` warns).
    """
    rule = check_rule(rule)
    return rule.scope is None and "x" in rule.allow and any(
        path_matches(rule.path, path) for path in (LIST_TARGETS,
                                                   LIST_FLEETS))


def check_command(user, command_id, targets=()):
    """
    _function_: `mast.permissions.check_command(user, command_id,
    targets=())`

    Return the `Decision`s that running the command `command_id` on
    `targets` (names of targets and fleets) needs: `x`, and `w` for a
    command whose effect is `change`, for each target. The user may run
    it if every one is allowed.
    """
    from mast import registry
    from mast.jobs import registry as commands
    command = commands.resolve(command_id)
    needed = ["x"] + (["w"] if command.effect == "change" else [])
    names = [t.name for t in registry.resolve(list(targets))] \
        if targets else [None]
    rules = rules_of(user)
    return [decide(user, capability, command.path, name, rules)
            for name in names for capability in needed]


def may_run_any(user, provider=None):
    """
    _function_: `mast.permissions.may_run_any(user, provider=None)`

    Return True if a rule of the user allows `x` on the commands of a
    plugin, or on a command of core that runs as a job on targets (mast
    crypto inventory), on some targets: whether the user may run
    anything at all (for the web UI, before it knows the command).
    With `provider`, only the commands of that plugin count: whether the
    page of the plugin is for the user. A role that a group has for other
    plugins gives no rule here.
    """
    if provider is not None:
        return any(_runs_commands(match.rule, provider=provider)
                   for match in rules_of(user))
    core = _core_job_paths()
    return any(_runs_commands(match.rule, core) for match in rules_of(user))


def _core_job_paths():
    """The paths of the commands of core that run as jobs on targets
    (mast crypto inventory): those that Run a command offers."""
    from mast.jobs import registry
    return [command.path for command in registry.commands("core")
            if command.queued and (command.targets or command.needs)
            and not getattr(command, "internal", False)]


def _runs_commands(rule, core=(), provider=None):
    """True if `rule` lets one run a command of a plugin on some targets,
    or one of the commands of core whose paths are `core`. With
    `provider`, a command of that plugin alone."""
    if "x" not in rule.allow or rule.scope is None:
        return False
    root = rule.path.split("/")[1]
    if provider is not None:
        return root == provider
    if root == "core":
        return any(path_matches(rule.path, path) for path in core)
    return root not in RESOURCE_ROOTS


@dataclass(frozen=True)
class SetTemplateInfo(object):
    """
    _class_: `mast.permissions.SetTemplateInfo`

    A template of a permission set that plugin `provider` gives (see
    `mast.plugins.SetTemplate`): `name`, `description` and `rules` (dicts).
    """
    name: str
    provider: str
    description: str
    rules: tuple

    def json(self):
        return {"name": self.name, "provider": self.provider,
                "description": self.description,
                "rules": [dict(rule) for rule in self.rules]}


def templates():
    """
    _function_: `mast.permissions.templates()`

    The templates of permission sets of the installed plugins, by name.
    """
    from mast import plugins
    found = []
    for provider, manifest in sorted(plugins.manifests().items()):
        for item in manifest.templates:
            found.append(SetTemplateInfo(
                name=item.name, provider=provider,
                description=item.description, rules=tuple(item.rules)))
    return sorted(found, key=lambda item: item.name)


def template(name):
    """
    _function_: `mast.permissions.template(name)`

    The `SetTemplateInfo` called `name`. Raises `UnknownName`.
    """
    for item in templates():
        if item.name == name:
            return item
    raise UnknownName("There is no template {} (the templates are {}).".format(
        name, ", ".join(item.name for item in templates()) or "none"))


def set_groups(user, groups):
    """
    _function_: `mast.permissions.set_groups(user, groups)`

    Put the user `user` in exactly the groups `groups`. Raises
    `UnknownName` for a group that does not exist, before it changes
    anything.
    """
    sync_roles()
    wanted = list(dict.fromkeys(groups))
    for group in wanted:
        get_group(group)
    current = groups_of(user)
    if set(current) != set(wanted):
        check_members([user])
    for group in current:
        if group not in wanted:
            remove_member(group, user)
    for group in wanted:
        if group not in current:
            add_member(group, user)
