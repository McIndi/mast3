# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.permissions.cli`

`mast permissions` and `mast groups`: the permission sets and the
groups of users (see `mast.permissions`).

`mast permissions`:

* `add`, `update`, `remove`, `list`, `show`: The permission sets. A set
is given as a JSON file (`-f`), as a template of a plugin (`--template`,
for a fleet with `--fleet`), or built rule by rule. The roles of MAST
(`mast-viewer`, ...) are listed and shown, and nobody changes them.
* `templates`: The templates of sets that the plugins give.
* `add-rule`, `remove-rule`: One rule of a set.
* `check`: Whether a user may do something, and the rules that decide.
* `effective`: Every rule that applies to a user.

`mast groups`: `add`, `update`, `remove`, `list`, `show`, `grant` and
`revoke` (a permission set: for a role, where and for which plugins),
`add-member` and `remove-member` (a user).

Whoever can run these on the MAST host can read the database, so they
need no login; they are an admin.
"""
import json
import sys

from mast import permissions
from mast.cli import Cli, Option, Params, Table, Text
from mast.jobs.auth import cli_principal
from mast.roots import CORE

__all__ = ["permissions_cli", "groups_cli"]

permissions_cli = Cli(
    description="Manage the permission sets of MAST: rules over the paths "
                "of commands and resources (mast/datapower/get-status, "
                "mast/credentials/dp-reader), with r, w and x.",
    provider=CORE, prog="mast permissions", queued=False)
groups_cli = Cli(
    description="Manage the groups of users of MAST, and the permission "
                "sets that they have.",
    provider=CORE, prog="mast groups", queued=False)


def _fail(message, prog="mast permissions"):
    print("{}: {}".format(prog, message), file=sys.stderr)
    sys.exit(1)


def _do(change, *args, **kwargs):
    from mast import registry
    from mast.jobs import registry as commands
    try:
        return change(*args, **kwargs)
    except (permissions.PermissionError, registry.RegistryError,
            commands.UnknownCommand) as exc:
        _fail(exc)


def _rule_line(number, rule):
    parts = [rule.path]
    if rule.allow:
        parts.append("allow " + "".join(rule.allow))
    if rule.deny:
        parts.append("deny " + "".join(rule.deny))
    scope = rule.json()["scope"] if rule.scope is not None else None
    if scope is not None:
        key = next(iter(scope))
        parts.append("all targets" if key == "all" else "{}: {}".format(
            key, " ".join(scope[key])))
    return "  {}. {}".format(number, ", ".join(parts))


def _show_set(found):
    lines = ["{}{}".format(found.name, ": " + found.description
                           if found.description else "")]
    lines += [_rule_line(n + 1, rule) for n, rule in enumerate(found.rules)]
    if not found.rules:
        lines.append("  no rules")
    lines.append("  groups: {}".format(" ".join(found.groups) or "none"))
    if found.managed:
        lines.append("  a role of MAST: its rules follow the commands that "
                     "are installed, and nobody changes them")
    return "\n".join(lines)


class SetParams(Params):
    name: str = Option(complete="set", short="n", help="The name of the permission set.")


class AddSet(SetParams):
    description: str = Option("", short="d", help="What it is for.")
    file: str | None = Option(
        None, short="f",
        help="A JSON file with the rules: a list of rules, or an object "
             "with \"rules\" (and \"description\"). A rule is {\"path\": "
             "\"mast/datapower/list-*\", \"allow\": [\"r\", \"x\"], "
             "\"scope\": {\"fleets\": [\"lab\"]}}.")
    template: str | None = Option(
        None, complete="template",
        help="Copy the rules of a template that a plugin gives (mast "
             "permissions templates), to change them after.")
    fleet: list[str] = Option(
        complete="fleet", default_factory=list,
        help="With --template: the fleet that the rules apply to, in "
             "place of every target (repeat it for more).")


def _read(path):
    """(rules, description or None) from a JSON file."""
    try:
        with open(path, encoding="utf-8") as fin:
            data = json.load(fin)
    except (OSError, ValueError) as exc:
        _fail("Cannot read {}: {}".format(path, exc))
    if isinstance(data, list):
        return data, None
    if isinstance(data, dict) and isinstance(data.get("rules"), list):
        return data["rules"], data.get("description")
    _fail("{} is a list of rules, or an object with \"rules\".".format(path))


def _from_template(name, fleets):
    """(rules, description) of the template `name`, with the scope of
    `fleets` in place of all targets."""
    found = _do(permissions.template, name)
    rules = []
    for rule in found.rules:
        rule = dict(rule)
        if fleets and rule.get("scope") == {"all": True}:
            rule["scope"] = {"fleets": list(fleets)}
        rules.append(rule)
    return rules, found.description


def _unused(rules):
    """A warning for each rule that allows r or x on a target or a fleet,
    where only w is checked."""
    lines = []
    for rule in rules or ():
        unused = permissions.unused_capabilities(rule)
        if unused:
            lines.append("\nWarning: {} on {} has no effect: on "
                         "mast/targets/NAME and mast/fleets/NAME only w is "
                         "checked. Who sees a target is decided by "
                         "mast/core/list-targets.".format(
                             " and ".join(unused), rule.get("path")))
    return "".join(lines)


@permissions_cli.command("add", effect="change", id="add-permission-set")
def add_set(params: AddSet):
    """Add a permission set, with the rules of a JSON file or none (add
    them with add-rule). It grants nothing until a group has it (mast
    groups grant)."""
    if params.template and params.file:
        _fail("Give --template or -f, not both.")
    if params.fleet and not params.template:
        _fail("--fleet goes with --template: a rule of a file has its own "
              "scope.")
    if params.template:
        rules, description = _from_template(params.template, params.fleet)
    else:
        rules, description = _read(params.file) if params.file \
            else ([], None)
    return Text("Added " + _show_set(_do(
        permissions.add_set, params.name, rules,
        params.description or description or "",
        principal=cli_principal())) + _unused(rules))


class UpdateSet(SetParams):
    description: str | None = Option(None, short="d", help="What it is for.")
    file: str | None = Option(
        None, short="f", help="A JSON file whose rules replace the rules.")


@permissions_cli.command("update", effect="change",
                         id="update-permission-set")
def update_set(params: UpdateSet):
    """Replace the rules of a permission set with those of a JSON file,
    or change its description."""
    rules, description = _read(params.file) if params.file else (None, None)
    return Text("Updated " + _show_set(_do(
        permissions.update_set, params.name, rules,
        params.description if params.description is not None
        else description, principal=cli_principal())) + _unused(rules))


@permissions_cli.command("remove", effect="change",
                         id="remove-permission-set")
def remove_set(params: SetParams):
    """Remove a permission set. The groups that had it no longer do."""
    _do(permissions.remove_set, params.name)
    return Text("Removed the permission set {}.".format(params.name))


@permissions_cli.command("list", effect="read", id="list-permission-sets")
def list_sets(params: Params):
    """List the permission sets: the roles of MAST, and those of the
    admins."""
    return Table(("Name", "Kind", "Rules", "Groups", "Description"),
                 [(s.name, "role" if s.managed else "set", len(s.rules),
                   " ".join(s.groups), s.description)
                  for s in permissions.list_sets()])


@permissions_cli.command("templates", effect="read",
                         id="list-permission-templates")
def list_templates(params: Params):
    """List the templates of permission sets that the plugins give:
    rules to copy into a set of your own (mast permissions add
    --template NAME -n SET)."""
    return Table(("Name", "Plugin", "Rules", "Description"),
                 [(t.name, t.provider, len(t.rules), t.description)
                  for t in permissions.templates()])


@permissions_cli.command("show", effect="read", id="show-permission-set")
def show_set(params: SetParams):
    """Show a permission set: its rules, numbered, and its groups."""
    return Text(_show_set(_do(permissions.get_set, params.name)))


class AddRule(SetParams):
    path: str = Option(complete="path",
        short="p", help="The path: mast/PROVIDER/COMMAND, mast/core/NAME, "
                        "mast/credentials/NAME, mast/targets/NAME or "
                        "mast/fleets/NAME, which may end in *.")
    allow: str = Option("", help="What it allows: some of r, w and x "
                                 "(rx, rwx).")
    deny: str = Option("", help="What it denies, which wins over any "
                                "allow.")
    all_targets: bool = Option(
        False, help="The rule applies to every target.")
    target: list[str] = Option(complete="target",
        default_factory=list, short="t",
        help="A target that the rule applies to.")
    fleet: list[str] = Option(complete="fleet",
        default_factory=list,
        help="A fleet whose targets the rule applies to.")


@permissions_cli.command("add-rule", effect="change",
                         id="add-permission-rule")
def add_rule(params: AddRule):
    """Add a rule to the end of a permission set. A rule that allows a
    command on targets needs a scope (--all-targets, -t or --fleet): one
    without grants no target. So does a rule on mast/core/list-targets or
    mast/core/list-fleets: one without a scope shows nothing in the
    lists (it warns)."""
    scopes = [bool(params.all_targets), bool(params.target),
              bool(params.fleet)]
    if sum(scopes) > 1:
        _fail("Give one scope: --all-targets, -t or --fleet.")
    rule = {"path": params.path, "allow": params.allow, "deny": params.deny}
    if params.all_targets:
        rule["scope"] = {"all": True}
    elif params.target:
        rule["scope"] = {"targets": params.target}
    elif params.fleet:
        rule["scope"] = {"fleets": params.fleet}
    text = "Updated " + _show_set(_do(
        permissions.add_rule, params.name, rule,
        principal=cli_principal()))
    if permissions.unscoped_listing(rule):
        text += ("\nWarning: a rule on mast/core/list-targets or "
                 "mast/core/list-fleets without a scope lets one ask for "
                 "the list, but shows no target or fleet in it. Give "
                 "--all-targets, -t or --fleet.")
    return Text(text + _unused([rule]))


class RemoveRule(SetParams):
    number: int = Option(short="r", help="The number of the rule (show).")


@permissions_cli.command("remove-rule", effect="change",
                         id="remove-permission-rule")
def remove_rule(params: RemoveRule):
    """Remove a rule of a permission set, by its number."""
    return Text("Updated " + _show_set(_do(
        permissions.remove_rule, params.name, params.number,
        principal=cli_principal())))


class Check(Params):
    user: str = Option(complete="user", short="u", help="The user.")
    path: str | None = Option(
        None, complete="path", short="p", help="The path to ask about, without *.")
    capability: str = Option(
        "x", short="c", help="With --path: r, w or x.")
    command: str | None = Option(
        None, complete="command", help="A command id (datapower.save): x, and w for one that "
                   "changes.")
    appliances: list[str] = Option(
        default_factory=list, short="a",
        help="A target or a fleet that the question is about.")


def _resource_decision(user, capability, kind, name):
    from mast import registry
    where = None
    fleets = {f.name: f.id for f in registry.fleet_list()}
    if kind == "targets":
        record = registry.by_name(name)
        where = (None, []) if record is None else (
            record.id, [fleets[f] for f in record.fleets if f in fleets])
    elif kind == "fleets":
        where = fleets.get(name)
    return permissions.decide_resource(user, capability, kind, name, where)


@permissions_cli.command("check", effect="read", id="check-permission")
def check(params: Check):
    """Say whether a user may do something, and which rules decide: a
    capability on a path (--path, -c), or running a command (--command)
    on targets (-a)."""
    if bool(params.path) == bool(params.command):
        _fail("Give --path or --command.")
    if params.command:
        decisions = _do(permissions.check_command, params.user,
                        params.command, params.appliances)
    elif permissions.resource_of(params.path) and not params.appliances:
        # A target, a fleet or a credential: its rules apply by their
        # path, and a scoped one by the resource (mast.registry.auth)
        kind, name = permissions.resource_of(params.path)
        decisions = [_do(_resource_decision, params.user, params.capability,
                         kind, name)]
    else:
        from mast import registry
        names = [t.name for t in _do(registry.resolve, params.appliances)] \
            if params.appliances else [None]
        rules = _do(permissions.rules_of, params.user)
        decisions = [_do(permissions.decide, params.user, params.capability,
                         params.path, name, rules) for name in names]
    lines = [("allowed: " if d.allowed else "denied: ") + d.reason
             for d in decisions]
    verdict = all(d.allowed for d in decisions)
    lines.append("{} {}.".format(params.user, "may" if verdict else
                                 "may not"))
    return Text("\n".join(lines))


class UserParams(Params):
    user: str = Option(complete="user", short="u", help="The user.")


@permissions_cli.command("effective", effect="read",
                         id="show-effective-permissions")
def effective(params: UserParams):
    """Show every rule that applies to a user: of each permission set of
    each of their groups."""
    groups = _do(permissions.groups_of, params.user)
    matches = _do(permissions.rules_of, params.user)
    rows = [(m.set, " ".join(m.groups), m.index + 1,
             _rule_line(m.index + 1, m.rule).split(". ", 1)[1])
            for m in matches]
    if not rows:
        return Text("{} is in {} and has no rules.".format(
            params.user, " ".join(groups) or "no group"))
    return Table(("Set", "Groups", "Rule", "What"), rows)


class GroupParams(Params):
    name: str = Option(complete="group", short="n", help="The name of the group.")


def _binding_text(binding):
    """How a group has a role: `mast-operator (datapower; fleet lab)`."""
    parts = []
    if binding.providers is not None:
        parts.append("plugins: " + (", ".join(binding.providers)
                                    or "core only"))
    if binding.scope:
        key = next(iter(binding.scope))
        parts.append("{}: {}".format(key, " ".join(binding.scope[key])))
    return "{} ({})".format(binding.set, "; ".join(parts))


def _sets_text(found):
    bound = {b.set: b for b in found.bindings}
    return " ".join(_binding_text(bound[name]) if name in bound else name
                    for name in found.sets) or "none"


def _show_group(found):
    return "{}{}\n  sets: {}\n  members: {}".format(
        found.name, ": " + found.description if found.description else "",
        _sets_text(found), " ".join(found.members) or "none")


def _gdo(change, *args, **kwargs):
    try:
        return change(*args, **kwargs)
    except permissions.PermissionError as exc:
        _fail(exc, "mast groups")


class AddGroup(GroupParams):
    description: str = Option("", short="d", help="What it is for.")
    set: list[str] = Option(
        default_factory=list, short="s",
        help="A permission set that it has.")


@groups_cli.command("add", effect="change", id="add-group")
def add_group(params: AddGroup):
    """Add a group of users, with permission sets."""
    return Text("Added " + _show_group(_gdo(
        permissions.add_group, params.name, params.description,
        params.set)))


class UpdateGroup(GroupParams):
    description: str = Option(short="d", help="What it is for.")


@groups_cli.command("update", effect="change", id="update-group")
def update_group(params: UpdateGroup):
    """Change the description of a group."""
    return Text("Updated " + _show_group(_gdo(
        permissions.update_group, params.name, params.description)))


@groups_cli.command("remove", effect="change", id="remove-group")
def remove_group(params: GroupParams):
    """Remove a group. Its users and permission sets stay."""
    _gdo(permissions.remove_group, params.name)
    return Text("Removed the group {}.".format(params.name))


@groups_cli.command("list", effect="read", id="list-groups")
def list_groups(params: Params):
    """List the groups, their permission sets and members."""
    return Table(("Name", "Sets", "Members", "Description"),
                 [(g.name, _sets_text(g), " ".join(g.members),
                   g.description) for g in permissions.list_groups()])


@groups_cli.command("show", effect="read", id="show-group")
def show_group(params: GroupParams):
    """Show a group."""
    return Text(_show_group(_gdo(permissions.get_group, params.name)))


class GroupSet(GroupParams):
    set: str = Option(complete="set", short="s", help="The permission set.")


class GrantSet(GroupSet):
    fleet: list[str] = Option(
        complete="fleet", default_factory=list,
        help="For a role: the fleet that the group has it for, in place of "
             "every target (repeat it for more).")
    target: list[str] = Option(
        complete="target", default_factory=list, short="t",
        help="For a role: the target that the group has it for (repeat it "
             "for more).")
    provider: list[str] = Option(
        default_factory=list,
        help="For a role: the plugin whose commands the group has, in "
             "place of every plugin (repeat it for more).")
    core_only: bool = Option(
        False, help="For a role: the commands of core alone, no plugin.")
    all_targets: bool = Option(
        False, help="For a role that the group has already: every target "
                    "again, in place of its fleets or targets.")
    all_plugins: bool = Option(
        False, help="For a role that the group has already: every plugin "
                    "again, in place of the ones that it has.")


@groups_cli.command("grant", effect="change", id="grant-permission-set")
def grant(params: GrantSet):
    """Give a group a permission set. For mast-viewer, mast-operator and
    mast-privileged, say where (--fleet or -t, in place of every target)
    and which plugins (--provider, or --core-only): `mast groups grant
    -n lab-ops -s mast-operator --fleet lab --provider linux`. To change
    how a group has a role, grant it again with the new scope or plugins:
    what you leave out stays as it is. To widen a group that has a role,
    say so: --all-targets or --all-plugins."""
    if params.fleet and params.target:
        _fail("Give --fleet or -t, not both.", "mast groups")
    if params.provider and params.core_only:
        _fail("Give --provider or --core-only, not both.", "mast groups")
    if params.all_targets and (params.fleet or params.target):
        _fail("Give --all-targets or --fleet or -t, not both.",
              "mast groups")
    if params.all_plugins and (params.provider or params.core_only):
        _fail("Give --all-plugins or --provider or --core-only, not "
              "both.", "mast groups")
    scope = ({"fleets": params.fleet} if params.fleet else
             {"targets": params.target} if params.target else
             {"all": True} if params.all_targets else None)
    providers = (
        [] if params.core_only else params.provider or
        (permissions.ALL_PLUGINS if params.all_plugins else None))
    return Text("Updated " + _show_group(_gdo(
        permissions.grant, params.name, params.set, scope=scope,
        providers=providers)))


@groups_cli.command("revoke", effect="change", id="revoke-permission-set")
def revoke(params: GroupSet):
    """Take a permission set from a group."""
    return Text("Updated " + _show_group(_gdo(
        permissions.revoke, params.name, params.set)))


class GroupUser(GroupParams):
    user: str = Option(complete="user", short="u", help="The user.")


@groups_cli.command("add-member", effect="change", id="add-group-member")
def add_member(params: GroupUser):
    """Put a user in a group."""
    return Text("Updated " + _show_group(_gdo(
        permissions.add_member, params.name, params.user)))


@groups_cli.command("remove-member", effect="change",
                    id="remove-group-member")
def remove_member(params: GroupUser):
    """Take a user out of a group."""
    return Text("Updated " + _show_group(_gdo(
        permissions.remove_member, params.name, params.user)))
