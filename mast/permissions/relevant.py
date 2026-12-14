# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.permissions.relevant`

Which permissions matter for one target or one fleet (P2 of the 4.0.0
plan): what one can do with it, and for each thing the most specific
rule that allows it, the groups that grant it today and, for a user,
whether they may.

`for_target(name)` and `for_fleet(name)` return `Need`s:

| Action | Path | Capability |
|---|---|---|
| See it in the lists | `mast/core/list-targets` (`list-fleets`) | `x` |
| Read its status and history | `mast/core/read-status` | `r` |
| Read its crypto inventory | `mast/core/crypto-inventory` | `r` |
| Change how it is polled (a fleet) | `mast/core/manage-monitoring` | `w` |
| Each command that takes its kind | `mast/PROVIDER/COMMAND` | `x`, and `w` if it changes |
| Each stored credential bound to it | `mast/credentials/NAME` | `x` |
| Change it (with the commands of core) | `mast/targets/NAME` (`mast/fleets/NAME`) | `w` |

The scope of each rule is the target (`{"targets": [NAME]}`) or the fleet
(`{"fleets": [NAME]}`); a rule on the path of the target or the fleet
itself needs none (`mast.registry.auth`). An admin widens a segment to `*` to cover more:
`mast/linux/*` for every command of Linux.

`mast targets permissions`, `mast fleets permissions`, `GET
/api/v1/targets/<name>/permissions` and the Permissions view of the page
of a target or a fleet show them. The commands of Run a command use the
same decisions (`commands_for`).
"""
from dataclasses import dataclass, field

from mast import permissions
from mast.permissions import LIST_FLEETS, LIST_TARGETS, Match

__all__ = ["Need", "for_target", "for_fleet", "asked", "commands_for",
           "grants_of",
           "READ_STATUS", "CRYPTO_INVENTORY", "MANAGE_MONITORING"]

READ_STATUS = "mast/core/read-status"
CRYPTO_INVENTORY = "mast/core/crypto-inventory"
MANAGE_MONITORING = "mast/core/manage-monitoring"


@dataclass(frozen=True)
class Need(object):
    """
    _class_: `mast.permissions.relevant.Need`

    One thing that one can do with a target or a fleet: `action` (what,
    in words), `kind` (`core`, `command`, `terminal` or `credential`),
    the most specific rule that allows it (`path`, `capabilities`,
    `scope`), the `groups` whose sets allow it today, and with a user,
    `allowed` and `reason` (the rule that decides).
    """
    action: str
    kind: str
    path: str
    capabilities: tuple
    scope: dict
    command: str = None
    groups: tuple = ()
    allowed: bool = None
    reason: str = None
    denied: tuple = field(default=())

    def rule(self):
        """The rule, as `mast permissions add` and the editor of a set
        take it."""
        rule = {"path": self.path, "allow": list(self.capabilities)}
        if self.scope:
            rule["scope"] = {key: value if key == "all" else list(value)
                             for key, value in self.scope.items()}
        return rule

    def command_line(self, set_name="SET"):
        """The line of `mast permissions add-rule` that adds the rule to
        the set `set_name`."""
        if not self.scope:
            return "mast permissions add-rule -n {} -p {} --allow {}".format(
                set_name, self.path, "".join(self.capabilities))
        (key, names), = self.scope.items()
        if key == "all":
            where = "--all-targets"
        else:
            flag = "-t" if key == "targets" else "--fleet"
            where = " ".join("{} {}".format(flag, name) for name in names)
        return "mast permissions add-rule -n {} -p {} --allow {} {}".format(
            set_name, self.path, "".join(self.capabilities), where)

    def json(self):
        data = {"action": self.action, "kind": self.kind,
                "path": self.path, "capabilities": list(self.capabilities),
                "command": self.command, "rule": self.rule(),
                "command_line": self.command_line(),
                "groups": list(self.groups)}
        if self.allowed is not None:
            data["allowed"] = self.allowed
            data["reason"] = self.reason
        return data


def _group_rules():
    """{group: [Match]}: the rules of the sets of each group, as the
    rules of a user who is only in that group."""
    sets = {found.name: found for found in permissions.list_sets()}
    found = {}
    for group in permissions.list_groups():
        matches = []
        for set_name in group.sets:
            info = sets.get(set_name)
            if info is None:
                continue
            matches.extend(Match(set=set_name, groups=(group.name,),
                                 index=index, rule=rule)
                           for index, rule in enumerate(info.rules))
        found[group.name] = matches
    return found


def _allowed(user, capabilities, path, where, rules, label):
    resource = permissions.resource_of(path)
    kind = None
    if resource is not None and resource[0] in ("targets", "fleets"):
        # As mast.registry.auth decides: a fleet by its id
        kind = resource[0]
        if kind == "fleets" and where is not None:
            where = where[1][0] if where[1] else None
    decisions = [permissions.decide_at(user, capability, path, where, rules,
                                       label, resource=kind)
                 for capability in capabilities]
    return all(d.allowed for d in decisions), decisions


def grants_of(path, capabilities, where, label, groups=None):
    """
    _function_: `mast.permissions.relevant.grants_of(path, capabilities,
    where, label, groups=None)`

    The names of the groups whose sets allow every one of `capabilities`
    on `path` at `where` (`(target id, fleet ids)`, as
    `mast.permissions.decide_at` takes it), with no denial among them.
    `groups` is `{group: [Match]}`, to ask several questions at once.
    """
    groups = _group_rules() if groups is None else groups
    return tuple(name for name, rules in sorted(groups.items())
                 if _allowed(name, capabilities, path, where, rules,
                             label)[0])


def _needed(command):
    return ("w", "x") if command.effect == "change" else ("x",)


def _terminals():
    """The ids of the commands whose jobs record a session of the
    Terminal page (`mast.terminal.shell.Shell.command`)."""
    from mast.terminal import shell
    return {found.command for found in shell.shells().values()
            if found.command}


def _commands(fits):
    """The commands that take a target (by kind or by capability) and
    that `fits(command)` takes: those of the web UI, the interactive ones
    and those of the Terminal page; not those that MAST runs itself."""
    from mast.jobs import registry
    terminals = _terminals()
    return [command for command in registry.commands()
            if (not getattr(command, "internal", False)
                or command.id in terminals)
            and (command.targets or command.needs) and fits(command)]


def _is_terminal(command):
    return getattr(command, "interactive", False) or \
        getattr(command, "internal", False)


def _needs(scope, commands, credentials, fleet=False):
    noun = "fleet" if fleet else "target"
    found = [
        Need("See it in the lists", "core",
             LIST_FLEETS if fleet else LIST_TARGETS, ("x",), scope),
        Need("Read its status and its history", "core", READ_STATUS,
             ("r",), scope),
        Need("Read its crypto inventory", "core", CRYPTO_INVENTORY, ("r",),
             scope),
    ]
    if fleet:
        found.append(Need("Change how the {} is polled".format(noun), "core",
                          MANAGE_MONITORING, ("w",), scope))
    for command in commands:
        if getattr(command, "internal", False):
            action = "Open a terminal on it (the Terminal page)"
        elif getattr(command, "interactive", False):
            action = "Open a shell: " + command.invocation
        else:
            action = "Run " + command.invocation
        found.append(Need(
            action, "terminal" if _is_terminal(command) else "command",
            command.path, _needed(command), scope, command=command.id))
    for name in credentials:
        found.append(Need("Use the credential " + name, "credential",
                          "mast/credentials/" + name, ("x",), scope))
    return found


def _change(noun, name):
    """Changing the target or the fleet itself: w on its path, with the
    command of core (mast.registry.auth)."""
    path = (permissions.FLEET_PATH if noun == "fleet" else
            permissions.TARGET_PATH).format(name)
    return Need("Change the {} (and the {})".format(
        noun, "targets in it" if noun == "fleet" else "fleets it is in"),
        "core", path, ("w",), None)


def _decide(needs, where, label, user=None, groups=None):
    groups = _group_rules() if groups is None else groups
    rules = permissions.rules_of(user) if user is not None else None
    done = []
    for need in needs:
        granted = grants_of(need.path, need.capabilities, where, label,
                            groups)
        allowed = reason = None
        if rules is not None:
            allowed, decisions = _allowed(user, need.capabilities, need.path,
                                          where, rules, label)
            failed = [d for d in decisions if not d.allowed]
            reason = (failed[0] if failed else decisions[-1]).reason
        done.append(Need(need.action, need.kind, need.path,
                         need.capabilities, need.scope, need.command,
                         granted, allowed, reason))
    return done


def _where(target):
    from mast import registry
    fleets = {f.name: f.id for f in registry.fleet_list()}
    return target.id, [fleets[f] for f in target.fleets if f in fleets]


def for_target(name, user=None):
    """
    _function_: `mast.permissions.relevant.for_target(name, user=None)`

    The `Need`s of the target `name`, each with the groups that grant
    it, and with `user`, whether that user may. Raises
    `mast.permissions.UnknownName` for a target that does not exist.
    """
    from mast import registry
    from mast.credentials import store
    target = registry.by_name(name)
    if target is None:
        raise permissions.UnknownName("There is no target {}.".format(name))
    scope = {"targets": [target.name]}
    commands = _commands(lambda c: registry.accepts(target, c.targets,
                                                    c.needs))
    credentials = [c.name for c in store.list_credentials([target.name])]
    needs = _needs(scope, commands, credentials) + [
        _change("target", target.name)]
    return _decide(needs, _where(target), target.name, user)


def for_fleet(name, user=None):
    """
    _function_: `mast.permissions.relevant.for_fleet(name, user=None)`

    The `Need`s of the fleet `name`: as `for_target`, scoped to the
    fleet, with the commands that take its kind, and changing how it is
    polled. A rule scoped to the fleet covers each of its members.
    """
    from mast import registry
    from mast.credentials import store
    from mast.jobs import registry as commands_registry
    fleet = registry.fleet_by_name(name)
    if fleet is None:
        raise permissions.UnknownName("There is no fleet {}.".format(name))
    scope = {"fleets": [fleet.name]}
    commands = _commands(
        lambda c: fleet.kind in commands_registry.accepted_kinds(c))
    credentials = [c.name for c in store.list_credentials([fleet.name])] \
        if fleet.members else []
    needs = _needs(scope, commands, credentials, True) + [
        _change("fleet", fleet.name)]
    # As mast.status.monitoring decides for a fleet: no target id, the
    # fleet's id
    return _decide(needs, (None, [fleet.id]), fleet.name, user)


def commands_for(user, names):
    """
    _function_: `mast.permissions.relevant.commands_for(user, names)`

    `{command id: (allowed, Need)}` for every command that a user can
    run: for one that takes targets, allowed when the user `user` may
    run it on every target in `names` (names of targets and fleets;
    unknown ones are left out), and the `Need` scoped to those targets. With no
    names, such a command is allowed when some rule allows it on some
    target. A command that takes no target is decided without one.
    """
    from mast import registry
    from mast.jobs import registry as commands_registry
    rules = permissions.rules_of(user)
    targets = {}
    for name in names:
        try:
            # A fleet is its members
            for target in registry.resolve([name]):
                targets[target.id] = target
        except registry.RegistryError:
            continue
    targets = list(targets.values())
    places = [(_where(t), t.name) for t in targets]
    answer = {}
    for command in commands_registry.commands():
        if getattr(command, "internal", False):
            continue
        capabilities = _needed(command)
        takes = bool(command.targets or command.needs)
        if takes and places:
            allowed = all(_allowed(user, capabilities, command.path, where,
                                   rules, label)[0]
                          for where, label in places)
            scope = {"targets": [t.name for t in targets]}
        elif takes:
            # Each capability from some rule scoped to targets, as the
            # rules of a user add up (x from one, w from another)
            allowed = all(any(
                capability in m.rule.allow and m.rule.scope
                and permissions.path_matches(m.rule.path, command.path)
                for m in rules) for capability in capabilities)
            scope = {"all": True}
        else:
            allowed = _allowed(user, capabilities, command.path, None,
                               rules, None)[0]
            scope = None
        answer[command.id] = (bool(allowed), Need(
            "Run " + command.invocation, "command", command.path,
            capabilities, scope, command=command.id))
    return answer


def asked(principal, what, name, user=None):
    """
    _function_: `mast.permissions.relevant.asked(principal, what, name,
    user=None)`

    `for_target` (`what` is `"target"`) or `for_fleet` (`"fleet"`), for
    `principal` (a `mast.jobs.auth.Principal`): only for a target or a
    fleet that it sees in the lists, else `mast.permissions.UnknownName`
    as for one that does not exist. Whether a user may: the principal's
    own user by default; another `user` needs what the checker of
    permissions needs (`core.check-permission`), else
    `mast.jobs.auth.Forbidden`.
    """
    from mast import registry
    from mast.jobs.auth import authorize
    system = principal is None or getattr(principal, "system", False)
    if what == "target":
        found = registry.by_name(name)
        visible = permissions.visible_target_ids(principal)
    else:
        found = registry.fleet_by_name(name)
        visible = permissions.visible_fleet_ids(principal)
    if found is None or (visible is not None and found.id not in visible):
        raise permissions.UnknownName("There is no {} {}.".format(what, name))
    if user and (system or user != principal.acts_for):
        authorize(principal, "core.check-permission")
    elif not system:
        user = principal.acts_for
    function = for_target if what == "target" else for_fleet
    return function(found.name, user)
