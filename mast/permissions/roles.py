# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.permissions.roles`

The roles of MAST: five permission sets that MAST makes and keeps, named
`mast-viewer`, `mast-operator`, `mast-privileged`, `mast-auditor` and
`mast-admin`. They are `managed`: `mast.permissions.sync_roles` writes
their rules from the commands that are installed, and an admin cannot
change them. The prefix `mast-` is reserved for them.

| Role | What it has |
|---|---|
| `mast-viewer` | The read-only views of core, and the commands of plugins whose `access` is `read` |
| `mast-operator` | The viewer, the jobs one submitted, the crypto inventory and probe, the commands whose `access` is `sensitive` (they read what can be a secret) and those whose `access` is `change` |
| `mast-privileged` | The commands whose `access` is `privileged`: a shell, or the way MAST gets into its hosts |
| `mast-auditor` | The audit trail, and the lists of users, groups, sets, credentials, tokens and configuration; with the viewer |
| `mast-admin` | The identities, permissions, targets, fleets, credentials, schedules and jobs of core, and every command of every plugin |

The access of a command (`mast.cli.ACCESSES`) says which role has it. A
group has a role the way it has any permission set (`mast groups
grant`), and for the three roles that act on targets (`BINDABLE`) the
grant can also name a scope (targets or fleets, in place of all targets)
and the plugins whose commands the group gets (`[]` is core only).
Kubernetes (aggregated ClusterRoles) and AWS (managed policies) have the
same idea: the roles follow the commands, and a person says where.
"""

__all__ = ["PREFIX", "ROLES", "BINDABLE", "GROUPS", "ALL", "desired",
           "is_role", "description"]

PREFIX = "mast-"
VIEWER, OPERATOR, PRIVILEGED, AUDITOR, ADMIN = (
    PREFIX + name for name in ("viewer", "operator", "privileged",
                               "auditor", "admin"))
ROLES = (VIEWER, OPERATOR, PRIVILEGED, AUDITOR, ADMIN)
# The roles that a grant may give a scope and plugins
BINDABLE = (VIEWER, OPERATOR, PRIVILEGED)
# The group that MAST makes for each role (without the prefix)
GROUPS = {role: role[len(PREFIX):] for role in ROLES}
ALL = {"all": True}

_DESCRIPTIONS = {
    VIEWER: "Read the non-secret operational views of MAST: the jobs, the "
            "workers, the schedules, the targets and fleets, their status, "
            "the plugins and the crypto posture, and run the commands of "
            "plugins that only read.",
    OPERATOR: "Everything of the viewer, and cancel the jobs that one "
              "submitted, take the crypto inventory, probe TLS, read what "
              "can be a secret (files, backups, logs) and run the commands "
              "of plugins that change targets. Not a shell, nor the key "
              "that MAST logs in with: that is mast-privileged.",
    PRIVILEGED: "Open a shell on a target, and change how MAST logs in to "
                "its hosts: the commands of plugins whose access is "
                "privileged.",
    AUDITOR: "Read, export and check the audit trail; read every job; and "
             "list the users, groups, permission sets, credentials, tokens "
             "and configuration. With the viewer, an auditor reads MAST "
             "without being an admin.",
    ADMIN: "Manage the identities, the permissions, the targets, the "
           "fleets, the credentials, the schedules and the jobs of core, "
           "read every job, schedule work that runs as any user, and run "
           "every command of every plugin.",
}

# The commands of core that a viewer runs and reads
_VIEWER_COMMANDS = (
    "list-jobs", "show-job", "follow-job", "list-workers", "list-schedules",
    "show-target", "list-plugins", "list-kinds", "crypto-posture",
    "crypto-rules", "crypto-exceptions", "crypto-export", "list-status",
    "show-status", "status-history", "export-status", "list-monitoring")

_AUDITOR_READ = ("read-audit", "show-audit", "verify-audit", "export-audit")
_AUDITOR_RUN = (
    "list-users", "list-tokens", "list-groups", "show-group",
    "list-permission-sets", "list-permission-templates",
    "show-permission-set", "check-permission", "show-effective-permissions", "list-credentials", "show-credential",
    "list-credential-uses", "credential-audit", "list-config")

_CORE = "mast/core/"


def _rule(path, allow, scope=None):
    rule = {"path": path, "allow": list(allow)}
    if scope is not None:
        rule["scope"] = dict(scope)
    return rule


def _listing():
    # Which targets and fleets the lists show
    return [_rule(_CORE + "list-targets", "x", ALL),
            _rule(_CORE + "list-fleets", "x", ALL)]


def _viewer_core():
    return ([_rule(_CORE + name, "rx") for name in _VIEWER_COMMANDS]
            + [_rule(_CORE + "read-status", "r", ALL)]
            + _listing()
            + [_rule(_CORE + "crypto-inventory", "r", ALL),
               _rule(_CORE + "crypto-probe", "r", ALL),
               _rule("mast/targets/*", "r"),
               _rule("mast/fleets/*", "r")])


def _operator_core():
    return [_rule(_CORE + "cancel-own-job", "x"),
            _rule(_CORE + "crypto-inventory", "x", ALL),
            _rule(_CORE + "crypto-probe", "x", ALL)]


def _auditor_core():
    return ([_rule(_CORE + name, "rx") for name in _AUDITOR_READ]
            + [_rule(_CORE + "read-all-jobs", "r")]
            + [_rule(_CORE + name, "x") for name in _AUDITOR_RUN])


def _admin_core():
    return [_rule(_CORE + "*", "rwx", ALL),
            _rule("mast/credentials/*", "rwx", ALL),
            _rule("mast/targets/*", "rwx", ALL),
            _rule("mast/fleets/*", "rwx", ALL),
            _rule("mast/users/*", "x")]


# The capabilities that a role has on the commands of a plugin of each
# access
_PLUGIN = {
    VIEWER: {"read": "rx"},
    OPERATOR: {"read": "rx", "sensitive": "rx", "change": "rwx"},
    PRIVILEGED: {"privileged": "rwx"},
}


def _plugin_rules(role, commands):
    wanted = _PLUGIN[role]
    return [_rule(command.path, wanted[command.access_level], ALL)
            for command in sorted(commands, key=lambda c: c.path)
            if command.access_level in wanted]


def desired(commands, providers):
    """
    _function_: `mast.permissions.roles.desired(commands, providers)`

    The rules of each role, as `{role: (description, [rule dicts])}`, for
    these commands of plugins (`mast.cli.Command`s) and these providers
    of plugins. A plugin that is not installed has no rule; the rules
    follow when it is installed (`mast.permissions.sync_roles`).
    """
    viewer = _viewer_core() + _plugin_rules(VIEWER, commands)
    found = {
        VIEWER: viewer,
        OPERATOR: viewer + _operator_core()
        + _plugin_rules(OPERATOR, commands),
        PRIVILEGED: _listing() + _plugin_rules(PRIVILEGED, commands),
        AUDITOR: _auditor_core() + viewer,
        ADMIN: _admin_core() + [
            _rule("mast/{}/*".format(provider), "rwx", ALL)
            for provider in sorted(providers)],
    }
    return {role: (_DESCRIPTIONS[role], found[role]) for role in ROLES}


def is_role(name):
    """
    _function_: `mast.permissions.roles.is_role(name)`

    True if `name` is one of the roles of MAST.
    """
    return name in ROLES


def description(role):
    """The description of `role`."""
    return _DESCRIPTIONS[role]
