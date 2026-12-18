# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Core revision 0018: five managed roles replace the groups of the
plugins (`mast.permissions.roles`).

The tables: `permission_sets.managed`, and `scope` and `providers` of
`group_permission_sets` (what a group has of a role: where, and for
which plugins). The table `plugin_groups` goes.

The data: the groups `viewer`, `auditor` and `admin` get the role of
their name, `operator` gets `mast-operator` for core alone (it keeps what
it had, which was no command of a plugin), and the new group
`privileged` gets `mast-privileged`. The groups of the plugins map:

| Group | After |
|---|---|
| datapower-reader, linux-reader | `mast-viewer` for the plugin |
| datapower-operator, linux-operator | `mast-operator` and `mast-privileged` for the plugin |
| linux-files, linux-accounts, linux-packages, linux-network | `mast-viewer` for linux, and the old set stays, as a set of the admin's own |

A set whose rules are those that MAST made is replaced by the role. A set
that differs was changed by an admin: it stays attached, as it was, so
that nobody loses what the admin gave. A group of a plugin with no
member (and no single sign-on mapping) is removed. Each changed group is
an event `core.roles.migrate` of the audit trail. The roles get the
commands of the plugins when MAST first reads the permissions
(`mast.permissions.sync_roles`).

The downgrade changes the tables back and puts the old sets of core
back as they were seeded; it is for development homes: the groups of the
plugins are not made again."""
import hashlib
import importlib.util
import json
import os
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

from mast.jobs.models import UTCDateTime

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None

_sets = sa.table(
    "permission_sets", sa.column("id", sa.Integer),
    sa.column("name", sa.String), sa.column("description", sa.Text),
    sa.column("rules", sa.JSON), sa.column("updated_by", sa.String),
    sa.column("updated_at", UTCDateTime), sa.column("managed", sa.Boolean))
_groups = sa.table("user_groups", sa.column("id", sa.Integer),
                   sa.column("name", sa.String),
                   sa.column("description", sa.Text))
_links = sa.table(
    "group_permission_sets", sa.column("group_id", sa.Integer),
    sa.column("set_id", sa.Integer),
    sa.column("scope", sa.JSON(none_as_null=True)),
    sa.column("providers", sa.JSON(none_as_null=True)))
_members = sa.table("group_members", sa.column("group_id", sa.Integer),
                    sa.column("user_id", sa.Integer))
_maps = sa.table("sso_group_maps", sa.column("group_id", sa.Integer))

ALL = {"all": True}
CORE = "mast/core/"


def _rule(path, allow, scope=None):
    rule = {"path": path, "allow": list(allow)}
    if scope is not None:
        rule["scope"] = dict(scope)
    return rule


# The core rules of the roles when this revision was written (what
# mast.permissions.roles gives for core; the roles of the plugins come
# from sync_roles)
_VIEWER = ([_rule(CORE + name, "rx") for name in (
    "list-jobs", "show-job", "follow-job", "list-workers", "list-schedules",
    "show-target", "list-plugins", "list-kinds", "crypto-posture",
    "crypto-rules", "crypto-exceptions", "crypto-export", "list-status",
    "show-status", "status-history", "export-status", "list-monitoring")]
    + [_rule(CORE + "read-status", "r", ALL),
       _rule(CORE + "list-targets", "x", ALL),
       _rule(CORE + "list-fleets", "x", ALL),
       _rule(CORE + "crypto-inventory", "r", ALL),
       _rule(CORE + "crypto-probe", "r", ALL),
       _rule("mast/targets/*", "r"), _rule("mast/fleets/*", "r")])
_OPERATOR = _VIEWER + [_rule(CORE + "cancel-own-job", "x"),
                       _rule(CORE + "crypto-inventory", "x", ALL),
                       _rule(CORE + "crypto-probe", "x", ALL)]
_PRIVILEGED = [_rule(CORE + "list-targets", "x", ALL),
               _rule(CORE + "list-fleets", "x", ALL)]
_AUDITOR = ([_rule(CORE + name, "rx") for name in (
    "read-audit", "show-audit", "verify-audit", "export-audit")]
    + [_rule(CORE + "read-all-jobs", "r")]
    + [_rule(CORE + name, "x") for name in (
        "list-users", "list-tokens", "list-groups", "show-group",
        "list-permission-sets", "show-permission-set", "check-permission",
        "show-effective-permissions", "list-credentials", "show-credential",
        "list-credential-uses", "credential-audit", "list-config")]
    + _VIEWER)
_ADMIN = [_rule(CORE + "*", "rwx", ALL), _rule("mast/credentials/*", "rwx", ALL),
          _rule("mast/targets/*", "rwx", ALL),
          _rule("mast/fleets/*", "rwx", ALL), _rule("mast/users/*", "x")]

ROLES = {
    "mast-viewer": ("Read the non-secret operational views of MAST, and run "
                    "the commands of plugins that only read.", _VIEWER),
    "mast-operator": ("Everything of the viewer, and run the commands of "
                      "plugins that change targets.", _OPERATOR),
    "mast-privileged": ("Open a shell on a target, and change how MAST logs "
                        "in to its hosts.", _PRIVILEGED),
    "mast-auditor": ("Read the audit trail, with the viewer.", _AUDITOR),
    "mast-admin": ("Manage MAST, and run every command of every plugin.",
                   _ADMIN),
}

# The groups of MAST and the role that each gets: (role, providers)
CORE_GROUPS = {
    "viewer": ("mast-viewer", None),
    "operator": ("mast-operator", []),
    "privileged": ("mast-privileged", None),
    "auditor": ("mast-auditor", None),
    "admin": ("mast-admin", None),
}


def _earlier(name):
    """A module of the earlier revisions, by its file name."""
    here = os.path.dirname(os.path.abspath(__file__))
    spec = importlib.util.spec_from_file_location(
        "mast_core_" + name, os.path.join(here, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _old_core():
    """The rules of the sets viewer, operator, admin and auditor as 0001
    and 0011 made them: {name: rules}."""
    seed = _earlier("0001_core").SEED
    found = {name: seed[name][1] for name in ("viewer", "operator", "admin")}
    found["auditor"] = _earlier("0011_auditor").RULES
    return found


def _all(path, allow):
    return {"path": "mast/{}".format(path), "allow": list(allow),
            "scope": ALL}


_LISTING = [_rule(CORE + "list-targets", "x", ALL),
            _rule(CORE + "list-fleets", "x", ALL)]

# The groups of the plugins as the plugins made them (the lists of the
# plugin groups of rc homes), with the roles that replace them:
# {group: (rules, [(role, provider)])}
_DP_READ = (
    "cert-audit", "cert-file-audit", "check-connectivity",
    "check-credentials", "collect-crypto", "collect-index", "collect-status",
    "copy-directory", "display-ethernet-interface", "display-routing-table",
    "export", "fetch-logs", "get-config", "get-encrypted-filesystem",
    "get-error-reports", "get-file", "get-filestore", "get-network",
    "get-status", "get-temporary-filesystem", "list-checkpoints",
    "list-domains", "list-groups", "list-host-aliases", "list-objects",
    "list-probes", "list-rbm-fallback", "list-secondary-addresses",
    "list-static-hosts", "list-static-routes", "list-users", "normal-backup",
    "object-audit", "tcp-connection-test", "test-connectivity", "xor")
_LINUX_READ = (
    "check-connectivity", "check-credentials", "check-index",
    "collect-crypto", "collect-index", "compare-hosts", "find-group",
    "find-package", "find-port", "find-service", "find-user", "get-firewall",
    "get-interfaces", "get-network", "get-status", "index-changes",
    "list-authorized-keys", "list-files", "list-groups", "list-hosts-entries",
    "list-packages", "list-services", "list-updates", "list-users",
    "tcp-connection-test")
_LINUX_FILE_READS = ("get-file", "get-directory", "fetch-logs", "backup",
                     "get-diag-info", "check-paths")
_LINUX_FILES = ("set-file", "copy-file", "del-file", "create-dir", "restore",
                "predeploy", "deploy", "postdeploy")
_LINUX_ACCOUNTS = (
    "add-user", "del-user", "lock-user", "unlock-user", "change-password",
    "force-change-password", "set-shell", "add-authorized-key",
    "del-authorized-key", "add-group", "del-group", "add-group-member",
    "del-group-member", "set-user-groups")
_LINUX_PACKAGES = (
    "install-package", "remove-package", "update-package", "apply-updates",
    "start-service", "stop-service", "restart-service", "enable-service",
    "disable-service")
_LINUX_NETWORK = (
    "add-address", "del-address", "add-route", "del-route",
    "add-hosts-entry", "del-hosts-entry", "flush-dns-cache", "allow-port",
    "del-firewall-rule", "enable-firewall", "disable-firewall")

OLD_PLUGIN_GROUPS = {
    "datapower-reader": (
        [_all("datapower/" + name, "rx") for name in _DP_READ] + _LISTING,
        [("mast-viewer", "datapower")]),
    "datapower-operator": (
        [_all("datapower/*", "rwx")] + _LISTING,
        [("mast-operator", "datapower"), ("mast-privileged", "datapower")]),
    "linux-reader": (
        [_all("linux/*", "r")] + [_all("linux/" + name, "x")
                                  for name in _LINUX_READ] + _LISTING,
        [("mast-viewer", "linux")]),
    "linux-operator": (
        [_all("linux/*", "rwx")] + _LISTING,
        [("mast-operator", "linux"), ("mast-privileged", "linux")]),
    "linux-files": (
        [_all("linux/" + name, "rx") for name in _LINUX_FILE_READS]
        + [_all("linux/" + name, "rwx") for name in _LINUX_FILES] + _LISTING,
        [("mast-viewer", "linux")]),
    "linux-accounts": (
        [_all("linux/" + name, "rwx") for name in _LINUX_ACCOUNTS] + _LISTING,
        [("mast-viewer", "linux")]),
    "linux-packages": (
        [_all("linux/" + name, "rwx") for name in _LINUX_PACKAGES] + _LISTING,
        [("mast-viewer", "linux")]),
    "linux-network": (
        [_all("linux/" + name, "rwx") for name in _LINUX_NETWORK] + _LISTING,
        [("mast-viewer", "linux")]),
}


def _normal(rules):
    """The rules of a set in a form that compares: the order of the rules
    and of their capabilities does not matter."""
    if isinstance(rules, str):
        rules = json.loads(rules)
    return sorted(json.dumps({
        "path": rule["path"], "allow": sorted(rule.get("allow") or ()),
        "deny": sorted(rule.get("deny") or ()),
        "scope": rule.get("scope")}, sort_keys=True)
        for rule in rules or ())


def _id(connection, table, name):
    return connection.execute(sa.select(table.c.id).where(
        table.c.name == name)).scalar()


def _link(connection, group_id, set_id, providers=None):
    row = connection.execute(sa.select(_links.c.providers).where(
        _links.c.group_id == group_id, _links.c.set_id == set_id)).first()
    if row is None:
        connection.execute(_links.insert().values(
            group_id=group_id, set_id=set_id, scope=None,
            providers=providers))
    else:
        connection.execute(_links.update().where(
            _links.c.group_id == group_id, _links.c.set_id == set_id)
            .values(providers=providers))


def _free_name(connection, name):
    """`name-custom`, or `name-custom-2` and so on, the first that no set
    has."""
    free, number = name + "-custom", 1
    while _id(connection, _sets, free) is not None:
        number += 1
        free = "{}-custom-{}".format(name, number)
    return free


def _keep_custom(connection):
    """A set that an admin made with the name of a role is not the role:
    it gets a free name and stays as it was, with its rules and its groups."""
    for name in ROLES:
        row = connection.execute(sa.select(_sets.c.id).where(
            _sets.c.name == name)).first()
        if row is None:
            continue
        free = _free_name(connection, name)
        connection.execute(_sets.update().where(_sets.c.id == row[0])
                           .values(name=free, managed=False))
        _audit_target(connection, "permission-set:" + name,
                      renamed_to=free)


def _roles(connection):
    """Make the roles, with the rules of core: {name: id}."""
    _keep_custom(connection)
    found = {}
    now = datetime.now(timezone.utc)
    for name, (description, rules) in ROLES.items():
        row = connection.execute(sa.select(_sets.c.id).where(
            _sets.c.name == name)).first()
        values = dict(description=description, rules=rules,
                      updated_by="mast", updated_at=now, managed=True)
        if row is None:
            connection.execute(_sets.insert().values(name=name, **values))
        else:
            connection.execute(_sets.update().where(
                _sets.c.id == row[0]).values(**values))
        found[name] = _id(connection, _sets, name)
    return found


def _attached(connection, group_id):
    return {row.name: row.id for row in connection.execute(
        sa.select(_sets.c.id, _sets.c.name).join(
            _links, _links.c.set_id == _sets.c.id)
        .where(_links.c.group_id == group_id))}


def _unedited(connection, set_id, frozen):
    row = connection.execute(sa.select(_sets.c.rules).where(
        _sets.c.id == set_id)).first()
    return row is not None and _normal(row[0]) == _normal(frozen)


def _audit(connection, group, **detail):
    _audit_target(connection, "group:" + group, **detail)


_events = sa.table(
    "audit_events", sa.column("id", sa.Integer),
    sa.column("at", UTCDateTime), sa.column("principal", sa.String),
    sa.column("source", sa.String), sa.column("address", sa.String),
    sa.column("action", sa.String), sa.column("object", sa.String),
    sa.column("outcome", sa.String), sa.column("detail", sa.JSON),
    sa.column("prev_hash", sa.String), sa.column("hash", sa.String))
_head = sa.table("audit_head", sa.column("id", sa.Integer),
                 sa.column("hash", sa.String),
                 sa.column("event_id", sa.Integer))


def _audit_target(connection, target, **detail):
    """Chain an event `core.roles.migrate` after the newest one. It does
    not use mast.audit or its models: a migration must not change when
    the code does. The hash is that of mast.audit.digest as of this
    revision: sha256(prev_hash + the canonical JSON of the event)."""
    # A new home has no user: it has nothing to report, as its groups
    # were never changed
    if not connection.execute(sa.text("SELECT 1 FROM users")).first():
        return
    head = connection.execute(sa.select(_head.c.hash).where(
        _head.c.id == 1)).first()
    prev = head[0] if head else "0" * 64
    at = datetime.now(timezone.utc)
    # As the database gives it back, so that the hash is the same
    detail = json.loads(json.dumps(detail, sort_keys=True))
    text = json.dumps({
        "at": at.isoformat(), "principal": "mast", "source": "system",
        "address": None, "action": "core.roles.migrate",
        "object": target[:255], "outcome": "ok", "detail": detail},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256((prev + text).encode("ascii")).hexdigest()
    connection.execute(_events.insert().values(
        at=at, principal="mast", source="system", address=None,
        action="core.roles.migrate", object=target[:255], outcome="ok",
        detail=detail, prev_hash=prev, hash=digest))
    event_id = connection.execute(sa.select(_events.c.id).where(
        _events.c.hash == digest)).scalar()
    if head:
        connection.execute(_head.update().where(_head.c.id == 1).values(
            hash=digest, event_id=event_id))
    else:
        connection.execute(_head.insert().values(
            id=1, hash=digest, event_id=event_id))


def _old_descriptions():
    """The descriptions that 0001 and 0011 gave to the stock groups."""
    seed = _earlier("0001_core").SEED
    found = {name: seed[name][0] for name in ("viewer", "operator", "admin")}
    found["auditor"] = _earlier("0011_auditor").DESCRIPTION
    return found


def _describe(connection, group, group_id, role):
    """A stock group that still has its old description gets that of its
    role: the old text of the operator said that a plugin needs a set."""
    if connection.execute(sa.select(_groups.c.description).where(
            _groups.c.id == group_id)).scalar() == _old_descriptions().get(
            group):
        connection.execute(_groups.update().where(
            _groups.c.id == group_id).values(description=ROLES[role][0]))


def _privileged(connection, role):
    """The group of the role `mast-privileged`: `privileged` if there is
    none of that name (or MAST made it, and it has the role), else
    `privileged-managed` (or `privileged-managed-2` and so on): (name,
    id)."""
    name, number = "privileged", 1
    while True:
        group_id = _id(connection, _groups, name)
        if group_id is None:
            connection.execute(_groups.insert().values(
                name=name, description=ROLES[role][0]))
            return name, _id(connection, _groups, name)
        if _attached(connection, group_id).get(role) is not None:
            return name, group_id
        number += 1
        name = "privileged-managed" + (
            "" if number == 2 else "-{}".format(number - 1))


def _core_groups(connection, role_ids, old):
    for group, (role, providers) in CORE_GROUPS.items():
        group_id = _id(connection, _groups, group)
        if group == "privileged":
            # The name is new in this revision: a group that has it is
            # the admin's own (a team that approves changes), and does
            # not get the role. The managed group has a free name
            group, group_id = _privileged(connection, role)
        elif group_id is None:
            # An admin removed it: not made again
            continue
        attached = _attached(connection, group_id)
        detached, kept = [], []
        for name, rules in old.items():
            if group == name or (group == "auditor" and name == "viewer"):
                if name in attached:
                    if _unedited(connection, attached[name], rules):
                        detached.append(name)
                    else:
                        kept.append(name)
        for name in detached:
            connection.execute(_links.delete().where(
                _links.c.group_id == group_id,
                _links.c.set_id == attached[name]))
        _link(connection, group_id, role_ids[role], providers)
        _describe(connection, group, group_id, role)
        _audit(connection, group, bound=[{
            "set": role, "providers": providers}], detached=detached,
            kept=kept)


def _plugin_groups(connection, role_ids):
    for group, (rules, bindings) in OLD_PLUGIN_GROUPS.items():
        group_id = _id(connection, _groups, group)
        if group_id is None:
            continue
        members = connection.execute(sa.select(sa.func.count()).select_from(
            _members).where(_members.c.group_id == group_id)).scalar()
        mapped = connection.execute(sa.select(sa.func.count()).select_from(
            _maps).where(_maps.c.group_id == group_id)).scalar()
        attached = _attached(connection, group_id)
        if not members and not mapped:
            connection.execute(_links.delete().where(
                _links.c.group_id == group_id))
            connection.execute(_groups.delete().where(
                _groups.c.id == group_id))
            _audit(connection, group, removed=True,
                   detached=sorted(attached))
            continue
        detached, kept = [], []
        for name, set_id in sorted(attached.items()):
            # The old set of the group goes if MAST made it and the role
            # replaces it. It stays if an admin changed it, and if the
            # role does not have what it gives (linux-files and the
            # others). Any other set stays
            if name == group and group not in _STAYS and _unedited(
                    connection, set_id, rules):
                connection.execute(_links.delete().where(
                    _links.c.group_id == group_id,
                    _links.c.set_id == set_id))
                detached.append(name)
            else:
                kept.append(name)
        bound = []
        for role, provider in bindings:
            row = connection.execute(sa.select(_links.c.providers).where(
                _links.c.group_id == group_id,
                _links.c.set_id == role_ids[role])).first()
            have = list(row[0]) if row and row[0] is not None else []
            _link(connection, group_id, role_ids[role],
                  sorted(set(have) | {provider}))
            bound.append({"set": role, "providers": [provider]})
        _audit(connection, group, bound=bound, detached=detached, kept=kept)


# The groups whose old set stays attached: it is a set of the admin's own
# from now on (linux-files and the others: the roles do not have what it
# gives; the readers: they read files and logs, which the viewer does not,
# as their access is sensitive)
_STAYS = ("datapower-reader", "linux-reader", "linux-files",
          "linux-accounts", "linux-packages", "linux-network")


def _tidy(connection):
    """Remove the old sets of the plugins that nobody has any more and
    that nobody changed, and make the others the admin's own."""
    for group, (rules, _) in OLD_PLUGIN_GROUPS.items():
        set_id = _id(connection, _sets, group)
        if set_id is None:
            continue
        used = connection.execute(sa.select(sa.func.count()).select_from(
            _links).where(_links.c.set_id == set_id)).scalar()
        if not used and _unedited(connection, set_id, rules):
            connection.execute(_sets.delete().where(_sets.c.id == set_id))
        else:
            connection.execute(_sets.update().where(
                _sets.c.id == set_id, _sets.c.updated_by.like("plugin:%"))
                .values(updated_by="mast"))


def upgrade():
    op.add_column("permission_sets", sa.Column(
        "managed", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("group_permission_sets", sa.Column(
        "scope", sa.JSON(none_as_null=True), nullable=True))
    op.add_column("group_permission_sets", sa.Column(
        "providers", sa.JSON(none_as_null=True), nullable=True))
    connection = op.get_bind()
    role_ids = _roles(connection)
    _core_groups(connection, role_ids, _old_core())
    _plugin_groups(connection, role_ids)
    _tidy(connection)
    # The old sets of core that nobody has any more are gone with the
    # groups that had them
    for name, rules in _old_core().items():
        set_id = _id(connection, _sets, name)
        if set_id is None:
            continue
        used = connection.execute(sa.select(sa.func.count()).select_from(
            _links).where(_links.c.set_id == set_id)).scalar()
        if not used and _unedited(connection, set_id, rules):
            connection.execute(_sets.delete().where(_sets.c.id == set_id))
    op.drop_table("plugin_groups")


def downgrade():
    connection = op.get_bind()
    op.create_table(
        "plugin_groups",
        sa.Column("name", sa.String(64), primary_key=True),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("made_at", UTCDateTime, nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("kept_by_admin", sa.Boolean(), nullable=False,
                  server_default=sa.false()))
    # The roles go, with what they were bound to; the old sets of core
    # come back as they were seeded, and the groups have them
    managed = [row.id for row in connection.execute(sa.select(_sets.c.id)
               .where(_sets.c.managed == True))]  # noqa: E712
    if managed:
        connection.execute(_links.delete().where(
            _links.c.set_id.in_(managed)))
        connection.execute(_sets.delete().where(_sets.c.id.in_(managed)))
    now = datetime.now(timezone.utc)
    seed = _earlier("0001_core").SEED
    old = {name: (seed[name][0], seed[name][1])
           for name in ("viewer", "operator", "admin")}
    old["auditor"] = (_earlier("0011_auditor").DESCRIPTION,
                      _earlier("0011_auditor").RULES)
    for name, (description, rules) in old.items():
        if _id(connection, _sets, name) is None:
            connection.execute(_sets.insert().values(
                name=name, description=description, rules=rules,
                updated_by="mast", updated_at=now, managed=False))
        group_id = _id(connection, _groups, name)
        if group_id is None:
            continue
        for set_name in (("viewer", "auditor") if name == "auditor"
                         else (name,)):
            set_id = _id(connection, _sets, set_name)
            if set_id is not None:
                _link(connection, group_id, set_id)
    with op.batch_alter_table("group_permission_sets") as batch:
        batch.drop_column("providers")
        batch.drop_column("scope")
    with op.batch_alter_table("permission_sets") as batch:
        batch.drop_column("managed")
