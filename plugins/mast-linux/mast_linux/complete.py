# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.complete`

The names that the web UI offers as one types in a field about Linux
hosts (`mast.web.complete`): the users, groups, packages, services and
listening ports of the newest index snapshot of each host. A user gets
the names of a host only if they may run the search of the index that
shows them (`linux.find-user` for the users, and so on), as the Linux
index page asks. Nothing logs in to a host.

`SOURCES` is the `Manifest.completions` of the plugin: `linux.user`,
`linux.group`, `linux.package`, `linux.service` and `linux.port`.
"""

__all__ = ["SOURCES"]


def _hosts(who, targets, command):
    from mast import permissions, registry
    from mast_linux.index import _may_run
    found = targets if targets is not None else registry.list_targets()
    visible = permissions.visible_target_ids(who)
    return [t for t in found if registry.is_a(t, "linux") and
            (visible is None or t.id in visible) and
            _may_run(who, command, t)]


def _names(who, targets, command, pick):
    from mast.jobs import db
    from mast_linux.index import newest
    hosts = _hosts(who, targets, command)
    if not hosts:
        return []
    names = []
    with db.session(write=False) as session:
        for snapshot in newest(session, [t.id for t in hosts]).values():
            names.extend(pick(snapshot))
    return names


def users(who, query, targets):
    return _names(who, targets, "linux.find-user",
                  lambda s: [u.name for u in s.users])


def groups(who, query, targets):
    return _names(who, targets, "linux.find-group",
                  lambda s: [g.name for g in s.groups])


def packages(who, query, targets):
    return _names(who, targets, "linux.find-package",
                  lambda s: [p.name for p in s.packages])


def services(who, query, targets):
    return _names(who, targets, "linux.find-service",
                  lambda s: [v.name for v in s.services])


def ports(who, query, targets):
    return _names(who, targets, "linux.find-port",
                  lambda s: [str(p.get("port")) for p in s.listening or []
                             if p.get("port") is not None])


SOURCES = {
    "user": users,
    "group": groups,
    "package": packages,
    "service": services,
    "port": ports,
}
