# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.registry.auth`

Who may change which target, fleet or credential: one rule for the web
UI, the API and the command line.

A change needs two permissions, and both must allow it:

1. the command, as for any action of core: `x` and `w` on
`mast/core/update-fleet` (`mast.jobs.auth.authorize`);
2. `w` on the path of each resource that the change touches:
`mast/targets/NAME`, `mast/fleets/NAME` or `mast/credentials/NAME`
(`mast.permissions.decide_resource`).

| Change | Needs `w` on |
|---|---|
| Add a target T (in fleets F) | T, and each F |
| Change, extend, trust, pin, review, unpin or remove T | T |
| Rename T to U | T and U |
| Add a fleet F (with members M) | F, and each M |
| Change or remove F | F |
| Add or remove members M of F | F, and each M added or removed |
| Add, change, replace, rename or remove a credential C | C |
| Bind C to targets or fleets | C, and each target or fleet newly bound |

Adding a target to a fleet changes who may act on it, so it is a change
to the target too. A target that the user may not see is "not there"
(`Unseen`), before any permission is checked, so that a refusal does not
say that it exists. MAST itself (`SYSTEM`) may change everything.
"""
from mast import permissions
from mast.jobs import auth as jobs_auth
from mast.jobs.auth import Denied, Forbidden

__all__ = ["Unseen", "authorize_change", "authorize_resources", "keep_hidden",
           "visible_names",
           "may_change"]


class Unseen(LookupError):
    """A target that the user may not see: answered as one that is not
    there."""


def _valid(name):
    """A name that can be a segment of a path. One that cannot is not a
    name of the registry either, which refuses it with its own message."""
    return bool(name) and bool(permissions._SEGMENT.match(name)) and \
        "*" not in name


def _fleet_ids():
    from mast import registry
    return {f.name: f.id for f in registry.fleet_list()}


def authorize_resources(principal, *, targets=(), new_targets=(),
                        fleets=(), new_fleets=(), credentials=(),
                        new_target_fleets=(), renames=()):
    """
    _function_: `mast.registry.auth.authorize_resources(principal, *,
    targets=(), new_targets=(), fleets=(), new_fleets=(), credentials=(),
    new_target_fleets=(), renames=())`

    Raise `Denied` unless `principal` has `w` on every resource path: the
    existing `targets` and `fleets` (names), the `new_targets` and
    `new_fleets` that the change makes, and the `credentials`. A new
    target is scoped by `new_target_fleets`, the fleets that it joins.
    `renames` are `(old, new)` names of targets: the new name needs `w`
    too, scoped as the target that it names.
    Raise `Unseen` for an existing target that the principal may not
    see. Names that are not registered are left to the registry, which
    says so. Every refusal is in one message.
    """
    if principal is None or not isinstance(principal, jobs_auth.Principal):
        raise Denied("there is no identity of MAST")
    if principal.system:
        return None
    from mast import registry
    user = principal.acts_for
    rules = permissions.rules_of(user)
    fleet_ids = _fleet_ids()
    visible = permissions.visible_target_ids(principal)
    decisions = []
    for name in dict.fromkeys(targets):
        record = registry.by_name(name)
        if record is None:
            continue
        if visible is not None and record.id not in visible:
            raise Unseen("There is no target {}.".format(name))
        where = (record.id, [fleet_ids[f] for f in record.fleets
                             if f in fleet_ids])
        decisions.append((record.name, permissions.decide_resource(
            user, "w", "targets", record.name, where, rules)))
    for old, new in renames:
        record = registry.by_name(old)
        if record is None or not _valid(new):
            continue
        where = (record.id, [fleet_ids[f] for f in record.fleets
                             if f in fleet_ids])
        decisions.append((new, permissions.decide_resource(
            user, "w", "targets", new, where, rules)))
    joins = [fleet_ids[f] for f in new_target_fleets if f in fleet_ids]
    for name in dict.fromkeys(new_targets):
        if not _valid(name):
            continue
        decisions.append((name, permissions.decide_resource(
            user, "w", "targets", name, (None, joins), rules)))
    for name in dict.fromkeys(fleets):
        if name not in fleet_ids:
            continue
        decisions.append((name, permissions.decide_resource(
            user, "w", "fleets", name, fleet_ids[name], rules)))
    for name in dict.fromkeys(new_fleets):
        if not _valid(name):
            continue
        decisions.append((name, permissions.decide_resource(
            user, "w", "fleets", name, None, rules)))
    for name in dict.fromkeys(credentials):
        if not _valid(name):
            continue
        decisions.append((name, permissions.decide_resource(
            user, "w", "credentials", name, None, rules)))
    refused = [(name, d) for name, d in decisions if not d.allowed]
    if not refused:
        return None
    exc = Denied("{} may not change {}: {}".format(
        principal.name, ", ".join(name for name, _ in refused),
        "; ".join("w on {} is not allowed (mast permissions check -u {} "
                  "-p {} -c w)".format(d.path, user, d.path)
                  for _, d in refused)))
    _record(principal, [d.path for _, d in refused], exc)
    raise exc


def keep_hidden(principal, current, members):
    """
    _function_: `mast.registry.auth.keep_hidden(principal, current,
    members)`

    The members to set on a fleet when `principal` gives its whole list
    `members`: those, and the members of `current` that the principal
    may not see. A user does not see them (a fleet lists only the
    targets that its reader may see), so leaving them out of the list
    neither removes them nor says that they exist.
    """
    from mast import registry
    members = list(members)
    visible = permissions.visible_target_ids(principal)
    if visible is None:
        return members
    given = set(members)
    for name in current:
        if name in given:
            continue
        record = registry.by_name(name)
        if record is not None and record.id not in visible:
            members.append(name)
    return members


def visible_names(principal, names):
    """
    _function_: `mast.registry.auth.visible_names(principal, names)`

    The target names of `names` that `principal` may see, in order.
    """
    from mast import registry
    visible = permissions.visible_target_ids(principal)
    if visible is None:
        return list(names)
    found = []
    for name in names:
        record = registry.by_name(name)
        if record is not None and record.id in visible:
            found.append(name)
    return found


def _record(principal, paths, exc):
    """Record the refused change in the audit trail."""
    if jobs_auth._asking.get():
        return
    try:
        from mast import audit
        audit.record("core.permission.deny", "resource:" + paths[0],
                     audit.DENIED, principal=principal.name,
                     paths=paths, reason=str(exc))
    except Exception:
        # The refusal stands without its event
        pass


def authorize_change(principal, action, **resources):
    """
    _function_: `mast.registry.auth.authorize_change(principal, action,
    **resources)`

    Raise `Denied` unless `principal` may run the core action `action`
    (`core.update-fleet`) and has `w` on every resource that it touches
    (`authorize_resources`, with the same keywords).
    """
    jobs_auth.authorize(principal, action)
    return authorize_resources(principal, **resources)


def may_change(principal, action=None, **resources):
    """
    _function_: `mast.registry.auth.may_change(principal, action=None,
    **resources)`

    True if `authorize_change` (or only `authorize_resources`, without an
    `action`) lets `principal` make the change: for what a page shows.
    """
    token = jobs_auth._asking.set(True)
    try:
        if action is not None:
            jobs_auth.authorize(principal, action)
        authorize_resources(principal, **resources)
    except (Forbidden, Unseen):
        return False
    finally:
        jobs_auth._asking.reset(token)
    return True
