# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.complete`

The names that the web UI offers as one types (autocomplete): `GET
/api/v1/complete/<source>?q=&targets=`. Each source reads MAST's own
database only (the registry, the users and permissions, the status
detail, the indexes of the plugins) and never logs in to a target, so
that it answers at once.

A source is a function `(principal, query, targets)` that returns names:
`principal` is the user who asks, `query` the text typed so far (it may
be empty), and `targets` the `mast.registry.Target`s that the field is
about (the target bar, the target of the page), or None for every target
that the user sees. A source shows a user only what that user may see:
the others get an empty list, not an error, so that a page stays quiet.

Core gives `target`, `fleet`, `scope` (targets and fleets), `kind`, `user`, `group`, `set`,
`credential`, `command`, `path` and `schedule`. A plugin gives its own
with `Manifest(completions="module:attribute")`, a dict of name to
function; its sources are `provider.name` (`linux.package`).

An input asks with `data-complete="source"` (see `static/js/
complete.js`); an option of a command asks with
`Option(complete="source")`.
"""
import fnmatch

__all__ = ["LIMIT", "sources", "complete", "match", "UnknownSource"]

# The most names that one answer has
LIMIT = 50


class UnknownSource(KeyError):
    """No source has that name."""


def match(names, query, limit=LIMIT):
    """
    _function_: `mast.web.complete.match(names, query, limit=LIMIT)`

    The names that `query` matches, without repeats: those that start
    with it first, then those that have it, each group sorted, case
    ignored. A query with `*` or `?` is a glob. An empty query matches
    every name.
    """
    query = (query or "").strip().lower()
    seen = set()
    unique = []
    for name in names:
        if name is None:
            continue
        name = str(name)
        if name not in seen:
            seen.add(name)
            unique.append(name)
    if not query:
        return sorted(unique, key=str.lower)[:limit]
    if "*" in query or "?" in query:
        return sorted((n for n in unique
                       if fnmatch.fnmatchcase(n.lower(), query)),
                      key=str.lower)[:limit]
    first = sorted((n for n in unique if n.lower().startswith(query)),
                   key=str.lower)
    then = sorted((n for n in unique if query in n.lower()
                   and not n.lower().startswith(query)), key=str.lower)
    return (first + then)[:limit]


def _may(who, action):
    from mast.jobs import auth
    return who is not None and auth.may(who, action)


def _targets(who, query, targets):
    from mast import permissions, registry
    ids = permissions.visible_target_ids(who)
    return [t.name for t in registry.list_targets()
            if ids is None or t.id in ids]


def _fleets(who, query, targets):
    from mast import permissions, registry
    ids = permissions.visible_fleet_ids(who)
    return [f.name for f in registry.fleet_list()
            if ids is None or f.id in ids]


def _scope(who, query, targets):
    """Targets and fleets: what a field that takes either offers."""
    return _targets(who, query, targets) + _fleets(who, query, targets)


def _kinds(who, query, targets):
    from mast import plugins
    return list(plugins.kinds())


def _users(who, query, targets):
    from mast.auth import users
    if not _may(who, "core.list-users"):
        return []
    return [u.name for u in users.list_users()]


def _groups(who, query, targets):
    from mast import permissions
    if not _may(who, "core.list-groups"):
        return []
    return [g.name for g in permissions.list_groups()]


def _sets(who, query, targets):
    from mast import permissions
    if not _may(who, "core.list-permission-sets"):
        return []
    return [s.name for s in permissions.list_sets()]


def _templates(who, query, targets):
    from mast import permissions
    if not _may(who, "core.list-permission-templates"):
        return []
    return [t.name for t in permissions.templates()]


def _credentials(who, query, targets):
    from mast.credentials import store
    if not _may(who, "core.list-credentials"):
        return []
    names = [t.name for t in targets] if targets else None
    return [c.name for c in store.list_credentials(names)]


def _commands(who, query, targets):
    from mast.jobs import registry
    return [c.id for c in registry.commands()]


def _paths(who, query, targets):
    """The permission paths: each command, each provider with `*`, and
    `mast/*`."""
    from mast.jobs import registry
    if not _may(who, "core.list-permission-sets"):
        return []
    paths = ["mast/*"]
    for command in registry.commands():
        paths.append(command.path)
        paths.append(command.path.rsplit("/", 1)[0] + "/*")
    return paths


def _schedules(who, query, targets):
    from mast.jobs import schedules
    if not _may(who, "core.list-schedules"):
        return []
    return [s.name for s in schedules.list_schedules(who)]


CORE = {
    "target": _targets,
    "fleet": _fleets,
    "scope": _scope,
    "kind": _kinds,
    "user": _users,
    "group": _groups,
    "set": _sets,
    "template": _templates,
    "credential": _credentials,
    "command": _commands,
    "path": _paths,
    "schedule": _schedules,
}


def sources():
    """
    _function_: `mast.web.complete.sources()`

    Every source by name: those of core, then `provider.name` for those
    of each plugin (`Manifest.completions`).
    """
    import importlib
    from mast import plugins
    found = dict(CORE)
    for manifest in plugins.manifests().values():
        spec = getattr(manifest, "completions", None)
        if not spec:
            continue
        module, _, attribute = spec.partition(":")
        table = getattr(importlib.import_module(module), attribute)
        for name, function in table.items():
            found["{}.{}".format(manifest.provider, name)] = function
    return found


def _resolve(who, names):
    """The targets that `names` (targets and fleets) stand for, of those
    that `who` sees; None when no name is given."""
    from mast import permissions, registry
    names = [n for n in names if n and n.strip()]
    if not names:
        return None
    ids = permissions.visible_target_ids(who)
    found = []
    for name in names:
        try:
            found.extend(registry.resolve([name]))
        except registry.UnknownName:
            continue
    return [t for t in found if ids is None or t.id in ids]


def complete(who, source, query="", names=(), limit=LIMIT):
    """
    _function_: `mast.web.complete.complete(who, source, query="",
    names=(), limit=LIMIT)`

    The names of `source` that `query` matches, for the user `who`, about
    the targets and fleets `names` (all those that `who` sees when there
    are none). Raises `UnknownSource`.
    """
    function = sources().get(source)
    if function is None:
        raise UnknownSource(source)
    targets = _resolve(who, list(names))
    if targets == []:
        return []
    return match(function(who, query, targets), query, limit)
