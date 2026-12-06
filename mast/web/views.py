# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.views`

The views of the plugins (`mast.plugins.View`) in the web UI: the same
table for one target (its page), for the members of a fleet (the fleet's
page) and for every target that the user sees (the plugin's page). Only
the scope differs, so the three agree.

* `applicable(principal, names, provider=None)`: the views that have
rows for the targets and fleets `names` (every target the user sees when
there are none), as dicts for a page.
* `table(principal, provider, name, names, query)`: the rows of one view
as JSON, with its actions (`mast.plugins.Action`) and which of them the
user may use, over the table and in each row.
* `near(principal, part, names)`: the actions of the plugins that go next
to a part of core's pages (`network.listening`).

`GET /api/v1/views?targets=` and `GET /api/v1/views/<provider>/<name>?
targets=&q=` (see `mast.web.api`) give them to `static/js/views.js`.
"""
import importlib
import re
import string

__all__ = ["UnknownView", "applicable", "table", "near", "scope",
           "plugin_page"]


class UnknownView(KeyError):
    """No plugin has a view of that name."""


def _function(spec):
    module, _, attribute = spec.partition(":")
    return getattr(importlib.import_module(module), attribute)


def _may(who, command, names):
    from mast.jobs import auth
    if who is None:
        return False
    if getattr(who, "system", False):
        return True
    return auth.may(who, command, targets=list(names))


def scope(who, names):
    """
    _function_: `mast.web.views.scope(principal, names)`

    The `mast.registry.Target`s that `names` (targets and fleets) stand
    for, of those that the user sees: every one they see when `names` is
    empty. A name they cannot see, or that is not registered, is left
    out.
    """
    from mast import permissions, registry
    ids = permissions.visible_target_ids(who)
    names = [n.strip() for n in names if n and n.strip()]
    if names:
        found = []
        for name in names:
            try:
                found.extend(registry.resolve([name]))
            except registry.UnknownName:
                continue
    else:
        found = registry.list_targets()
    seen = set()
    unique = []
    for target in found:
        if target.id not in seen and (ids is None or target.id in ids):
            seen.add(target.id)
            unique.append(target)
    return unique


def _targets_of(who, view, targets):
    """The targets of the scope that the view is about and that the user
    may see its rows of (`View.requires`: a command, or `cap:path`)."""
    from mast import permissions, registry
    targets = [t for t in targets
               if any(registry.is_a(t, kind) for kind in view.kinds)]
    capability, sep, path = view.requires.partition(":")
    if sep and path.startswith("mast/"):
        allowed = permissions.allowed_target_ids(who, capability, path)
        return [t for t in targets if allowed is None or t.id in allowed]
    return [t for t in targets if _may(who, view.requires, [t.name])]


def _find(provider, name):
    from mast import plugins
    for owner, view in plugins.views():
        if owner == provider and view.name == name:
            return view
    raise UnknownView("{}/{}".format(provider, name))


def applicable(who, names, provider=None):
    """
    _function_: `mast.web.views.applicable(principal, names,
    provider=None)`

    The views (of `provider`, or of every plugin) that have rows for some
    target of `names` that the user may see them of, in the order of the
    plugins, as dicts: `provider`, `name`, `title`, `help`, `search`,
    `plugin` (the title of the plugin).
    """
    from mast import plugins
    targets = scope(who, names)
    titles = {p: m.title for p, m in plugins.manifests().items()}
    found = []
    for owner, view in plugins.views():
        if provider is not None and owner != provider:
            continue
        if _targets_of(who, view, targets):
            found.append({"provider": owner, "name": view.name,
                          "title": view.title, "help": view.help,
                          "search": view.search,
                          "complete": view.complete,
                          "plugin": titles.get(owner, owner)})
    return found


class _Row(string.Formatter):
    """`"{key}"` in the values of an action of a row: the cell `key` of
    the row; nothing else of format() (no attributes, no indexes)."""

    def get_field(self, field_name, args, kwargs):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field_name):
            raise KeyError(field_name)
        return kwargs.get(field_name, ""), field_name


def _one(formatter, value, row):
    if not isinstance(value, str):
        return value
    try:
        return formatter.vformat(value, (), row)
    except (KeyError, ValueError):
        return value


def _filled(values, row):
    formatter = _Row()
    out = {}
    for key, value in (values or {}).items():
        out[key] = ([_one(formatter, v, row) for v in value]
                    if isinstance(value, list) else
                    _one(formatter, value, row))
    return out


def _fits(when, cells):
    """Whether a row has the values that an action wants (`Action.when`)."""
    return all(str(cells.get(key, "")) in {str(v) for v in values}
               for key, values in (when or {}).items())


def table(who, provider, name, names, query=""):
    """
    _function_: `mast.web.views.table(principal, provider, name, names,
    query="")`

    The view `provider`/`name` for the scope `names`, as JSON: `title`,
    `help`, `search`, `columns` (`[{key, title}]`), `rows` (`[{target,
    cells, actions}]`: `actions` are the indexes of the row actions that
    the user may use on it, with their values filled in), `notes`,
    `targets` (the names of the targets with rows) and `actions` (`[{
    command, label, values, row, allowed}]`: an action over the table is
    allowed if the user may run it on every one of those targets). The
    view's function raises `ValueError` for a search that it cannot
    read. Raises `UnknownView`.
    """
    view = _find(provider, name)
    targets = _targets_of(who, view, scope(who, names))
    found = _function(view.rows)(targets, (query or "").strip())
    names_of = [t.name for t in targets]
    actions = []
    for action in view.actions:
        if action.row:
            allowed = {n for n in names_of if _may(who, action.command, [n])}
        else:
            allowed = bool(names_of) and _may(who, action.command, names_of)
        actions.append((action, allowed))
    rows = []
    for row in found.rows:
        cells = {key: ("" if value is None else value)
                 for key, value in row.items()}
        mine = []
        for index, (action, allowed) in enumerate(actions):
            if action.row and row.get("target") in allowed and \
                    _fits(action.when, cells):
                mine.append({"index": index,
                             "values": _filled(action.values, cells)})
        rows.append({"target": row.get("target"), "cells": cells,
                     "actions": mine})
    return {
        "provider": provider, "name": view.name, "title": view.title,
        "help": view.help, "search": view.search,
        "columns": [{"key": k, "title": t} for k, t in found.columns],
        "rows": rows, "notes": list(found.notes), "targets": names_of,
        "actions": [{"index": i, "command": a.command, "label": a.label,
                     "values": dict(a.values or {}), "row": a.row,
                     "allowed": bool(allowed) if not a.row else None}
                    for i, (a, allowed) in enumerate(actions)],
    }


def near(who, part, names):
    """
    _function_: `mast.web.views.near(principal, part, names)`

    The actions of the plugins that go next to the part `part` of a page
    of core, for the targets `names`, that the user may run on every one
    of them, as `[{command, label, values}]`. Only an action of a plugin
    whose command accepts every one of the targets counts.
    """
    from mast import plugins
    from mast.jobs import registry
    targets = scope(who, names)
    if not targets:
        return []
    found = []
    for provider, action in plugins.actions():
        if action.near != part:
            continue
        try:
            command = registry.resolve(action.command)
        except Exception:
            continue
        kinds = set(registry.accepted_kinds(command))
        if kinds and not all(t.kind in kinds for t in targets):
            continue
        if _may(who, action.command, [t.name for t in targets]):
            found.append({"command": action.command, "label": action.label,
                          "values": dict(action.values or {})})
    return found


def plugin_page(provider, title, order, requires, help=""):
    """
    _function_: `mast.web.views.plugin_page(provider, title, order,
    requires, help="")`

    A `mast.web.page.Page` at `/<provider>` with the views of `provider`
    for every target that the user sees, or for the targets and fleets
    of `?targets=`: the third place of each view, next to the page of a
    target and of a fleet. `requires` is what a user must be allowed to
    see it (see `Page`).
    """
    import flask
    from mast.web.page import Page
    blueprint = flask.Blueprint(provider + "_views", __name__)

    @blueprint.get("/" + provider)
    def show():
        args = flask.request.args
        targets = [n for value in args.getlist("targets")
                   for n in value.replace(",", " ").split()]
        return flask.render_template(
            "views_page.html", provider=provider, title=title,
            help=help, targets=targets, path="/" + provider)

    return Page(name=provider, title=title, order=order, requires=requires,
                blueprint=blueprint)
