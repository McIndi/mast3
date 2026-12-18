# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.permissions`

The JSON routes of the permission sets and the groups
(`mast.permissions`), on the blueprint of `mast.web.api`. Admins only.

* `GET /api/v1/permission-sets`, `POST` `{name, description, rules}`.
* `GET`, `PATCH` `{description, rules}`, `DELETE`
`/api/v1/permission-sets/<name>`.
* `GET /api/v1/groups`, `POST` `{name, description, sets, members}`
(members also need `core.update-group`).
* `GET`, `PATCH` `{description, sets, members}` (the lists replace the
sets and the members), `DELETE` `/api/v1/groups/<name>`.
* `GET /api/v1/users/<name>/permissions`: the groups of a user and
every rule that applies to them.
* `POST /api/v1/permissions/check`: `{user, path, capability, targets}`
or `{user, command, targets}`: the decisions, with the rules that
decide them.

Every change is logged to `mast.permissions`.
"""
import flask

from mast import permissions
from mast.jobs import auth as jobs_auth
from mast.logging import make_logger
from mast.web.api import blueprint, error
from mast.web.auth import principal
from mast.web.page import json_object

__all__ = []


def _admin(command):
    jobs_auth.authorize(principal(), "core." + command)


def _changed(message):
    make_logger("mast.permissions").info("{} (by {} from {})".format(
        message, principal().name, flask.request.remote_addr))


def _failed(exc):
    from mast import registry
    from mast.jobs import registry as commands
    if isinstance(exc, permissions.UnknownName):
        return error(404, str(exc))
    if isinstance(exc, permissions.NameTaken):
        return error(409, str(exc), {"name": str(exc)})
    if isinstance(exc, (permissions.PermissionError, registry.RegistryError,
                        commands.UnknownCommand)):
        return error(422, str(exc))
    raise exc


def _list(value, what):
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str)
                                              for v in value):
        raise permissions.InvalidRule("{} is a list of names".format(what))
    return value


@blueprint.get("/permission-sets")
def list_sets():
    """
    _function_: `mast.web.permissions.list_sets()`

    The permission sets.

    Exposed at: `/api/v1/permission-sets` via GET
    """
    _admin("list-permission-sets")
    return flask.jsonify({"permission_sets": [
        found.json() for found in permissions.list_sets()]})


@blueprint.get("/permission-templates")
def list_templates():
    """
    _function_: `mast.web.permissions.list_templates()`

    The templates of permission sets that the plugins give: rules to
    copy into a set of your own.

    Exposed at: `/api/v1/permission-templates` via GET
    """
    _admin("list-permission-templates")
    return flask.jsonify({"templates": [
        found.json() for found in permissions.templates()]})


@blueprint.post("/permission-sets")
def add_set():
    """
    _function_: `mast.web.permissions.add_set()`

    Add a permission set: `{name, description, rules}`, or `{name,
    template, fleets}` to copy a template of a plugin (for the fleets, in
    place of every target). The names of the roles of MAST, with the
    prefix `mast-`, are not for sets of your own.

    Exposed at: `/api/v1/permission-sets` via POST
    """
    _admin("add-permission-set")
    body = json_object()
    try:
        rules = body.get("rules") or []
        description = str(body.get("description") or "")
        if not isinstance(rules, list):
            raise permissions.InvalidRule("rules is a list of rules")
        if body.get("template"):
            if rules:
                raise permissions.InvalidRule(
                    "Give a template or rules, not both.")
            fleets = _list(body.get("fleets"), "fleets") or []
            template = permissions.template(str(body["template"]))
            rules = [dict(rule, scope={"fleets": fleets})
                     if fleets and rule.get("scope") == {"all": True}
                     else dict(rule) for rule in template.rules]
            description = description or template.description
        found = permissions.add_set(
            str(body.get("name") or ""), rules, description,
            principal=principal())
    except Exception as exc:
        return _failed(exc)
    _changed("Added the permission set {}".format(found.name))
    return flask.jsonify(found.json()), 201


@blueprint.get("/permission-sets/<name>")
def get_set(name):
    """
    _function_: `mast.web.permissions.get_set(name)`

    One permission set, with its rules.

    Exposed at: `/api/v1/permission-sets/<name>` via GET
    """
    _admin("show-permission-set")
    try:
        return flask.jsonify(permissions.get_set(name).json())
    except Exception as exc:
        return _failed(exc)


@blueprint.patch("/permission-sets/<name>")
def change_set(name):
    """
    _function_: `mast.web.permissions.change_set(name)`

    Change `description` or `rules` of a permission set. The rules
    replace those that it has.

    Exposed at: `/api/v1/permission-sets/<name>` via PATCH
    """
    _admin("update-permission-set")
    body = json_object()
    try:
        rules = body.get("rules")
        if rules is not None and not isinstance(rules, list):
            raise permissions.InvalidRule("rules is a list of rules")
        found = permissions.update_set(
            name, rules, body.get("description"), principal=principal())
    except Exception as exc:
        return _failed(exc)
    _changed("Changed the permission set {}".format(name))
    return flask.jsonify(found.json())


@blueprint.delete("/permission-sets/<name>")
def remove_set(name):
    """
    _function_: `mast.web.permissions.remove_set(name)`

    Remove a permission set.

    Exposed at: `/api/v1/permission-sets/<name>` via DELETE
    """
    _admin("remove-permission-set")
    try:
        permissions.remove_set(name)
    except Exception as exc:
        return _failed(exc)
    _changed("Removed the permission set {}".format(name))
    return "", 204


@blueprint.get("/groups")
def list_groups():
    """
    _function_: `mast.web.permissions.list_groups()`

    The groups of users.

    Exposed at: `/api/v1/groups` via GET
    """
    _admin("list-groups")
    return flask.jsonify({"groups": [
        found.json() for found in permissions.list_groups()]})


@blueprint.post("/groups")
def add_group():
    """
    _function_: `mast.web.permissions.add_group()`

    Add a group: `{name, description, sets, bindings, members}`.
    `bindings` is a list of `{set, scope, providers}`: a role of MAST
    for a scope (`{"fleets": [...]}` or `{"targets": [...]}`) and for
    plugins (`[]`: core alone). Members also need `core.update-group`.

    Exposed at: `/api/v1/groups` via POST
    """
    _admin("add-group")
    body = json_object()
    try:
        members = _list(body.get("members"), "members") or []
        if members:
            # Its members as PATCH would set them: that needs the same
            _admin("update-group")
            _known_users(members)
            permissions.check_members(members)
        found = permissions.add_group(
            str(body.get("name") or ""), str(body.get("description") or ""),
            _list(body.get("sets"), "sets") or [],
            bindings=_bindings(body) or [])
        for member in members:
            found = permissions.add_member(found.name, member)
    except Exception as exc:
        return _failed(exc)
    _changed("Added the group {}{}".format(
        found.name, " with " + ", ".join(members) if members else ""))
    return flask.jsonify(found.json()), 201


def _bindings(body):
    """The `bindings` of a body as the arguments of `permissions.grant`
    (a name of a set, and the scope and the plugins of the role). It is
    `None` when the body has no `bindings`: they stay as they are."""
    value = body.get("bindings")
    if value is None:
        return None
    if not isinstance(value, list) or not all(
            isinstance(v, dict) and isinstance(v.get("set"), str)
            for v in value):
        raise permissions.InvalidRule(
            "bindings is a list of {set, scope, providers}")
    # None keeps how a group has a set; {"all": true} and "all" widen it
    for v in value:
        # A key with a typo must not make the widest binding
        unknown = sorted(set(v) - {"set", "scope", "providers"})
        if unknown:
            raise permissions.InvalidRule(
                "A binding has set, scope and providers, not {}.".format(
                    ", ".join(unknown)))
    return [{"set_name": v["set"], "scope": v.get("scope"),
             "providers": v.get("providers")
             if v.get("providers") == permissions.ALL_PLUGINS
             else _list(v.get("providers"), "providers")}
            for v in value]


def _known_users(names):
    """Raise `UnknownName` for a name that is no user, before anything
    is made."""
    from mast.auth import users
    known = {u.name for u in users.list_users()}
    missing = [n for n in names if n not in known]
    if missing:
        raise permissions.UnknownName("There is no user {}.".format(
            ", ".join(missing)))


@blueprint.get("/groups/<name>")
def get_group(name):
    """
    _function_: `mast.web.permissions.get_group(name)`

    One group, with its permission sets and its members.

    Exposed at: `/api/v1/groups/<name>` via GET
    """
    _admin("show-group")
    try:
        return flask.jsonify(permissions.get_group(name).json())
    except Exception as exc:
        return _failed(exc)


@blueprint.patch("/groups/<name>")
def change_group(name):
    """
    _function_: `mast.web.permissions.change_group(name)`

    `{description, sets, bindings, members}`; a list replaces what the
    group has. A binding (`{set, scope, providers}`, see POST) gives
    the role of the binding, or changes how the group has it. With
    `bindings` in the body, it is every binding of the group: a set that
    the group keeps and that is not in it loses its binding (the group has
    it for every target and plugin). Without `bindings`, they stay.

    Exposed at: `/api/v1/groups/<name>` via PATCH
    """
    _admin("update-group")
    body = json_object()
    try:
        sets = _list(body.get("sets"), "sets")
        members = _list(body.get("members"), "members")
        bindings = _bindings(body)
        # One transaction: a wrong binding leaves the group as it was
        found = permissions.change_group(
            name, None if body.get("description") is None
            else str(body["description"]), sets, bindings, members)
    except Exception as exc:
        return _failed(exc)
    _changed("Changed the group {}".format(name))
    return flask.jsonify(found.json())


@blueprint.delete("/groups/<name>")
def remove_group(name):
    """
    _function_: `mast.web.permissions.remove_group(name)`

    Remove a group.

    Exposed at: `/api/v1/groups/<name>` via DELETE
    """
    _admin("remove-group")
    try:
        permissions.remove_group(name)
    except Exception as exc:
        return _failed(exc)
    _changed("Removed the group {}".format(name))
    return "", 204


@blueprint.get("/users/<name>/permissions")
def user_permissions(name):
    """
    _function_: `mast.web.permissions.user_permissions(name)`

    The groups of a user and every rule that applies to them.

    Exposed at: `/api/v1/users/<name>/permissions` via GET
    """
    _admin("show-effective-permissions")
    try:
        return flask.jsonify({
            "user": name, "groups": permissions.groups_of(name),
            "rules": [m.json() for m in permissions.rules_of(name)]})
    except Exception as exc:
        return _failed(exc)


@blueprint.post("/permissions/check")
def check():
    """
    _function_: `mast.web.permissions.check()`

    Whether a user may do something, with the rules that decide:
    `{user, path, capability, targets}` or `{user, command, targets}`.
    The answer is `{allowed, decisions}`.

    Exposed at: `/api/v1/permissions/check` via POST
    """
    _admin("check-permission")
    body = json_object()
    try:
        user = str(body.get("user") or "")
        targets = _list(body.get("targets"), "targets") or []
        if body.get("command"):
            decisions = permissions.check_command(
                user, str(body["command"]), targets)
        else:
            from mast import registry
            names = [t.name for t in registry.resolve(targets)] \
                if targets else [None]
            rules = permissions.rules_of(user)
            decisions = [permissions.decide(
                user, str(body.get("capability") or "x"),
                str(body.get("path") or ""), name, rules) for name in names]
    except Exception as exc:
        return _failed(exc)
    return flask.jsonify({"allowed": all(d.allowed for d in decisions),
                          "decisions": [d.json() for d in decisions]})

