# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.pages.admin`

The Admin pages: Users (list the users, add one with a temporary
password, choose their groups, disable and enable, set a new temporary
password, and delete), Permissions (the groups and the permission sets,
and why a user may or may not do something, whose JSON routes are in
`mast.web.permissions`), Appliances (the appliance registry,
whose JSON routes are in `mast.web.api`), Credentials (the
credential store, whose JSON routes are in `mast.web.credentials`),
Schedules (the scheduled jobs, whose JSON routes are in
`mast.web.schedules`) and Plugins (the installed plugins, and those that
were left out, with what to do).

The JSON routes:

* `GET /api/v1/users`: The users (never a password or a hash).
* `POST /api/v1/users`: `{name, groups, password}`. The password is
temporary: the user chooses a new one at the first login.
* `PATCH /api/v1/users/<name>`: Any of `{groups}` (every group of the
user), `{disabled}` or `{password}` (a new temporary password).
* `DELETE /api/v1/users/<name>`.
* `GET /api/v1/plugins`: `{plugins, left_out, kinds}`, what `mast
plugins list` and `mast plugins kinds` show.

Each route needs the core command that does the same on the command
line (`core.add-user`, `core.update-group`, ...), as `mast users` and
`mast groups` do. An admin cannot change their own groups, disable or
delete themselves here, so that the web UI always keeps an admin who
can log in. On the command line, `mast users` can.

Every change is logged to `mast.web.auth.log`, without the password.
"""
import flask

from mast import permissions, plugins
from mast.auth import passwords, users
from mast.jobs import auth as jobs_auth
from mast.logging import make_logger
from mast.web.page import Page, json_object

__all__ = ["page"]

blueprint = flask.Blueprint("admin", __name__)


def _error(status, message, fields=None):
    body = {"error": message}
    if fields:
        body["fields"] = fields
    return flask.jsonify(body), status


def _log(message):
    make_logger("mast.web.auth").info("{} (by {} from {})".format(
        message, flask.g.mast_user.name, flask.request.remote_addr))


def _user_json(info):
    return {
        "name": info.name,
        "kind": info.kind,
        "sso": info.sso,
        "sso_link": info.sso_link,
        "lapsed": users.lapsed(info) is not None,
        "groups": permissions.groups_of(info.name),
        "disabled": info.disabled,
        "must_change": info.must_change,
        "locked": users.is_locked(info),
        "created_at": info.created_at.isoformat(),
        "last_login_at": info.last_login_at.isoformat()
        if info.last_login_at else None,
    }


def _authorize(command):
    from mast.web.auth import principal
    jobs_auth.authorize(principal(), "core." + command)


def _groups(body):
    groups = body.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    return [str(g) for g in groups]


@blueprint.get("/admin")
def admin():
    """
    _function_: `mast.web.pages.admin.admin()`

    The first Admin page.

    Exposed at: `/admin` via GET
    """
    return flask.redirect("/admin/users")


@blueprint.get("/admin/users")
def users_page():
    """
    _function_: `mast.web.pages.admin.users_page()`

    Admin → Users.

    Exposed at: `/admin/users` via GET
    """
    return flask.render_template(
        "admin_users.html",
        groups=[g.name for g in permissions.list_groups()],
        sso=flask.current_app.config.get("MAST_SSO") is not None,
        min_length=passwords.MIN_LENGTH)


@blueprint.get("/api/v1/users")
def list_users():
    """
    _function_: `mast.web.pages.admin.list_users()`

    The users, never a password or a hash.

    Exposed at: `/api/v1/users` via GET
    """
    _authorize("list-users")
    return flask.jsonify({"users": [_user_json(info)
                                    for info in users.list_users()]})


@blueprint.post("/api/v1/users")
def add_user():
    """
    _function_: `mast.web.pages.admin.add_user()`

    Add a user: `{name, groups, password}`. The password is temporary:
    the user chooses a new one at the first login.

    Exposed at: `/api/v1/users` via POST
    """
    _authorize("add-user")
    body = json_object()
    try:
        info = users.add(str(body.get("name") or ""),
                         str(body.get("password") or ""), _groups(body))
    except users.UserExists:
        return _error(409, "There is already a user with this name.",
                      {"name": "There is already a user with this name."})
    except users.InvalidName as exc:
        return _error(422, str(exc), {"name": str(exc)})
    except permissions.UnknownName as exc:
        return _error(422, str(exc), {"groups": str(exc)})
    except passwords.WeakPassword as exc:
        return _error(422, str(exc), {"password": str(exc)})
    _log("Added the user {} in {}".format(
        info.name, ", ".join(permissions.groups_of(info.name)) or "no group"))
    return flask.jsonify(_user_json(info)), 201


@blueprint.patch("/api/v1/users/<name>")
def change_user(name):
    """
    _function_: `mast.web.pages.admin.change_user(name)`

    Change a user: `{groups}` (every group of the user), `{disabled}`
    or `{password}` (a new temporary password).

    Exposed at: `/api/v1/users/<name>` via PATCH
    """
    body = json_object()
    try:
        target = users.get(name)
    except (users.UserNotFound, users.InvalidName):
        return _error(404, "There is no user {}.".format(name))
    own = target.id == flask.g.mast_user.id
    if own and ("groups" in body or body.get("disabled")):
        return _error(400, "You cannot change your own groups or disable "
                           "yourself here. Use mast groups or mast users "
                           "on the MAST host.")
    for key, command in (("groups", "update-group"),
                         ("password", "set-user-password")):
        if key in body:
            _authorize(command)
    if "disabled" in body:
        _authorize("disable-user" if body["disabled"] else "enable-user")
    if body.get("unlock"):
        _authorize("unlock-user")
    # Check all of it first: a change is made whole or not at all
    try:
        if "groups" in body:
            for group in _groups(body):
                permissions.get_group(group)
            if set(_groups(body)) != set(permissions.groups_of(target.name)):
                permissions.check_members([target.name])
        if "password" in body:
            if target.sso:
                raise users.SsoUser(target.name)
            passwords.check_strength(str(body["password"] or ""),
                                     target.name)
    except permissions.PermissionError as exc:
        return _error(422, str(exc), {"groups": str(exc)})
    except (passwords.WeakPassword, users.SsoUser) as exc:
        return _error(422, str(exc), {"password": str(exc)})
    info = target
    try:
        if "groups" in body:
            permissions.set_groups(target.name, _groups(body))
            _log("Put {} in {}".format(target.name, ", ".join(
                permissions.groups_of(target.name)) or "no group"))
        if "disabled" in body:
            if body["disabled"]:
                info = users.disable(target.name)
                _log("Disabled {}".format(info.name))
            else:
                info = users.enable(target.name)
                _log("Enabled {}".format(info.name))
        if body.get("unlock"):
            info = users.unlock(target.name)
            _log("Unlocked {}".format(info.name))
        if "password" in body:
            info = users.set_password(
                target.name, str(body["password"] or ""), temporary=True)
            _log("Set a temporary password for {}".format(info.name))
    except permissions.UnknownName as exc:
        return _error(422, str(exc), {"groups": str(exc)})
    except passwords.WeakPassword as exc:
        return _error(422, str(exc), {"password": str(exc)})
    return flask.jsonify(_user_json(info))


@blueprint.delete("/api/v1/users/<name>")
def delete_user(name):
    """
    _function_: `mast.web.pages.admin.delete_user(name)`

    Delete a user.

    Exposed at: `/api/v1/users/<name>` via DELETE
    """
    _authorize("delete-user")
    try:
        target = users.get(name)
    except (users.UserNotFound, users.InvalidName):
        return _error(404, "There is no user {}.".format(name))
    if target.id == flask.g.mast_user.id:
        return _error(400, "You cannot delete yourself.")
    users.delete(target.name)
    _log("Deleted the user {}".format(target.name))
    return "", 204


@blueprint.get("/api/v1/sso")
def show_sso():
    """
    _function_: `mast.web.pages.admin.show_sso()`

    Single sign-on: whether it is on, its issuer, client id and redirect
    URI, or the `problem` of its settings, and which group of the
    identity provider gives which group of MAST. Never the secret.

    Exposed at: `/api/v1/sso` via GET
    """
    from mast.auth import sso
    _authorize("show-sso")
    found = {"enabled": sso.enabled(), "problem": None,
             "login_days": users.login_days(),
             "mappings": [m.json() for m in sso.mappings()]}
    try:
        conf = sso.settings()
    except sso.SsoError as exc:
        found["problem"] = str(exc)
    else:
        found.update(issuer=conf.issuer, client_id=conf.client_id,
                     redirect_uri=conf.redirect_uri)
    return flask.jsonify(found)


@blueprint.post("/api/v1/sso/check")
def check_sso():
    """
    _function_: `mast.web.pages.admin.check_sso()`

    Try the settings, the identity provider and the client secret, as
    `mast sso check` does.

    Exposed at: `/api/v1/sso/check` via POST
    """
    from mast.auth import sso
    _authorize("check-sso")
    return flask.jsonify({"checks": [
        {"what": what, "ok": good, "detail": detail}
        for what, good, detail in sso.check()]})


@blueprint.put("/api/v1/sso/links/<name>")
def link_sso_user(name):
    """
    _function_: `mast.web.pages.admin.link_sso_user(name)`

    Let the local user `name` move to single sign-on: the next login of
    `{provider_name}` (by default, the name of the user) within 7 days
    takes the account.

    Exposed at: `/api/v1/sso/links/<name>` via PUT
    """
    from mast.auth import sso
    _authorize("link-sso-user")
    body = json_object()
    return _sso_link(name, lambda: sso.allow_link(
        name, str(body.get("provider_name") or "")),
        "Let {} move to single sign-on")


@blueprint.delete("/api/v1/sso/links/<name>")
def cancel_sso_link(name):
    """
    _function_: `mast.web.pages.admin.cancel_sso_link(name)`

    The user `name` stays a local user, if they did not log in with
    single sign-on yet.

    Exposed at: `/api/v1/sso/links/<name>` via DELETE
    """
    from mast.auth import sso
    _authorize("cancel-sso-link")
    return _sso_link(name, lambda: sso.cancel_link(name),
                     "Did not let {} move to single sign-on after all")


def _sso_link(name, change, message):
    from mast.auth import sso
    try:
        info = change()
    except users.UserNotFound:
        return _error(404, "There is no user {}.".format(name))
    except sso.LinkError as exc:
        return _error(422, str(exc))
    _log(message.format(info.name))
    return flask.jsonify(_user_json(info))


@blueprint.post("/api/v1/sso/groups")
def map_sso_group():
    """
    _function_: `mast.web.pages.admin.map_sso_group()`

    Give the people of a group of the identity provider a group of MAST:
    `{provider_group, group}`.

    Exposed at: `/api/v1/sso/groups` via POST
    """
    from mast.auth import sso
    _authorize("map-sso-group")
    body = json_object()
    try:
        found = sso.add_mapping(str(body.get("provider_group") or ""),
                                str(body.get("group") or ""))
    except permissions.PermissionError as exc:
        return _error(422, str(exc))
    _log("{} at the identity provider gives the group {}".format(
        found.provider_group, found.group))
    return flask.jsonify(found.json()), 201


@blueprint.delete("/api/v1/sso/groups/<int:mapping_id>")
def unmap_sso_group(mapping_id):
    """
    _function_: `mast.web.pages.admin.unmap_sso_group(mapping_id)`

    Remove a mapping. Who had the group of MAST only by it loses it now.

    Exposed at: `/api/v1/sso/groups/<id>` via DELETE
    """
    from mast.auth import sso
    _authorize("unmap-sso-group")
    try:
        found = sso.remove_mapping(mapping_id)
    except permissions.UnknownName as exc:
        return _error(404, str(exc))
    _log("{} at the identity provider no longer gives the group {}".format(
        found.provider_group, found.group))
    return "", 204


@blueprint.get("/api/v1/tokens")
def list_tokens():
    """
    _function_: `mast.web.pages.admin.list_tokens()`

    The tokens of `mast login` and of the service accounts, never their
    secrets: `?user=NAME` for one user, `?all=1` with those that were
    revoked or have expired, as `mast users tokens` shows them.

    Exposed at: `/api/v1/tokens` via GET
    """
    from mast.auth import tokens
    _authorize("list-tokens")
    args = flask.request.args
    show_all = args.get("all") in ("1", "true")
    found = [t for t in tokens.list_tokens(args.get("user") or None)
             if show_all or t.active]
    return flask.jsonify({"tokens": [t.json() for t in found]})


@blueprint.delete("/api/v1/tokens/<int:token_id>")
def revoke_token(token_id):
    """
    _function_: `mast.web.pages.admin.revoke_token(token_id)`

    Revoke a token: whoever uses it is refused from now on. A new token
    for a service account is made on the MAST host (`mast users
    rotate-token`), never in the web UI, so that its secret goes only
    to a file that the owner of the home can read.

    Exposed at: `/api/v1/tokens/<id>` via DELETE
    """
    from mast.auth import tokens
    _authorize("revoke-token")
    try:
        found = tokens.revoke(token_id)
    except tokens.BadToken as exc:
        return _error(404, str(exc))
    _log("Revoked the token {} of {}".format(found.id, found.user))
    return flask.jsonify(found.json())


def _new_token(user):
    """Make a token for the person `user` from the body of the request
    (`name`, `days`): `(json, status)`. Never from a request that a
    token made, so that a token cannot make itself a longer life."""
    from mast.auth import tokens
    if flask.g.get("mast_by_token"):
        return _error(403, "A token cannot make a token: make it in the "
                           "web UI, logged in.")
    body = flask.request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error(422, "Send a JSON object.")
    name = str(body.get("name") or "").strip()
    if not name:
        return _error(422, "Say what the token is for (name).")
    try:
        days = int(body.get("days") or 90)
    except (TypeError, ValueError):
        return _error(422, "days must be a number.")
    if not 1 <= days <= tokens.MAX_DAYS:
        return _error(422, "days is from 1 to {}.".format(tokens.MAX_DAYS))
    try:
        info = users.get(user)
    except (users.UserNotFound, users.InvalidName):
        return _error(404, "There is no user {}.".format(user))
    if info.kind != users.PERSON:
        return _error(422, "{} is a service account: its token is made on "
                           "the MAST host (mast users rotate-token), so "
                           "that it goes only to a file.".format(info.name))
    found, token = tokens.issue(info.name, name, hours=24 * days,
                                principal=flask.g.mast_user.name)
    _log("Made the token {} of {}".format(found.id, found.user))
    return flask.jsonify(dict(found.json(), token=token)), 201


@blueprint.post("/api/v1/tokens")
def issue_token():
    """
    _function_: `mast.web.pages.admin.issue_token()`

    Make an API token for a person (`user`, `name`, `days` from 1 to
    365) and answer it once, in `token`: MAST keeps only its hash. It
    acts as that user until it expires or is revoked. Admins
    (`core.issue-token`); not for a service account, and not with a
    token.

    Exposed at: `/api/v1/tokens` via POST
    """
    _authorize("issue-token")
    body = flask.request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error(422, "Send a JSON object.")
    return _new_token(str(body.get("user") or "").strip())


@blueprint.get("/api/v1/me/tokens")
def my_tokens():
    """
    _function_: `mast.web.pages.admin.my_tokens()`

    The active tokens of the user of the request (never their secrets);
    `?all=1` also those that were revoked or have expired. Any user.

    Exposed at: `/api/v1/me/tokens` via GET
    """
    from mast.auth import tokens
    show_all = flask.request.args.get("all") in ("1", "true")
    found = [t for t in tokens.list_tokens(flask.g.mast_user.name)
             if show_all or t.active]
    return flask.jsonify({"tokens": [t.json() for t in found],
                          "max_days": tokens.MAX_DAYS})


@blueprint.post("/api/v1/me/tokens")
def make_my_token():
    """
    _function_: `mast.web.pages.admin.make_my_token()`

    Make an API token for the user of the request (`name`, `days` from
    1 to 365), answered once in `token`: for a script or an MCP client,
    which sends it as `Authorization: Bearer TOKEN` and acts as the
    user. Any person, logged in (not with a token).

    Exposed at: `/api/v1/me/tokens` via POST
    """
    return _new_token(flask.g.mast_user.name)


@blueprint.delete("/api/v1/me/tokens/<int:token_id>")
def revoke_my_token(token_id):
    """
    _function_: `mast.web.pages.admin.revoke_my_token(token_id)`

    Revoke a token of the user of the request. Any user.

    Exposed at: `/api/v1/me/tokens/<id>` via DELETE
    """
    from mast.auth import tokens
    try:
        found = tokens.revoke(token_id, user=flask.g.mast_user.name)
    except tokens.BadToken as exc:
        return _error(404, str(exc))
    _log("Revoked the token {} of {}".format(found.id, found.user))
    return flask.jsonify(found.json())


@blueprint.get("/tokens")
def tokens_page():
    """
    _function_: `mast.web.pages.admin.tokens_page()`

    My tokens (the user menu): the API tokens of the user, to make and
    revoke them. Any user.

    Exposed at: `/tokens` via GET
    """
    return flask.render_template("tokens.html")


@blueprint.get("/admin/credentials")
def credentials_page():
    """
    _function_: `mast.web.pages.admin.credentials_page()`

    Admin → Credentials: the credential store (`/api/v1/credentials`,
    see `mast.web.credentials`).

    Exposed at: `/admin/credentials` via GET
    """
    from mast.credentials import store
    return flask.render_template("admin_credentials.html",
                                 purposes=store.PURPOSES, types=store.TYPES)


@blueprint.get("/admin/targets")
def targets_page():
    """
    _function_: `mast.web.pages.admin.targets_page()`

    Admin → Targets: the targets and the fleets of the registry, their
    extensions and the trust of their endpoints (`/api/v1/targets`,
    `/api/v1/fleets`, `/api/v1/kinds`).

    Exposed at: `/admin/targets` via GET
    """
    return flask.render_template("admin_targets.html")


@blueprint.get("/admin/permissions")
def permissions_page():
    """
    _function_: `mast.web.pages.admin.permissions_page()`

    Admin → Permissions: the groups (their permission sets and members),
    the permission sets (their rules), and why a user may or may not do
    something, with the rules that decide (`/api/v1/groups`,
    `/api/v1/permission-sets`, `/api/v1/permissions/check`, see
    `mast.web.permissions`).

    Exposed at: `/admin/permissions` via GET
    """
    return flask.render_template("admin_permissions.html")


@blueprint.get("/admin/monitoring")
def monitoring_page():
    """
    _function_: `mast.web.pages.admin.monitoring_page()`

    Admin → Monitoring: how each fleet is polled for its status
    (`/api/v1/monitoring`, see `mast.status.monitoring`).

    Exposed at: `/admin/monitoring` via GET
    """
    return flask.render_template("admin_monitoring.html")


@blueprint.get("/admin/schedules")
def schedules_page():
    """
    _function_: `mast.web.pages.admin.schedules_page()`

    Admin → Schedules: the scheduled jobs (`/api/v1/schedules`, see
    `mast.web.schedules`), with the form of each command.

    Exposed at: `/admin/schedules` via GET
    """
    return flask.render_template("admin_schedules.html")


def _plugins():
    """The plugins that are used, and those that were left out."""
    # Imported here: the registry loads the commands of the plugins,
    # which leaves out a plugin whose commands break the rules
    from mast.jobs import registry
    registry.commands()
    used = [{"provider": m.provider, "title": m.title, "version": m.version,
             "distribution": plugins.distribution(m.provider), "api": m.api,
             "core": m.core, "kinds": [kind.name for kind in m.kinds],
             "commands": len(registry.commands(m.provider)),
             "unavailable": [{"id": command.id, "reason": reason}
                             for command, reason
                             in registry.unavailable(m.provider)]}
            for _, m in sorted(plugins.manifests().items())]
    left_out = [{"provider": f.name, "distribution": f.distribution,
                 "problem": f.problem, "reason": f.reason, "fix": f.fix}
                for f in plugins.failures()]
    return used, left_out


def _kinds():
    """Every kind of target that can be used."""
    return [{"name": name, "title": kind.title,
             "provider": plugins.provider_of(name), "extends": kind.extends,
             "capabilities": sorted(kind.capabilities),
             "inherited": sorted(plugins.capabilities(name)
                                 - set(kind.capabilities))}
            for name, kind in sorted(plugins.kinds().items())]


@blueprint.get("/admin/plugins")
def plugins_page():
    """
    _function_: `mast.web.pages.admin.plugins_page()`

    Admin → Plugins: the installed plugins, and each plugin that was
    left out, with what is wrong and what to do.

    Exposed at: `/admin/plugins` via GET
    """
    used, left_out = _plugins()
    return flask.render_template("admin_plugins.html", plugins=used,
                                 left_out=left_out, kinds=_kinds(),
                                 api=plugins.API)


@blueprint.get("/api/v1/plugins")
def list_plugins():
    """
    _function_: `mast.web.pages.admin.list_plugins()`

    The installed plugins, and those that were left out.

    Exposed at: `/api/v1/plugins` via GET
    """
    _authorize("list-plugins")
    used, left_out = _plugins()
    return flask.jsonify({"api": plugins.API, "plugins": used,
                          "left_out": left_out, "kinds": _kinds()})


# Configuration
# =============

def _may(command):
    from mast.web.auth import principal
    try:
        jobs_auth.authorize(principal(), "core." + command)
    except jobs_auth.Denied:
        return False
    return True


@blueprint.get("/admin/config")
def config_page():
    """
    _function_: `mast.web.pages.admin.config_page()`

    Admin → Configuration: the options of the files of etc/default and
    etc/local, and the settings in the database, with Edit and Reset to
    default (see `mast.config.settings`).

    Exposed at: `/admin/config` via GET
    """
    _authorize("list-config")
    return flask.render_template("admin_config.html")


@blueprint.get("/api/v1/config")
def list_config():
    """
    _function_: `mast.web.pages.admin.list_config()`

    `{entries, database, files, intervals, may_change}`: what `mast
    config list` shows, the names of the files, the intervals of the
    polling, and whether the user may change the configuration
    (`core.set-config`). Secret values are never sent.

    Exposed at: `/api/v1/config` via GET
    """
    from mast.config import settings
    from mast.status import monitoring
    _authorize("list-config")
    try:
        entries = [e.json() for e in settings.entries()]
    except settings.ConfigError as exc:
        return _error(500, str(exc))
    return flask.jsonify({
        "entries": entries,
        "database": [e.json() for e in settings.database_entries()],
        "files": settings.files(),
        "intervals": list(monitoring.INTERVALS),
        "may_change": _may("set-config")})


def _config_body():
    body = json_object()
    names = {}
    for name in ("file", "section", "option"):
        value = body.get(name)
        if not isinstance(value, str) or not value.strip():
            raise ValueError("{} is required.".format(name))
        names[name] = value.strip()
    return body, names


@blueprint.post("/api/v1/config/set")
def set_config():
    """
    _function_: `mast.web.pages.admin.set_config()`

    Set an option: `{file, section, option, value, new}`. A file is
    changed in etc/local; `file` database sets the polling of a fleet
    (`section` monitoring FLEET). Needs `core.set-config`. The options
    that only the command line may change are refused.

    Exposed at: `/api/v1/config/set` via POST
    """
    from mast.config import settings
    from mast.web.auth import principal
    _authorize("set-config")
    try:
        body, names = _config_body()
        value = body.get("value")
        if isinstance(value, bool):
            value = "true" if value else "false"
        if not isinstance(value, (str, int)):
            raise ValueError("value is required.")
        if names["file"] == settings.DATABASE:
            section = names["section"]
            if not section.startswith("monitoring "):
                raise ValueError("The sections of the database are "
                                 "monitoring FLEET.")
            found = settings.set_database(
                section[len("monitoring "):].strip(), names["option"],
                str(value), principal())
        else:
            found = settings.set_option(
                names["file"], names["section"], names["option"], str(value),
                new=bool(body.get("new")), web=True)
    except ValueError as exc:
        return _error(422, str(exc))
    _log("Set the configuration {} [{}] {} = {}".format(
        found.file, found.section, found.option, found.value))
    return flask.jsonify(found.json())


@blueprint.post("/api/v1/config/unset")
def unset_config():
    """
    _function_: `mast.web.pages.admin.unset_config()`

    Remove an option from etc/local: `{file, section, option}`, so that
    its default is used again. Needs `core.unset-config`.

    Exposed at: `/api/v1/config/unset` via POST
    """
    from mast.config import settings
    _authorize("unset-config")
    try:
        _, names = _config_body()
        if names["file"] == settings.DATABASE:
            raise ValueError("The settings in the database have no default.")
        found = settings.unset_option(names["file"], names["section"],
                                      names["option"], web=True)
    except ValueError as exc:
        return _error(422, str(exc))
    _log("Removed the configuration {} [{}] {}".format(
        settings.file_name(names["file"]), names["section"],
        names["option"]))
    return flask.jsonify(found.json() if found else None)


# Support

SUPPORT_PATH = "mast/core/export-support"


def _authorize_support():
    """Raise `Forbidden` unless the user has r on SUPPORT_PATH. mast
    support export is a program, not a command, so the web checks the
    action of core."""
    from mast.web.auth import principal
    who = principal()
    if who.system:
        return
    decision = permissions.decide_at(who.acts_for, "r", SUPPORT_PATH, None,
                                     permissions.rules_of(who.acts_for))
    if not decision.allowed:
        raise jobs_auth.Denied("{} may not download a support bundle (r on "
                               "{})".format(who.acts_for, SUPPORT_PATH))


@blueprint.get("/admin/support")
def support_page():
    """
    _function_: `mast.web.pages.admin.support_page()`

    Admin → Support: download a support bundle of this home (see
    `mast.support`), with what is in it and who it is for.

    Exposed at: `/admin/support` via GET
    """
    from mast import support
    _authorize_support()
    return flask.render_template("admin_support.html", days=support.DAYS,
                                 max_days=support.MAX_DAYS,
                                 choices=(1, 3, 7, 14, 30))


@blueprint.get("/api/v1/support/bundle")
def support_bundle():
    """
    _function_: `mast.web.pages.admin.support_bundle()`

    A support bundle of this home, as a zip download: `days` (the logs
    and the jobs of how many days, 1 to 30, 3 by default) and `logs`
    (0 to leave the log files out). Needs r on
    `mast/core/export-support`. The
    bundle is made for the download and not kept.

    Exposed at: `/api/v1/support/bundle` via GET
    """
    import os
    import tempfile
    from mast import support
    _authorize_support()
    try:
        days = int(flask.request.args.get("days", support.DAYS))
    except ValueError:
        return _error(422, "The days must be a whole number.")
    # The form of the page sends logs=0, and logs=1 too when its box
    # is ticked
    values = flask.request.args.getlist("logs")
    logs = not values or any(v not in ("0", "false", "no") for v in values)
    buffer = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
    try:
        support.build(buffer, days=days, logs=logs,
                      by=flask.g.mast_user.name)
    except ValueError as exc:
        buffer.close()
        return _error(422, str(exc))
    buffer.seek(0)
    name = os.path.basename(support.default_path())
    _log("Downloaded the support bundle {}".format(name))
    return flask.send_file(buffer, mimetype="application/zip",
                           as_attachment=True, download_name=name)


# Audit

_AUDIT_FILTERS = ("principal", "action", "object", "outcome", "source")


def _audit_filters(args):
    """The filters of the audit trail from the query of a request:
    since and until (ISO dates or times, UTC unless they say), and the
    others as `mast.audit.find` takes them."""
    from datetime import datetime, timezone
    found = {}
    for name in ("since", "until"):
        text = (args.get(name) or "").strip()
        if not text:
            continue
        try:
            when = datetime.fromisoformat(text)
        except ValueError:
            raise ValueError("{} is a date or a date and a time, such as "
                             "2026-12-01 or 2026-12-01T08:00.".format(name))
        found[name] = when if when.tzinfo else when.replace(
            tzinfo=timezone.utc)
    for name in _AUDIT_FILTERS:
        value = (args.get(name) or "").strip()
        if value:
            found[name] = value[:255]
    return found


def _int_arg(args, name, default=None):
    value = args.get(name)
    if value in (None, ""):
        return default
    try:
        return int(value)
    except ValueError:
        raise ValueError("{} is a whole number.".format(name))


@blueprint.get("/admin/audit")
def audit_page():
    """
    _function_: `mast.web.pages.admin.audit_page()`

    Admin → Audit: the events of the audit trail, the newest first, with
    the filters of `mast audit list`, the detail of each event, an
    export and a check of the chain. Needs `core.read-audit`.

    Exposed at: `/admin/audit` via GET
    """
    from urllib.parse import urlencode
    from mast import audit
    from mast.web.auth import principal
    _authorize("read-audit")
    args = flask.request.args
    error = None
    try:
        filters = _audit_filters(args)
        before = _int_arg(args, "before")
    except ValueError as exc:
        filters, before, error = {}, None, str(exc)
    limit = 100
    events = audit.find(limit=limit, before=before, **filters)
    query = {key: args.get(key) for key in ("since", "until") +
             _AUDIT_FILTERS if args.get(key)}
    older = None
    if len(events) == limit:
        older = "?" + urlencode(dict(query, before=events[-1].id))
    checked = None
    if args.get("verify") and jobs_auth.may(principal(),
                                            "core.verify-audit"):
        checked = audit.verify()
    from mast.audit import sinks
    try:
        destinations = sinks.status()
    except Exception as exc:
        destinations, error = [], error or "The destinations of audit.conf " \
            "cannot be read: {}".format(exc)
    return flask.render_template(
        "admin_audit.html", events=events, args=args, error=error,
        destinations=destinations,
        older=older, query=urlencode(query), checked=checked,
        may_export=jobs_auth.may(principal(), "core.export-audit"),
        may_verify=jobs_auth.may(principal(), "core.verify-audit"),
        outcomes=audit.OUTCOMES, sources=audit.SOURCES)


@blueprint.get("/api/v1/audit")
def audit_events():
    """
    _function_: `mast.web.pages.admin.audit_events()`

    The events of the audit trail, the newest first: `since`, `until`,
    `principal`, `action`, `object`, `outcome`, `source` (a value that
    ends with `*` matches what starts with it), `limit` (at most 1000)
    and `before` (an id: the next page). Needs `core.read-audit`.

    Exposed at: `/api/v1/audit` via GET
    """
    from mast import audit
    _authorize("read-audit")
    args = flask.request.args
    try:
        filters = _audit_filters(args)
        limit = min(max(_int_arg(args, "limit", 200), 1), 1000)
        before = _int_arg(args, "before")
    except ValueError as exc:
        return _error(422, str(exc))
    events = audit.find(limit=limit, before=before, **filters)
    return flask.jsonify({"events": [event.json() for event in events],
                          "next": events[-1].id if len(events) == limit
                          else None})


@blueprint.get("/api/v1/audit/<int:event_id>")
def audit_event(event_id):
    """
    _function_: `mast.web.pages.admin.audit_event(event_id)`

    One event of the audit trail. Needs `core.show-audit`.

    Exposed at: `/api/v1/audit/<event_id>` via GET
    """
    from mast import audit
    _authorize("show-audit")
    try:
        return flask.jsonify(audit.get(event_id).json())
    except audit.UnknownEvent as exc:
        return _error(404, str(exc))


@blueprint.get("/api/v1/audit/export")
def audit_export():
    """
    _function_: `mast.web.pages.admin.audit_export()`

    The events that match the filters of `/api/v1/audit`, the oldest
    first, with their hashes, as a download: `format` jsonl (the
    default) or csv. The export is recorded. Needs
    `core.export-audit`.

    Exposed at: `/api/v1/audit/export` via GET
    """
    import io
    from datetime import datetime, timezone
    from mast import audit
    _authorize("export-audit")
    args = flask.request.args
    form = args.get("format", "jsonl")
    try:
        filters = _audit_filters(args)
        if form not in audit.FORMATS:
            raise ValueError("format is jsonl or csv.")
    except ValueError as exc:
        return _error(422, str(exc))
    out = io.StringIO()
    count = audit.export(out, format=form, **filters)
    _log("Exported {} events of the audit trail".format(count))
    name = "mast-audit-{}.{}".format(
        datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"), form)
    return flask.Response(
        out.getvalue(), mimetype="text/csv" if form == "csv"
        else "application/x-ndjson",
        headers={"Content-Disposition":
                 'attachment; filename="{}"'.format(name)})


@blueprint.get("/api/v1/audit/verify")
def audit_verify():
    """
    _function_: `mast.web.pages.admin.audit_verify()`

    Check the chain of the audit trail: `{ok, checked, broken_at,
    reason}`. Needs `core.verify-audit`.

    Exposed at: `/api/v1/audit/verify` via GET
    """
    from dataclasses import asdict
    from mast import audit
    _authorize("verify-audit")
    return flask.jsonify(asdict(audit.verify()))


page = Page(name="admin", title="Admin", order=90, requires="core.list-users",
            blueprint=blueprint, nav=(("Users", "/admin/users"),
                                      ("Targets", "/admin/targets"),
                                      ("Permissions", "/admin/permissions"),
                                      ("Credentials", "/admin/credentials"),
                                      ("Schedules", "/admin/schedules"),
                                      ("Monitoring", "/admin/monitoring"),
                                      ("Configuration", "/admin/config"),
                                      ("Audit", "/admin/audit"),
                                      ("Support", "/admin/support"),
                                      ("Plugins", "/admin/plugins")),
            # A viewer may list the plugins, also on the API; any user has
            # their own tokens (My tokens); issue_token checks its command
            own_checks=("admin.list_plugins", "admin.my_tokens",
                        "admin.make_my_token", "admin.revoke_my_token",
                        "admin.tokens_page", "admin.issue_token",
                        # The audit trail checks its own permissions: a
                        # set may grant it without the list of users
                        "admin.audit_page", "admin.audit_events",
                        "admin.audit_event", "admin.audit_export",
                        "admin.audit_verify"))
