# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.api`

Version 1 of the JSON API of the web UI, under `/api/v1`.

Every route needs a login: the session of the web UI, or a token in
`Authorization: Bearer TOKEN`, for scripts (`mast.auth.tokens`; `mast
remote` is a client). With a session, every route that is not a GET
needs the CSRF token of the session in the `X-CSRF-Token` header (see
`mast.web.app`); with a token, none does. An error is `{"error": "...", "fields": {...}}`, where
`fields` says what is wrong with each parameter, if that is the
problem.

* `GET /me`: The user, the role, the CSRF token and the pages.
* `GET /commands` and `GET /commands/<id>`: The commands and their
options (`mast.web.catalog`).
* `POST /choices/<widget>`: The values for a choice widget
(`status_provider`, `object_class`, `configured:<Class>`). The body
has the appliances and the credentials, or the name of a stored
credential, that `configured:` asks.
* `GET /complete/<source>?q=&targets=`: The names that the UI offers
as one types (`mast.web.complete`), as `{"names": [...]}`.
* `GET /views?targets=&provider=`, `GET /views/<provider>/<name>?
targets=&q=` and `GET /actions?near=&targets=`: the views of the plugins
and their actions (`mast.web.views`).
* `POST /jobs`: `{command, params, ref}`. Validates the parameters with the
model of the command and puts the job in the queue.
* `POST /uploads`: A file for an `upload` option. Returns a token.
* `GET /jobs`, `GET /jobs/<id>`, `GET /jobs/<id>/events?after=N`,
`GET /jobs/<id>/result`, `GET /jobs/<id>/history`,
`POST /jobs/<id>/cancel`, `GET /jobs/<id>/files` and
`GET /jobs/<id>/files/<name>`: The jobs.
* `GET /workers`: The workers that are alive.
* `POST /appliances/<name>/pin/preview`, `POST /appliances/<name>/pin`
and `POST /appliances/<name>/unpin`: Pin the TLS certificate and the
SSH host key of an appliance (`manage-appliance`).
* `GET /appliances` and `GET /environments`: The appliance registry
(`mast.registry`). `POST`, `PATCH /<name>` and `DELETE /<name>` change
it, which needs the action `manage-appliance` (an admin).
* `/credentials`: The credential store, see `mast.web.credentials`.
* `/schedules`: The scheduled jobs, see `mast.web.schedules`.

The routes for jobs are thin wrappers over `mast.jobs.queue`, which
checks the role of the user for each action. No route goes around the
queue.
"""
import contextlib
import os
import tempfile
import threading
import time
import zipfile
from datetime import datetime, timezone

import flask
from pydantic import ValidationError

from mast import jobs
from mast.cli import Result, captured
from mast.cli import params as cli_params
from mast.jobs import auth as jobs_auth
from mast.jobs import client as jobs_client
from mast.jobs import queue, secrets
from mast.jobs.models import FINISHED, SUCCEEDED
from mast.logging import make_logger
from mast.web import catalog, security, uploads
from mast.registry import auth as registry_auth
from mast.web.auth import principal
from mast.web.page import (
    MAX_ROW_ID, bad_request, json_object, name_list, string_list,
    whole_number)

__all__ = ["blueprint", "error", "secret_free"]

blueprint = flask.Blueprint("api", __name__, url_prefix="/api/v1")

# The most jobs that one request lists
MAX_LIMIT = 500
# The longest that a lookup of choices may wait for the appliances, in
# seconds.
MAX_TIMEOUT = 300
# The longest that any request waits for its job (the job goes on)
MAX_WAIT = 300

# A request that waits for appliances (the choices of a configured
# widget, a lookup, the test of the target bar) holds a thread of the
# web server (CherryPy has 10) as long as it waits. At most this many
# wait at once, so that the other requests are still answered; one
# more is answered 503.
LONG_WAITS = 4
_long_waits = threading.BoundedSemaphore(LONG_WAITS)


class _Busy(Exception):
    """As many requests as LONG_WAITS wait for appliances already."""


@contextlib.contextmanager
def _long_wait():
    if not _long_waits.acquire(blocking=False):
        raise _Busy()
    try:
        yield
    finally:
        _long_waits.release()


def error(status, message, fields=None):
    """
    _function_: `mast.web.api.error(status, message, fields=None)`

    Return a JSON error response.
    """
    body = {"error": message}
    if fields:
        body["fields"] = fields
    return flask.jsonify(body), status


@blueprint.errorhandler(_Busy)
def _busy(exc):
    return error(503, "MAST is waiting for appliances for other "
                      "requests. Try again in a moment.")


@blueprint.errorhandler(jobs.Forbidden)
def _forbidden(exc):
    return error(403, str(exc) or "Your role may not do this.")


@blueprint.errorhandler(registry_auth.Unseen)
def _unseen(exc):
    return error(404, str(exc))


@blueprint.errorhandler(jobs.TargetRefused)
def _target_refused(exc):
    return error(422, str(exc))


@blueprint.errorhandler(jobs.JobNotFound)
def _not_found(exc):
    return error(404, "There is no job {}.".format(exc))


@blueprint.errorhandler(catalog.CommandNotFound)
def _no_command(exc):
    return error(404, "There is no command {}.".format(exc))


def secret_free(params):
    """
    _function_: `mast.web.api.secret_free(params)`

    Return the parameters of a job (as `mast.jobs.JobInfo.params` has
    them, scrubbed) with each secret value as `********`.
    """
    return {name: secrets.REDACTED if isinstance(value, dict)
            and "$secret" in value else value
            for name, value in secrets.scrub(params).items()}


def _job_json(info):
    data = info.model_dump(mode="json")
    data["params"] = secret_free(info.params)
    data["finished"] = info.finished
    return data


@blueprint.get("/me")
def me():
    """
    _function_: `mast.web.api.me()`

    The user of the session: `name`, `groups`, `csrf_token`, the
    `pages` that the user may see, and what the user `may` do:
    `submit` (run a command of a plugin), `cancel-any` (cancel the jobs
    of others) and `cancel-own`.

    Exposed at: `/api/v1/me` via GET
    """
    from mast import permissions
    user = flask.g.mast_user
    who = principal()
    pages = flask.current_app.config.get("MAST_PAGES", [])
    return flask.jsonify({
        "name": user.name,
        "groups": permissions.groups_of(user.name),
        "csrf_token": security.csrf_token(),
        "pages": [{"name": page.name, "title": page.title,
                   "path": page.path, "nav": [list(item) for item in page.nav]}
                  for page in pages if page.visible_to(who)],
        "may": {
            "submit": jobs_auth.may(who, "submit"),
            "cancel-any": permissions.decide(
                user.name, "x", "mast/core/cancel-job").allowed,
            "cancel-own": permissions.decide(
                user.name, "x", "mast/core/cancel-own-job").allowed,
        },
    })


@blueprint.get("/commands")
def commands():
    """
    _function_: `mast.web.api.commands()`

    Every command, with its options (see `mast.web.catalog`).

    With `?targets=a,b` (names of targets and fleets), each command also
    has `allowed`: whether the user may run it on all of them, and `rule`:
    the rule that it needs, scoped to them
    (`mast.permissions.relevant.commands_for`). Without targets,
    `allowed` says whether some rule lets the user run it somewhere.

    Exposed at: `/api/v1/commands` via GET
    """
    from mast.permissions import relevant
    found = catalog.all_commands()
    who = principal()
    if who is None or getattr(who, "system", False):
        return flask.jsonify({"commands": found})
    names = [n for n in flask.request.args.get("targets", "").split(",")
             if n.strip()]
    visible = _visible_names(who)
    names = [n.strip() for n in names
             if visible is None or n.strip() in visible]
    decided = relevant.commands_for(who.acts_for, names)
    for item in found:
        allowed, need = decided.get(item["id"], (True, None))
        item["allowed"] = allowed
        if need is not None:
            item["rule"] = need.rule()
            item["command_line"] = need.command_line()
    return flask.jsonify({"commands": found})


def _visible_names(who):
    """The names of the targets and the fleets that `who` sees, or None
    for all."""
    from mast import permissions, registry
    ids = permissions.visible_target_ids(who)
    if ids is None:
        return None
    fleets = permissions.visible_fleet_ids(who) or set()
    return {t.name for t in registry.list_targets() if t.id in ids} | {
        f.name for f in registry.fleet_list() if f.id in fleets}


def _relevant(what, name):
    from mast import permissions
    from mast.permissions import relevant
    try:
        needs = relevant.asked(principal(), what, name,
                               flask.request.args.get("user") or None)
    except permissions.UnknownName as exc:
        return error(404, str(exc))
    return flask.jsonify({what: name,
                          "user": flask.request.args.get("user") or
                          principal().acts_for,
                          "permissions": [n.json() for n in needs]})


@blueprint.get("/targets/<name>/permissions")
def target_permissions(name):
    """
    _function_: `mast.web.api.target_permissions(name)`

    What one can do with the target `name`, and for each thing the most
    specific rule that allows it, the groups that grant it today, and
    whether the user (or `?user=`, which needs `core.check-permission`)
    may (`mast.permissions.relevant`). 404 for a target that the user
    does not see.

    Exposed at: `/api/v1/targets/<name>/permissions` via GET
    """
    return _relevant("target", name)


@blueprint.get("/fleets/<name>/permissions")
def fleet_permissions(name):
    """
    _function_: `mast.web.api.fleet_permissions(name)`

    As `/targets/<name>/permissions`, for the fleet `name`.

    Exposed at: `/api/v1/fleets/<name>/permissions` via GET
    """
    return _relevant("fleet", name)


@blueprint.get("/commands/<command_id>")
def command(command_id):
    """
    _function_: `mast.web.api.command(command_id)`

    One command, with its options.

    Exposed at: `/api/v1/commands/<id>` via GET
    """
    found = catalog.find(command_id)
    return flask.jsonify(catalog.command_json(found))


@blueprint.get("/complete/<source>")
def complete_names(source):
    """
    _function_: `mast.web.api.complete_names(source)`

    The names of the source `source` that the query `q` matches, about
    the targets and fleets `targets` (given again for each, or separated
    by spaces or commas), as `{"names": [...]}`. See `mast.web.complete`.

    Exposed at: `/api/v1/complete/<source>` via GET
    """
    from mast.web import complete
    try:
        found = complete.complete(principal(), source,
                                  flask.request.args.get("q", ""),
                                  _names_arg())
    except complete.UnknownSource:
        return error(404, "There is no source of names {}.".format(source))
    return flask.jsonify({"names": found})


def _names_arg():
    """The targets and fleets of ?targets= (given again for each, or
    separated by spaces or commas)."""
    return [n for value in flask.request.args.getlist("targets")
            for n in value.replace(",", " ").split()]


@blueprint.get("/views")
def list_views():
    """
    _function_: `mast.web.api.list_views()`

    The views of the plugins that have rows for the targets and fleets
    `targets` (every target that the user sees when there are none), of
    the plugin `provider` if given, as `{"views": [...]}`. See
    `mast.web.views.applicable`.

    Exposed at: `/api/v1/views` via GET
    """
    from mast.web import views
    return flask.jsonify({"views": views.applicable(
        principal(), _names_arg(), flask.request.args.get("provider"))})


@blueprint.get("/views/<provider>/<name>")
def show_view(provider, name):
    """
    _function_: `mast.web.api.show_view(provider, name)`

    The rows of one view for the targets and fleets `targets` (every
    target that the user sees when there are none), searched with `q`,
    with its actions. See `mast.web.views.table`.

    Exposed at: `/api/v1/views/<provider>/<name>` via GET
    """
    from mast.web import views
    try:
        return flask.jsonify(views.table(
            principal(), provider, name, _names_arg(),
            flask.request.args.get("q", "")))
    except views.UnknownView:
        return error(404, "There is no view {}/{}.".format(provider, name))
    except ValueError as exc:
        return error(400, str(exc))


@blueprint.get("/actions")
def list_actions():
    """
    _function_: `mast.web.api.list_actions()`

    The actions of the plugins that go next to the part `near` of a page
    of core (`network.listening`), for the targets and fleets `targets`,
    that the user may run, as `{"actions": [...]}`. See
    `mast.web.views.near`.

    Exposed at: `/api/v1/actions` via GET
    """
    from mast.web import views
    return flask.jsonify({"actions": views.near(
        principal(), flask.request.args.get("near", ""), _names_arg())})


@blueprint.post("/choices/<path:widget>")
def choices(widget):
    """
    _function_: `mast.web.api.choices(widget)`

    The values of a choice widget, as `{"choices": [...]}`. For
    `configured:<Class>`, the body has the `appliances`, their
    `credentials` and `no_check_hostname`, and the appliances are asked
    for the objects of that class that all of them have. That needs a
    role that may run commands.

    With `credential` (the name of a stored credential) in place of
    `credentials`, the appliances are asked by a passive job of
    `system.list-objects`, which this waits for. The queue checks the
    credential as for any job and records its use, and the job is on
    the Jobs page. The answer then also has its `job_id`.

    It is a POST, not a GET, so that the credentials are never in a
    URL (and so never in a log of a proxy or in the history of the
    browser).

    Exposed at: `/api/v1/choices/<widget>` via POST
    """
    provider = _choices_of(widget)
    if provider is None:
        return error(404, "{} is not a choice widget.".format(widget))
    if widget.startswith("configured:"):
        jobs_auth.authorize(principal(), "submit")
        body = json_object()
        appliances = name_list(body, "appliances")
        if not appliances:
            return flask.jsonify({"choices": []})
        from mast import registry
        try:
            # Asking the appliances is running the lookup on them
            jobs_auth.authorize(principal(), "submit",
                                command=provider.LOOKUP_COMMAND,
                                targets=appliances)
        except registry.UnknownName as exc:
            return error(400, str(exc))
        if body.get("credential"):
            return _lookup(provider, widget, appliances, body)
        # Checked here: in the try below, the 400 would be a 502
        typed = string_list(body, "credentials")
        timeout = whole_number(body.get("timeout"), "timeout", 30, 1,
                               MAX_TIMEOUT)
        try:
            with _long_wait():
                found = provider.ask(
                    widget, appliances, typed, timeout=timeout,
                    check_hostname=not body.get("no_check_hostname"))
        except _Busy:
            raise
        except Exception as exc:
            make_logger("gui").warning(
                "Could not list {} on {}: {}".format(
                    widget, ", ".join(appliances), type(exc).__name__))
            return error(502, "The appliances could not be asked for "
                              "{}: {}".format(widget.split(":", 1)[1],
                                              type(exc).__name__))
        return flask.jsonify({"choices": found})
    return flask.jsonify({"choices": provider.choices(widget)})


# How long a lookup with a stored credential may take, on top of the
# timeout of its requests, before the answer says to look at its job
LOOKUP_GRACE_SECONDS = 15


def _choices_of(widget):
    """The choices module of the plugin that fills `widget`
    (`mast.plugins.Manifest.choices`), or None."""
    import importlib

    from mast import plugins
    for provider, module in plugins.choice_modules():
        try:
            found = importlib.import_module(module)
        except Exception:
            make_logger("gui").exception(
                "The choices of {} did not load".format(provider))
            continue
        if found.is_choice(widget):
            return found
    return None


def _lookup(provider, widget, appliances, body):
    """The objects of a `configured:<Class>` widget, asked by a
    passive job with a stored credential."""
    who = principal()
    timeout = whole_number(body.get("timeout"), "timeout", 30, 1,
                           MAX_TIMEOUT)
    params = provider.lookup_params(
        widget, appliances, str(body["credential"]),
        no_check_hostname=body.get("no_check_hostname"), timeout=timeout)
    found = catalog.find(provider.LOOKUP_COMMAND)
    jobs_auth.authorize(who, "submit", command=provider.LOOKUP_COMMAND)
    try:
        model = found.model(**params)
    except ValidationError as exc:
        return error(422, "; ".join(cli_params.error_messages(
            found.model, exc, flags=False)))
    # Refusals of the credential (Forbidden) are answered with 403
    job_id, info = _run_and_wait(provider.LOOKUP_COMMAND, model, who,
                                 timeout + LOOKUP_GRACE_SECONDS)
    what = widget.split(":", 1)[1]
    if info.status not in FINISHED:
        return error(504, "The appliances did not answer in time for {}. "
                          "See the job {}.".format(what, job_id))
    if info.status != SUCCEEDED:
        return error(502, "The appliances could not be asked for {}: {} "
                          "(job {})".format(what, (info.error or info.status)
                                            .splitlines()[0][:200], job_id))
    found_result = queue.result(job_id, who)
    return flask.jsonify({
        "choices": provider.from_result(
            found_result.data if found_result else None),
        "job_id": job_id})


def _run_and_wait(command, model, who, seconds):
    """Run a passive job of `command` with the parameters `model` (in a
    worker, or in this process if none is alive), and wait up to
    `seconds` (at most MAX_WAIT) for it. Return `(job_id, info)`; the
    job goes on after that. `_Busy` (503) if LONG_WAITS requests wait
    already: then no job is started."""
    with _long_wait():
        job_id = jobs_client.start(command, model, principal=who,
                                   passive=True)
        deadline = time.monotonic() + min(seconds, MAX_WAIT)
        info = queue.get(job_id, who)
        while info.status not in FINISHED and time.monotonic() < deadline:
            time.sleep(0.1)
            info = queue.get(job_id, who)
    return job_id, info


def _test_groups(names):
    """The targets of the bar by the command that tests them
    (`mast.plugins.connectivity_test` of their kind): `({command:
    [names]}, [names that none tests])`. A name that is not registered
    goes to the first command, which says so."""
    from mast import plugins, registry
    groups, untested = {}, []
    for name in names:
        try:
            found = registry.resolve([name])
        except registry.UnknownName:
            found = []
        commands = []
        for target in found:
            test = None
            for kind in registry.kinds_of(target):
                test = test or plugins.connectivity_test(kind)
            commands.append(test)
        if not found or None in commands:
            untested.append(name)
            continue
        for command in dict.fromkeys(commands):
            groups.setdefault(command, []).append(name)
    return groups, untested


def _test_params(model, names, body, timeout, credentials):
    """The parameters of a test command for `names`, with the
    `credentials` of the bar for them (or its stored credential)."""
    specs = {spec.name: spec for spec in cli_params.options(model)}
    field = next((spec.name for spec in specs.values() if spec.target),
                 "appliances")
    params = {field: list(names)}
    if "timeout" in specs:
        params["timeout"] = timeout
    if body.get("credential"):
        params["credential"] = str(body["credential"])
    else:
        params["credentials"] = list(credentials)
        if "no_check_hostname" in specs:
            params["no_check_hostname"] = bool(body.get("no_check_hostname"))
    return params


def _test_budget(names, timeout):
    """How long to wait for the test of `names`: two logins for each
    target, one after the other (a command may test its targets in
    turn), each at most `timeout` or the target's own `connect_timeout`
    and `command_timeout`."""
    from mast import registry
    total = 0
    for name in names:
        longest = timeout
        for target in registry.resolve([name]):
            longest = max([longest] + [
                int(target.attr(a) or 0)
                for a in ("connect_timeout", "command_timeout")
                if str(target.attr(a) or "").isdigit()])
        total += 2 * longest
    return total + LOOKUP_GRACE_SECONDS


def _test_row(row):
    """A row of a test command, as the target bar shows it: `ok` if its
    `works` is yes, or else if every column of yes or no says yes."""
    name = row.get("target") or row.get("appliance") or ""
    if "works" in row:
        ok = row["works"] == "yes"
    else:
        answers = [v for v in row.values() if v in ("yes", "no")]
        ok = bool(answers) and all(v == "yes" for v in answers)
    return {"target": name, "ok": ok, "firmware": row.get("firmware") or "",
            "problem": row.get("problem") or "",
            "details": {k: v for k, v in row.items()
                        if k not in ("target", "appliance", "problem")}}


@blueprint.post("/connectivity")
def connectivity():
    """
    _function_: `mast.web.api.connectivity()`

    Test whether MAST can log in to the targets of the target bar:
    `{appliances, credentials | credential, no_check_hostname}`. For
    each kind, it runs a passive job of the command that tests it
    (`mast.plugins.connectivity_test`: SOMA and SSH for a DataPower
    appliance, SSH for a Linux host) and waits for it. The answer is
    `{job_ids, rows}`, a row of `{target, ok, firmware, problem,
    details}` for each target, or an error that names the job.

    Exposed at: `/api/v1/connectivity` via POST
    """
    who = principal()
    body = json_object()
    names = name_list(body, "appliances")
    if not names:
        return error(422, "Add the targets to the target bar first.")
    if not body.get("credential") and not body.get("credentials"):
        return error(422, "Type a user name and a password, or choose a "
                          "stored credential.")
    groups, untested = _test_groups(names)
    if untested:
        return error(422, "MAST cannot test {}: no kind of it has a test "
                          "of the login, or it is not registered.".format(
                              ", ".join(untested)))
    timeout = 20
    typed = string_list(body, "credentials")
    # One credential for each name of the bar goes with its name into
    # the job of its kind; one for all goes to every job
    paired = len(typed) > 1 and len(typed) == len(names)
    by_name = dict(zip(names, typed)) if paired else {}
    rows, job_ids = [], []
    for command, members in groups.items():
        jobs_auth.authorize(who, "submit", command=command)
        found = catalog.find(command)
        credentials = [by_name[n] for n in members] if paired else typed
        try:
            model = found.model(**_test_params(found.model, members, body,
                                               timeout, credentials))
        except ValidationError as exc:
            return error(422, "; ".join(cli_params.error_messages(
                found.model, exc, flags=False)))
        job_id, info = _run_and_wait(command, model, who,
                                     _test_budget(members, timeout))
        job_ids.append(job_id)
        if info.status not in FINISHED:
            return error(504, "The test did not end in time. See the job "
                              "{}.".format(job_id))
        result = queue.result(job_id, who)
        data = result.data if result is not None else None
        if not data or not data.get("rows"):
            return error(502, "The test failed: {} (job {})".format(
                (info.error or info.status).splitlines()[0][:200], job_id))
        rows += [_test_row(dict(zip(data.get("columns") or [], row)))
                 for row in data["rows"]]
    return flask.jsonify({"job_ids": job_ids, "rows": rows})


def _upload_path(token, used=None):
    """The path of an upload, or of a backup that MAST keeps
    (`backup:ID`), which the user must be allowed to see. Each backup
    is added to the list `used`, if given."""
    from mast import backups
    if isinstance(token, str) and token.startswith(backups.TOKEN_PREFIX):
        try:
            backup = backups.get(token[len(backups.TOKEN_PREFIX):],
                                 principal().acts_for)
        except backups.UnknownBackup:
            raise LookupError(token) from None
        if used is not None:
            used.append(backup)
        return backup.path
    return uploads.path_for(token, principal().name)


def _elsewhere(used, targets):
    """The backups of `used` that are not of exactly `targets`: restoring
    one to other targets needs `restore_elsewhere`."""
    return [b for b in used if targets != [b.target]]


def _backup_json(backup, who, restore):
    """A backup for the web UI, with the values of its Restore if `who`
    may run the restore task on its target."""
    from mast import backups, permissions
    found = backup.json()
    found["restore"] = None
    if restore is not None and all(
            d.allowed for d in permissions.check_command(
                who, restore.command, [backup.target])):
        found["restore"] = {"command": restore.command,
                            "values": backups.restore_values(backup,
                                                             restore)}
    return found


@blueprint.get("/targets/<name>/backups")
def target_backups(name):
    """
    _function_: `mast.web.api.target_backups(name)`

    The backups that MAST keeps of the target `name`, the newest first:
    those that the user may see (they may run the command that took it
    on the target). Each has `restore`: the command and the values of
    its Restore, or null if the user may not run it. 404 for a target
    that the user does not see.

    Exposed at: `/api/v1/targets/<name>/backups` via GET
    """
    from mast import backups, permissions, registry
    who = principal().acts_for
    found = registry.by_name(name)
    visible = permissions.visible_target_ids(principal())
    if found is None or (visible is not None and found.id not in visible):
        return error(404, "There is no target {}.".format(name))
    restore = backups.restore_task(found.name)
    return flask.jsonify({
        "target": found.name,
        "restore": None if restore is None else restore.command,
        "backups": [_backup_json(b, who, restore)
                    for b in backups.list_for(found.name, who)]})


@blueprint.get("/backups/<int:backup_id>")
def backup(backup_id):
    """
    _function_: `mast.web.api.backup(backup_id)`

    One backup that MAST keeps, if the user may see it.

    Exposed at: `/api/v1/backups/<id>` via GET
    """
    from mast import backups
    who = principal().acts_for
    try:
        found = backups.get(backup_id, who)
    except backups.UnknownBackup:
        return error(404, "There is no backup {}.".format(backup_id))
    return flask.jsonify(_backup_json(found, who,
                                      backups.restore_task(found.target)))


@blueprint.get("/backups/<int:backup_id>/file")
def backup_file(backup_id):
    """
    _function_: `mast.web.api.backup_file(backup_id)`

    The file of a backup that MAST keeps, if the user may see it.

    Exposed at: `/api/v1/backups/<id>/file` via GET
    """
    from mast import backups
    try:
        found = backups.get(backup_id, principal().acts_for)
    except backups.UnknownBackup:
        return error(404, "There is no backup {}.".format(backup_id))
    return flask.send_file(found.path, as_attachment=True,
                           download_name=found.name)


def _validation_fields(model, exc):
    """The messages of a ValidationError by field."""
    specs = {spec.name for spec in cli_params.options(model)}
    fields = {}
    for item in exc.errors():
        location = item["loc"][0] if item["loc"] else ""
        name = location if location in specs else ""
        message = item["msg"]
        fields[name] = "; ".join(filter(None, (fields.get(name), message)))
    return fields


@blueprint.post("/jobs")
def submit():
    """
    _function_: `mast.web.api.submit()`

    Run a command. The body is `{"command": "<id>", "params": {...}}`,
    and may have `"ref"`: what the job is for, such as the commit that a
    pipeline deploys. It is kept with the job and in the audit trail.

    A backup that MAST keeps (`backup:ID`) is restored only to its own
    target: with other targets, or more than it, the answer is 422 with
    `"restore_elsewhere": true` in the body. Send the body again with
    `"restore_elsewhere": true` to restore it there; the audit trail
    records that.
    The parameters are checked with the model of the command, as the
    command line checks them: on a problem the
    answer is 422, with a message for each field, and nothing is
    queued. Otherwise the job is queued and the answer is
    `{"job_id": "..."}`.

    A command that never runs as a job (`queued=False`) runs now, and
    the answer is `{"result": {text, html, data}}`.

    Exposed at: `/api/v1/jobs` via POST
    """
    body = json_object()
    found = catalog.find(str(body.get("command") or ""))
    command_id = found.id
    who = principal()
    try:
        ref = queue.clean_ref(body.get("ref"))
    except queue.BadRef as exc:
        return error(422, str(exc), {"ref": str(exc)})
    job_id = jobs.new_job_id()
    used = []
    values, problems = catalog.job_values(
        found, body.get("params"), job_id,
        lambda token: _upload_path(token, used))
    if problems:
        return error(422, "Some parameters are not valid.", problems)
    try:
        params = found.model(**values)
    except ValidationError as exc:
        return error(422, "; ".join(cli_params.error_messages(
            found.model, exc, flags=False)),
            _validation_fields(found.model, exc))
    # A command that is not queued has no target. A job is checked on
    # its targets, as on the command line (`mast.jobs.queue.submit`
    # checks it again): a check of the command alone would count the
    # denials of every target.
    if not getattr(found, "queued", True):
        jobs_auth.authorize(who, "submit", command=command_id)
        return _run_now(found, params, values)
    from mast import registry
    try:
        targets = [target.name for target in registry.resolve(
            queue.appliance_names(found.model, params))]
    except registry.UnknownName:
        # mast.jobs.queue.submit refuses it (TargetRefused)
        targets = None
    if targets is not None:
        jobs_auth.authorize(who, "submit", command=command_id,
                            targets=targets)
    elsewhere = _elsewhere(used, targets)
    detail = None
    if elsewhere:
        if body.get("restore_elsewhere") is not True:
            backup = elsewhere[0]
            message = ("The backup {} is of {}. Restore it to {}, or set "
                       "restore_elsewhere to restore it to other "
                       "targets.".format(backup.name, backup.target,
                                         backup.target))
            return flask.jsonify({"error": message,
                                  "fields": {"appliances": message},
                                  "restore_elsewhere": True}), 422
        detail = {"restore_elsewhere": True, "backups": [
            {"id": b.id, "target": b.target} for b in elsewhere]}
    jobs_client.start(command_id, params, principal=who, job_id=job_id,
                      ref=ref, **({"audit_detail": detail} if detail else {}))
    make_logger("mast.web.access").info(
        "{} submitted the job {} ({})".format(who.name, job_id, command_id))
    return flask.jsonify({"job_id": job_id}), 201


def _run_now(command, params, values):
    """Run a command that is not a job, here, and return its result
    without its secrets. Nothing is stored."""
    redact = secrets.redactor(command.model, values)
    with captured():
        result = command.fn(params)
    if not isinstance(result, Result):
        return flask.jsonify({"result": {"text": "", "html": "",
                                         "data": None}})
    return flask.jsonify({"result": {
        "text": redact(result.text()),
        "html": redact.html(result.html()),
        "data": secrets.redact_data(redact, result.data()),
    }})


@blueprint.post("/uploads")
def upload():
    """
    _function_: `mast.web.api.upload()`

    Keep an uploaded file (the form field `file`) for an `upload`
    option, and return `{"token": "...", "name": "..."}`. A job is
    given the token, which the server turns into the path of the file.

    Exposed at: `/api/v1/uploads` via POST
    """
    who = principal()
    jobs_auth.authorize(who, "submit")
    storage = flask.request.files.get("file")
    if storage is None:
        return error(400, "There is no file in the field 'file'.")
    token, name = uploads.save(storage, who.name)
    return flask.jsonify({"token": token, "name": name}), 201


def _when(text):
    try:
        when = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


@blueprint.get("/jobs")
def list_jobs():
    """
    _function_: `mast.web.api.list_jobs()`

    The newest jobs first. Filters (all optional): `status` (repeat it
    for several), `mine=1`, `command` and `appliance` (text that the
    command id or a target name contains, ignoring case; with `*` and
    `?`, a pattern of the whole of it: `dp*`), `target` (the exact name
    of a target; repeat it for any of several), `fleet` (any member of
    the fleet, as it is now), `schedule` (the name of
    a schedule), `scheduled` (`yes` for only the jobs of
    schedules, `no` for only those that people submitted), `before`
    (an ISO time, for the next page) and `limit` (50 by default).

    With `scheduled=no`, the answer also has `hidden_scheduled`: how
    many jobs of schedules the other filters match, so that the page
    can say what it does not show.

    Exposed at: `/api/v1/jobs` via GET
    """
    args = flask.request.args
    who = principal()
    try:
        limit = max(1, min(MAX_LIMIT, int(args.get("limit") or 50)))
    except ValueError:
        return error(400, "limit must be a number.")
    before = None
    if args.get("before"):
        before = _when(args.get("before"))
        if before is None:
            return error(400, "before must be an ISO time.")
    schedule_id = None
    if args.get("schedule"):
        from mast.jobs import schedules
        try:
            schedule_id = schedules.get(args.get("schedule"), who).id
        except schedules.UnknownSchedule as exc:
            return error(404, str(exc))
    # Exact names: the targets, and the members of a fleet
    exact = [name.strip() for name in args.getlist("target") if name.strip()]
    if args.get("fleet"):
        from mast import registry
        try:
            exact += registry.fleet_get(args.get("fleet").strip()).members
        except registry.UnknownName:
            # The same answer as a fleet without jobs: no name is told
            pass
        if not exact:
            return flask.jsonify({"jobs": [], "hidden_scheduled": 0})
    scheduled = {"yes": True, "no": False, "": None}.get(
        args.get("scheduled", ""), "bad")
    if scheduled == "bad":
        return error(400, "scheduled must be yes or no.")
    filters = dict(
        status=args.getlist("status") or None,
        submitted_by=who.name if args.get("mine") in ("1", "true") else None,
        # Text that the command or a target contains, or a pattern
        # with * and ?
        command_like=args.get("command", "").strip() or None,
        appliance_like=args.get("appliance", "").strip() or None,
        appliance=exact or None,
        schedule_id=schedule_id)
    found = queue.list_jobs(limit=limit, principal=who, before=before,
                            scheduled=scheduled, **filters)
    answer = {"jobs": [_job_json(info) for info in found]}
    if scheduled is False:
        answer["hidden_scheduled"] = queue.count_jobs(
            principal=who, scheduled=True, **filters)
    return flask.jsonify(answer)


@blueprint.get("/jobs/<job_id>")
def job(job_id):
    """
    _function_: `mast.web.api.job(job_id)`

    One job, with its parameters (secrets as `********`), its
    appliances and its child jobs.

    Exposed at: `/api/v1/jobs/<id>` via GET
    """
    who = principal()
    info = queue.reap_if_expired(queue.get(job_id, who), who)
    data = _job_json(info)
    data["children"] = [_job_json(child) for child in queue.list_jobs(
        limit=MAX_LIMIT, principal=who, parent_id=job_id)]
    data["files"] = _files(info)
    return flask.jsonify(data)


@blueprint.get("/jobs/<job_id>/events")
def events(job_id):
    """
    _function_: `mast.web.api.events(job_id)`

    The events of a job after the event `after`: its progress (`say`)
    and its changes of state (`state`).

    Exposed at: `/api/v1/jobs/<id>/events` via GET
    """
    after = whole_number(flask.request.args.get("after"), "after", 0, 0,
                         MAX_ROW_ID)
    found = queue.events(job_id, after, principal())
    return flask.jsonify({
        "events": [event.model_dump(mode="json") for event in found],
        "last_event": found[-1].id if found else after})


@blueprint.get("/jobs/<job_id>/result")
def result(job_id):
    """
    _function_: `mast.web.api.result(job_id)`

    The result of a finished job: `text`, `html` and `data` (None for
    a result that is not a table). 404 while it has none.

    Exposed at: `/api/v1/jobs/<id>/result` via GET
    """
    found = queue.result(job_id, principal())
    if found is None:
        return error(404, "The job {} has no result.".format(job_id))
    return flask.jsonify({"text": found.text, "html": found.html,
                          "data": found.data})


@blueprint.get("/jobs/<job_id>/history")
def history(job_id):
    """
    _function_: `mast.web.api.history(job_id)`

    The requests and responses of a job, or the traceback of a failed
    job, as a text download. The secrets of the job are redacted.

    Exposed at: `/api/v1/jobs/<id>/history` via GET
    """
    found = queue.result(job_id, principal())
    if found is None:
        return error(404, "The job {} has no result.".format(job_id))
    return flask.Response(
        found.history, mimetype="text/plain",
        headers={"Content-Disposition":
                 'attachment; filename="{}-history.txt"'.format(job_id)})


@blueprint.post("/jobs/<job_id>/cancel")
def cancel(job_id):
    """
    _function_: `mast.web.api.cancel(job_id)`

    Cancel a job. An operator may cancel only their own jobs; an admin
    any job. The answer is the job, or only its `id` and `status` for a
    user who may cancel it but not read it.

    Exposed at: `/api/v1/jobs/<id>/cancel` via POST
    """
    who = principal()
    info = queue.cancel(job_id, who)
    try:
        info = queue.get(job_id, who)
    except jobs_auth.Forbidden:
        # Its parameters, targets and output are not for this user
        return flask.jsonify({"id": info.id, "status": info.status,
                              "finished": info.finished})
    return flask.jsonify(_job_json(info))


def _within(path, directory):
    path = os.path.realpath(path)
    directory = os.path.realpath(directory)
    return path == directory or path.startswith(directory + os.sep)


def _files(info):
    """The downloads of a finished job: `out.zip` for its `out_dir`,
    and its `out_file`, if they are there. Only paths in the directories
    of the job (`catalog.job_dir`, `catalog.backup_dir`) are offered."""
    if not info.finished:
        return []
    directories = (catalog.job_dir(info.id), catalog.backup_dir(info.id))
    found = []
    for name, value in info.params.items():
        if not isinstance(value, str) or not any(
                _within(value, directory) for directory in directories):
            continue
        if os.path.isdir(value) and any(
                files for _, _, files in os.walk(value)):
            found.append({"name": "out.zip", "param": name})
        elif os.path.isfile(value):
            found.append({"name": os.path.basename(value), "param": name,
                          "size": os.path.getsize(value)})
    return found


@blueprint.get("/jobs/<job_id>/files")
def files(job_id):
    """
    _function_: `mast.web.api.files(job_id)`

    The downloads of a job.

    Exposed at: `/api/v1/jobs/<id>/files` via GET
    """
    from mast import backups
    info = queue.get(job_id, principal())
    who = principal().acts_for
    kept = backups.of_job(info.id, who) if info.finished else []
    return flask.jsonify({
        "files": _files(info),
        "backups": [_backup_json(b, who, backups.restore_task(b.target))
                    for b in kept]})


@blueprint.get("/jobs/<job_id>/files/<name>")
def download(job_id, name):
    """
    _function_: `mast.web.api.download(job_id, name)`

    One download of a job: `out.zip` (what the job wrote to its
    `out_dir`, as a zip file), or its `out_file`.

    Exposed at: `/api/v1/jobs/<id>/files/<name>` via GET
    """
    info = queue.get(job_id, principal())
    for item in _files(info):
        if item["name"] != name:
            continue
        path = info.params[item["param"]]
        if name == "out.zip" and os.path.isdir(path):
            return flask.send_file(
                _zip(path), mimetype="application/zip", as_attachment=True,
                download_name="{}-{}.zip".format(
                    info.command.replace(".", "-"), job_id[:8]))
        return flask.send_file(
            os.path.abspath(path), as_attachment=True, download_name=name)
    return error(404, "The job {} has no file {}.".format(job_id, name))


# A zip bigger than this is written to a temporary file, not kept in
# memory while it is sent
ZIP_IN_MEMORY = 8 * 1024 * 1024


def _zip(directory):
    """The files under `directory` as a zip, in a temporary file that is
    gone when it is closed (send_file closes it). A link is left out:
    it could name a file outside the directory of the job."""
    buffer = tempfile.SpooledTemporaryFile(max_size=ZIP_IN_MEMORY)
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for root, _, names in os.walk(directory):
            for name in names:
                path = os.path.join(root, name)
                if os.path.islink(path) or not os.path.isfile(path):
                    continue
                archive.write(path, os.path.relpath(path, directory))
    buffer.seek(0)
    return buffer


@blueprint.get("/workers")
def workers():
    """
    _function_: `mast.web.api.workers()`

    The workers that are alive.

    Exposed at: `/api/v1/workers` via GET
    """
    return flask.jsonify({"workers": [
        worker.model_dump(mode="json")
        for worker in queue.workers(principal=principal())]})


def _registry_error(exc):
    from mast import registry
    if isinstance(exc, registry.UnknownName):
        return error(404, str(exc))
    if isinstance(exc, registry.NameTaken):
        return error(409, str(exc), {"name": str(exc)})
    return error(422, str(exc))


def _target_json(target):
    from mast import registry
    data = target.model_dump(mode="json")
    data["kinds"] = registry.kinds_of(target)
    data["takes"] = sorted(registry.credential_types_of(target))
    return data


def _kind_json(kind):
    from mast import plugins
    return {
        "name": kind.name, "title": kind.title, "extends": kind.extends,
        "base": plugins.base_of(kind.name),
        "provider": plugins.provider_of(kind.name),
        "capabilities": sorted(plugins.capabilities(kind.name)),
        "credential_types": sorted(plugins.credential_types(kind.name)),
        "attributes": [
            {"name": a.name, "type": a.type, "default": a.default,
             "help": a.help, "choices": list(a.choices),
             "required": a.required}
            for a in plugins.schema(kind.name).values()],
        "endpoints": [
            {"name": e.name, "protocol": e.protocol, "port": e.port,
             "title": e.title}
            for e in plugins.endpoints_of(kind.name).values()],
    }


@blueprint.get("/kinds")
def kinds():
    """
    _function_: `mast.web.api.kinds()`

    The kinds of target that can be used, with their attributes and
    endpoints (for a target of the kind, or an extension of it), what
    they extend and their capabilities.

    Exposed at: `/api/v1/kinds` via GET
    """
    from mast import plugins
    jobs_auth.authorize(principal(), "core.list-kinds")
    return flask.jsonify({"kinds": [
        _kind_json(kind) for _, kind in sorted(plugins.kinds().items())]})


@blueprint.get("/targets")
def targets():
    """
    _function_: `mast.web.api.targets()`

    The targets of the registry that the user may see
    (`mast.permissions.visible_targets`); with `?kind=KIND`, those of
    that kind.

    Exposed at: `/api/v1/targets` via GET
    """
    from mast import permissions, registry
    who = principal()
    jobs_auth.authorize(who, "core.list-targets")
    visible = permissions.visible_target_ids(who)
    return flask.jsonify({"targets": [
        _target_json(t) for t in registry.list_targets(
            flask.request.args.get("kind") or None)
        if visible is None or t.id in visible]})


def _status_target(name):
    """The `mast.registry.Target` named `name` whose status the user may
    read, or None (one that the user may not read is not found)."""
    from mast import registry
    from mast.status import readable_targets, store
    readable = readable_targets(principal())
    try:
        target = registry.get(name)
    except registry.UnknownName:
        return None
    if readable is not None and target.id not in readable:
        return None
    if store.monitor_for(target) is None:
        return None
    return target


def with_crypto(statuses, who):
    """
    _function_: `mast.web.api.with_crypto(statuses, who)`

    Add to each status (of `mast.status.store.statuses`) `crypto`: the
    posture score, the open findings by severity and the certificate that
    expires first, from the newest crypto inventory of the target
    (`mast.crypto.posture.summary`). None for a target with no inventory,
    or whose crypto inventory `who` may not read (`r` on
    `mast/core/crypto-inventory`). If the inventory cannot be read, the
    statuses still come, each with None.
    """
    from mast import registry
    from mast.crypto import posture
    try:
        found = posture.summary()
        readable = posture.readable_targets(who)
        ids = {t.name: t.id for t in registry.list_targets()}
    except Exception:
        from mast.logging import make_logger
        make_logger("gui").exception("The crypto posture could not be read")
        found, readable, ids = {}, set(), {}
    for status in statuses:
        target_id = ids.get(status["target"])
        crypto = found.get(target_id)
        if crypto is None or (readable is not None
                              and target_id not in readable):
            status["crypto"] = None
        else:
            status["crypto"] = {
                "score": crypto["score"], "counts": crypto["counts"],
                "nearest_expiry": crypto["nearest_expiry"],
                "collected_at": crypto["collected_at"]}
    return statuses


@blueprint.get("/status")
def status_list():
    """
    _function_: `mast.web.api.status_list()`

    The status of each target whose status the user may read: its
    health and why, its values with their thresholds, and its facts
    (see `mast.status.store.statuses`), with its crypto posture
    (`with_crypto`). `?fleet=`, `?kind=` and `?health=` keep some of
    them.

    Exposed at: `/api/v1/status` via GET
    """
    from mast.status import readable_targets, store
    jobs_auth.authorize(principal(), "core.list-status")
    args = flask.request.args
    wanted = args.get("health") or None
    if wanted is not None and wanted not in store.HEALTHS:
        return error(422, "health must be one of {}.".format(
            ", ".join(store.HEALTHS)))
    return flask.jsonify({"statuses": with_crypto(store.statuses(
        readable_targets(principal()), fleet=args.get("fleet") or None,
        kind=args.get("kind") or None, wanted=wanted), principal())})


@blueprint.get("/status/<name>")
def status_show(name):
    """
    _function_: `mast.web.api.status_show(name)`

    The status of one target. 404 for a target that the user may not
    read.

    Exposed at: `/api/v1/status/<name>` via GET
    """
    from mast.status import store
    jobs_auth.authorize(principal(), "core.show-status")
    target = _status_target(name)
    if target is None:
        return error(404, "There is no status of {}.".format(name))
    return flask.jsonify(with_crypto(store.statuses({target.id}),
                                     principal())[0])


@blueprint.get("/status/<name>/history")
def status_history(name):
    """
    _function_: `mast.web.api.status_history(name)`

    The points of the charts of one target for the last `?hours=` (1 to
    9600, 24 by default), with `?metric=` for one metric (see
    `mast.status.store.history`). 404 for a target that the user may
    not read.

    Exposed at: `/api/v1/status/<name>/history` via GET
    """
    from mast.status import store
    jobs_auth.authorize(principal(), "core.status-history")
    target = _status_target(name)
    if target is None:
        return error(404, "There is no status of {}.".format(name))
    try:
        hours = int(flask.request.args.get("hours", 24))
    except ValueError:
        return error(422, "hours must be a number.")
    if not 1 <= hours <= 9600:
        return error(422, "hours must be from 1 to 9600.")
    try:
        found = store.history(target, hours,
                              flask.request.args.get("metric") or None)
    except ValueError as exc:
        return error(422, str(exc))
    return flask.jsonify(dict(found, target=target.name))


@blueprint.get("/fleets/<name>/history")
def fleet_history(name):
    """
    _function_: `mast.web.api.fleet_history(name)`

    The charts of a fleet: the points of each member whose status the
    user may read, for the last `?hours=` (1 to 9600, 24 by default;
    see `mast.web.pages.fleets.history`). 404 for a fleet that the user
    may not see.

    Exposed at: `/api/v1/fleets/<name>/history` via GET
    """
    from mast.web.pages import fleets
    who = principal()
    jobs_auth.authorize(who, "core.status-history")
    try:
        hours = int(flask.request.args.get("hours", 24))
    except ValueError:
        return error(422, "hours must be a number.")
    if not 1 <= hours <= 9600:
        return error(422, "hours must be from 1 to 9600.")
    found = fleets.history(who, name, hours)
    if found is None:
        return error(404, "There is no fleet {}.".format(name))
    return flask.jsonify(dict(found, fleet=name, hours=hours))


@blueprint.get("/monitoring")
def monitoring_list():
    """
    _function_: `mast.web.api.monitoring_list()`

    How each polled fleet is polled (see
    `mast.status.monitoring.list_settings`), and whether it is paused;
    the intervals that may be set; and the monitors of the plugins with
    their metrics and default thresholds.

    Exposed at: `/api/v1/monitoring` via GET
    """
    from mast import plugins
    from mast.status import monitoring
    jobs_auth.authorize(principal(), "core.list-monitoring")
    found = plugins.monitors()
    # The monitor that reads each kind, by its index in "monitors": that
    # of the kind or of the nearest kind that it extends
    by_kind = {}
    for kind in plugins.kinds():
        effective = plugins.monitor_of(kind)
        if effective is not None:
            by_kind[kind] = next(i for i, (provider, m) in enumerate(found)
                                 if m is effective[1])
    return flask.jsonify({
        "settings": _monitoring_settings(principal()),
        "intervals": list(monitoring.INTERVALS),
        "monitors": [{
            "provider": provider, "kinds": list(m.kinds),
            "metrics": [{"name": x.name, "title": x.title, "unit": x.unit,
                         "warn": x.warn, "critical": x.critical,
                         "lower_is_worse": x.lower_is_worse}
                        for x in m.metrics]}
            for provider, m in found],
        "monitor_of_kind": by_kind})


def _monitoring_settings(who):
    """The polling of the fleets that `who` may see; the name of the
    credential only of those whose polling they may change."""
    from mast import permissions, registry
    from mast.status import monitoring
    visible = permissions.visible_fleet_ids(who)
    ids = {f.name: f for f in registry.fleet_list()}
    found = []
    for setting in monitoring.list_settings():
        fleet = ids.get(setting.fleet)
        if fleet is None or (visible is not None and fleet.id not in visible):
            continue
        item = setting.json()
        try:
            monitoring._check_may_manage(who, fleet)
        except jobs_auth.Denied:
            item["credential"] = None
        found.append(item)
    return found


@blueprint.put("/monitoring/<fleet>")
def monitoring_set(fleet):
    """
    _function_: `mast.web.api.monitoring_set(fleet)`

    Set how a fleet is polled: `{every, credential, enabled, thresholds,
    clear_thresholds}`, where what is left out stays as it was (a new
    setting needs `every` and `credential`) and `thresholds` is
    `{metric: [warn, critical]}`. Needs `w` on
    `mast/core/manage-monitoring` for the fleet.

    Exposed at: `/api/v1/monitoring/<fleet>` via PUT
    """
    from mast.jobs import schedules
    from mast.status import monitoring
    jobs_auth.authorize(principal(), "core.set-monitoring")
    body = json_object()
    every = body.get("every")
    if every is not None and (isinstance(every, bool)
                              or not isinstance(every, int)):
        return error(422, "every is a number of minutes.")
    credential = body.get("credential")
    if credential is not None and not isinstance(credential, str):
        return error(422, "credential is the name of a stored credential.")
    enabled = body.get("enabled")
    if enabled is not None and not isinstance(enabled, bool):
        return error(422, "enabled is true or false.")
    thresholds = body.get("thresholds") or {}
    if not isinstance(thresholds, dict):
        return error(422, "thresholds is {metric: [warn, critical]}.")
    try:
        found = monitoring.set_polling(
            fleet, principal(), every=every, credential=credential or None,
            enabled=enabled, thresholds=thresholds,
            clear_thresholds=bool(body.get("clear_thresholds")))
    except monitoring.MonitoringError as exc:
        if str(exc).startswith("There is no fleet"):
            return error(404, str(exc))
        return error(422, str(exc))
    except schedules.ScheduleError as exc:
        return error(422, str(exc))
    _changed("Set the polling of the fleet {}".format(fleet))
    return flask.jsonify(found.json())


@blueprint.delete("/monitoring/<fleet>")
def monitoring_remove(fleet):
    """
    _function_: `mast.web.api.monitoring_remove(fleet)`

    Stop polling a fleet, and forget its settings and its schedule.

    Exposed at: `/api/v1/monitoring/<fleet>` via DELETE
    """
    from mast.status import monitoring
    jobs_auth.authorize(principal(), "core.remove-monitoring")
    try:
        monitoring.remove(fleet, principal())
    except monitoring.MonitoringError as exc:
        return error(404, str(exc))
    _changed("Stopped polling the fleet {}".format(fleet))
    return "", 204


def _attributes(body):
    found = body.get("attributes") or {}
    if not isinstance(found, dict):
        raise ValueError("attributes is an object of NAME: VALUE")
    return found


@blueprint.post("/targets")
def add_target():
    """
    _function_: `mast.web.api.add_target()`

    Add a target: `{name, kind, address, attributes, notes,
    credential_types}`.

    Exposed at: `/api/v1/targets` via POST
    """
    from mast import registry
    body = json_object()
    registry_auth.authorize_change(principal(), "core.add-target",
                                   new_targets=[str(body.get("name") or "")])
    try:
        found = registry.add(
            str(body.get("name") or ""), str(body.get("kind") or ""),
            body.get("address") or None, _attributes(body),
            str(body.get("notes") or ""), body.get("credential_types"))
    except (registry.RegistryError, ValueError) as exc:
        return _registry_error(exc)
    _changed("Added the target {}".format(found.name))
    return flask.jsonify(_target_json(found)), 201


@blueprint.patch("/targets/<name>")
def change_target(name):
    """
    _function_: `mast.web.api.change_target(name)`

    Change `address`, `attributes` (null sets one back to its default),
    `notes` or `credential_types` (the types of stored credential that
    it takes now; null for every type of its kinds) of a target, or
    rename it with `rename`.

    Exposed at: `/api/v1/targets/<name>` via PATCH
    """
    from mast import registry
    body = json_object()
    renames = [(name, str(body["rename"]))] if body.get("rename") else []
    registry_auth.authorize_change(principal(), "core.update-target",
                                   targets=[name], renames=renames)
    try:
        extra = {}
        if "credential_types" in body:
            extra["credential_types"] = body["credential_types"]
        found = registry.update(
            name, address=body.get("address") or None,
            attributes=_attributes(body), notes=body.get("notes"), **extra)
        if body.get("rename"):
            found = registry.rename(name, str(body["rename"]))
    except (registry.RegistryError, ValueError) as exc:
        return _registry_error(exc)
    _changed("Changed the target {}".format(found.name))
    return flask.jsonify(_target_json(found))


@blueprint.delete("/targets/<name>")
def remove_target(name):
    """
    _function_: `mast.web.api.remove_target(name)`

    Remove a target from the registry.

    Exposed at: `/api/v1/targets/<name>` via DELETE
    """
    from mast import registry
    registry_auth.authorize_change(principal(), "core.remove-target",
                                   targets=[name])
    try:
        registry.remove(name)
    except registry.RegistryError as exc:
        return _registry_error(exc)
    _changed("Removed the target {}".format(name))
    return "", 204


@blueprint.post("/targets/<name>/extensions")
def extend_target(name):
    """
    _function_: `mast.web.api.extend_target(name)`

    Add an extension to a target: `{kind, entry, attributes}`, or change
    the attributes of one with `{..., "update": true}`.

    Exposed at: `/api/v1/targets/<name>/extensions` via POST
    """
    from mast import registry
    body = json_object()
    # Changing an extension is its own command (mast targets set-extension)
    registry_auth.authorize_change(
        principal(), "core.set-target-extension" if body.get("update")
        else "core.extend-target", targets=[name])
    change = registry.update_extension if body.get("update") \
        else registry.extend
    try:
        found = change(name, str(body.get("kind") or ""),
                       str(body.get("entry") or ""), _attributes(body))
    except (registry.RegistryError, ValueError) as exc:
        return _registry_error(exc)
    _changed("Extended the target {} with {}".format(name, body.get("kind")))
    return flask.jsonify(_target_json(found))


@blueprint.delete("/targets/<name>/extensions/<kind>")
def unextend_target(name, kind):
    """
    _function_: `mast.web.api.unextend_target(name, kind)`

    Remove the extension `kind` (and `?entry=ENTRY`) from a target.

    Exposed at: `/api/v1/targets/<name>/extensions/<kind>` via DELETE
    """
    from mast import registry
    registry_auth.authorize_change(principal(), "core.unextend-target",
                                   targets=[name])
    try:
        found = registry.unextend(name, kind,
                                  flask.request.args.get("entry") or "")
    except registry.RegistryError as exc:
        return _registry_error(exc)
    _changed("Removed the extension {} of {}".format(kind, name))
    return flask.jsonify(_target_json(found))


def _endpoint_of(body):
    return str(body.get("endpoint") or ""), str(body.get("scope") or "")


@blueprint.patch("/targets/<name>/trust")
def trust_target(name):
    """
    _function_: `mast.web.api.trust_target(name)`

    Set how an endpoint is checked: `{endpoint, scope, mode, ca_bundle}`
    (`ca_bundle` `""` for the trust store of the system).

    Exposed at: `/api/v1/targets/<name>/trust` via PATCH
    """
    from mast import registry
    registry_auth.authorize_change(principal(), "core.trust-target",
                                   targets=[name])
    body = json_object()
    endpoint, scope = _endpoint_of(body)
    try:
        found = registry.set_trust(name, endpoint, body.get("mode"),
                                   body.get("ca_bundle"), scope)
    except registry.RegistryError as exc:
        return _registry_error(exc)
    _changed("Set the trust of {} of {}".format(endpoint, name))
    return flask.jsonify(_target_json(found))


@blueprint.post("/targets/<name>/pin/preview")
def preview_pin(name):
    """
    _function_: `mast.web.api.preview_pin(name)`

    Connect to the endpoints of the target (without a credential) and
    show what an admin pins, by endpoint (see `mast.trust.preview`). The
    body may name them: `{"endpoints": ["soma"]}`. One that cannot be
    read is `{"error": ...}`.

    Exposed at: `/api/v1/targets/<name>/pin/preview` via POST
    """
    from mast import registry, trust
    jobs_auth.authorize(principal(), "core.pin-target")
    body = json_object()
    try:
        record = registry.get(name)
    except registry.RegistryError as exc:
        return _registry_error(exc)
    return flask.jsonify(trust.preview(record, body.get("endpoints") or None))


@blueprint.post("/targets/<name>/pin")
def pin_target(name):
    """
    _function_: `mast.web.api.pin_target(name)`

    Pin what the preview showed and the admin confirmed: `{"pins":
    [{endpoint, scope, value}]}`, where `value` is the SHA-256 of the
    certificate (TLS) or the host key `"<type> <base64>"` or its
    `SHA256:...` fingerprint (SSH).

    Exposed at: `/api/v1/targets/<name>/pin` via POST
    """
    from mast import registry, trust
    registry_auth.authorize_change(principal(), "core.pin-target",
                                   targets=[name])
    pins = json_object().get("pins") or []
    if not pins:
        return error(422, "Give pins: [{endpoint, scope, value}].")
    try:
        found = registry.get(name)
        for item in pins:
            endpoint, scope = _endpoint_of(item)
            current = found.trust_for(endpoint, scope)
            if current is None:
                return error(422, "{} has no endpoint {}.".format(
                    name, endpoint))
            value = str(item.get("value") or "")
            value = trust.normalize_ssh_pin(value) \
                if current.protocol == "ssh" \
                else trust.normalize_fingerprint(value)
            found = registry.pin(name, endpoint, value, principal().name,
                                 scope)
            _changed("Pinned {} of {}: {}".format(
                endpoint, name, trust.ssh_fingerprint(value)
                if current.protocol == "ssh"
                and not value.startswith("SHA256:") else value))
    except ValueError as exc:
        if isinstance(exc, registry.RegistryError):
            return _registry_error(exc)
        return error(422, str(exc))
    return flask.jsonify(_target_json(found))


@blueprint.post("/targets/<name>/unpin")
def unpin_target(name):
    """
    _function_: `mast.web.api.unpin_target(name)`

    Remove the pin of an endpoint: `{endpoint, scope}`.

    Exposed at: `/api/v1/targets/<name>/unpin` via POST
    """
    from mast import registry
    registry_auth.authorize_change(principal(), "core.unpin-target",
                                   targets=[name])
    endpoint, scope = _endpoint_of(json_object())
    try:
        found = registry.unpin(name, endpoint, scope)
    except registry.RegistryError as exc:
        return _registry_error(exc)
    _changed("Removed the pin of {} of {}".format(endpoint, name))
    return flask.jsonify(_target_json(found))


@blueprint.post("/targets/<name>/review")
def review_target(name):
    """
    _function_: `mast.web.api.review_target(name)`

    Keep the pin of an endpoint that was marked for review, after the
    admin checked it (the preview shows what it has now): `{endpoint,
    scope}`.

    Exposed at: `/api/v1/targets/<name>/review` via POST
    """
    from mast import registry
    registry_auth.authorize_change(principal(), "core.review-target",
                                   targets=[name])
    endpoint, scope = _endpoint_of(json_object())
    try:
        found = registry.review(name, endpoint, principal().name, scope)
    except registry.RegistryError as exc:
        return _registry_error(exc)
    _changed("Reviewed the pin of {} of {}".format(endpoint, name))
    return flask.jsonify(_target_json(found))


@blueprint.get("/fleets")
def fleets():
    """
    _function_: `mast.web.api.fleets()`

    The fleets of the registry that the user may see
    (`mast.permissions.visible_fleets`), with their kinds and the members
    that the user may see. `may_change` says if the user has `w` on the
    fleet (`mast/fleets/NAME`): to show its controls, not to allow.

    Exposed at: `/api/v1/fleets` via GET
    """
    from mast import permissions, registry
    who = principal()
    jobs_auth.authorize(who, "core.list-fleets")
    fleets = permissions.visible_fleet_ids(who)
    targets = permissions.visible_target_ids(who)
    names = None if targets is None else {
        t.name for t in registry.list_targets() if t.id in targets}
    # The rules once for the request, and each fleet by its id: not
    # registry_auth.may_change per fleet, which reads the registry again
    rules = None if who.system else permissions.rules_of(who.acts_for)
    found = []
    for fleet in registry.fleet_list():
        if fleets is not None and fleet.id not in fleets:
            continue
        item = fleet.model_dump(mode="json")
        if names is not None:
            item["members"] = [m for m in item["members"] if m in names]
        item["may_change"] = rules is None or permissions.decide_resource(
            who.acts_for, "w", "fleets", fleet.name, fleet.id, rules).allowed
        found.append(item)
    return flask.jsonify({"fleets": found})


@blueprint.post("/fleets")
def add_fleet():
    """
    _function_: `mast.web.api.add_fleet()`

    Add a fleet: `{name, kind, description, production, members}`.

    Exposed at: `/api/v1/fleets` via POST
    """
    from mast import registry
    body = json_object()
    registry_auth.authorize_change(
        principal(), "core.add-fleet",
        new_fleets=[str(body.get("name") or "")],
        targets=name_list(body, "members"))
    try:
        found = registry.fleet_add(
            str(body.get("name") or ""), str(body.get("kind") or ""),
            str(body.get("description") or ""),
            bool(body.get("production")),
            name_list(body, "members"))
    except registry.RegistryError as exc:
        return _registry_error(exc)
    _changed("Added the fleet {}".format(found.name))
    return flask.jsonify(found.model_dump(mode="json")), 201


@blueprint.patch("/fleets/<name>")
def change_fleet(name):
    """
    _function_: `mast.web.api.change_fleet(name)`

    Change `description`, `production` or `members` of a fleet, or add
    and remove members with `add_members` and `remove_members`: those
    leave the other members as they are, also those that the user does
    not see.

    Exposed at: `/api/v1/fleets/<name>` via PATCH
    """
    from mast import registry
    body = json_object()
    members = name_list(body, "members")
    adding = name_list(body, "add_members")
    removing = name_list(body, "remove_members")
    if "members" in body and (adding or removing):
        bad_request("give members, or add_members and remove_members")
    # w on the fleet, and on each target that joins or leaves it: adding
    # a target to a fleet changes who may act on it
    touched = []
    if "members" in body or adding or removing:
        try:
            current = registry.fleet_get(name).members
        except registry.RegistryError as exc:
            return _registry_error(exc)
        if "members" in body:
            # The members that the user may not see stay: the list that
            # it was given did not show them
            members = registry_auth.keep_hidden(principal(), current,
                                                members)
            touched = [m for m in members if m not in current] + \
                [m for m in current if m not in members]
        else:
            touched = [m for m in adding if m not in current] + \
                [m for m in removing if m in current]
    registry_auth.authorize_change(principal(), "core.update-fleet",
                                   fleets=[name], targets=touched)
    # Checked before anything changes: the members are written first
    description = body.get("description")
    if description is not None and not isinstance(description, str):
        bad_request("description must be a string")
    try:
        # The members first: registry checks them before anything
        # changes, and the rest is checked above
        if "members" in body:
            registry.fleet_set_members(name, members)
        elif adding or removing:
            # Names as the registry has them: exact, case and all
            current = registry.fleet_get(name).members
            gone = set(removing)
            kept = [m for m in current if m not in gone]
            known = set(kept)
            registry.fleet_set_members(name, kept + [
                n for n in dict.fromkeys(adding) if n not in known])
        found = registry.fleet_update(
            name, description,
            None if "production" not in body else bool(body["production"]))
    except registry.RegistryError as exc:
        return _registry_error(exc)
    _changed("Changed the fleet {}".format(name))
    item = found.model_dump(mode="json")
    # Only the members that the user may see, as GET /fleets
    item["members"] = registry_auth.visible_names(principal(),
                                                  item["members"])
    return flask.jsonify(item)


@blueprint.delete("/fleets/<name>")
def remove_fleet(name):
    """
    _function_: `mast.web.api.remove_fleet(name)`

    Remove a fleet. Its targets stay.

    Exposed at: `/api/v1/fleets/<name>` via DELETE
    """
    from mast import registry
    registry_auth.authorize_change(principal(), "core.remove-fleet",
                                   fleets=[name])
    try:
        registry.fleet_remove(name)
    except registry.RegistryError as exc:
        return _registry_error(exc)
    _changed("Removed the fleet {}".format(name))
    return "", 204


def _changed(message):
    make_logger("mast.registry").info("{} (by {} from {})".format(
        message, principal().name, flask.request.remote_addr))


@blueprint.get("/status/export")
def export_status():
    """
    _function_: `mast.web.api.export_status()`

    Every poll of the targets whose status you may read, as a file to
    download, as `mast status export` prints it: `format` (`csv`, the
    default, or `jsonl`), and `hours` (the last N hours, 24 by default,
    at most 400 days) or `since` and `until` (ISO times).

    Exposed at: `/api/v1/status/export` via GET
    """
    from datetime import timedelta

    from mast.status import readable_targets
    from mast.status.commands import export_text
    who = principal()
    jobs_auth.authorize(who, "core.export-status")
    args = flask.request.args
    form = args.get("format") or "csv"
    if form not in ("csv", "jsonl"):
        return error(400, "format must be csv or jsonl.")
    until = _when(args.get("until")) if args.get("until") else None
    if args.get("since"):
        since = _when(args.get("since"))
        if since is None:
            return error(400, "since must be an ISO time.")
    else:
        try:
            hours = int(args.get("hours") or 24)
        except ValueError:
            return error(400, "hours must be a number.")
        if not 1 <= hours <= 9600:
            return error(400, "hours must be from 1 to 9600.")
        since = datetime.now(timezone.utc) - timedelta(hours=hours)
    if args.get("until") and until is None:
        return error(400, "until must be an ISO time.")
    text = export_text(since, until, readable_targets(who), form)
    name = "mast-status-{}.{}".format(
        since.strftime("%Y%m%dT%H%M"), "csv" if form == "csv" else "jsonl")
    return flask.Response(
        (text + "\n") if text else "",
        mimetype="text/csv" if form == "csv" else "application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="{}"'.format(
            name)})


@blueprint.post("/jobs/prune")
def prune_jobs():
    """
    _function_: `mast.web.api.prune_jobs()`

    Delete what is older than `[retention]` of jobs.conf says, as `mast
    jobs prune` does (the workers do it each day): `{dry_run: true}`
    only counts it. The answer is `{dry_run, counts: {rule: how many}}`.

    Exposed at: `/api/v1/jobs/prune` via POST
    """
    from mast.jobs import retention
    jobs_auth.authorize(principal(), "core.prune-jobs")
    body = json_object()
    dry_run = bool(body.get("dry_run"))
    counts = retention.prune(dry_run=dry_run)
    if not dry_run:
        make_logger("mast.jobs").info("Pruned {} (by {} from {})".format(
            counts, principal().name, flask.request.remote_addr))
    return flask.jsonify({"dry_run": dry_run, "counts": counts})


@blueprint.get("/targets-export-3x")
def export_targets_3x():
    """
    _function_: `mast.web.api.export_targets_3x()`

    The targets and the fleets of the kind datapower as `hosts.conf`,
    `environments.conf` and `appliances.conf` of MAST 3.15.2, in a zip
    file to download: what `mast targets export` writes, to go back to
    MAST 3.x.

    Exposed at: `/api/v1/targets-export-3x` via GET
    """
    from mast.registry import files
    jobs_auth.authorize(principal(), "core.export-targets")
    with tempfile.TemporaryDirectory() as folder:
        paths = files.export_files(folder, force=True)
        data = _zipped(paths)
    return flask.Response(data, mimetype="application/zip", headers={
        "Content-Disposition": 'attachment; filename="mast-3x-targets.zip"'})


def _zipped(paths):
    import io
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in paths:
            archive.write(path, os.path.basename(path))
    return out.getvalue()
