# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.onboarding`

The JSON routes of the setup of a target (`mast.onboarding`), for the
wizard Add a target and the page of a target, on the blueprint of
`mast.web.api`:

* `GET /targets/<name>/setup`: the checklist of the target, and what its
kind offers.
* `POST /targets/<name>/setup/run`: `{step, credential}` or `{step,
credentials, user}`: submit the job of a step now. The answer is
`{job_id}`.
* `POST /targets/<name>/setup/schedule`: `{step, fleet, credential,
cron}`: the schedule of the index or the backups of a fleet.
* `POST /targets/<name>/setup/crypto`: `{credential, hour}`: the Crypto
page reads the target each day.
* `POST /targets/<name>/setup/endpoints`: `{ports}`: endpoint targets for
its TLS ports.

Each change is checked as the command or the page that it stands for
(`submit`, `core.add-schedule`, `core.add-target`).
"""
import flask

from mast import onboarding, plugins
from mast.jobs import auth as jobs_auth
from mast.jobs import schedules
from mast.logging import make_logger
from mast.web.api import _registry_error, blueprint, error
from mast.web.auth import principal
from mast.web.page import json_object
from mast.web.schedules import schedule_json

__all__ = []


def _changed(message):
    make_logger("mast.web.access").info("{} (by {} from {})".format(
        message, principal().name, flask.request.remote_addr))


def _visible(name):
    """The target `name` if the user sees it, else None."""
    from mast import permissions, registry
    who = principal()
    jobs_auth.authorize(who, "core.list-targets")
    target = registry.get(name)
    ids = permissions.visible_target_ids(who)
    return target if ids is None or target.id in ids else None


def _fail(exc):
    from mast import registry
    if isinstance(exc, registry.RegistryError):
        return _registry_error(exc)
    if isinstance(exc, schedules.UnknownSchedule):
        return error(404, str(exc))
    return error(422, str(exc))


@blueprint.get("/targets/<name>/setup")
def target_setup(name):
    """
    _function_: `mast.web.onboarding.target_setup(name)`

    The checklist of the setup of the target `name`
    (`mast.onboarding.checklist`: the steps of the tasks of its kind
    name each task), the steps left, the command of its credential test
    and the default times of the schedules. 404 for a target that the
    user does not see.

    Exposed at: `/api/v1/targets/<name>/setup` via GET
    """
    from mast import registry
    try:
        target = _visible(name)
    except registry.RegistryError as exc:
        return _registry_error(exc)
    if target is None:
        return error(404, "There is no target {} that you may see.".format(
            name))
    steps = onboarding.checklist(target.name, principal())
    return flask.jsonify({
        "target": target.name, "kind": target.kind,
        "steps": steps, "left": onboarding.left(steps),
        "test": plugins.credential_test(target.kind),
        "defaults": onboarding.DEFAULT_CRON})


@blueprint.post("/targets/<name>/setup/run")
def target_setup_run(name):
    """
    _function_: `mast.web.onboarding.target_setup_run(name)`

    Submit the job of a step on the target now (`mast.onboarding.run`):
    `{step, credential}` with a stored credential, or `{step,
    credentials: "username:password", user}` with a login that is not
    stored (to prepare it). `command` chooses the task of a kind that
    has more than one of the role. The answer is `{job_id}`.

    Exposed at: `/api/v1/targets/<name>/setup/run` via POST
    """
    body = json_object()
    step = str(body.get("step") or "")
    try:
        job_id = onboarding.run(
            name, step, principal(),
            credential=str(body.get("credential") or "") or None,
            credentials=str(body.get("credentials") or "") or None,
            user=str(body.get("user") or "") or None,
            command=str(body.get("command") or "") or None)
    except (onboarding.OnboardingError, ValueError) as exc:
        return _fail(exc)
    _changed("Ran the step {} of the setup of {} (job {})".format(
        step, name, job_id))
    return flask.jsonify({"job_id": job_id}), 201


@blueprint.post("/targets/<name>/setup/schedule")
def target_setup_schedule(name):
    """
    _function_: `mast.web.onboarding.target_setup_schedule(name)`

    Make the schedule of the index or the backups of a fleet of the
    target (`mast.onboarding.schedule`): `{step, fleet, credential,
    cron, command}`. The answer is the schedule.

    Exposed at: `/api/v1/targets/<name>/setup/schedule` via POST
    """
    body = json_object()
    try:
        info = onboarding.schedule(
            name, str(body.get("step") or ""), principal(),
            str(body.get("fleet") or ""),
            str(body.get("credential") or "") or None,
            str(body.get("cron") or "") or None,
            str(body.get("command") or "") or None)
    except (onboarding.OnboardingError, ValueError) as exc:
        return _fail(exc)
    _changed("Scheduled {} with the schedule {}".format(
        body.get("step"), info.name))
    return flask.jsonify(schedule_json(info)), 201


@blueprint.post("/targets/<name>/setup/crypto")
def target_setup_crypto(name):
    """
    _function_: `mast.web.onboarding.target_setup_crypto(name)`

    Make the Crypto page read the target each day with its stored
    credential (`mast.onboarding.crypto_schedule`): `{credential,
    hour}`. The answer is the schedule.

    Exposed at: `/api/v1/targets/<name>/setup/crypto` via POST
    """
    body = json_object()
    try:
        hour = int(body.get("hour", 2))
    except (TypeError, ValueError):
        hour = -1
    if not 0 <= hour <= 23:
        return error(422, "The hour is from 0 to 23.", {"hour": "0 to 23"})
    try:
        info = onboarding.crypto_schedule(
            name, principal(), str(body.get("credential") or "") or None,
            hour)
    except (onboarding.OnboardingError, ValueError) as exc:
        return _fail(exc)
    _changed("Scheduled the crypto inventory of {} with {}".format(
        name, info.name))
    return flask.jsonify(schedule_json(info)), 201


@blueprint.post("/targets/<name>/setup/endpoints")
def target_setup_endpoints(name):
    """
    _function_: `mast.web.onboarding.target_setup_endpoints(name)`

    Add an endpoint target for each TLS port of the target
    (`mast.onboarding.add_endpoints`): `{ports: [443, ...]}`. The answer
    is `{targets}`.

    Exposed at: `/api/v1/targets/<name>/setup/endpoints` via POST
    """
    ports = json_object().get("ports") or []
    if not isinstance(ports, list) or not ports:
        return error(422, "Give the ports: [443, ...].",
                     {"ports": "one or more ports"})
    try:
        made = onboarding.add_endpoints(name, ports, principal())
    except (onboarding.OnboardingError, ValueError) as exc:
        return _fail(exc)
    _changed("Added the endpoint targets {}".format(", ".join(made)))
    return flask.jsonify({"targets": made}), 201
