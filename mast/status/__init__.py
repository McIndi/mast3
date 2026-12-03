# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.status`

Status monitoring, a framework of core (D23 to D26 of
`docs/design/mast-4.0.md`). A plugin says how to read the status of its
kinds (`mast.plugins.Monitor`); core polls the targets, keeps the
values, sums them up, prunes them, decides who may see them and shows
them.

* `Reading`: what a monitor's `read` returns for one target.
* `Login`: how `read` logs in to the target.
* `mast.status.models`: the tables.
* `mast.status.writer`: keeps a poll.
* `mast.status.store`: reads the status, the history and the health.
* `mast.status.commands`: `mast status` (`core.collect-status` and the
commands that read).

A user reads the status of a target only with `r` on
`mast/core/read-status` for it (`readable_targets`).
"""
from dataclasses import dataclass, field

__all__ = ["Reading", "Login", "READ_PATH", "readable_targets",
           "current_principal"]

# The path of the right to read the status of a target
READ_PATH = "mast/core/read-status"


@dataclass(frozen=True)
class Reading(object):
    """
    _class_: `mast.status.Reading(values=None, facts=None, detail=None)`

    What a monitor read from one target.

    * `values`: `{metric: number or None}`: None when the target does not
    give one. A metric that the monitor does not declare is not kept.
    * `facts`: `{fact: text or number}`, shown and not charted.
    * `detail`: JSON for the panel of the monitor and its next poll.
    """
    values: dict = field(default_factory=dict)
    facts: dict = field(default_factory=dict)
    detail: dict = None


@dataclass(frozen=True)
class Login(object):
    """
    _class_: `mast.status.Login(username, password=None, identity=None,
    stored=None)`

    How a monitor logs in to a target: a user name with a password, or
    with an SSH key (`identity`, a `mast.cli.results.SSHIdentity`).
    `stored` is the name of the stored credential, if it is one; then a
    monitor must refuse a target whose identity it cannot check (as
    `mast.trust` does for a job). Its `repr` shows no secret.
    """
    username: str
    password: str = field(default=None, repr=False)
    identity: object = field(default=None, repr=False)
    stored: str = None


def readable_targets(principal):
    """
    _function_: `mast.status.readable_targets(principal)`

    The ids of the targets whose status `principal` may read: `r` on
    `mast/core/read-status` for the target. None for every target (MAST
    itself, or no principal).
    """
    if principal is None or getattr(principal, "system", False):
        return None
    from mast import permissions, registry
    user = principal.acts_for
    rules = permissions.rules_of(user)
    found = set()
    for target in registry.list_targets():
        try:
            if permissions.decide(user, "r", READ_PATH, target.name,
                                  rules).allowed:
                found.add(target.id)
        except permissions.InvalidRule:
            pass
    return found


def current_principal():
    """
    _function_: `mast.status.current_principal()`

    Who runs this command: the execution identity of its job; outside a
    job, the user of the request of the web UI, or else the user of the
    command line (`mast.jobs.auth.cli_principal`), whom the command line
    checked before it ran the command. MAST itself in a script or a test
    that has no user.
    """
    from mast.jobs import queue
    from mast.jobs.auth import SYSTEM, job_principal
    from mast.jobs.runner import current_job
    job = current_job()
    if job:
        info = queue.get(job)
        return job_principal(info.submitted_by, info.run_as)
    try:
        import flask
        if flask.has_request_context():
            from mast.web.auth import principal
            return principal()
    except ImportError:
        pass
    from mast.auth import identity
    try:
        return identity.cli_principal()
    except identity.NoIdentity:
        return SYSTEM
