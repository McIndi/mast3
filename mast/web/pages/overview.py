# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.pages.overview`

The Overview page of the web UI, the first page after a login (`/` leads
to it): what needs a look, on one screen. Each part is shown only to a
user who may see what it is made of:

* The health of the targets, as counts that open the Targets page with
that health (the status of the targets: `mast.web.pages.targets.rows`).
* The targets that need attention: not ok, or with a stale collection.
* The jobs that run or wait, and the newest that failed (the jobs that
the user may read).
* The certificates that expire within `EXPIRY_DAYS` days (the crypto
posture of the targets whose crypto inventory the user may read).
* The schedules that are paused, whose last run was skipped, or that
missed runs in the last day (to a user who may list the schedules).

* `GET /overview`: the page.
"""
from datetime import datetime, timedelta, timezone

import flask

from mast.web.page import Page

__all__ = ["page", "EXPIRY_DAYS"]

blueprint = flask.Blueprint("overview_page", __name__)

# A certificate that expires within this many days is shown
EXPIRY_DAYS = 30
# How many rows each part shows at most
LIMIT = 10


def _may(who, action):
    from mast.jobs import auth
    return who is not None and auth.may(who, action)


def _expiring(rows, now):
    """The first certificate to expire of each target, if it expires
    within EXPIRY_DAYS (or has expired), soonest first"""
    found = []
    for row in rows:
        expiry = (row.get("crypto") or {}).get("nearest_expiry")
        if not expiry or not expiry.get("not_after"):
            continue
        when = datetime.fromisoformat(expiry["not_after"])
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        if when <= now + timedelta(days=EXPIRY_DAYS):
            found.append(dict(expiry, target=row["name"],
                              expired=when <= now))
    found.sort(key=lambda item: item["not_after"])
    return found[:LIMIT]


def _schedules(who, now):
    """The schedules that need a look: paused, skipped at their last
    run, or with runs that no worker made in the last day (the
    `core.schedule.missed` events), as `(name, why)`."""
    from mast import audit
    from mast.jobs import schedules
    try:
        mine = schedules.list_schedules(who)
        found = {info.name: info.last_skip_reason for info in mine
                 if info.last_skip_reason}
        # Paused by a person: no reason was kept
        for info in mine:
            if not info.enabled and info.name not in found:
                found[info.name] = "Paused{}.".format(
                    " by " + info.updated_by if info.updated_by else "")
        names = {info.name for info in mine}
        for event in audit.find(action="core.schedule.missed",
                                since=now - timedelta(days=1), limit=LIMIT):
            name = event.object.split(":", 1)[1]
            if name in names and name not in found:
                found[name] = "{} runs were missed, from {} to {}.".format(
                    event.detail.get("count"), event.detail.get("first"),
                    event.detail.get("last"))
    except Exception:
        return []
    return sorted(found.items())[:LIMIT]


@blueprint.get("/overview")
def overview_page():
    """
    _function_: `mast.web.pages.overview.overview_page()`

    The Overview page.

    Exposed at: `/overview` via GET
    """
    from mast.jobs import queue
    from mast.web.api import _job_json
    from mast.web.auth import principal
    from mast.web.pages import targets
    who = principal()
    now = datetime.now(timezone.utc)
    sees_targets = _may(who, "core.list-targets") \
        or _may(who, "core.list-status")
    rows = targets.rows(who) if sees_targets else []
    counts = {health: sum(1 for row in rows if row["health"] == health)
              for health in targets.HEALTH_ORDER}
    attention = [row for row in rows
                 if (row["health"] and row["health"] != "ok")
                 or row["freshness"] == "stale"]
    jobs = None
    if _may(who, "own-jobs"):
        jobs = {
            "active": [_job_json(info) for info in queue.list_jobs(
                status=["running", "queued"], limit=LIMIT, principal=who)],
            "failed": [_job_json(info) for info in queue.list_jobs(
                status=["failed", "partial", "lost"], limit=LIMIT,
                principal=who, scheduled=False)],
        }
    schedules = _schedules(who, now) \
        if _may(who, "core.list-schedules") else []
    audit_behind = []
    if _may(who, "core.read-audit"):
        from mast.audit import sinks
        try:
            # A destination that failed: its copy of the trail is behind
            audit_behind = [d for d in sinks.status() if d.failures]
        except Exception:
            audit_behind = []
    return flask.render_template(
        "overview.html", sees_targets=sees_targets, total=len(rows),
        audit_behind=audit_behind, schedules=schedules,
        counts=counts, healths=targets.HEALTH_ORDER,
        has_status=any(row["health"] for row in rows),
        attention=attention[:LIMIT], more_attention=len(attention) > LIMIT,
        jobs=jobs, expiring=_expiring(rows, now), expiry_days=EXPIRY_DAYS)


page = Page(name="overview", title="Overview", order=1,
            requires=("core.list-targets", "core.list-status", "own-jobs"),
            blueprint=blueprint)
