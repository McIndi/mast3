# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.pages.targets`

The Targets page of the web UI (step 11 of docs/design/mast-4.0.md): each
registered target that the user may see, with its kind, its fleets, its
last collection (the crypto inventory of core, and what each plugin
says of it, `mast.plugins.Manifest.status`), how fresh that is, and its
errors. It needs no page of a plugin: a Linux-only installation has it
too.

A user sees every target if a rule lets them list the targets
(`mast/core/list-targets`) with no scope or the scope of all targets,
but not one that a denial covers; with rules of narrower scopes, the
targets that those cover.

* `GET /targets`: the page.
* `GET /api/v1/targets-overview`: the same as JSON.
"""
from datetime import datetime, timezone

import flask
from sqlalchemy import select

from mast.logging import make_logger
from mast.web.page import Page

__all__ = ["page", "overview", "STALE_HOURS"]

blueprint = flask.Blueprint("targets_page", __name__)

# A collection older than this is stale: the inventory and the status run
# each day
STALE_HOURS = 25


def _now():
    return datetime.now(timezone.utc)


def _aware(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _iso(value):
    value = _aware(value)
    return value.isoformat() if value is not None else None


def freshness(when, now):
    """
    _function_: `mast.web.pages.targets.freshness(when, now)`

    `never`, `fresh` or `stale` (older than `STALE_HOURS`).
    """
    when = _aware(when)
    if when is None:
        return "never"
    hours = (now - when).total_seconds() / 3600
    return "fresh" if hours <= STALE_HOURS else "stale"


# The path whose rules say which targets a user sees
_PATH = "mast/core/list-targets"


def _visible(who, targets):
    """The targets that `who` may see: every one if a rule lets them list
    the targets with no scope (or the scope of all targets), but not one
    that a denial covers; else those that the scopes of their rules
    cover."""
    from mast import permissions
    if getattr(who, "system", False):
        return list(targets)
    user = who.acts_for
    rules = permissions.rules_of(user)
    everywhere = any(
        permissions.path_matches(m.rule.path, _PATH)
        and "x" in m.rule.allow
        and (m.rule.scope is None or m.rule.scope.get("all"))
        for m in rules)
    found = []
    for target in targets:
        decision = permissions.decide(user, "x", _PATH, target.name, rules)
        if decision.allowed or (everywhere and not decision.denied_by):
            found.append(target)
    return found


def _inventories(target_ids):
    """The newest snapshot of the crypto inventory of each target (also
    one that failed), by target id."""
    from sqlalchemy import func
    from mast.crypto.models import CryptoSnapshot
    from mast.jobs import db
    found = {}
    if not target_ids:
        return found
    with db.session(write=False) as session:
        newest = select(func.max(CryptoSnapshot.id)).where(
            CryptoSnapshot.target_id.in_(target_ids)).group_by(
                CryptoSnapshot.target_id)
        for snapshot in session.scalars(select(CryptoSnapshot).where(
                CryptoSnapshot.id.in_(newest))):
            found[snapshot.target_id] = {
                "collected_at": snapshot.collected_at,
                "completeness": snapshot.completeness,
                "error": snapshot.error}
    return found


def _statuses(targets):
    """What each plugin says of its targets, by target name: `{name:
    [(provider, status)]}`. A plugin whose status fails is logged and
    left out."""
    from mast import plugins, registry, roots
    found = {}
    for provider, function in plugins.status_functions():
        kinds = {k.name for k in plugins.manifests()[provider].kinds}
        mine = [t for t in targets
                if any(registry.is_a(t, kind) for kind in kinds)]
        if not mine:
            continue
        try:
            answer = roots.load(function)(mine) or {}
        except Exception:
            make_logger("gui").exception(
                "The status of the plugin {} could not be read".format(
                    provider))
            continue
        for name, status in answer.items():
            found.setdefault(name, []).append((provider, status))
    return found


def _core_statuses(who, targets):
    """The status that core keeps (`mast.status`) of the targets that
    `who` may read it of, as `{name: [("core", status)]}`."""
    from mast.status import readable_targets, store
    readable = readable_targets(who)
    ids = {t.id for t in targets
           if readable is None or t.id in readable}
    found = {}
    if not ids:
        return found
    for status in store.statuses(ids):
        if status["collected_at"] is None:
            continue
        reasons = "; ".join(status["reasons"])
        found[status["target"]] = [("core", {
            "collected_at": datetime.fromisoformat(status["collected_at"]),
            "ok": status["health"] in ("ok", "warn"),
            "summary": status["health"] + (": " + reasons if reasons
                                           else ""),
            "error": "status: " + reasons
            if status["health"] == "unreachable" else None})]
    return found


def overview(who, now=None):
    """
    _function_: `mast.web.pages.targets.overview(who, now=None)`

    The rows of the Targets page for the principal `who`: a dict for
    each target that they may see.
    """
    from mast import registry
    now = now or _now()
    targets = _visible(who, registry.list_targets())
    inventories = _inventories([t.id for t in targets])
    statuses = _statuses(targets)
    for name, found in _core_statuses(who, targets).items():
        statuses[name] = found + statuses.get(name, [])
    rows = []
    for target in targets:
        inventory = inventories.get(target.id)
        status = statuses.get(target.name, [])
        times = [s.get("collected_at") for _, s in status]
        if inventory is not None:
            times.append(inventory["collected_at"])
        last = max((_aware(t) for t in times if t is not None),
                   default=None)
        errors = [s["error"] for _, s in status if s.get("error")]
        if inventory is not None and inventory["error"]:
            errors.append("crypto inventory: " + inventory["error"])
        rows.append({
            "name": target.name, "kind": target.kind,
            "extensions": [e.kind if not e.entry else
                           "{}:{}".format(e.kind, e.entry)
                           for e in target.extensions],
            "address": target.address,
            "fleets": sorted(target.fleets),
            "last_collection": _iso(last),
            "freshness": freshness(last, now),
            "inventory": None if inventory is None else {
                "collected_at": _iso(inventory["collected_at"]),
                "completeness": inventory["completeness"],
                "freshness": freshness(inventory["collected_at"], now)},
            "status": [{"provider": provider, "summary": s.get("summary"),
                        "ok": s.get("ok"),
                        "collected_at": _iso(s.get("collected_at"))}
                       for provider, s in status],
            "errors": errors})
    return rows


@blueprint.get("/targets")
def targets_page():
    """
    _function_: `mast.web.pages.targets.targets_page()`

    The Targets page.

    Exposed at: `/targets` via GET
    """
    from mast.web.auth import principal
    return flask.render_template("targets.html",
                                 rows=overview(principal()),
                                 stale_hours=STALE_HOURS)


@blueprint.get("/api/v1/targets-overview")
def targets_overview():
    """
    _function_: `mast.web.pages.targets.targets_overview()`

    The rows of the Targets page, as `{"targets": [...]}`.

    Exposed at: `/api/v1/targets-overview` via GET
    """
    from mast.web.auth import principal
    return flask.jsonify({"targets": overview(principal()),
                          "stale_hours": STALE_HOURS})


page = Page(name="targets", title="Targets", order=5,
            requires="core.list-targets", blueprint=blueprint)
