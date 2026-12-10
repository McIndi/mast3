# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.pages.targets`

The Targets page of the web UI (step 11 of docs/design/mast-4.0.md),
which is also the Status page (step 15d): each target that the user may
see or whose status they may read, in one table: its health and why,
its values and a sparkline of the last hour, its crypto posture, its
kind, its fleets, its last collection (the crypto inventory of core,
and what each plugin says of it, `mast.plugins.Manifest.status`) and
its errors. Each target has a page of its own (`/targets/<name>`): its
facts, the charts of its metrics, from an hour to 400 days, and the
panel of its plugin (`mast.plugins.Monitor.panel`). It needs no page of
a plugin: a Linux-only installation has it too. `/status` and
`/status/<name>` lead to them.

A user sees a target if a rule on `mast/core/list-targets`, scoped to
the target, to one of its fleets or to all, covers it, and no denial
does (`mast.permissions.visible_targets`). A rule with no scope shows
nothing.

A user who may list the status (`core.list-status`) but not the targets
sees the targets whose status they may read, and only that.

* `GET /targets`: the page.
* `GET /targets/<name>`: the page of a target.
* `GET /add-target`: the wizard Add a target (`?target=NAME` to go on
with the setup of one).
* `GET /api/v1/targets-overview`: the targets (without their status) as
JSON.
"""
from datetime import datetime, timezone
from urllib.parse import urlencode

import flask
from sqlalchemy import select

from mast.logging import make_logger
from mast.web.page import Page

__all__ = ["page", "overview", "rows", "visible_fleet_names", "STALE_HOURS"]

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


def _visible(who, targets):
    """The targets that `who` may see in the lists
    (`mast.permissions.visible_target_ids`)."""
    from mast import permissions
    ids = permissions.visible_target_ids(who)
    return list(targets) if ids is None else [t for t in targets
                                              if t.id in ids]


def visible_fleet_names(who):
    """
    _function_: `mast.web.pages.targets.visible_fleet_names(who)`

    The names of the fleets that `who` may see
    (`mast.permissions.visible_fleet_ids`); None for every fleet.
    """
    from mast import permissions, registry
    ids = permissions.visible_fleet_ids(who)
    if ids is None:
        return None
    return {f.name for f in registry.fleet_list() if f.id in ids}


def _shown(fleets, names):
    return sorted(f for f in fleets if names is None or f in names)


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
    from mast import plugins, registry
    now = now or _now()
    targets = _visible(who, registry.list_targets())
    fleet_names = visible_fleet_names(who)
    kinds = list(plugins.kinds())
    inventories = _inventories([t.id for t in targets])
    statuses = _statuses(targets)
    for name, found in _core_statuses(who, targets).items():
        statuses[name] = found + statuses.get(name, [])
    from mast.status import readable_targets, store
    readable = readable_targets(who)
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
            # Every kind that it is (its base kind, its extensions and
            # the kinds that those extend): the fleets it may be in
            "is_a": [kind for kind in kinds if registry.is_a(target, kind)],
            "fleets": _shown(target.fleets, fleet_names),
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
            # Polled, but its status is not for this user: "—", not
            # "never"
            "status_hidden": readable is not None
            and target.id not in readable
            and store.monitor_for(target) is not None,
            "errors": errors})
    return rows


def _may(who, action):
    from mast.jobs import auth
    return who is not None and auth.may(who, action)


# The order of the health of a row, worst first; a target without a
# status comes last
HEALTH_ORDER = ("critical", "unreachable", "warn", "unknown", "ok")


def _number(value):
    """A value as the charts show it (status-chart.js format): a whole
    number as it is, else with two decimals"""
    value = float(value)
    return str(int(value)) if value.is_integer() else "{:.2f}".format(value)


def _values(status):
    """The values of a status as people read them: "Load 0.42 · Free
    210MB" """
    return " · ".join("{} {}{}".format(m["title"], _number(m["value"]),
                                       m.get("unit") or "")
                      for m in status["metrics"] if m["value"] is not None)


def _charted(status):
    """The metric of the sparkline: the first one with thresholds, or
    the first one"""
    metrics = status["metrics"]
    for metric in metrics:
        if metric.get("warn") is not None or metric.get("critical") is not None:
            return metric
    return metrics[0] if metrics else None


def _statuses_of(who):
    """The status of each target whose status `who` may read, by name;
    none if they may not list the status"""
    if not _may(who, "core.list-status"):
        return {}
    from mast.status import readable_targets, store
    from mast.web.api import with_crypto
    return {status["target"]: status for status in with_crypto(
        store.statuses(readable_targets(who)), who)}


def rows(who, now=None):
    """
    _function_: `mast.web.pages.targets.rows(who, now=None)`

    The rows of the Targets page for the principal `who`: each target
    that they may see (`overview`; a rule on read-status alone shows no
    target), with `health` (None without a status, or with one that they
    may not read: `status_hidden`), `reasons`, `readings` (its values),
    `chart` (the metric of the sparkline), `crypto`, `polled_at` and
    `plugins` (what the plugins say), worst health first.
    """
    listed = {row["name"]: row for row in overview(who, now)} \
        if _may(who, "core.list-targets") else {}
    statuses = _statuses_of(who)
    found = []
    for name, row in listed.items():
        status = statuses.get(name)
        charted = _charted(status) if status else None
        row = dict(row, health=status["health"] if status else None,
                   reasons=status["reasons"] if status else [],
                   readings=_values(status) if status else "",
                   chart=None if charted is None else {
                       "metric": charted["name"], "title": charted["title"],
                       "unit": charted.get("unit") or "",
                       "warn": charted.get("warn"),
                       "critical": charted.get("critical")},
                   crypto=status.get("crypto") if status else None,
                   polled_at=status["collected_at"] if status else None,
                   plugins=[item for item in row["status"]
                            if item["provider"] != "core"])
        found.append(row)
    found.sort(key=lambda row: (
        HEALTH_ORDER.index(row["health"]) if row["health"] in HEALTH_ORDER
        else len(HEALTH_ORDER), row["name"]))
    return found


@blueprint.get("/targets")
def targets_page():
    """
    _function_: `mast.web.pages.targets.targets_page()`

    The Targets page.

    Exposed at: `/targets` via GET
    """
    from mast import registry
    from mast.web.auth import principal
    who = principal()
    found = rows(who)
    counts = {health: sum(1 for row in found if row["health"] == health)
              for health in HEALTH_ORDER}
    fleets = {"add": _may(who, "core.add-fleet"),
              "change": _may(who, "core.update-fleet"),
              "remove": _may(who, "core.remove-fleet")}
    return flask.render_template(
        "targets.html", rows=found, stale_hours=STALE_HOURS,
        counts=counts, healths=HEALTH_ORDER,
        fleets=sorted(_fleet_choices(who)),
        may_status=_may(who, "core.list-status"),
        may_history=_may(who, "core.status-history"),
        may_fleets=fleets, may_list_fleets=_may(who, "core.list-fleets"),
        kinds=sorted(_fleet_kinds()))


def _fleet_choices(who):
    """The fleets of the filter of the Targets page: those that `who`
    may see"""
    from mast import registry
    if not _may(who, "core.list-fleets"):
        return set()
    names = visible_fleet_names(who)
    return {f.name for f in registry.fleet_list()
            if names is None or f.name in names}


def _fleet_kinds():
    """The kinds that a fleet can be of: every kind"""
    from mast import plugins
    return list(plugins.kinds())


def _panel(target, monitor, detail):
    """The markup of the panel of the monitor for the target, or None.
    A panel that fails is logged and left out."""
    from markupsafe import Markup
    from mast import roots
    if not monitor.panel:
        return None
    try:
        found = roots.load(monitor.panel)(target, detail)
    except Exception:
        make_logger("gui").exception(
            "The status panel of {} could not be made".format(target.name))
        return None
    # Only markup that the plugin made safe; text is escaped
    return found if isinstance(found, Markup) else Markup.escape(found)


@blueprint.get("/commands")
def commands_page():
    """
    _function_: `mast.web.pages.targets.commands_page()`

    The Commands page of 4.0.0-rc2 is the command dialog of the Targets
    page now: the old links (`?appliance=`, `?from=JOB#COMMAND`) open it.

    Exposed at: `/commands` via GET
    """
    args = [("run", "")] + [(key, value) for key, value in
                            flask.request.args.items(multi=True)
                            if key in ("appliance", "from")]
    return flask.redirect("/targets?" + urlencode(args), 301)


@blueprint.get("/add-target")
def add_target_page():
    """
    _function_: `mast.web.pages.targets.add_target_page()`

    The wizard Add a target: it adds a target, then leads through what
    MAST needs to fully work with it, one step at a time, and saves each
    step when it is done (`mast.onboarding`). With `?target=NAME` it goes
    on with the setup of a target that the user sees. It needs
    `core.add-target`, or a target to go on with.

    Exposed at: `/add-target` via GET
    """
    from mast import registry
    from mast.credentials import store
    from mast.status import monitoring
    from mast.web.auth import principal
    who = principal()
    name = flask.request.args.get("target") or ""
    if name:
        try:
            target = registry.get(name)
        except registry.UnknownName:
            target = None
        if target is None or not _may(who, "core.list-targets") or \
                not _visible(who, [target]):
            flask.abort(404, description="There is no target {} that you "
                                         "may see.".format(name))
        name = target.name
    elif not _may(who, "core.add-target"):
        flask.abort(403, description="You may not add targets.")
    return flask.render_template(
        "add_target.html", target=name, purposes=store.PURPOSES,
        types=store.TYPES, intervals=monitoring.INTERVALS)


@blueprint.get("/targets/<name>")
def target_page(name):
    """
    _function_: `mast.web.pages.targets.target_page(name)`

    The page of one target that the user may see: what the registry says
    of it, its status with the charts of its metrics, its network
    (`mast.status.network`, if its monitor reads it) and the panel of its
    plugin (for a user who may read its status), and links to its
    jobs and its commands. 404 for a target that the user may not see.

    Exposed at: `/targets/<name>` via GET
    """
    from mast import registry
    from mast.status import network, store
    from mast.web.api import _status_target, with_crypto
    from mast.web.auth import principal
    who = principal()
    missing = "There is no target {} that you may see.".format(name)
    try:
        target = registry.get(name)
    except registry.UnknownName:
        flask.abort(404, description=missing)
    row = None
    if _may(who, "core.list-targets") and _visible(who, [target]):
        row = next((r for r in overview(who) if r["name"] == target.name),
                   None)
    if row is None:
        # Not one that the user sees: as for a name that does not exist
        flask.abort(404, description=missing)
    status = panel = None
    if _may(who, "core.show-status"):
        readable = _status_target(name)
        if readable is not None:
            status = with_crypto(store.statuses({readable.id}), who)[0]
            _, monitor = store.monitor_for(readable)
            panel = _panel(readable, monitor, status["detail"])
    from mast import plugins
    # The Backups tab: for a kind that backs up or restores
    backup_tasks = [{"command": t.command, "title": t.title or "Back up",
                     "values": t.values()}
                    for t in plugins.tasks_of(target.kind, "backup")]
    has_backups = bool(backup_tasks or
                       plugins.tasks_of(target.kind, "restore"))
    return flask.render_template(
        "target.html", name=target.name, row=row, status=status,
        backup_tasks=backup_tasks, has_backups=has_backups,
        panel=panel, stale_hours=STALE_HOURS,
        network_minutes=network.EVERY_MINUTES, network_rows=network.MAX_ROWS,
        may_history=status is not None
        and _may(who, "core.status-history"))


@blueprint.get("/status")
def status_page():
    """
    _function_: `mast.web.pages.targets.status_page()`

    The Status page was merged into the Targets page; this leads there.

    Exposed at: `/status` via GET
    """
    return flask.redirect("/targets", code=301)


@blueprint.get("/status/<name>")
def status_target_page(name):
    """
    _function_: `mast.web.pages.targets.status_target_page(name)`

    The status of a target is on the page of the target; this leads
    there.

    Exposed at: `/status/<name>` via GET
    """
    from urllib.parse import quote
    return flask.redirect("/targets/" + quote(name, safe=""), code=301)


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
            requires=("core.list-targets", "core.list-status"),
            blueprint=blueprint)
