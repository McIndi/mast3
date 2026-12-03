# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.status.store`

Read the status of the targets (`mast.status.models`): what `mast
status`, the API and the Status page show, each for the targets that
the user may read (`mast.status.readable_targets`).

* `owners`: which polled fleet polls each target (D24): the one with
the shortest interval, and the lowest fleet id on a tie. Its credential
and its thresholds are those of the target.
* `health`: `ok`, `warn`, `critical`, `unreachable` or `unknown` (never
polled, or not polled for three intervals of the fleet that polls it).
* `statuses`, `history`, `samples`: the status of each target, the points
of a chart, and the samples for an export.
* `prune`: what the retention of core deletes.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select

from mast.jobs import db
from mast.status.models import (
    DAY, HOUR, OK_METRIC, MonitorLatest, MonitorRollup, MonitorSample,
    MonitorSetting)

__all__ = ["Owner", "owners", "monitor_for", "health", "statuses",
           "history", "samples", "prune", "HEALTHS", "STALE_INTERVALS",
           "STALE_UNPOLLED_HOURS",
           "RULES", "SAMPLES_HOURS"]

# The health of a target, from the best to the worst
HEALTHS = ("ok", "warn", "critical", "unreachable", "unknown")
# A status older than this many intervals of its fleet is unknown
STALE_INTERVALS = 3
# A target that no fleet polls (a poll by hand) is unknown after this
STALE_UNPOLLED_HOURS = 24
# The rules of [retention] in jobs.conf that prune the tables
RULES = ("status_samples_days", "status_hourly_days", "status_daily_days")
# Up to this many hours, a chart shows the samples; up to 31 days, the
# hourly rollups; beyond, the daily ones
SAMPLES_HOURS = 48


@dataclass(frozen=True)
class Owner(object):
    """
    _class_: `mast.status.store.Owner`

    The polled fleet that polls a target, with its settings.
    """
    fleet: str
    fleet_id: int
    every_minutes: int
    credential: str = None
    thresholds: dict = field(default_factory=dict)
    owner: str = None


def _now():
    return datetime.now(timezone.utc)


def owners():
    """
    _function_: `mast.status.store.owners()`

    `{target name: Owner}` for every target in a fleet whose polling is
    on. A target in several of them is polled by the one with the
    shortest interval, and the lowest fleet id on a tie.
    """
    from mast import registry
    with db.session(write=False) as session:
        settings = {s.fleet_id: s for s in session.scalars(
            select(MonitorSetting).where(MonitorSetting.enabled.is_(True)))}
    if not settings:
        return {}
    found = {}
    for fleet in registry.fleet_list():
        setting = settings.get(fleet.id)
        if setting is None:
            continue
        owner = Owner(fleet.name, fleet.id, setting.every_minutes,
                      setting.credential, dict(setting.thresholds or {}),
                      setting.owner)
        for name in fleet.members:
            current = found.get(name)
            if current is None or (owner.every_minutes, owner.fleet_id) < (
                    current.every_minutes, current.fleet_id):
                found[name] = owner
    return found


def monitor_for(target):
    """
    _function_: `mast.status.store.monitor_for(target)`

    `(provider, mast.plugins.Monitor)` that reads the
    `mast.registry.Target` `target`, or None: that of an extension of
    the target first, then that of its base kind.
    """
    from mast import plugins, registry
    for kind in reversed(registry.kinds_of(target)):
        found = plugins.monitor_of(kind)
        if found is not None:
            return found
    return None


def _limits(metric, owner):
    """`(warn, critical)` of `metric` for the fleet `owner` (or None)."""
    given = (owner.thresholds if owner is not None else {}).get(metric.name)
    if isinstance(given, (list, tuple)) and len(given) == 2:
        return given[0], given[1]
    return metric.warn, metric.critical


def _level(metric, value, warn, critical):
    if value is None:
        return "ok"

    def past(limit):
        if limit is None:
            return False
        return value <= limit if metric.lower_is_worse else value >= limit
    if past(critical):
        return "critical"
    if past(warn):
        return "warn"
    return "ok"


def health(monitor, latest, owner=None, now=None):
    """
    _function_: `mast.status.store.health(monitor, latest, owner=None,
    now=None)`

    `(health, reasons)` of a target from its `latest` (a row of
    `monitor_latest`, or None), the thresholds of `monitor` and of the
    fleet that polls it (`owner`). `reasons` says why it is not `ok`.
    A status is unknown when it is older than `STALE_INTERVALS` intervals
    of its fleet, or `STALE_UNPOLLED_HOURS` when no fleet polls it.
    """
    now = now or _now()
    if latest is None:
        return "unknown", ["never polled"]
    stale = timedelta(minutes=owner.every_minutes * STALE_INTERVALS) \
        if owner is not None else timedelta(hours=STALE_UNPOLLED_HOURS)
    if now - latest.collected_at > stale:
        return "unknown", ["not polled since {}".format(
            latest.collected_at.isoformat(timespec="seconds"))]
    if not latest.ok:
        return "unreachable", [latest.error or "the poll failed"]
    worst, reasons = "ok", []
    for metric in monitor.metrics:
        value = (latest.values or {}).get(metric.name)
        warn, critical = _limits(metric, owner)
        level = _level(metric, value, warn, critical)
        if level != "ok":
            reasons.append("{} {}{} ({} {})".format(
                metric.title, _show(value), metric.unit, level,
                critical if level == "critical" else warn))
            if HEALTHS.index(level) > HEALTHS.index(worst):
                worst = level
    return worst, reasons


def _show(value):
    if value is None:
        return ""
    if float(value).is_integer():
        return str(int(value))
    return "{:.2f}".format(value)


def _metrics_json(monitor, values, owner):
    found = []
    for metric in monitor.metrics:
        warn, critical = _limits(metric, owner)
        found.append({"name": metric.name, "title": metric.title,
                      "unit": metric.unit,
                      "value": (values or {}).get(metric.name),
                      "warn": warn, "critical": critical,
                      "lower_is_worse": metric.lower_is_worse})
    return found


def _iso(when):
    return when.isoformat() if when is not None else None


def statuses(readable=None, fleet=None, kind=None, wanted=None, now=None):
    """
    _function_: `mast.status.store.statuses(readable=None, fleet=None,
    kind=None, wanted=None, now=None)`

    The status of each target that a monitor reads, sorted by name, as
    dicts: `target`, `kind`, `fleets`, `health`, `reasons`,
    `collected_at`, `last_ok_at`, `error`, `credential`, `polled_by`
    (the fleet), `every_minutes`, `metrics` (with their values and
    thresholds) and `facts`. `readable` is the set of the ids of the
    targets that may be shown (None: all). `fleet` and `kind` keep the
    targets of a fleet or of a kind (and its extensions); `wanted`, those
    with that health.
    """
    from mast import registry
    now = now or _now()
    with db.session(write=False) as session:
        latest = {row.target_id: row for row in session.scalars(
            select(MonitorLatest))}
        for row in latest.values():
            session.expunge(row)
    polled_by = owners()
    found = []
    for target in registry.list_targets():
        if readable is not None and target.id not in readable:
            continue
        if fleet is not None and fleet not in target.fleets:
            continue
        if kind is not None and not registry.is_a(target, kind):
            continue
        monitored = monitor_for(target)
        if monitored is None:
            continue
        _, monitor = monitored
        row = latest.get(target.id)
        owner = polled_by.get(target.name)
        state, reasons = health(monitor, row, owner, now)
        if wanted is not None and state != wanted:
            continue
        found.append({
            "target": target.name, "kind": target.kind,
            "fleets": list(target.fleets), "health": state,
            "reasons": reasons,
            "collected_at": _iso(row.collected_at) if row else None,
            "last_ok_at": _iso(row.last_ok_at) if row else None,
            "error": row.error if row else None,
            "credential": row.credential if row else None,
            "polled_by": owner.fleet if owner else None,
            "every_minutes": owner.every_minutes if owner else None,
            "metrics": _metrics_json(monitor, row.values if row else None,
                                     owner),
            "facts": dict(row.facts or {}) if row else {},
            "detail": row.detail if row else None})
    return sorted(found, key=lambda s: s["target"])


def history(target, hours, metric=None, now=None):
    """
    _function_: `mast.status.store.history(target, hours, metric=None,
    now=None)`

    The points of the charts of the `mast.registry.Target` `target` for
    the last `hours`: the samples up to `SAMPLES_HOURS`, the hourly
    rollups up to 31 days, the daily ones beyond. Returns `{"period":
    "sample", "hour" or "day", "metrics": [...], "points": [{"at", "ok",
    METRIC: value}]}`; with `metric`, that one only. A rollup gives the
    value that its metric's `rollup` says (`avg`, `min`, `max` or
    `last`), and `ok` is the ratio of the polls that worked.
    """
    now = now or _now()
    monitored = monitor_for(target)
    metrics = list(monitored[1].metrics) if monitored else []
    if metric is not None:
        metrics = [m for m in metrics if m.name == metric]
        if not metrics:
            raise ValueError("{} has no metric {}".format(target.name,
                                                          metric))
    names = [m.name for m in metrics]
    since = now - timedelta(hours=hours)
    points = []
    with db.session(write=False) as session:
        if hours <= SAMPLES_HOURS:
            period = "sample"
            for row in session.scalars(
                    select(MonitorSample).where(
                        MonitorSample.target_id == target.id,
                        MonitorSample.collected_at >= since,
                        MonitorSample.collected_at <= now)
                    .order_by(MonitorSample.collected_at, MonitorSample.id)):
                point = {"at": _iso(row.collected_at), "ok": 1.0 if row.ok
                         else 0.0}
                for name in names:
                    point[name] = (row.values or {}).get(name)
                points.append(point)
        else:
            period = HOUR if hours <= 31 * 24 else DAY
            how = {m.name: m.rollup for m in metrics}
            by_start = {}
            for row in session.scalars(
                    select(MonitorRollup).where(
                        MonitorRollup.target_id == target.id,
                        MonitorRollup.period == period,
                        MonitorRollup.start >= since,
                        MonitorRollup.start <= now,
                        MonitorRollup.metric.in_(names + [OK_METRIC]))
                    .order_by(MonitorRollup.start)):
                point = by_start.setdefault(row.start, {
                    "at": _iso(row.start), "ok": None,
                    **{name: None for name in names}})
                if row.metric == OK_METRIC:
                    point["ok"] = row.avg
                else:
                    point[row.metric] = getattr(row, how[row.metric])
            points = [by_start[k] for k in sorted(by_start)]
    return {"period": period, "metrics": [
        {"name": m.name, "title": m.title, "unit": m.unit,
         "rollup": m.rollup} for m in metrics], "points": points}


def samples(since, readable=None, until=None):
    """
    _function_: `mast.status.store.samples(since, readable=None,
    until=None)`

    Every sample from `since` (to `until`), of the targets whose ids are
    in `readable` (None: all), as `(target name, collected_at, ok,
    values)`, by time.
    """
    from mast import registry
    names = {t.id: t.name for t in registry.list_targets()
             if readable is None or t.id in readable}
    if not names:
        return []
    query = select(MonitorSample).where(
        MonitorSample.collected_at >= since,
        MonitorSample.target_id.in_(list(names)))
    if until is not None:
        query = query.where(MonitorSample.collected_at <= until)
    with db.session(write=False) as session:
        return [(names[r.target_id], r.collected_at, r.ok,
                 dict(r.values or {})) for r in session.scalars(
                     query.order_by(MonitorSample.collected_at,
                                    MonitorSample.id))]


def prune(now, dry_run, cutoff, batch):
    """
    _function_: `mast.status.store.prune(now, dry_run, cutoff, batch)`

    Delete the old samples (`status_samples_days`) and rollups
    (`status_hourly_days`, `status_daily_days`), after the daily
    rollups of the days that ended are made. Returns `{rule: how
    many}`. `cutoff(rule)` is the time before which a rule deletes, or
    None if it keeps for ever. With `dry_run`, only count. `batch` rows
    at most are deleted in one transaction.
    """
    from mast.status import writer
    counts = {}
    if not dry_run:
        writer.roll_up_days(now)
    before = cutoff("status_samples_days")
    if before is not None:
        counted = 0
        while True:
            with db.session() as session:
                ids = list(session.scalars(
                    select(MonitorSample.id)
                    .where(MonitorSample.collected_at < before)
                    .order_by(MonitorSample.id).limit(batch)
                    .offset(counted if dry_run else 0)))
                if ids and not dry_run:
                    session.execute(delete(MonitorSample).where(
                        MonitorSample.id.in_(ids)))
                counted += len(ids)
            if len(ids) < batch:
                break
        counts["status_samples_days"] = counted
    for rule, period in (("status_hourly_days", HOUR),
                         ("status_daily_days", DAY)):
        before = cutoff(rule)
        if before is None:
            continue
        where = (MonitorRollup.period == period, MonitorRollup.start < before)
        with db.session() as session:
            if dry_run:
                counts[rule] = session.scalar(
                    select(func.count()).select_from(MonitorRollup)
                    .where(*where))
            else:
                counts[rule] = session.execute(
                    delete(MonitorRollup).where(*where)).rowcount
    return counts
