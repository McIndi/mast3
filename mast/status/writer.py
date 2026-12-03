# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.status.writer`

Keep a poll of a target (`mast.status.models`), and sum the samples up.

* `save`: the result of a poll of one target: `monitor_latest` and a
sample, then the hourly rollups of the hours that ended.
* `roll_up_hours`, `roll_up_days`: the rollups of the hours and the days
that ended and have none yet, up to `MAX_CATCH_UP_HOURS` and
`MAX_CATCH_UP_DAYS` back. The retention makes the daily ones each day
(`mast.jobs.retention`), before it deletes old samples and rollups.

A value that is not a number (or is not finite) is kept as None. A
metric that the monitor does not declare is not kept.
"""
import math
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from mast.jobs import db
from mast.status.models import (
    DAY, HOUR, OK_METRIC, MonitorLatest, MonitorRollup, MonitorSample)

__all__ = ["save", "roll_up_hours", "roll_up_days", "number",
           "MAX_CATCH_UP_HOURS", "MAX_CATCH_UP_DAYS", "MAX_ERROR"]

# How far back the rollups catch up after a gap in the polls
MAX_CATCH_UP_HOURS = 48
MAX_CATCH_UP_DAYS = 31
# The longest error that is kept
MAX_ERROR = 500


def number(value):
    """
    _function_: `mast.status.writer.number(value)`

    `value` as a float, or None if it is not a finite number (a bool is
    not a number).
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if math.isfinite(value) else None


def _hour(when):
    return when.astimezone(timezone.utc).replace(
        minute=0, second=0, microsecond=0)


def _day(when):
    return _hour(when).replace(hour=0)


def _facts(facts):
    """The facts as JSON: text, numbers and None; anything else as text."""
    found = {}
    for name, value in (facts or {}).items():
        if value is None or isinstance(value, (bool, int, float, str)):
            found[str(name)] = value
        else:
            found[str(name)] = str(value)
    return found


def save(target_id, now, monitor, reading=None, error=None,
         credential=None, fleet=None):
    """
    _function_: `mast.status.writer.save(target_id, now, monitor,
    reading=None, error=None, credential=None, fleet=None)`

    Keep a poll of the target whose id is `target_id`, at `now`: the
    `mast.status.Reading` of `monitor` (a `mast.plugins.Monitor`), or
    `error` when it could not be read. A failed poll keeps the values,
    facts and detail of the last one that worked. Then make the hourly
    rollups of the hours that ended.
    """
    ok = error is None
    values = None
    if ok:
        given = reading.values or {}
        values = {m.name: number(given.get(m.name))
                  for m in monitor.metrics}
    with db.session() as session:
        row = session.get(MonitorLatest, target_id)
        # A poll that ends after a later one (they overlap) is history,
        # not the latest status
        if row is None or row.collected_at is None or \
                row.collected_at <= now:
            if row is None:
                row = MonitorLatest(target_id=target_id)
                session.add(row)
            row.collected_at = now
            row.ok = ok
            row.error = None if ok else (str(error)[:MAX_ERROR] or "failed")
            row.credential = credential
            row.fleet = fleet
            if ok:
                row.last_ok_at = now
                row.values = values
                row.facts = _facts(reading.facts)
                row.detail = reading.detail
        session.add(MonitorSample(target_id=target_id, collected_at=now,
                                  ok=ok, values=values))
        session.flush()
        _redo_late(session, target_id, now)
    roll_up_hours([target_id], now)


def _summed(points):
    """One rollup: `points` are `(value, weight, minimum, maximum, last)`
    in time order, with None skipped."""
    found = [p for p in points if p[0] is not None]
    if not found:
        return None
    total = sum(p[1] for p in found)
    return {"avg": sum(p[0] * p[1] for p in found) / total if total else None,
            "min": min(p[2] for p in found),
            "max": max(p[3] for p in found),
            "last": found[-1][4]}


def _each(target_ids, fn):
    """Call `fn(session, target_id)` in a transaction of its own for each
    target. Another process that made the same rollups first (two polls
    at once) is not an error."""
    made = 0
    for target_id in target_ids:
        try:
            with db.session() as session:
                made += fn(session, target_id)
        except IntegrityError:
            pass
    return made


def _last_start(session, target_id, period):
    return session.scalar(
        select(func.max(MonitorRollup.start)).where(
            MonitorRollup.target_id == target_id,
            MonitorRollup.period == period,
            MonitorRollup.metric == OK_METRIC))


def _rows(target_id, period, start, by_metric):
    """The rollups of one period: one for each metric with a value, and
    the ratio of the polls that worked (`OK_METRIC`). `by_metric` has
    `(summed, samples)`: the samples of a metric are those that had a
    value of it, and those of `OK_METRIC` every poll."""
    rows = []
    for name, (summed, samples) in sorted(by_metric.items()):
        if summed is not None:
            rows.append(MonitorRollup(
                target_id=target_id, period=period, start=start,
                metric=name, samples=samples, **summed))
    return rows


def _roll_up_hour(session, target_id, hour):
    """Add the hourly rollups of the hour that starts at `hour`, from
    its samples. Return whether it had any."""
    found = list(session.scalars(
        select(MonitorSample).where(
            MonitorSample.target_id == target_id,
            MonitorSample.collected_at >= hour,
            MonitorSample.collected_at < hour + timedelta(hours=1))
        .order_by(MonitorSample.collected_at, MonitorSample.id)))
    if not found:
        return False
    names = sorted({n for s in found for n in (s.values or {})})
    by_metric = {}
    for name in names:
        points = []
        for s in found:
            v = number((s.values or {}).get(name))
            points.append((v, 1, v, v, v))
        by_metric[name] = (_summed(points), sum(
            1 for p in points if p[0] is not None))
    ratio = sum(1 for s in found if s.ok) / len(found)
    by_metric[OK_METRIC] = ({"avg": ratio, "min": ratio,
                             "max": ratio, "last": ratio}, len(found))
    for row in _rows(target_id, HOUR, hour, by_metric):
        session.add(row)
    return True


def _roll_up_day(session, target_id, day):
    """Add the daily rollups of the day that starts at `day`, from its
    hourly rollups. Return whether it had any."""
    by_name = {}
    for hour in session.scalars(
            select(MonitorRollup).where(
                MonitorRollup.target_id == target_id,
                MonitorRollup.period == HOUR,
                MonitorRollup.start >= day,
                MonitorRollup.start < day + timedelta(days=1))
            .order_by(MonitorRollup.start, MonitorRollup.metric)):
        by_name.setdefault(hour.metric, []).append(hour)
    if not by_name:
        return False
    # Each metric is weighted by the samples that had it
    by_metric = {name: (_summed([
        (h.avg, h.samples, h.min, h.max, h.last) for h in found]),
        sum(h.samples for h in found))
        for name, found in by_name.items()}
    for row in _rows(target_id, DAY, day, by_metric):
        session.add(row)
    return True


def _redo_late(session, target_id, when):
    """A sample at `when` whose hour was summed up already (a poll that
    ended after a later one had made the rollups): make that hour again,
    and its day if it was summed up too."""
    hour, day = _hour(when), _day(when)
    if session.scalar(select(MonitorRollup.start).where(
            MonitorRollup.target_id == target_id,
            MonitorRollup.period == HOUR,
            MonitorRollup.start == hour).limit(1)) is None:
        return
    session.execute(delete(MonitorRollup).where(
        MonitorRollup.target_id == target_id,
        MonitorRollup.period == HOUR, MonitorRollup.start == hour))
    _roll_up_hour(session, target_id, hour)
    if session.scalar(select(MonitorRollup.start).where(
            MonitorRollup.target_id == target_id,
            MonitorRollup.period == DAY,
            MonitorRollup.start == day).limit(1)) is not None:
        session.execute(delete(MonitorRollup).where(
            MonitorRollup.target_id == target_id,
            MonitorRollup.period == DAY, MonitorRollup.start == day))
        session.flush()
        _roll_up_day(session, target_id, day)


def roll_up_hours(target_ids, now=None):
    """
    _function_: `mast.status.writer.roll_up_hours(target_ids, now=None)`

    Make the hourly rollups of the hours that ended before `now` and
    have none yet, up to `MAX_CATCH_UP_HOURS` back. Each keeps the
    average, the minimum, the maximum and the last value; the
    `mast.plugins.Metric.rollup` of a metric says which one a chart
    shows. (A sample that comes after its hour was summed up makes that
    hour again when it is kept.)
    """
    now = now or datetime.now(timezone.utc)
    current = _hour(now)
    earliest = current - timedelta(hours=MAX_CATCH_UP_HOURS)

    def hours(session, target_id):
        last = _last_start(session, target_id, HOUR)
        start = max(earliest, last + timedelta(hours=1)) \
            if last is not None else earliest
        if start >= current:
            return 0
        sampled = sorted({_hour(when) for when in session.scalars(
            select(MonitorSample.collected_at).where(
                MonitorSample.target_id == target_id,
                MonitorSample.collected_at >= start,
                MonitorSample.collected_at < current))})
        return sum(1 for hour in sampled
                   if _roll_up_hour(session, target_id, hour))
    return _each(target_ids, hours)


def roll_up_days(now=None):
    """
    _function_: `mast.status.writer.roll_up_days(now=None)`

    Make the daily rollups of the days that ended before `now` and have
    none yet, from the hourly ones, for every target. Return how many
    days it summed up. The hours that ended and have samples but no
    rollup yet (polling stopped before the next poll made them) are
    summed up first, so that a day is complete.
    """
    now = now or datetime.now(timezone.utc)
    today = _day(now)
    with db.session(write=False) as session:
        sampled = list(session.scalars(
            select(MonitorSample.target_id).distinct()))
    roll_up_hours(sampled, now)
    with db.session(write=False) as session:
        target_ids = list(session.scalars(
            select(MonitorRollup.target_id).where(
                MonitorRollup.period == HOUR).distinct()))

    def days(session, target_id):
        last = _last_start(session, target_id, DAY)
        start = last + timedelta(days=1) if last is not None \
            else today - timedelta(days=MAX_CATCH_UP_DAYS)
        found = sorted({_day(when) for when in session.scalars(
            select(MonitorRollup.start).where(
                MonitorRollup.target_id == target_id,
                MonitorRollup.period == HOUR,
                MonitorRollup.start >= start,
                MonitorRollup.start < today))})
        return sum(1 for day in found
                   if _roll_up_day(session, target_id, day))
    return _each(target_ids, days)
