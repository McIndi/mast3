# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.status.monitoring`

How each fleet is polled (D24 of `docs/design/mast-4.0.md`): whether, how
often, with which stored credential, and with which thresholds. An admin
sets it with `mast monitoring set`, the API or Admin -> Monitoring.

MAST keeps one schedule for each polled fleet, `monitor-FLEET`, which
submits `core.collect-status` for the fleet with its credential, and
changes it with the settings. Its jobs run as the owner of the settings
(the admin who first set them), with the checks of every schedule: the
scheduler skips a poll while the last one still runs, and pauses the
schedule, with the reason, when its owner may no longer run it (a user
who was disabled or removed). `list_settings` shows that. Setting the
fleet up again makes the admin who does it its owner.

Changing the settings needs `w` on `mast/core/manage-monitoring` for the
fleet, and changing those of a fleet that another admin owns needs the
right to delegate to them, as for any schedule.
"""
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select

from mast.jobs import db
from mast.status.models import MonitorSetting

__all__ = ["MANAGE_PATH", "INTERVALS", "MonitoringError", "Setting",
           "set_polling", "remove", "list_settings", "schedule_name",
           "cron_of"]

# The path of the right to change how a fleet is polled
MANAGE_PATH = "mast/core/manage-monitoring"
# The intervals, in minutes: those that divide an hour, so that the
# polls are evenly spaced
INTERVALS = (1, 2, 3, 4, 5, 6, 10, 12, 15, 20, 30, 60)
_PREFIX = "monitor-"
# The command of the schedules of the polls
COMMAND = "core.collect-status"


class MonitoringError(ValueError):
    """The settings cannot be changed. The message says why."""


@dataclass(frozen=True)
class Setting(object):
    """
    _class_: `mast.status.monitoring.Setting`

    How a fleet is polled, with the state of its schedule. `paused` is
    the reason why the scheduler paused it, or None.
    """
    fleet: str
    kind: str
    enabled: bool
    every_minutes: int
    credential: str = None
    thresholds: dict = field(default_factory=dict)
    owner: str = None
    updated_by: str = None
    updated_at: datetime = None
    schedule: str = None
    paused: str = None
    last_polled_at: datetime = None
    last_job_id: str = None
    targets: int = 0

    def json(self):
        data = dict(self.__dict__)
        for name in ("updated_at", "last_polled_at"):
            if data[name] is not None:
                data[name] = data[name].isoformat()
        return data


def _now():
    return datetime.now(timezone.utc)


def schedule_name(fleet):
    """
    _function_: `mast.status.monitoring.schedule_name(fleet)`

    The name of the schedule of the fleet named `fleet`: `monitor-FLEET`,
    or, for a fleet name that a schedule name cannot hold (one with `:`,
    `@`, `[` or `]`, or longer than 56 characters), the name with those
    characters made `-`, cut short, and a hash of the whole name.
    """
    import hashlib
    from mast.jobs import schedules
    name = _PREFIX + fleet
    if schedules._NAME.match(name):
        return name
    safe = re.sub(r"[^A-Za-z0-9_.-]", "-", fleet)[:45]
    return "{}{}-{}".format(_PREFIX, safe, hashlib.sha256(
        fleet.encode("utf-8")).hexdigest()[:10])


def _is_ours(schedule, fleet):
    """Whether the schedule is the polling of the fleet named `fleet`,
    and not another that has its name."""
    return schedule.command == COMMAND and \
        (schedule.params or {}).get("fleet") == fleet


def cron_of(every):
    """
    _function_: `mast.status.monitoring.cron_of(every)`

    The cron expression of a poll every `every` minutes.
    """
    if every not in INTERVALS:
        raise MonitoringError(
            "The interval is one of {} minutes, so that the polls are "
            "evenly spaced, not {}.".format(
                ", ".join(str(n) for n in INTERVALS), every))
    if every == 60:
        return "0 * * * *"
    return "*/{} * * * *".format(every) if every > 1 else "* * * * *"


def _fleet(name):
    from mast import registry
    try:
        return registry.fleet_get(name)
    except registry.UnknownName:
        raise MonitoringError("There is no fleet {}.".format(name)) from None


def _check_may_manage(principal, fleet):
    """Raise `mast.jobs.auth.Forbidden` unless `principal` has `w` on
    `MANAGE_PATH` for the fleet."""
    from mast import permissions
    from mast.jobs.auth import Denied
    if principal is None or getattr(principal, "system", False):
        return
    user = principal.acts_for
    decision = permissions.decide_at(
        user, "w", MANAGE_PATH, (None, [fleet.id]), permissions.rules_of(user),
        fleet.name)
    if not decision.allowed:
        raise Denied("{} may not change how the fleet {} is polled (w on "
                     "{} for it)".format(user, fleet.name, MANAGE_PATH))


def _thresholds(kind, given):
    """Check `{metric: [warn, critical]}` against the monitor of the kind
    of the fleet, and return it as floats (None for no threshold)."""
    from mast import plugins
    found = plugins.monitor_of(kind)
    if found is None:
        raise MonitoringError("No installed plugin reads the status of a {} "
                              "target.".format(kind))
    checked = {}
    for name, limits in (given or {}).items():
        metric = found[1].metric(name)
        if metric is None:
            raise MonitoringError("A {} target has no metric {} (it has {})."
                                  .format(kind, name, ", ".join(
                                      m.name for m in found[1].metrics)))
        if not isinstance(limits, (list, tuple)) or len(limits) != 2:
            raise MonitoringError("The thresholds of {} are [warn, critical]"
                                  .format(name))
        values = []
        for limit in limits:
            if limit is None:
                values.append(None)
                continue
            if isinstance(limit, bool) or not isinstance(
                    limit, (int, float)) or not math.isfinite(limit):
                raise MonitoringError("The thresholds of {} are finite "
                                      "numbers or null".format(name))
            values.append(float(limit))
        warn, critical = values
        if warn is not None and critical is not None and (
                critical > warn if metric.lower_is_worse else critical < warn):
            raise MonitoringError(
                "The critical threshold of {} is past its warning: {} is "
                "worse {}.".format(name, metric.title, "lower"
                                   if metric.lower_is_worse else "higher"))
        checked[name] = [warn, critical]
    return checked


def set_polling(fleet, principal, every=None, credential=None,
                enabled=None, thresholds=None, clear_thresholds=False):
    """
    _function_: `mast.status.monitoring.set_polling(fleet, principal,
    every=None, credential=None, enabled=None, thresholds=None,
    clear_thresholds=False)`

    Set how the fleet named `fleet` is polled, and return its `Setting`.
    What is None stays as it was; a new setting needs `every` and
    `credential`, and is enabled. `thresholds` is `{metric: [warn,
    critical]}` and changes those metrics only; `clear_thresholds` goes
    back to the defaults of the monitor first. Raises `MonitoringError`,
    `mast.jobs.auth.Forbidden`, or the errors of
    `mast.jobs.schedules` (a credential that the owner may not use, for
    example), and then changes nothing.
    """
    from mast.jobs import schedules
    from mast.jobs.auth import SYSTEM
    found = _fleet(fleet)
    _check_may_manage(principal, found)
    with db.session(write=False) as session:
        current = session.get(MonitorSetting, found.id)
    if current is None and (every is None or not credential):
        raise MonitoringError("Give how often (every N minutes) and the "
                              "stored credential of the polls of {}."
                              .format(fleet))
    every = current.every_minutes if every is None else every
    cron = cron_of(every)
    credential = credential or current.credential
    enabled = (current.enabled if current is not None else True) \
        if enabled is None else bool(enabled)
    limits = {} if clear_thresholds or current is None \
        else dict(current.thresholds or {})
    limits.update(_thresholds(found.kind, thresholds))
    params = {"targets": [found.name], "fleet": found.name,
              "credential": credential}
    name = schedule_name(found.name)
    who = schedules._identity(principal)
    try:
        existing = schedules.get(name)
    except schedules.UnknownSchedule:
        existing = None
    if existing is not None and not _is_ours(existing, found.name):
        raise MonitoringError(
            "The schedule {} is not the polling of the fleet {}: rename "
            "or remove it first.".format(name, found.name))
    if existing is not None:
        # The time of a poll and its workers, set on the schedule (an
        # upgrade from rc2 keeps those of status-poll), stay
        params.update({k: v for k, v in (existing.params or {}).items()
                       if k in ("timeout", "workers")})
    owner = current.owner if current is not None else who
    # The right to manage the monitoring of the fleet is the right to its
    # schedule: MAST changes it, after the checks of a delegation; the
    # schedule checks that its owner may run the poll with the credential
    if existing is None:
        schedules.add(name, COMMAND, params, cron,
                      principal=SYSTEM, enabled=enabled, run_as=who,
                      description="The polls of the fleet {} (mast "
                                  "monitoring)".format(found.name))
        owner = who
    elif not enabled and current is not None and \
            credential == current.credential and every == current.every_minutes:
        # Only stopping it: the credential and the owner are not checked
        # again, so that polling with a credential that was removed (or
        # an owner who lost the right) can still be stopped
        schedules.update(name, principal=SYSTEM, enabled=False)
        owner = current.owner
    else:
        run_as = schedules.run_as_of(existing)
        # An owner who may no longer run it: the admin who sets it up
        # again is its owner
        if schedules.principal_for(run_as)[0] is None:
            run_as = who
        schedules._delegate(principal, run_as)
        schedules.update(name, principal=SYSTEM, cron_text=cron,
                         params=params, enabled=enabled, run_as=run_as)
        owner = run_as
    with db.session() as session:
        row = session.get(MonitorSetting, found.id)
        if row is None:
            row = MonitorSetting(fleet_id=found.id)
            session.add(row)
        row.enabled = enabled
        row.every_minutes = every
        row.credential = credential
        row.thresholds = limits
        row.owner = owner
        row.updated_by = principal.name
        row.updated_at = _now()
        from mast import audit
        audit.record("core.monitoring.set", "fleet:" + found.name,
                     session=session, principal=principal, every=every,
                     credential=credential, enabled=enabled,
                     thresholds=limits, owner=owner)
    from mast.logging import make_logger
    make_logger("mast.status").info(
        "{} set the polling of the fleet {}: every {} minutes with {}, {}"
        .format(principal.name, found.name, every, credential,
                "on" if enabled else "off"))
    return [s for s in list_settings() if s.fleet == found.name][0]


def remove(fleet, principal):
    """
    _function_: `mast.status.monitoring.remove(fleet, principal)`

    Stop polling the fleet named `fleet`, and forget its settings and its
    schedule. Its status and history stay.
    """
    from mast.jobs import schedules
    from mast.jobs.auth import SYSTEM
    found = _fleet(fleet)
    _check_may_manage(principal, found)
    with db.session(write=False) as session:
        if session.get(MonitorSetting, found.id) is None:
            raise MonitoringError("The fleet {} is not polled.".format(fleet))
    try:
        existing = schedules.get(schedule_name(found.name))
    except schedules.UnknownSchedule:
        existing = None
    # Another schedule with its name is left alone
    if existing is not None and _is_ours(existing, found.name):
        schedules.remove(existing.name, principal=SYSTEM)
    with db.session() as session:
        row = session.get(MonitorSetting, found.id)
        if row is not None:
            from mast import audit
            audit.record("core.monitoring.remove", "fleet:" + found.name,
                         session=session, principal=principal)
            session.delete(row)


def list_settings(fleets=None):
    """
    _function_: `mast.status.monitoring.list_settings(fleets=None)`

    The `Setting` of each fleet that has one, by fleet name; with
    `fleets` (a set of names), those only.
    """
    from mast import registry
    from mast.jobs import schedules
    from mast.status import store
    with db.session(write=False) as session:
        rows = {r.fleet_id: r for r in session.scalars(select(MonitorSetting))}
    owners = store.owners()
    by_schedule = {s.name: s for s in schedules.list_schedules()
                   if s.name.startswith(_PREFIX)}
    found = []
    for fleet in registry.fleet_list():
        row = rows.get(fleet.id)
        if row is None or (fleets is not None and fleet.name not in fleets):
            continue
        schedule = by_schedule.get(schedule_name(fleet.name))
        if schedule is not None and not _is_ours(schedule, fleet.name):
            schedule = None
        paused = None
        if schedule is None:
            paused = "its schedule {} was removed: set it again".format(
                schedule_name(fleet.name))
        elif row.enabled and not schedule.enabled:
            paused = schedule.last_skip_reason or "its schedule is paused"
        found.append(Setting(
            fleet=fleet.name, kind=fleet.kind, enabled=row.enabled,
            every_minutes=row.every_minutes, credential=row.credential,
            thresholds=dict(row.thresholds or {}), owner=row.owner,
            updated_by=row.updated_by, updated_at=row.updated_at,
            schedule=schedule.name if schedule else None, paused=paused,
            last_polled_at=schedule.last_fired_at if schedule else None,
            last_job_id=schedule.last_job_id if schedule else None,
            targets=sum(1 for o in owners.values()
                        if o.fleet == fleet.name)))
    return sorted(found, key=lambda s: s.fleet)
