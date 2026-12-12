# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.jobs.schedules`

Scheduled jobs: a command, its parameters and a cron expression (five
fields, in UTC). When the expression is due, the scheduler of a worker
(`QueueScheduler`, see `mast.jobs.worker`) puts a job in the queue, as the principal
`schedule:<name>` with the permissions of its execution identity
(`run_as`), as they are at that time.

* **run_as:** the user whose permissions its jobs have. By default the
user who makes the schedule. Making a schedule that runs as another user,
or changing what a schedule of another user runs, when it runs, or
enabling it or running it now, is a delegation: it needs `x` on
`mast/users/NAME` (`authorize(..., "run-as")`). Pausing it is not. The maker,
the last editor and the execution identity are recorded with the
schedule, and its id and execution identity with each of its jobs.

* A schedule holds no secret. A command that talks to appliances uses a
stored credential (`credential`), which is checked when the schedule is
saved and again for each job.
* **Coalescing:** if the job of the last run still waits or runs, the
run is skipped and `last_skip_reason` says why.
* If its execution identity is removed, disabled or may no longer
submit its jobs, the schedule is paused (`enabled` false). If it is a
user of single sign-on who must log in again first, its runs are only
skipped until they do.
* **One firing:** each run is claimed in a transaction that compares
`last_fired_at`, so two workers on one database do not both submit it.

`mast schedules ...` and Admin -> Schedules manage them (the
action `manage-schedule`, admins).
"""
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from pydantic import BaseModel, ConfigDict
from sqlalchemy import select

from mast import cron
from mast.cli import params as cli_params
from mast.jobs import db, queue, registry
from mast.jobs.auth import (
    SYSTEM, Denied, Forbidden, Lapsed, Principal, authorize, user_principal)
from mast.jobs.models import QUEUED, RUNNING, Job, Schedule
from mast.logging import make_logger

__all__ = [
    "ScheduleInfo", "ScheduleError", "UnknownSchedule", "ScheduleTaken",
    "add", "update", "remove", "get", "list_schedules", "run_now",
    "fire_due", "report_missed", "next_runs", "QueueScheduler",
    "PRINCIPAL_PREFIX",
    "validate",
    "principal_for", "run_as_of",
]

PRINCIPAL_PREFIX = "schedule:"
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SECRET_WIDGET = "credentials"


class ScheduleError(ValueError):
    """A schedule was refused. The message says why."""


class UnknownSchedule(ScheduleError, LookupError):
    """There is no schedule with this name."""


class ScheduleTaken(ScheduleError):
    """A schedule has this name already."""


class ScheduleInfo(BaseModel):
    """
    _class_: `mast.jobs.schedules.ScheduleInfo`

    A schedule, as the functions of this module return it.
    """
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    command: str
    params: dict
    cron: str
    enabled: bool
    description: str
    created_by: str
    updated_by: str | None = None
    run_as: str | None = None
    created_at: datetime
    updated_at: datetime
    last_fired_at: datetime | None
    last_job_id: str | None
    last_skip_reason: str | None


def _event(session, action, name, principal, **detail):
    # SYSTEM is the default of the callers (and monitoring calls with
    # it): the actor of the context knows better
    from mast import audit
    audit.record("core.schedule." + action, "schedule:" + name,
                 session=session,
                 principal=None if principal == SYSTEM else principal,
                 **detail)


def _now():
    return datetime.now(timezone.utc)


def _logger():
    return make_logger("mast.schedules")


def _require(session, name):
    found = session.scalars(select(Schedule).where(Schedule.name == name)).first()
    if found is None:
        raise UnknownSchedule("There is no schedule {}.".format(name))
    return found


def principal_for(run_as):
    """
    _function_: `mast.jobs.schedules.principal_for(run_as)`

    Return `(Principal, None)` for the execution identity of a schedule,
    whose permissions its jobs have, or `(None, reason)` if it may no
    longer submit jobs: a user who was removed or disabled, or an
    account of the operating system (a schedule of MAST 3.x).
    """
    if run_as == SYSTEM.name:
        return SYSTEM, None
    if run_as.startswith("os:") or run_as == "local":
        return None, ("it was made by {} without an identity of MAST "
                      "(before MAST 4.0)".format(run_as))
    try:
        return user_principal(run_as), None
    except Forbidden as exc:
        return None, "it runs as {}, and {}".format(run_as, exc)


def run_as_of(info):
    """
    _function_: `mast.jobs.schedules.run_as_of(info)`

    The execution identity of the schedule `info` (a `ScheduleInfo`):
    its `run_as`, or its maker for a schedule from before it had one.
    """
    return info.run_as or info.created_by


def _identity(principal):
    """The name that a schedule records for `principal` as `run_as`."""
    return SYSTEM.name if principal.system else principal.acts_for


def _delegate(principal, run_as):
    """Raise `Forbidden` unless `principal` may schedule work that runs
    as `run_as`."""
    if principal.system or run_as == _identity(principal):
        return
    if run_as == SYSTEM.name:
        raise Denied("only MAST itself makes schedules that run as MAST")
    authorize(principal, "run-as", resource=run_as)


def _runner(run_as, name):
    """The `Principal` of the execution identity `run_as`, or
    `ScheduleError`."""
    who, reason = principal_for(run_as)
    if who is None:
        raise ScheduleError("The schedule {} cannot run: {}.".format(
            name, reason))
    return who


def _as_schedule(name, creator):
    """The principal of the jobs of the schedule `name`."""
    if creator.system:
        return Principal(PRINCIPAL_PREFIX + name, system=True)
    return Principal(PRINCIPAL_PREFIX + name, user=creator.acts_for)


def validate(command, params):
    """
    _function_: `mast.jobs.schedules.validate(command, params)`

    Whether `command` with `params` can be a schedule, as `add` checks
    it, but not its targets (they may not be registered yet) nor the
    rights of who it runs as (a draft's are checked when it is enabled):
    the command runs as a job, the parameters are valid, hold no
    password, and name a stored credential where the command talks to
    targets. Raises `ScheduleError`.
    """
    _check(command, params, None, None, rights=False, targets=False)


def _stored(cmd, model, params):
    """The parameters of a schedule as they are stored: those of `model`,
    but without the targets that the command chose itself when `params`
    named none (every target, those of a credential). The jobs of the
    schedule then find them again each time they run, and a target
    registered later is in them."""
    values = model.model_dump(mode="json")
    given = params or {}
    fields = [spec.name for spec in cli_params.options(cmd.model)
              if spec.target]
    # appliances: the name of the targets in 3.x and the first schedules
    if any(given.get(name) for name in fields + ["appliances"]):
        return values
    for name in fields:
        values[name] = cmd.model.model_fields[name].get_default(
            call_default_factory=True)
    return values


def _check(command, params, principal, name, rights=True, targets=True):
    """Return the parameters of `command` as JSON types, after the
    checks of a schedule; without `rights`, not whether its jobs would
    be allowed (a draft, checked when it is enabled). Raises
    `ScheduleError` or `Forbidden`."""
    try:
        cmd = registry.resolve(command)
    except Exception:
        raise ScheduleError("There is no command {}.".format(command))
    if not getattr(cmd, "queued", True):
        raise ScheduleError("{} does not run as a job.".format(command))
    if getattr(cmd, "internal", False):
        raise ScheduleError("{} is run only by MAST itself.".format(command))
    try:
        model = cmd.model(**(params or {}))
    except Exception as exc:
        raise ScheduleError("The parameters of {} are not valid: {}".format(
            command, exc))
    specs = cli_params.options(cmd.model)
    widgets = {spec.widget for spec in specs}
    for spec in specs:
        value = getattr(model, spec.name, None)
        if spec.secret and value:
            raise ScheduleError(
                "A schedule cannot hold a password ({}). Store the "
                "credential with mast credentials and give its name "
                "(credential).".format(spec.name))
    field, credential = queue.stored_credential(cmd.model, model)
    if _SECRET_WIDGET in widgets and not credential:
        raise ScheduleError(
            "{} talks to appliances: a schedule of it needs a stored "
            "credential (credential).".format(command))
    if not targets:
        return _stored(cmd, model, params)
    try:
        targets = queue._targets(cmd, model)
    except queue.TargetRefused as exc:
        raise ScheduleError(str(exc))
    if not rights:
        return _stored(cmd, model, params)
    as_schedule = _as_schedule(name, principal)
    # What the jobs of the schedule would be refused is a problem of the
    # schedule, not of who asks for it
    try:
        authorize(as_schedule, "submit", command=command, targets=targets)
        if credential:
            from mast.credentials import store
            store.check_use(credential, queue.appliance_names(cmd.model, model),
                            as_schedule, command=command,
                            effect=getattr(cmd, "effect", None),
                            own_login=getattr(cmd, "own_login", False))
    except Forbidden as exc:
        raise ScheduleError(str(exc))
    return _stored(cmd, model, params)


def _check_name(name):
    if not isinstance(name, str) or not _NAME.match(name):
        raise ScheduleError(
            "A schedule name has 1 to 64 letters, digits, '_', '.' or '-', "
            "and starts with a letter or a digit: {!r}".format(name))
    return name


def _info(row):
    return ScheduleInfo.model_validate(row)


def add(name, command, params, cron_text, principal=SYSTEM, description="",
        enabled=True, run_as=None, draft=False):
    """
    _function_: `mast.jobs.schedules.add(name, command, params, cron_text,
    principal=SYSTEM, description="", enabled=True, run_as=None,
    draft=False)`

    Add a schedule and return its `ScheduleInfo`. `principal` must be
    allowed `core.add-schedule`. Its jobs run as the user `run_as`
    (default: `principal`); another user needs a delegation (see the
    module). A `draft` is disabled, and whether `run_as` may run its
    jobs is checked only when it is enabled (the import of 3.x adds its
    schedules so, for a review of their rights).
    """
    if draft and enabled:
        raise ScheduleError("A draft of a schedule is disabled.")
    authorize(principal, "core.add-schedule")
    _check_name(name)
    try:
        cron.parse_schedule(cron_text)
    except ValueError as exc:
        raise ScheduleError(str(exc))
    run_as = _identity(principal) if not run_as else run_as
    _delegate(principal, run_as)
    values = _check(command, params, _runner(run_as, name), name,
                    rights=not draft)
    now = _now()
    with db.session() as session:
        if session.scalars(select(Schedule.id).where(Schedule.name == name)).first():
            raise ScheduleTaken("There is a schedule {} already.".format(name))
        row = Schedule(
            name=name, command=command, params=values,
            cron=" ".join(str(cron_text).split()),
            enabled=bool(enabled), description=description or "",
            created_by=principal.name, updated_by=principal.name,
            run_as=run_as, created_at=now, updated_at=now)
        session.add(row)
        session.flush()
        _event(session, "add", name, principal, command=command,
               params=values, cron=row.cron, enabled=bool(enabled),
               run_as=run_as)
        info = _info(row)
    _logger().info("{} added the schedule {}: {} at '{}', as {}".format(
        principal.name, name, command, info.cron, run_as))
    return info


def update(name, principal=SYSTEM, cron_text=None, params=None,
           description=None, enabled=None, run_as=None):
    """
    _function_: `mast.jobs.schedules.update(name, principal=SYSTEM,
    cron_text=None, params=None, description=None, enabled=None,
    run_as=None)`

    Change a schedule: its cron expression, its parameters (they
    replace the old ones), its description, whether it is enabled, or
    the user that it runs as. Enabling it checks it again, as its
    execution identity may have lost a right since it was paused.
    Changing the parameters, the cron expression, or enabling a schedule
    that runs as another user, or making it run as another user, needs a
    delegation (see the module). Pausing it does not.
    """
    authorize(principal, "core.update-schedule")
    with db.session(write=False) as session:
        current = _info(_require(session, name))
    changes = {}
    if cron_text is not None:
        try:
            cron.parse_schedule(cron_text)
        except ValueError as exc:
            raise ScheduleError(str(exc))
        changes["cron"] = " ".join(str(cron_text).split())
    identity = run_as_of(current) if not run_as else run_as
    if run_as and run_as != run_as_of(current):
        changes["run_as"] = run_as
    # What it does, and when and whether it runs, as another user is a
    # delegation (a review found run-now and every minute without one);
    # pausing it, or its description, is not
    if params is not None or "run_as" in changes or cron_text is not None \
            or enabled:
        _delegate(principal, identity)
    if params is not None or enabled or "run_as" in changes:
        changes["params"] = _check(
            current.command, current.params if params is None else params,
            _runner(identity, name), name)
    if description is not None:
        changes["description"] = description
    if enabled is not None:
        changes["enabled"] = bool(enabled)
        if enabled:
            changes["last_skip_reason"] = None
    with db.session() as session:
        row = _require(session, name)
        for key, value in changes.items():
            setattr(row, key, value)
        # What was asked, not what it implies (enabling checks the
        # parameters again)
        asked = {key for key, value in (
            ("cron", cron_text), ("params", params),
            ("description", description), ("enabled", enabled),
            ("run_as", run_as)) if value is not None}
        if asked:
            action = "update"
            if asked == {"enabled"}:
                action = "enable" if enabled else "disable"
            _event(session, action, name, principal, **{
                key: value for key, value in changes.items()
                if key != "last_skip_reason"})
        row.updated_at = _now()
        row.updated_by = principal.name
        session.flush()
        info = _info(row)
    _logger().info("{} changed the schedule {} ({})".format(
        principal.name, name, ", ".join(sorted(changes)) or "nothing"))
    return info


def remove(name, principal=SYSTEM):
    """
    _function_: `mast.jobs.schedules.remove(name, principal=SYSTEM)`

    Remove a schedule. Its jobs stay.
    """
    authorize(principal, "core.remove-schedule")
    with db.session() as session:
        row = _require(session, name)
        _event(session, "remove", name, principal, command=row.command)
        session.delete(row)
    _logger().info("{} removed the schedule {}".format(principal.name, name))


def get(name, principal=SYSTEM):
    """
    _function_: `mast.jobs.schedules.get(name, principal=SYSTEM)`

    Return the `ScheduleInfo` of a schedule.
    """
    authorize(principal, "core.list-schedules")
    with db.session(write=False) as session:
        return _info(_require(session, name))


def list_schedules(principal=SYSTEM):
    """
    _function_: `mast.jobs.schedules.list_schedules(principal=SYSTEM)`

    Return every schedule, by name.
    """
    authorize(principal, "core.list-schedules")
    with db.session(write=False) as session:
        return [_info(row) for row in session.scalars(
            select(Schedule).order_by(Schedule.name))]


def next_runs(cron_text, count=5, now=None):
    """
    _function_: `mast.jobs.schedules.next_runs(cron_text, count=5, now=None)`

    Return the next `count` times (UTC) at which `cron_text` is due.
    Raises `ScheduleError` for an expression that is not valid.
    """
    try:
        return cron.next_runs(cron.parse_schedule(cron_text), now or _now(), count)
    except ValueError as exc:
        raise ScheduleError(str(exc))


# Firing
# ======


def _claim(schedule_id, due_at, force=False):
    """Mark the schedule as fired for the minute `due_at`, unless it was
    fired for that minute or a later one already (by another worker).
    Return the `ScheduleInfo`, or None if another process has it."""
    with db.session() as session:
        connection = session.connection()
        # One writer at a time: SQLite starts each writing transaction
        # with BEGIN IMMEDIATE; PostgreSQL locks the row
        db.lock_queue(connection)
        query = select(Schedule).where(Schedule.id == schedule_id)
        if connection.dialect.name == "postgresql":
            query = query.with_for_update()
        row = session.scalars(query).first()
        if row is None or (not force and not row.enabled):
            return None
        if not force and row.last_fired_at is not None \
                and row.last_fired_at >= due_at:
            return None
        row.last_fired_at = due_at
        session.flush()
        return _info(row)


# A schedule that skips each minute records one skip event an hour
SKIP_EVENT_EVERY = timedelta(hours=1)


def _skip_recorded(session, name, now):
    """Whether a skip of the schedule `name` was put in the audit trail
    within `SKIP_EVENT_EVERY`."""
    from mast.audit.models import AuditEvent
    return session.scalars(
        select(AuditEvent.id).where(
            AuditEvent.action == "core.schedule.skip",
            AuditEvent.object == "schedule:" + name,
            AuditEvent.at >= now - SKIP_EVENT_EVERY).limit(1)).first() \
        is not None


def _record(schedule_id, job_id=None, reason=None, pause=False, audit=True):
    """Keep what a run did on the schedule. A run that was skipped, or a
    schedule that was paused, is an event of the audit trail too
    (`core.schedule.skip`, at most one an hour for a schedule, and
    `core.schedule.pause`), in the same transaction: so that syslog or a
    webhook says that a nightly backup stopped."""
    from mast import audit as trail
    with db.session() as session:
        row = session.get(Schedule, schedule_id)
        if row is None:
            return
        if job_id is not None:
            row.last_job_id = job_id
        row.last_skip_reason = reason
        if pause:
            row.enabled = False
        if not audit or reason is None:
            return
        if pause:
            _event(session, "pause", row.name, SYSTEM, outcome=trail.FAILED,
                   reason=reason)
        elif not _skip_recorded(session, row.name, _now()):
            _event(session, "skip", row.name, SYSTEM, outcome=trail.FAILED,
                   reason=reason)


def _fire(info, force=False):
    """Coalesce, check the creator, and submit the job of `info`.
    Return `(job_id, None)` or `(None, reason)`."""
    logger = _logger()
    if info.last_job_id:
        try:
            last = queue.get(info.last_job_id)
        except queue.JobNotFound:
            last = None
        if last is not None and last.status in (QUEUED, RUNNING):
            reason = "The job {} of the last run is still {}; this run is " \
                     "skipped.".format(last.id[:8], last.status)
            logger.warning("Schedule {}: {}".format(info.name, reason))
            _record(info.id, reason=reason, audit=not force)
            return None, reason
    try:
        user_principal(run_as_of(info))
    except Lapsed as exc:
        reason = "Skipped: it runs as {}, and {}. It runs again after they " \
                 "log in.".format(run_as_of(info), exc)
        logger.warning("Schedule {}: {}".format(info.name, reason))
        _record(info.id, reason=reason, audit=not force)
        return None, reason
    except Forbidden:
        # MAST itself, or who may no longer: below
        pass
    creator, problem = principal_for(run_as_of(info))
    if creator is None:
        reason = "Paused: {}.".format(problem)
        logger.warning("Schedule {}: {}".format(info.name, reason))
        _record(info.id, reason=reason, pause=True, audit=not force)
        return None, reason
    principal = _as_schedule(info.name, creator)
    try:
        job_id = queue.submit(info.command, info.params, principal=principal,
                              schedule_id=info.id)
    except Denied as exc:
        # The maker may no longer run it: it stays paused until it may
        reason = "Paused: {}.".format(exc)
        logger.warning("Schedule {}: {}".format(info.name, reason))
        _record(info.id, reason=reason, pause=True, audit=not force)
        return None, reason
    except Exception as exc:
        reason = "The job was not queued: {}: {}".format(type(exc).__name__, exc)
        logger.error("Schedule {}: {}".format(info.name, reason))
        _record(info.id, reason=reason, audit=not force)
        return None, reason
    logger.info("Schedule {} queued the job {}{}".format(
        info.name, job_id, " (run now)" if force else ""))
    _record(info.id, job_id=job_id)
    return job_id, None


def run_now(name, principal=SYSTEM):
    """
    _function_: `mast.jobs.schedules.run_now(name, principal=SYSTEM)`

    Queue the job of a schedule now, whatever its cron expression says,
    and return its id. A paused schedule runs too. The rules of a run
    still apply: `ScheduleError` says why no job was queued. Running a
    schedule that runs as another user needs a delegation, as making it.
    """
    authorize(principal, "core.run-schedule")
    with db.session(write=False) as session:
        row = _require(session, name)
        schedule_id = row.id
        identity = run_as_of(_info(row))
    _delegate(principal, identity)
    info = _claim(schedule_id, _now(), force=True)
    job_id, reason = _fire(info, force=True)
    _event(None, "run-now", name, principal,
           outcome_job=job_id, reason=reason)
    if job_id is None:
        raise ScheduleError(reason)
    return job_id


def fire_due(minutes):
    """
    _function_: `mast.jobs.schedules.fire_due(minutes)`

    Queue the job of each enabled schedule that is due in one of
    `minutes` (UTC `datetime`s at the start of a minute), once, even if
    it is due in several of them. Return `{name: job_id or reason}`.
    """
    logger = _logger()
    with db.session(write=False) as session:
        rows = [_info(row) for row in session.scalars(
            select(Schedule).where(Schedule.enabled.is_(True))
            .order_by(Schedule.name))]
    fired = {}
    for info in rows:
        try:
            expression = cron.parse_schedule(info.cron)
        except ValueError as exc:
            logger.error("Schedule {}: {}".format(info.name, exc))
            continue
        due = [minute for minute in minutes if cron.is_due(expression, minute)]
        if not due:
            continue
        claimed = _claim(info.id, max(due))
        if claimed is None:
            continue
        job_id, reason = _fire(claimed)
        fired[info.name] = job_id or reason
    return fired


def _minute_start(when):
    return when.astimezone(timezone.utc).replace(second=0, microsecond=0)


# How far back a worker that starts looks for runs that no worker made
MISSED_WINDOW = timedelta(hours=24)


def _due_between(expression, start, end):
    """The minutes after `start` and before `end` at which `expression`
    is due, in the last MISSED_WINDOW before `end` at most."""
    start = max(start, end - MISSED_WINDOW)
    limit = int(MISSED_WINDOW.total_seconds() // 60) + 1
    return [when for when in cron.next_runs(expression, start, limit, days=2)
            if when < end]


def _resumed_at(session, name):
    """When the schedule `name` was last enabled, or its cron expression
    changed (audit events of `update`): the runs before it were not
    missed. Another change (its description) is not such a time."""
    from mast.audit.models import AuditEvent
    rows = session.scalars(
        select(AuditEvent).where(
            AuditEvent.object == "schedule:" + name,
            AuditEvent.action.in_(("core.schedule.enable",
                                   "core.schedule.update")))
        .order_by(AuditEvent.id.desc()).limit(100))
    for row in rows:
        detail = row.detail or {}
        if row.action == "core.schedule.enable" or \
                detail.get("enabled") is True or "cron" in detail:
            return row.at
    return None


def report_missed(until, since=None):
    """
    _function_: `mast.jobs.schedules.report_missed(until, since=None)`

    Record a `core.schedule.missed` event in the audit trail for each
    enabled schedule that was due after its last run and before the
    minute `until`, and that no worker ran (no worker was up, or the
    scheduler stopped for more than `QueueScheduler.CATCH_UP_MINUTES`).
    It looks back `MISSED_WINDOW` (24 hours) at most, or to `since`.
    No job is queued for those runs. The detail has the first and the
    last missed minute and how many.

    Each worker calls it, so it holds the lock of the queue, and a run
    that an event already names is not named again: one event for all
    the workers. The runs before the schedule was last enabled, or its
    cron expression changed, are not missed (a change of its description
    does not count). Return `{name: [first, last]}` of the new events.
    """
    from mast import audit as trail
    from mast.audit.models import AuditEvent
    logger = _logger()
    reported = {}
    with db.session() as session:
        db.lock_queue(session.connection())
        rows = list(session.scalars(
            select(Schedule).where(Schedule.enabled.is_(True))
            .order_by(Schedule.name)))
        for row in rows:
            try:
                expression = cron.parse_schedule(row.cron)
            except ValueError:
                continue
            start = max(when for when in (
                since, row.last_fired_at, row.created_at,
                _resumed_at(session, row.name)) if when is not None)
            previous = session.scalars(
                select(AuditEvent).where(
                    AuditEvent.action == "core.schedule.missed",
                    AuditEvent.object == "schedule:" + row.name)
                .order_by(AuditEvent.id.desc()).limit(1)).first()
            if previous is not None and (previous.detail or {}).get("last"):
                start = max(start, datetime.fromisoformat(
                    previous.detail["last"]))
            missed = _due_between(expression, start, until)
            if not missed:
                continue
            first, last = missed[0].isoformat(), missed[-1].isoformat()
            logger.warning("Schedule {}: {} runs were missed, from {} to {}; "
                           "they are not made up".format(
                               row.name, len(missed), first, last))
            _event(session, "missed", row.name, SYSTEM,
                   outcome=trail.FAILED, first=first, last=last,
                   count=len(missed))
            reported[row.name] = [first, last]
    return reported


class QueueScheduler(threading.Thread):
    """
    _class_: `mast.jobs.schedules.QueueScheduler(clock=time.time, maintenance=None)`

    The thread of a worker (`mast.jobs.worker.Worker`) that wakes at the
    start of each minute and queues the jobs of the schedules that are
    due (`fire_due`). After a gap (the server was busy or suspended),
    it looks at the missed minutes too, up to `CATCH_UP_MINUTES`, and a
    schedule fires once for all of them.

    `maintenance` is a list of `(cron expression, function)`: built-in
    tasks, such as the daily retention (`mast.jobs.retention`), that
    run in their own thread when they are due.
    """
    CATCH_UP_MINUTES = 60

    def __init__(self, clock=time.time, maintenance=None):
        super().__init__(name="mast-queue-scheduler", daemon=True)
        self.clock = clock
        self.maintenance = [(cron.parse_schedule(text), fn)
                            for text, fn in (maintenance or [])]
        self._stopping = threading.Event()
        self._last = None
        self._tasks = {}

    def stop(self):
        self._stopping.set()

    def check(self, now=None):
        """Fire what is due between the last check and `now` (a UTC
        `datetime`). Return what `fire_due` returned."""
        logger = _logger()
        minute = _minute_start(now or datetime.fromtimestamp(self.clock(), timezone.utc))
        if self._last is None:
            # The runs that no worker made while none was up
            self._report_missed(minute)
            minutes = [minute]
        elif minute <= self._last:
            return {}
        elif minute - self._last > timedelta(minutes=self.CATCH_UP_MINUTES):
            logger.warning("The scheduler did not check for {} minutes. Those "
                           "runs are skipped.".format(
                               int((minute - self._last).total_seconds() // 60) - 1))
            self._report_missed(minute, since=self._last)
            minutes = [minute]
        else:
            count = int((minute - self._last).total_seconds() // 60)
            minutes = [self._last + timedelta(minutes=n) for n in range(1, count + 1)]
        self._last = minute
        for expression, fn in self.maintenance:
            if any(cron.is_due(expression, m) for m in minutes):
                self._start(fn)
        return fire_due(minutes)

    def _report_missed(self, minute, since=None):
        try:
            report_missed(minute, since=since)
        except Exception:
            # The schedules still fire
            _logger().exception("Could not record the missed runs")

    def _start(self, fn):
        name = getattr(fn, "__name__", "task")
        thread = self._tasks.get(name)
        if thread is not None and thread.is_alive():
            _logger().warning("{} still runs; it is not started again".format(name))
            return
        def run():
            try:
                fn()
            except Exception:
                _logger().exception("{} failed".format(name))
        thread = threading.Thread(target=run, name="mast-" + name, daemon=True)
        self._tasks[name] = thread
        thread.start()

    def run(self):
        while not self._stopping.is_set():
            try:
                self.check()
            except Exception:
                _logger().exception(
                    "Could not check the schedules. Trying again next minute.")
            delay = 60.0 - self.clock() % 60 + 0.05
            self._stopping.wait(min(max(delay, 0.05), 60.05))
