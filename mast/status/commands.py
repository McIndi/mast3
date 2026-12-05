# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.status.commands`

`mast status`: poll the status of the targets (`core.collect-status`),
and read it.

One job polls the targets of one poll, several at a time, each with a
timeout: for each target, core calls the `read` of the monitor of its
kind (`mast.plugins.Monitor`) and keeps what it gets
(`mast.status.writer`). A target that cannot be read is recorded as
such, and the others are still read.

The commands that read show only the targets whose status the user may
read (`r` on `mast/core/read-status`); a target that the user may not
read is not found.
"""
import contextvars
import csv
import functools
import io
import json
import sys
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timedelta, timezone

from pydantic import field_validator, model_validator

from mast.cli import Cli, Option, Params, Table, Text, say
from mast.cli.results import checkpoint
from mast.plugins import COLLECT_STATUS
from mast.roots import CORE
from mast.status import Login, current_principal, readable_targets

__all__ = ["cli", "monitoring", "export_text", "Collect", "collect", "list_status",
           "show_status", "status_history", "export_status",
           "set_monitoring", "list_monitoring", "remove_monitoring",
           "COMMAND"]

cli = Cli(
    description="The status of the targets: poll it, and read it, with "
                "its history.",
    provider=CORE, prog="mast status")

# The id of the command that polls
COMMAND = "core.collect-status"
# How long past its own timeout a read may take before it is given up
_GRACE = 5


def _now():
    return datetime.now(timezone.utc)


def _reported(prog):
    """For a command that runs here (`queued=False`): a refusal or a
    mistake of the user is said on standard error, with exit status 1,
    and not as a traceback."""
    def decorate(function):
        @functools.wraps(function)
        def run(params):
            from mast.jobs.auth import Forbidden
            try:
                return function(params)
            except (ValueError, Forbidden) as exc:
                print("{}: {}".format(prog, exc), file=sys.stderr)
                sys.exit(1)
        return run
    return decorate


def _error(exc):
    text = "{}: {}".format(type(exc).__name__, exc).strip()
    return (text.splitlines()[0] if text else type(exc).__name__)[:500]


class Collect(Params):
    """
    _class_: `mast.status.commands.Collect`

    The options of `mast status collect`.
    """
    targets: list[str] = Option(
        default_factory=list, short="a", widget="appliances", target=True,
        help="The registered targets and fleets to poll. The default is "
             "the members of --fleet, or else every registered target "
             "that a monitor reads.")
    fleet: str | None = Option(
        None, complete="fleet", short="f",
        help="The polled fleet whose poll this is (mast monitoring set): "
             "of its targets, those that it polls are read, and their "
             "health has its thresholds.")
    credentials: list[str] = Option(
        default_factory=list, short="c", widget="credentials", secret=True,
        help="username:password: one for all the targets, or one for each "
             "name, in their order (the members of a fleet share that of "
             "the fleet).")
    credential: str | None = Option(
        None, complete="credential", widget="stored_credential",
        help="The name of a stored credential, in place of --credentials. "
             "A poll on a schedule uses one.")
    timeout: int = Option(
        15, short="t",
        help="The seconds that the read of one target may take.")
    workers: int = Option(
        8, short="w", help="How many targets to read at the same time.")

    @model_validator(mode="before")
    @classmethod
    def _default_targets(cls, data):
        if not isinstance(data, dict) or data.get("targets"):
            return data
        data = dict(data)
        if data.get("fleet"):
            data["targets"] = [data["fleet"]]
            return data
        from mast import registry
        from mast.status import store
        found = [t.name for t in registry.list_targets()
                 if store.monitor_for(t) is not None]
        if not found:
            raise ValueError("there is no registered target that a monitor "
                             "reads; give the targets")
        data["targets"] = found
        return data

    @field_validator("workers", "timeout")
    @classmethod
    def _at_least_one(cls, value):
        if value < 1:
            raise ValueError("must be 1 or more")
        return value

    @model_validator(mode="after")
    def _one_kind_of_credentials(self):
        if self.credential and self.credentials:
            raise ValueError("give either credentials or a stored "
                             "credential (credential), not both")
        return self


def _resolved(params):
    """`(Target, credentials)` for each target, in order and without
    repeats; the members of a fleet share the credentials given for
    it."""
    from mast import registry
    names = list(params.targets)
    credentials = list(params.credentials)
    paired = len(credentials) > 1 and len(credentials) == len(names)
    found, seen = [], set()
    for index, name in enumerate(names):
        for target in registry.resolve([name]):
            if target.name in seen:
                continue
            seen.add(target.name)
            found.append((target,
                          [credentials[index]] if paired else credentials))
    return found


def _login(credentials):
    """The `Login` of a target: the stored credential of the job (a key
    or a password, which the runner put in the credentials), or the
    credentials given. None if there is none."""
    from mast.cli.results import current_identity, stored_credential_name
    stored = stored_credential_name()
    identity = current_identity()
    if identity is not None:
        return Login(identity.username, identity=identity, stored=stored)
    if not credentials:
        return None
    username, sep, password = credentials[0].partition(":")
    if not sep:
        raise ValueError("A credential is username:password.")
    return Login(username, password=password, stored=stored)


def _still_running(fleet):
    """The id of another poll of `fleet` that still runs, or None."""
    from sqlalchemy import select
    from mast.jobs import db
    from mast.jobs.models import RUNNING, Job
    from mast.jobs.runner import current_job
    me = current_job()
    with db.session(write=False) as session:
        for job in session.scalars(select(Job).where(
                Job.command == COMMAND, Job.status == RUNNING)):
            if job.id != me and (job.params or {}).get("fleet") == fleet:
                return job.id
    return None


def _previous(target_ids):
    from sqlalchemy import select
    from mast.jobs import db
    from mast.status.models import MonitorLatest
    if not target_ids:
        return {}
    with db.session(write=False) as session:
        return {row.target_id: row.detail for row in session.scalars(
            select(MonitorLatest).where(
                MonitorLatest.target_id.in_(list(target_ids))))}


def _summary(monitor, values):
    parts = []
    for metric in monitor.metrics:
        value = (values or {}).get(metric.name)
        if value is not None:
            parts.append("{} {}{}".format(
                metric.name, _show(value), metric.unit))
    return ", ".join(parts)


def _show(value):
    if value is None:
        return ""
    if isinstance(value, float) and not value.is_integer():
        return "{:.2f}".format(value)
    return str(int(value)) if isinstance(value, float) else str(value)


class Collected(Table):
    """The table of a poll, with the outcome of each target."""
    HEADER = ("Target", "Kind", "Read", "Values", "Problem")

    def __init__(self, rows, oks):
        super().__init__(self.HEADER, rows)
        self._oks = oks

    def outcomes(self):
        return list(self._oks)


@cli.command("collect", effect="read", needs=(COLLECT_STATUS,),
             id="collect-status", group="status", exclusive=False,
             passive=True)
def collect(params: Collect):
    """Poll the status of the targets now, and keep it for mast status
and the Status page. A target that cannot be read is recorded as such;
the others are still read. With --fleet, this is a poll of that fleet:
a target that a fleet with a shorter interval polls is left to it. A
poll of a fleet whose last poll still runs does nothing."""
    from mast import roots
    from mast.cli.results import stored_credential_name
    from mast.status import store, writer
    if params.fleet:
        running = _still_running(params.fleet)
        if running:
            return Text("The poll {} of the fleet {} still runs: this one "
                        "is skipped.".format(running, params.fleet))
    polled_by = store.owners()
    credential = params.credential or stored_credential_name()
    work, rows, oks = [], [], []
    for target, credentials in _resolved(params):
        owner = polled_by.get(target.name)
        if params.fleet and owner is not None and owner.fleet != params.fleet:
            continue
        found = store.monitor_for(target)
        if found is None:
            rows.append([target.name, target.kind, "no", "",
                         "No installed plugin reads the status of a {} "
                         "target".format(target.kind)])
            oks.append(False)
            continue
        work.append((target, found[1], credentials))
    previous = _previous([t.id for t, _, _ in work])
    now = _now()

    def one(target, monitor, credentials):
        """`(reading, None)`, or `(None, why)` with no secret in it: the
        reason is kept with the status, which more users read than the
        credential."""
        from mast.jobs import secrets
        login = _login(credentials)
        if login is None:
            raise ValueError("no credential: give --credentials or "
                             "--credential")
        try:
            return roots.load(monitor.read)(
                target, login, params.timeout,
                previous.get(target.id)), None
        except Exception as exc:
            redact = secrets.redactor(
                Collect, {"credentials": list(credentials)},
                extra=[s for s in (login.password,) if s])
            return None, redact(_error(exc))

    say("Polling {} target(s)".format(len(work)))
    # Each read runs in a copy of this context, so that it has what the
    # job set: the checks of a stored credential, the progress and the
    # cancel checks
    futures = _in_threads(one, work, min(params.workers, max(len(work), 1)))
    try:
        for (target, monitor, _), future in zip(work, futures):
            reading, error = None, None
            try:
                reading, error = _wait(future, params.timeout + _GRACE)
            except FutureTimeout:
                error = "TimeoutError: no answer in {} seconds".format(
                    params.timeout)
            except Exception as exc:
                error = _error(exc)
            # A poll that was cancelled keeps nothing more
            checkpoint()
            writer.save(target.id, now, monitor, reading, error,
                        credential=credential, fleet=params.fleet)
            if error:
                say("Could not read {}: {}".format(target.name, error))
            rows.append([target.name, target.kind,
                         "no" if error else "yes",
                         "" if error else _summary(monitor, reading.values),
                         error or ""])
            oks.append(error is None)
    finally:
        for future in futures:
            future.cancel()
    return Collected(rows, oks)


def _wait(future, seconds):
    """The result of `future` (of `_in_threads`), up to `seconds` after
    its read started (the reads run at the same time: the time of one is
    not counted from when this waits for it), looking for a cancel of the
    job (`mast.cli.results.checkpoint`) twice a second meanwhile: a read
    that does not look for it itself still lets the poll be cancelled.
    Raises `TimeoutError` (of `concurrent.futures`) when its time is
    up. A read that has not started (every thread is busy with reads that
    hang) is counted from when this began to wait for it."""
    import time
    began = time.monotonic()
    while True:
        checkpoint()
        started = getattr(future, "started", None)
        left = (began if started is None else started) + seconds \
            - time.monotonic()
        if left <= 0 and not future.done():
            raise FutureTimeout()
        try:
            return future.result(timeout=max(0, min(0.5, left)))
        except FutureTimeout:
            continue


def _in_threads(fn, work, workers):
    """Call `fn(*item)` for each item of `work` in `workers` daemon
    threads, each call in a copy of this context, and return a `Future`
    for each. The threads are daemons so that a read that never ends
    (past its timeout, which the monitor should keep) does not keep the
    process from exiting, as the threads of a ThreadPoolExecutor would. A
    future that was cancelled before its call started is skipped."""
    import queue
    import threading
    import time
    futures = [Future() for _ in work]
    todo = queue.SimpleQueue()
    for index, item in enumerate(work):
        todo.put((index, item, contextvars.copy_context()))

    def run():
        while True:
            try:
                index, item, context = todo.get_nowait()
            except queue.Empty:
                return
            future = futures[index]
            if not future.set_running_or_notify_cancel():
                continue
            future.started = time.monotonic()
            try:
                future.set_result(context.run(fn, *item))
            except BaseException as exc:
                future.set_exception(exc)

    for number in range(workers):
        threading.Thread(target=run, daemon=True,
                         name="mast-status-{}".format(number)).start()
    return futures


def _readable():
    return readable_targets(current_principal())


def _target(name):
    """The `mast.registry.Target` named `name` whose status the user may
    read. One that the user may not read is not found."""
    from mast import registry
    from mast.status import store
    readable = _readable()
    try:
        target = registry.get(name)
    except registry.UnknownName:
        target = None
    if target is None or (readable is not None
                          and target.id not in readable):
        raise ValueError("There is no target {}.".format(name))
    if store.monitor_for(target) is None:
        raise ValueError("No installed plugin reads the status of {} (a "
                         "{} target).".format(name, target.kind))
    return target


class ListStatus(Params):
    fleet: str | None = Option(
        None, complete="fleet", short="f", help="Only the targets of this fleet.")
    kind: str | None = Option(
        None, complete="kind", short="k", help="Only the targets of this kind.")
    health: str | None = Option(
        None, help="Only the targets with this health: ok, warn, "
                   "critical, unreachable or unknown.")

    @field_validator("health")
    @classmethod
    def _health(cls, value):
        from mast.status.store import HEALTHS
        if value is not None and value not in HEALTHS:
            raise ValueError("must be one of " + ", ".join(HEALTHS))
        return value


class StatusTable(Table):
    """The status of the targets; `data()` has each status in full under
    `statuses`."""

    def __init__(self, found):
        super().__init__(
            ("Target", "Kind", "Health", "Polled", "By", "Why"),
            [(s["target"], s["kind"], s["health"],
              s["collected_at"] or "never", s["polled_by"] or "",
              "; ".join(s["reasons"])) for s in found])
        self.statuses = found

    def data(self):
        found = super().data()
        found["statuses"] = self.statuses
        return found


@cli.command("list", effect="read", id="list-status", group="status",
             targets=(), queued=False)
@_reported("mast status")
def list_status(params: ListStatus):
    """The health of each target whose status you may read: ok, warn,
critical, unreachable (the last poll failed) or unknown (never polled,
or not polled for three intervals of its fleet), and why."""
    from mast.status import store
    found = store.statuses(_readable(), fleet=params.fleet,
                           kind=params.kind, wanted=params.health)
    if not found:
        return Text("There is no status to show.")
    return StatusTable(found)


class TargetParams(Params):
    target: str = Option(complete="target", short="a", help="The name of the target.")


class StatusText(Text):
    def __init__(self, status):
        lines = ["{}: {} ({})".format(status["target"], status["health"],
                                      status["kind"])]
        for reason in status["reasons"]:
            lines.append("  " + reason)
        lines.append("Polled: {}{}".format(
            status["collected_at"] or "never",
            " by the fleet {} every {} minutes".format(
                status["polled_by"], status["every_minutes"])
            if status["polled_by"] else ""))
        if status["last_ok_at"] and status["last_ok_at"] != \
                status["collected_at"]:
            lines.append("Last read: {}".format(status["last_ok_at"]))
        if status["credential"]:
            lines.append("Credential: {}".format(status["credential"]))
        for metric in status["metrics"]:
            limits = [part for part in (
                "warn {}".format(_show(metric["warn"]))
                if metric["warn"] is not None else "",
                "critical {}".format(_show(metric["critical"]))
                if metric["critical"] is not None else "") if part]
            lines.append("  {}: {}{}{}".format(
                metric["title"], _show(metric["value"]), metric["unit"],
                " ({})".format(", ".join(limits)) if limits else ""))
        for name, value in sorted(status["facts"].items()):
            lines.append("  {}: {}".format(name, value))
        super().__init__("\n".join(lines))
        self.status = status

    def data(self):
        return {"kind": "status", "status": self.status}


@cli.command("show", effect="read", id="show-status", group="status",
             targets=(), queued=False)
@_reported("mast status")
def show_status(params: TargetParams):
    """The status of one target: its health and why, its values with
their thresholds, and its facts."""
    from mast.status import store
    target = _target(params.target)
    found = [s for s in store.statuses({target.id})]
    return StatusText(found[0])


class HistoryParams(TargetParams):
    hours: int = Option(
        24, short="H", help="How many hours back, up to 400 days (9600).")
    metric: str | None = Option(
        None, short="m", help="Only this metric.")

    @field_validator("hours")
    @classmethod
    def _hours(cls, value):
        if not 1 <= value <= 9600:
            raise ValueError("must be from 1 to 9600")
        return value


class HistoryTable(Table):
    def __init__(self, found):
        names = [m["name"] for m in found["metrics"]]
        super().__init__(
            ["At", "OK"] + names,
            [[p["at"], _show(p["ok"])] + [_show(p.get(n)) for n in names]
             for p in found["points"]])
        self.history_data = found

    def data(self):
        found = super().data()
        found["history"] = self.history_data
        return found


@cli.command("history", effect="read", id="status-history",
             group="status", targets=(), queued=False)
@_reported("mast status")
def status_history(params: HistoryParams):
    """The values of a target over time: each poll up to 48 hours, the
hourly rollups up to 31 days, and the daily ones beyond. OK is 1 for a
poll that worked, or the ratio of those that did."""
    from mast.status import store
    target = _target(params.target)
    return HistoryTable(store.history(target, params.hours, params.metric))


class ExportParams(Params):
    since: str = Option(
        short="s", help="From when: a date or a time (ISO 8601, UTC "
                        "unless it says otherwise), such as 2026-12-01.")
    until: str | None = Option(
        None, help="To when, in the same form. The default is now.")
    format: str = Option(
        "jsonl", short="F", help="jsonl (one JSON object a line) or csv.")

    @field_validator("since", "until")
    @classmethod
    def _when(cls, value):
        if value is None:
            return value
        try:
            datetime.fromisoformat(value)
        except ValueError:
            raise ValueError("is not a date or time in ISO 8601") from None
        return value

    @field_validator("format")
    @classmethod
    def _format(cls, value):
        if value not in ("jsonl", "csv"):
            raise ValueError("must be jsonl or csv")
        return value


def _when(text):
    found = datetime.fromisoformat(text)
    if found.tzinfo is None:
        found = found.replace(tzinfo=timezone.utc)
    return found


@cli.command("export", effect="read", id="export-status", group="status",
             targets=(), queued=False)
@_reported("mast status")
def export_status(params: ExportParams):
    """Every poll of the targets whose status you may read, from --since,
as JSON Lines or CSV: the target, when, whether it worked, and each
value. For your own tools and archives."""
    return Text(export_text(
        _when(params.since), _when(params.until) if params.until else None,
        _readable(), params.format))


def export_text(since, until, readable, format):
    """
    _function_: `mast.status.commands.export_text(since, until, readable,
    format)`

    Every poll from `since` (to `until`, or now) of the targets whose
    ids are in `readable` (None: all), as JSON Lines (`jsonl`) or CSV
    (`csv`): what `mast status export` prints, and the web UI downloads.
    """
    from mast.status import store
    found = store.samples(since, readable, until)
    if format == "jsonl":
        return "\n".join(json.dumps(
            {"target": name, "at": at.isoformat(), "ok": ok,
             "values": values}, sort_keys=True)
            for name, at, ok, values in found)
    names = sorted({n for _, _, _, values in found for n in values})
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["target", "at", "ok"] + names)
    for name, at, ok, values in found:
        writer.writerow([name, at.isoformat(), "1" if ok else "0"] + [
            "" if values.get(n) is None else values[n] for n in names])
    return out.getvalue().rstrip("\n")


# mast monitoring: how each fleet is polled (mast.status.monitoring)
# ==================================================================

monitoring = Cli(
    description="How each fleet is polled for its status: how often, with "
                "which stored credential, and its thresholds.",
    provider=CORE, prog="mast monitoring")


def _limits(items):
    """`{metric: [warn, critical]}` from METRIC=WARN,CRITICAL; an empty
    value is no threshold."""
    found = {}
    for item in items:
        name, sep, rest = item.partition("=")
        parts = rest.split(",")
        if not sep or not name.strip() or len(parts) != 2:
            raise ValueError("A threshold is METRIC=WARN,CRITICAL, such as "
                             "mem_used_pct=80,90 (empty for none): {!r}"
                             .format(item))
        values = []
        for part in parts:
            part = part.strip()
            try:
                values.append(float(part) if part else None)
            except ValueError:
                raise ValueError("{!r} is not a number".format(part)) \
                    from None
        found[name.strip()] = values
    return found


class SetMonitoring(Params):
    fleet: str = Option(complete="fleet", short="f", help="The fleet.")
    every: int | None = Option(
        None, short="e",
        help="How often to poll it, in minutes: 1, 2, 3, 4, 5, 6, 10, 12, "
             "15, 20, 30 or 60.")
    credential: str | None = Option(
        None, complete="credential", short="c",
        help="The name of the stored credential of its polls, which must "
             "be bound to its targets.")
    disable: bool = Option(False, help="Stop polling it, and keep the "
                                       "settings.")
    enable: bool = Option(False, help="Poll it again.")
    threshold: list[str] = Option(
        default_factory=list, short="T",
        help="METRIC=WARN,CRITICAL: the thresholds of a metric for this "
             "fleet (empty for none), such as mem_used_pct=80,90.")
    default_thresholds: bool = Option(
        False, help="Go back to the thresholds of the plugin first.")

    @model_validator(mode="after")
    def _one_state(self):
        if self.disable and self.enable:
            raise ValueError("give --disable or --enable, not both")
        _limits(self.threshold)
        return self


def _setting_rows(found):
    rows = []
    for s in found:
        state = "off" if not s.enabled else (
            "paused: " + s.paused if s.paused else "on")
        rows.append((s.fleet, s.kind, state, s.every_minutes,
                     s.credential or "", s.targets,
                     " ".join("{}={},{}".format(
                         name, "" if w is None else _show(w),
                         "" if c is None else _show(c))
                         for name, (w, c) in sorted(s.thresholds.items())),
                     s.owner or "",
                     s.last_polled_at.isoformat(timespec="seconds")
                     if s.last_polled_at else ""))
    return rows


class SettingsTable(Table):
    def __init__(self, found):
        super().__init__(
            ("Fleet", "Kind", "Polling", "Every (min)", "Credential",
             "Targets", "Thresholds", "Owner", "Last poll"),
            _setting_rows(found))
        self.settings = [s.json() for s in found]

    def data(self):
        found = super().data()
        found["settings"] = self.settings
        return found


@monitoring.command("set", effect="change", id="set-monitoring",
                    group="monitoring", targets=(), queued=False)
@_reported("mast monitoring")
def set_monitoring(params: SetMonitoring):
    """Poll a fleet for its status: every N minutes, with a stored
credential, and with thresholds of its own. MAST keeps the schedule
monitor-FLEET for it, whose jobs run as you (the owner). A target in
several polled fleets is polled by the one with the shortest interval.
Needs w on mast/core/manage-monitoring for the fleet."""
    from mast.status import monitoring as settings
    enabled = False if params.disable else (True if params.enable else None)
    found = settings.set_polling(
        params.fleet, current_principal(), every=params.every,
        credential=params.credential, enabled=enabled,
        thresholds=_limits(params.threshold),
        clear_thresholds=params.default_thresholds)
    return SettingsTable([found])


@monitoring.command("list", effect="read", id="list-monitoring",
                    group="monitoring", targets=(), queued=False)
@_reported("mast monitoring")
def list_monitoring(params: Params):
    """How each polled fleet is polled, and whether its polling is
paused (its owner may no longer run it, for example), and why."""
    from mast.status import monitoring as settings
    found = settings.list_settings()
    if not found:
        return Text("No fleet is polled. Poll one with mast monitoring set.")
    return SettingsTable(found)


class FleetParams(Params):
    fleet: str = Option(complete="fleet", short="f", help="The fleet.")


@monitoring.command("remove", effect="change", id="remove-monitoring",
                    group="monitoring", targets=(), queued=False)
@_reported("mast monitoring")
def remove_monitoring(params: FleetParams):
    """Stop polling a fleet, and forget how it was polled and its
schedule. The status and the history of its targets stay."""
    from mast.status import monitoring as settings
    settings.remove(params.fleet, current_principal())
    return Text("The fleet {} is not polled any more.".format(params.fleet))
