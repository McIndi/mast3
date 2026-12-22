# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.jobs.cli`

`mast jobs`: look at the job queue from the command line.

* `list`: The newest jobs.
* `show`: One job, with its progress and its result.
* `follow`: Show a job until it ends, as the command that submitted
it does.
* `cancel`: Cancel a job.
* `workers`: The workers that are alive.
* `upgrade-db`: Bring the tables of the database up to date after an
upgrade of MAST or of a plugin (see `mast.jobs.schemas`).
* `downgrade-db`: Take the tables of core or of a plugin back to an
older revision, to go back to an older MAST 4.
* `purge-tables`: Drop the tables of a plugin that was uninstalled.

These three run without an identity of MAST (`anonymous`): while the
tables are not up to date, nobody can be checked. They are for the
owner of the home, who has its database configuration.
* `prune`: Delete old jobs, uses of credentials, audit events, uploads
and logs now (see `mast.jobs.retention`).

`mast schedules`: the scheduled jobs (see `mast.jobs.schedules`):
`add`, `update`, `enable`, `disable`, `remove`, `list` and `run`.

Where a command takes the id of a job, the first characters of the id
are enough.
"""
import json
import sys
from datetime import timezone
from typing import Literal

from mast.cli import Cli, Option, Params, Table, Text
from mast.roots import CORE
from mast.jobs import client, config, db, queue, retention, schedules
from mast.jobs.auth import Forbidden, cli_principal
from mast.jobs.models import (
    CANCELLED, FAILED, LOST, PARTIAL, QUEUED, RUNNING, SUCCEEDED)

__all__ = ["jobs_cli", "schedules_cli"]

jobs_cli = Cli(description="Look at the MAST job queue.", provider=CORE,
               prog="mast jobs", queued=False)
schedules_cli = Cli(description="Manage the schedules: commands that the "
                            "workers put in the job queue at set times.",
                    provider=CORE, prog="mast schedules", queued=False)


def _when(time):
    """A time in the zone of this computer, which it names: the times of
    the jobs and of the schedules."""
    return "" if time is None else time.astimezone().strftime(
        "%Y-%m-%d %H:%M:%S %Z")


def _utc(time):
    """A run of a schedule in UTC, as its cron fields are (and as Admin
    -> Schedules shows it)."""
    return "" if time is None else time.astimezone(
        timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _job(prefix):
    try:
        return queue.find(prefix, principal=cli_principal())
    except queue.JobNotFound as exc:
        print("There is no job {}".format(exc), file=sys.stderr)
        sys.exit(1)


class JobParams(Params):
    job: str = Option(
        short="j", help="The id of the job, or the start of the id.")


class List(Params):
    status: list[Literal[
        QUEUED, RUNNING, SUCCEEDED, PARTIAL, FAILED, CANCELLED,
        LOST]] = Option(
        default_factory=list, short="s",
        help="Show only the jobs with this status.")
    limit: int = Option(20, short="n", help="How many jobs to show.")


@jobs_cli.command("list", effect="read", id="list-jobs")
def list_jobs(params: List):
    """List the newest jobs, newest first."""
    jobs = queue.list_jobs(status=params.status or None, limit=params.limit,
                           principal=cli_principal())
    return Table(
        ("Job", "Status", "Command", "Submitted", "By", "Appliances"),
        [(job.id, job.status, job.command, _when(job.created_at),
          job.submitted_by, " ".join(job.targets)) for job in jobs])


class Show(JobParams):
    history: bool = Option(
        False, short="H",
        help="Also show the history of the job: the requests and "
             "responses, or the traceback of a failed job.")


@jobs_cli.command("show", effect="read", id="show-job")
def show(params: Show):
    """Show one job: what it is, its progress and its result."""
    job_id = _job(params.job)
    info = queue.get(job_id, principal=cli_principal())
    lines = [
        "Job:        {}".format(info.id),
        "Command:    {}".format(info.command),
        "Status:     {}".format(info.status)
        + (" (cancel requested)"
           if info.cancel_requested and not info.finished else ""),
        "Submitted:  {} by {}".format(
            _when(info.created_at), info.submitted_by),
        "Runs as:    {}".format(info.run_as or info.submitted_by),
        "Started:    {}".format(_when(info.started_at)),
        "Finished:   {}".format(_when(info.finished_at)),
        "Worker:     {}".format(info.worker_id or ""),
        "Appliances: {}".format(" ".join(info.targets)),
    ]
    if info.ref:
        lines.append("Ref:        {}".format(info.ref))
    if info.error:
        lines.append("Error:      {}".format(info.error))
    lines += ["", "Parameters:"]
    for name, value in info.params.items():
        if isinstance(value, dict):
            value = "(secret)"
        lines.append("  {}: {}".format(name, value))
    lines += ["", "Events:"]
    for event in queue.events(job_id, principal=cli_principal()):
        lines.append("  {}  {}".format(
            _when(event.created_at),
            event.message if event.kind == "say"
            else "[{}]".format(event.message)))
    result = queue.result(job_id, principal=cli_principal())
    if result is not None and result.text:
        lines += ["", "Result:", result.text]
    if params.history and result is not None and result.history:
        lines += ["", "History:", result.history]
    return Text("\n".join(lines))


@jobs_cli.command("follow", effect="read", id="follow-job")
def follow(params: JobParams):
    """Show a job until it ends: its progress, then its result.

    Press Ctrl-C to cancel the job. Press it again to stop waiting."""
    status = client.follow(_job(params.job), principal=cli_principal())
    if status:
        sys.exit(status)


@jobs_cli.command("cancel", effect="change", id="cancel-job")
def cancel(params: JobParams):
    """Cancel a job.

    A job that waits is cancelled now. A job that runs stops at its
    next step, and what it did before that is not undone."""
    job_id = params.job.strip().lower()
    try:
        # A whole id: one may cancel one's own job without reading the
        # jobs, as with the API. Finding a job by the start of its id
        # reads them.
        queue.get(job_id)
    except queue.JobNotFound:
        job_id = _job(params.job)
    try:
        info = queue.cancel(job_id, principal=cli_principal())
    except Forbidden as exc:
        print("mast jobs: {}".format(exc), file=sys.stderr)
        sys.exit(1)
    if info.finished:
        return Text("The job {} is {}.".format(info.id, info.status))
    return Text("Asked to cancel the job {}. It stops at its next "
                "step.".format(info.id))


# mast.jobs.queue.cancel decides, as for the API: core.cancel-job (x)
# for any job, or mast/core/cancel-own-job for one's own
jobs_cli.commands["cancel"].checks_itself = True


@jobs_cli.command("workers", effect="read", id="list-workers")
def workers(params: Params):
    """List the workers that are alive."""
    found = queue.workers(principal=cli_principal())
    if not found:
        return Text("No worker is running. Start one with mast worker. "
                    "Without a worker, each command does its own job.")
    return Table(
        ("Worker", "Host", "PID", "Jobs at a time", "Started", "Last seen"),
        [(worker.id, worker.hostname, worker.pid, worker.concurrency,
          _when(worker.started_at), _when(worker.last_seen_at))
         for worker in found])


class UpgradeDb(Params):
    dry_run: bool = Option(
        False, help="Only show the revisions, and change nothing.")


def _revisions_table():
    from mast.jobs import schemas
    found = schemas.revisions(db._create_engine(
        db._url or config.database_url()))
    wanted = {schemas.CORE: schemas.CORE_HEAD}
    wanted.update({name: m.head for name, m in
                   schemas.plugin_migrations().items()})
    rows = []
    for owner in sorted(set(found) | set(wanted), key=lambda o: (
            o != schemas.CORE, o)):
        if owner == "legacy":
            rows.append((owner, found[owner], schemas.TAKEN_OVER,
                         "taken over by upgrade-db"
                         if found[owner] == schemas.TAKEN_OVER else
                         "refused: a database of MAST 3.x or an older "
                         "development build"))
            continue
        note = "not installed: its tables stay" if owner not in wanted \
            else "up to date" if found.get(owner) == wanted[owner] \
            else "to upgrade"
        rows.append((owner, found.get(owner) or "", wanted.get(owner, ""),
                     note))
    return Table(("Owner", "Revision", "This MAST", "Note"), rows)


@jobs_cli.command("upgrade-db", effect="change", id="upgrade-db")
def upgrade_db(params: UpgradeDb):
    """Bring the tables of the database up to date: those of core, then
    those of each installed plugin. Run it after you install a newer MAST
    or plugin, before the services start again; a program of MAST does
    not use a database whose tables are older. Several workers may run
    it at the same time. It needs no login: it is for the owner of the
    home.

    It also records the packages of this MAST (core and its plugins, and
    their versions) as those of the deployment: a web server or a
    worker with other packages does not start, and a worker that runs
    stops taking jobs."""
    if params.dry_run:
        return _revisions_table()
    try:
        changed = db.upgrade()
    except Exception as exc:
        print("mast jobs: the upgrade failed: "
              "{}".format(exc), file=sys.stderr)
        sys.exit(1)
    from mast.jobs import deployment
    packages = "The packages of the deployment: {}.".format(", ".join(
        "{} {}".format(name, version) for name, version in
        sorted(deployment.package_set().items())))
    if not changed:
        return Text("The tables are up to date.\n" + packages)
    return Text("\n".join(
        "{}: {} -> {}".format(owner, before or "(none)", after)
        for owner, (before, after) in sorted(changed.items()))
        + "\n" + packages)


# Without an identity: see the module
jobs_cli.commands["upgrade-db"].anonymous = True


class DowngradeDb(Params):
    revision: str = Option(
        short="r", help="The revision to go back to.")
    owner: str = Option(
        "core", short="o",
        help="Whose tables: core (the default) or the provider of a "
             "plugin.")
    yes: bool = Option(
        False, short="y",
        help="Do it. Without this, only show what would change.")


@jobs_cli.command("downgrade-db", effect="change", id="downgrade-db")
def downgrade_db(params: DowngradeDb):
    """Take the tables of core or of a plugin back to an older revision,
    to go back to an older MAST 4. The tables and columns of the newer
    revisions are dropped, with what they hold.

    Stop every MAST process of this home first (mastd, mast web,
    mast worker), and after this start only the older MAST. MAST 4 does
    not go back to the tables of MAST 3.x: keep the database of 3.x."""
    current = db.revision(owner=params.owner)
    if current is None:
        return Text("The database has no tables of {}.".format(params.owner))
    if current == params.revision:
        return Text("The tables of {} are at revision {} already.".format(
            params.owner, current))
    if params.owner == "core":
        from mast.jobs import schemas
        refused = schemas.way_back_refused(current, params.revision)
        if refused:
            print("mast jobs: {}".format(refused), file=sys.stderr)
            sys.exit(1)
    if not params.yes:
        return Text(
            "The tables of {} are at revision {}. With --yes, this takes "
            "them back to revision {}.".format(
                params.owner, current, params.revision))
    try:
        db.downgrade(params.revision, owner=params.owner)
    except Exception as exc:
        print("mast jobs: {}".format(exc), file=sys.stderr)
        sys.exit(1)
    return Text("The tables of {} are now at revision {} (they were "
                "{}).".format(params.owner,
                             db.revision(owner=params.owner), current))


jobs_cli.commands["downgrade-db"].anonymous = True


class PurgeTables(Params):
    owner: str = Option(
        short="o", help="The provider of the plugin, for example linux.")
    yes: bool = Option(
        False, short="y",
        help="Do it. Without this, only show what would be dropped.")


@jobs_cli.command("purge-tables", effect="change", id="purge-tables")
def purge_tables(params: PurgeTables):
    """Drop the tables of a plugin that was uninstalled, with what they
    hold. While they stay, installing the plugin again uses them as they
    are."""
    from mast.jobs import schemas
    target = db._create_engine(db._url or config.database_url())
    tables = schemas.owners(target).get(params.owner, [])
    if not params.yes:
        return Text("With --yes, this drops the tables of {}: {}.".format(
            params.owner, ", ".join(tables) or "(none recorded)"))
    try:
        dropped = schemas.purge(target, params.owner)
    except schemas.SchemaError as exc:
        print("mast jobs: {}".format(exc), file=sys.stderr)
        sys.exit(1)
    return Text("Dropped the tables of {}: {}.".format(
        params.owner, ", ".join(dropped) or "(none)"))


jobs_cli.commands["purge-tables"].anonymous = True


# Schedules
# =========


def _schedule_do(change, *args, **kwargs):
    kwargs.setdefault("principal", cli_principal())
    try:
        return change(*args, **kwargs)
    except (schedules.ScheduleError, Forbidden) as exc:
        print("mast jobs: {}".format(exc), file=sys.stderr)
        sys.exit(1)


def _parse_params(text, pairs):
    values = {}
    if text:
        try:
            values = json.loads(text)
        except ValueError as exc:
            print("mast jobs: --params is not JSON: {}".format(exc),
                  file=sys.stderr)
            sys.exit(1)
        if not isinstance(values, dict):
            print("mast jobs: --params is a JSON object", file=sys.stderr)
            sys.exit(1)
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key.strip():
            print("mast jobs: --set is NAME=VALUE: {!r}".format(pair),
                  file=sys.stderr)
            sys.exit(1)
        try:
            values[key.strip()] = json.loads(value)
        except ValueError:
            values[key.strip()] = value
    return values


def _show_schedule(info):
    lines = [
        "Schedule:  {}{}".format(info.name, "" if info.enabled else " (paused)"),
        "Command:   {}".format(info.command),
        "Cron:      {} (UTC)".format(info.cron),
        "Next runs: {}".format(", ".join(
            _utc(t) for t in schedules.next_runs(info.cron, count=3))),
        "Made by:   {} at {}".format(info.created_by, _when(info.created_at)),
        "Runs as:   {}".format(schedules.run_as_of(info)),
    ]
    if info.updated_by and info.updated_by != info.created_by:
        lines.append("Changed:   by {} at {}".format(
            info.updated_by, _when(info.updated_at)))
    if info.description:
        lines.append("About:     {}".format(info.description))
    if info.last_fired_at:
        lines.append("Last run:  {}{}".format(
            _when(info.last_fired_at),
            " job {}".format(info.last_job_id) if info.last_job_id else ""))
    if info.last_skip_reason:
        lines.append("Note:      {}".format(info.last_skip_reason))
    lines.append("Parameters:")
    for name, value in info.params.items():
        if value not in (None, "", [], False):
            lines.append("  {}: {}".format(name, value))
    return "\n".join(lines)


class ScheduleName(Params):
    name: str = Option(complete="schedule", short="n", help="The name of the schedule.")


class ScheduleAdd(ScheduleName):
    command: str = Option(complete="command",
        short="c", help="The id of the command, for example "
                        "datapower.list-domains (see the CLI Reference).")
    cron: str = Option(
        short="t", help="When it runs: five cron fields in UTC (minute hour "
                        "day-of-month month day-of-week), for example "
                        "'0 2 * * *', or @daily, @hourly...")
    params: str | None = Option(
        None, short="p", help="The parameters of the command as a JSON "
                              "object, for example '{\"appliances\": "
                              "[\"prod\"], \"credential\": \"collector\"}'.")
    set: list[str] = Option(
        default_factory=list, short="s",
        help="One parameter, NAME=VALUE. A VALUE that is JSON is read as "
             "JSON (appliances='[\"dp1\"]').")
    description: str = Option("", short="d", help="What it is for.")
    disabled: bool = Option(False, help="Add it paused.")
    run_as: str | None = Option(
        None, help="The user whose permissions its jobs have. The default "
                   "is you; another user needs x on mast/users/NAME.")


@schedules_cli.command("add", effect="change", id="add-schedule")
def schedule_add(params: ScheduleAdd):
    """Add a schedule: a command that the workers put in the job queue
    when its cron expression is due. A command that talks to appliances needs
    a stored credential (credential), not credentials. Its jobs run as
    schedule:NAME with the permissions of --run-as (you, by default) at
    the time that each one is queued."""
    info = _schedule_do(
        schedules.add, params.name, params.command,
        _parse_params(params.params, params.set), params.cron,
        description=params.description, enabled=not params.disabled,
        run_as=params.run_as)
    return Text("Added\n" + _show_schedule(info))


class ScheduleUpdate(ScheduleName):
    cron: str | None = Option(None, short="t", help="A new cron expression.")
    params: str | None = Option(
        None, short="p", help="New parameters, as a JSON object. They "
                              "replace the old ones.")
    set: list[str] = Option(
        default_factory=list, short="s",
        help="Change one parameter, NAME=VALUE; the others stay.")
    description: str | None = Option(None, short="d", help="A new description.")
    run_as: str | None = Option(
        None, help="Another user whose permissions its jobs have (needs x "
                   "on mast/users/NAME, unless it is you).")


@schedules_cli.command("update", effect="change", id="update-schedule")
def schedule_update(params: ScheduleUpdate):
    """Change the cron expression, the parameters, the description or
    the execution identity (--run-as) of a schedule."""
    new = None
    if params.params is not None or params.set:
        base = schedules.get(params.name,
                             principal=cli_principal()).params if params.params is None else {}
        new = dict(base, **_parse_params(params.params, params.set))
    info = _schedule_do(schedules.update, params.name, cron_text=params.cron,
                        params=new, description=params.description,
                        run_as=params.run_as)
    return Text("Updated\n" + _show_schedule(info))


@schedules_cli.command("enable", effect="change", id="enable-schedule")
def schedule_enable(params: ScheduleName):
    """Enable a paused schedule. It is checked again first."""
    info = _schedule_do(schedules.update, params.name, enabled=True)
    return Text("Enabled\n" + _show_schedule(info))


@schedules_cli.command("disable", effect="change", id="disable-schedule")
def schedule_disable(params: ScheduleName):
    """Pause a schedule. Its jobs that are queued or running go on."""
    info = _schedule_do(schedules.update, params.name, enabled=False)
    return Text("Paused\n" + _show_schedule(info))


class ScheduleRemove(ScheduleName):
    yes: bool = Option(False, short="y", help="Do not ask to confirm.")


@schedules_cli.command("remove", effect="change", id="remove-schedule")
def schedule_remove(params: ScheduleRemove):
    """Remove a schedule. Its jobs stay."""
    if not params.yes:
        answer = input("Remove the schedule {}? [y/N] ".format(params.name))
        if answer.strip().lower() not in ("y", "yes"):
            return Text("Nothing was removed.")
    _schedule_do(schedules.remove, params.name)
    return Text("Removed the schedule {}.".format(params.name))


@schedules_cli.command("list", effect="read", id="list-schedules")
def schedule_list(params: Params):
    """List the schedules."""
    found = schedules.list_schedules(principal=cli_principal())
    if not found:
        return Text("There are no schedules. Add one with mast schedules "
                    "add, or in the web UI under Admin -> Schedules.")
    rows = []
    for info in found:
        upcoming = schedules.next_runs(info.cron, count=1)
        rows.append((info.name, "yes" if info.enabled else "paused",
                     info.cron, info.command,
                     _utc(upcoming[0]) if upcoming else "",
                     _when(info.last_fired_at), info.last_job_id or "",
                     info.last_skip_reason or ""))
    return Table(("Name", "Enabled", "Cron (UTC)", "Command", "Next run",
                  "Last run", "Last job", "Note"), rows)


@schedules_cli.command("run", effect="change", id="run-schedule")
def schedule_run(params: ScheduleName):
    """Queue the job of a schedule now, whatever its cron expression
    says. Use mast jobs follow to see it."""
    job_id = _schedule_do(schedules.run_now, params.name)
    return Text("Queued the job {} of the schedule {}.".format(
        job_id, params.name))


# Retention
# =========


class Prune(Params):
    dry_run: bool = Option(
        False, short="d", help="Only count what would be deleted.")


@jobs_cli.command("prune", effect="change", id="prune-jobs")
def prune(params: Prune):
    """Delete the jobs, uses of credentials, audit events, uploads, log
    files, files in tmp/ and status of the appliances that are older
    than [retention] of jobs.conf says. The workers do this each day."""
    counts = retention.prune(dry_run=params.dry_run)
    what = {
        "jobs_days": "jobs", "scheduled_jobs_days": "succeeded scheduled jobs",
        "scheduled_failed_days": "other scheduled jobs",
        "credential_uses_days": "uses of credentials",
        "audit_events_days": "audit events", "uploads_days": "uploads",
        "logs_days": "log files", "tmp_days": "files in tmp",
        "status_samples_days": "status samples",
        "status_hourly_days": "hourly status",
        "status_daily_days": "daily status",
        "crypto_snapshots_days": "crypto inventory snapshots"}
    # A rule of a plugin (Manifest.retention) is shown by its name
    return Table(("What", "Would delete" if params.dry_run else "Deleted"),
                 [(what.get(rule, rule), count)
                  for rule, count in counts.items()])
