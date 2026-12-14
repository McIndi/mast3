# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.onboarding`

What a target needs before MAST fully works with it, and the steps that
set it up: the checklist of the wizard Add a target of the web UI and of
the page of a target.

`checklist(name, principal)` says, for each step, whether it is done,
still to do, covered by something else (a schedule of its fleet), or not
for this kind of target, and whether `principal` may do it. Each step is
saved when it is done, so that a wizard that stops half way leaves a
target that works as far as it got, and the page of the target shows
what is left.

The steps, in their order:

* `identity`: the SSH host key or TLS certificate of each endpoint is
pinned (or checked by a certificate authority).
* `credential`: a stored credential is bound to the target.
* `test`: the credential logged in (the credential test of its kind).
* `setup`: the commands that prepare the target once (the `setup`
tasks of its kind, `mast.plugins.Task`), if it has any.
* `fleet`: the target is in a fleet.
* `monitoring`: a fleet of the target is polled for its status.
* `index`: a schedule collects its index (its `index` tasks).
* `crypto`: a schedule of the Crypto page reads its crypto inventory.
* `endpoints`: TLS ports of the target are endpoint targets, which the
crypto inventory reads as a client (optional).
* `backup`: a schedule backs it up (its `backup` tasks).
* `access`: who may see the target (information only).

`run` submits the job of a step now (its first run), and `schedule`
makes the schedule of a task for a fleet (`schedule_name`), so that a
target added to the fleet later is covered too. A kind may have more
than one task of a role: the step names each, and `run` and `schedule`
take the command of the one to use.
"""
import hashlib
import re

from mast import plugins
from mast.jobs import auth as jobs_auth

__all__ = ["STEPS", "DONE", "TODO", "COVERED", "NOT_NEEDED", "OPTIONAL",
           "INFO", "OnboardingError", "checklist", "run", "schedule",
           "crypto_schedule", "add_endpoints", "schedule_name",
           "RUNNABLE", "SCHEDULED"]

STEPS = ("identity", "credential", "test", "setup", "fleet", "monitoring",
         "index", "crypto", "endpoints", "backup", "access")

# The states of a step
DONE = "done"
TODO = "todo"
# Done by something that is not the target's own: a schedule of a fleet
COVERED = "covered"
# Not for this kind of target
NOT_NEEDED = "not-needed"
# Not needed for MAST to work
OPTIONAL = "optional"
INFO = "info"

# The steps whose job can be run now, and those that can be scheduled
RUNNABLE = ("setup", "status", "index", "crypto", "backup")
SCHEDULED = ("index", "backup")

# The daily time of a new schedule of the wizard (UTC)
DEFAULT_CRON = {"index": "30 1 * * *", "backup": "0 3 * * *"}
_PREFIX = {"index": "index-", "backup": "backup-"}


class OnboardingError(ValueError):
    """A step cannot be done: the message says why."""


def _step(id, title, state, detail="", may=True, **extra):
    return dict(id=id, title=title, state=state, detail=detail, may=may,
                **extra)


def _may(who, action, **kwargs):
    return jobs_auth.may(who, action, **kwargs)


def _target_field(command):
    """The parameter of `command` that takes the targets."""
    from mast.cli import params as cli_params
    from mast.jobs import registry as commands
    found = commands.resolve(command)
    return found, next((spec.name for spec in cli_params.options(found.model)
                        if spec.target), "targets")


def _covers(params, target):
    """Whether the targets of the parameters of a schedule (names of
    targets and fleets) cover `target`."""
    from mast import registry
    names = list((params or {}).get("targets") or []) + \
        list((params or {}).get("appliances") or [])
    if not names:
        return False
    try:
        return any(t.name == target.name for t in registry.resolve(names))
    except registry.RegistryError:
        return False


def _schedules_of(command):
    from sqlalchemy import select
    from mast.jobs import db
    from mast.jobs.models import Schedule
    with db.session(write=False) as session:
        return [(row.name, row.enabled, row.cron, dict(row.params or {}))
                for row in session.scalars(select(Schedule).where(
                    Schedule.command == command).order_by(Schedule.name))]


def _same(value, wanted):
    """Whether the value of a parameter of a schedule is the fixed
    value of a task (lists in any order)."""
    if isinstance(wanted, (list, tuple)):
        return isinstance(value, (list, tuple)) and \
            sorted(map(str, value)) == sorted(map(str, wanted))
    return value == wanted


def _unusable(credential, names):
    """Why the stored `credential` cannot be used on the targets or
    fleets `names` (the check of the queue, which refuses the whole job
    of a fleet for one member), or None."""
    if not credential:
        return None
    from mast.credentials import store
    from mast.jobs.auth import Forbidden
    try:
        store.check_targets(credential, names)
    except Forbidden as exc:
        return str(exc)
    return None


def _covering(command, target, fixed=None):
    """`(name, params)` of the enabled schedules of `command` that read
    `target`, with the parameters `fixed` (those of a task: a backup of
    one domain does not cover the task that backs up every domain)."""
    return [(name, params) for name, enabled, cron, params
            in _schedules_of(command)
            if enabled and _covers(params, target) and all(
                _same(params.get(key), value)
                for key, value in (fixed or {}).items())]


def _naive(moment):
    """A datetime in UTC without its zone, to compare those of the
    database (some without a zone) with each other."""
    from datetime import timezone
    if moment is not None and moment.tzinfo is not None:
        moment = moment.astimezone(timezone.utc).replace(tzinfo=None)
    return moment


def _last_job(command, target, credential=None, since=None, user=None):
    """The newest job of `command` that ran on `target`, with
    `credential` if given, made since `since` if given: `{id, status,
    at}`, or None. Which targets a job ran on is what the queue recorded when it resolved its fleets
    (`JobTarget`), by the id of the target: a target that joined a
    fleet later, or a new one of the same name, was not in it."""
    from sqlalchemy import select
    from mast.jobs import db
    from mast.jobs.models import Job, JobTarget
    with db.session(write=False) as session:
        rows = session.scalars(
            select(Job).join(JobTarget, JobTarget.job_id == Job.id)
            .where(Job.command == command,
                   JobTarget.target_id == target.id)
            .order_by(Job.created_at.desc()).limit(200))
        for job in rows:
            params = job.params or {}
            if credential and params.get("credential") != credential:
                continue
            if user is not None and params.get("user") != user:
                continue
            if since is not None and _naive(job.created_at) < _naive(since):
                # Before the credential of that name was made
                continue
            at = job.finished_at or job.created_at
            return {"id": job.id, "status": job.status,
                    "at": at.isoformat() if at else None}
    return None


def _credentials(target, who):
    """`(seen, hidden)`: the stored credentials that can be used on
    `target` that `who` may see (all for who may list the store, else
    those that `who` may use on it, as `GET /api/v1/credentials`), and
    the number of the others."""
    from mast.credentials import store
    try:
        found = store.list_credentials([target.name])
    except store.CredentialError:
        return [], 0
    if _may(who, "core.list-credentials"):
        return found, 0
    seen = [c for c in found if jobs_auth.may(
        who, "use-credential", resource=c.name, targets=[target.name])]
    return seen, len(found) - len(seen)


def _polling(target):
    """The polled fleets of `target`: `[(fleet, credential)]`."""
    from mast.status import monitoring
    # A paused or removed schedule polls nothing, whatever the setting
    return [(s.fleet, s.credential) for s in monitoring.list_settings()
            if s.fleet in target.fleets and s.enabled and not s.paused]


def _identity(target, who):
    unchecked = [t for t in target.trust if t.mode == "none"]
    review = [t for t in target.trust if t.review or t.mismatch]
    names = lambda found: ", ".join(  # noqa: E731
        (t.scope + "/" if t.scope else "") + t.endpoint for t in found)
    may = _may(who, "core.pin-target")
    if not target.trust:
        return _step("identity", "Check its identity", NOT_NEEDED,
                     "It has no endpoint to check.", may)
    if review:
        return _step("identity", "Check its identity", TODO,
                     "Review the pin of {}: the target or its address "
                     "changed.".format(names(review)), may)
    if unchecked:
        return _step("identity", "Check its identity", TODO,
                     "Pin the host key or the certificate of {}. Until "
                     "then a stored credential is not sent to it.".format(
                         names(unchecked)), may)
    return _step("identity", "Check its identity", DONE,
                 "Every endpoint is pinned or checked by a certificate "
                 "authority.", may)


def _credential_steps(target, who, kind):
    found, hidden = _credentials(target, who)
    may_store = _may(who, "core.add-credential") or \
        _may(who, "core.update-credential")
    if not plugins.credential_types(kind):
        return [_step("credential", "Choose its credential", NOT_NEEDED,
                      "MAST reads it without logging in.", may_store),
                _step("test", "Test the login", NOT_NEEDED, "", True)]
    names = [c.name for c in found]
    bound = names + (["{} that you may not use".format(hidden)]
                     if hidden else [])
    credential = _step(
        "credential", "Choose its credential",
        DONE if found or hidden else TODO,
        "Bound: {}.".format(", ".join(bound)) if bound else
        "Bind a stored credential to it, or store a new one.", may_store,
        credentials=names)
    test_command = plugins.credential_test(kind)
    if not test_command:
        test = _step("test", "Test the login", NOT_NEEDED,
                     "Its kind has no credential test.", True)
    else:
        last = None
        for found_one in found:
            if found_one.last_tested_at is None:
                # Never tested, or its secret was replaced since (that
                # clears the test): the old jobs do not count
                continue
            job = _last_job(test_command, target, found_one.name,
                            since=found_one.created_at)
            if job and (last is None or job["at"] > last[1]["at"]):
                last = (found_one.name, job)
        may_test = _may(who, "core.test-credential")
        if last is None:
            test = _step("test", "Test the login", TODO,
                         "Test the credential before MAST uses it.",
                         may_test, command=test_command)
        elif last[1]["status"] == "succeeded":
            test = _step("test", "Test the login", DONE,
                         "{} logged in.".format(last[0]), may_test,
                         command=test_command, job=last[1])
        else:
            test = _step("test", "Test the login", TODO,
                         "The last test of {} did not pass ({}).".format(
                             last[0], last[1]["status"]), may_test,
                         command=test_command, job=last[1])
    return [credential, test]


def _task_json(task):
    return {"command": task.command, "title": task.title or task.command,
            "params": task.values()}


def _setup(target, who, kind):
    tasks = plugins.tasks_of(kind, "setup")
    if not tasks:
        return _step("setup", "Prepare it", NOT_NEEDED,
                     "Its kind needs nothing installed.", True, tasks=[])
    may = all(_may(who, "submit", command=t.command, targets=[target.name])
              for t in tasks)
    # A setup for a user (the root helper of Linux) prepares it for
    # that user only: it must have run for the user of each stored
    # credential bound to the target
    from mast.credentials import store
    try:
        logins = sorted({c.username for c in store.list_credentials(
            [target.name])})
    except store.CredentialError:
        logins = []
    found = []
    left = []
    for task in tasks:
        item = _task_json(task)
        try:
            takes_user = "user" in _target_field(
                task.command)[0].model.model_fields
        except OnboardingError:
            takes_user = False
        if takes_user and logins:
            jobs = [_last_job(task.command, target, user=u) for u in logins]
            ok = all(j and j["status"] == "succeeded" for j in jobs)
            done = [j for j in jobs if j]
            item["job"] = max(done, key=lambda j: j["at"]) if done else None
        else:
            item["job"] = _last_job(task.command, target)
            ok = bool(item["job"]) and item["job"]["status"] == "succeeded"
        if not ok:
            left.append(item["title"])
        found.append(item)
    if not left:
        return _step("setup", "Prepare it", DONE, "{} ran.".format(
            ", ".join(t["title"] for t in found)), may, tasks=found)
    return _step("setup", "Prepare it", TODO,
                 "Run {} once, with a login that may change the target. "
                 "Commands that change it need it; reading does "
                 "not.".format(" and ".join(left)), may, tasks=found)


def _fleet(target, who, kind):
    may = _may(who, "core.update-fleet") or _may(who, "core.add-fleet")
    if target.fleets:
        return _step("fleet", "Put it in a fleet", DONE,
                     "In {}.".format(", ".join(target.fleets)), may,
                     fleets=list(target.fleets))
    if not plugins.monitor_of(kind) and not any(
            plugins.tasks_of(kind, role) for role in SCHEDULED):
        # Nothing of the wizard is set on its fleet
        return _step("fleet", "Put it in a fleet", OPTIONAL,
                     "A fleet groups targets for commands and "
                     "permissions.", may, fleets=[])
    return _step("fleet", "Put it in a fleet", TODO,
                 "Monitoring and the schedules of the wizard are set on a "
                 "fleet, so that a target added to it later is covered "
                 "too.", may, fleets=[])


def _monitoring(target, who, kind):
    may = _may(who, "core.set-monitoring")
    if plugins.monitor_of(kind) is None:
        return _step("monitoring", "Monitor its status", NOT_NEEDED,
                     "Its kind has no status to poll.", may)
    polled = _polling(target)
    broken = [(f, _unusable(c, [target.name])) for f, c in polled]
    broken = [(f, why) for f, why in broken if why]
    if broken and len(broken) == len(polled):
        return _step("monitoring", "Monitor its status", TODO,
                     " ".join("The polling of {} fails until then: {}".format(
                         f, why) for f, why in broken), may,
                     job=_last_job("core.collect-status", target))
    polled = [(f, c) for f, c in polled if f not in dict(broken)]
    if polled:
        return _step("monitoring", "Monitor its status", COVERED,
                     "Polled with the fleet {}.".format(
                         ", ".join(f for f, _ in polled)), may,
                     by=["monitor of " + f for f, _ in polled],
                     job=_last_job("core.collect-status", target))
    return _step("monitoring", "Monitor its status", TODO,
                 "Poll a fleet of it for its status." if target.fleets else
                 "Put it in a fleet first: a fleet is polled.", may,
                 job=_last_job("core.collect-status", target))


def _scheduled(step, title, target, who, missing):
    tasks = plugins.tasks_of(target.kind, step)
    if not tasks:
        return _step(step, title, NOT_NEEDED, missing, True, tasks=[])
    may = _may(who, "core.add-schedule")
    found = []
    broken = []
    for task in tasks:
        item = _task_json(task)
        item["by"] = []
        for name, params in _covering(task.command, target,
                                      task.values()):
            why = _unusable(params.get("credential"), [target.name])
            if why:
                # Its jobs are refused, for the whole fleet
                broken.append("The schedule {} fails until then: {}".format(
                    name, why))
            else:
                item["by"].append(name)
        item["job"] = _last_job(task.command, target)
        found.append(item)
    if broken and not all(t["by"] for t in found):
        return _step(step, title, TODO, " ".join(broken), may, tasks=found,
                     by=[n for t in found for n in t["by"]])
    if all(t["by"] for t in found):
        return _step(step, title, COVERED, "By the schedule {}.".format(
            ", ".join(n for t in found for n in t["by"])), may,
            tasks=found, by=[n for t in found for n in t["by"]])
    left = [t["title"] for t in found if not t["by"]]
    return _step(step, title, TODO if step == "index" else OPTIONAL,
                 "No schedule runs {} on it.".format(" or ".join(left)),
                 may, tasks=found, by=[n for t in found for n in t["by"]])


def _crypto(target, who, kind):
    if plugins.collector_of(kind) is None:
        return _step("crypto", "Read its crypto inventory", NOT_NEEDED,
                     "No collector reads its kind.", True)
    from mast.crypto import page as crypto_page
    may = _may(who, "core.add-schedule")
    job = _last_job(crypto_page.COMMAND, target)
    by = []
    for command in (crypto_page.COMMAND, crypto_page.ENDPOINT_COMMAND):
        for name, enabled, _, params in _schedules_of(command):
            if enabled and _crypto_reads(name, params, target, command):
                by.append(name)
    if by:
        return _step("crypto", "Read its crypto inventory", COVERED,
                     "By the schedule {}.".format(", ".join(by)), may,
                     by=by, job=job)
    return _step("crypto", "Read its crypto inventory", TODO,
                 "No schedule of the Crypto page reads it.", may, by=[],
                 job=job)


def _crypto_reads(name, params, target, command=None):
    """Whether a schedule of the crypto inventory (of `command`, by
    default `core.crypto-inventory`) reads `target`."""
    from mast.crypto import page as crypto_page
    if params.get("targets") or params.get("appliances"):
        return _covers(params, target)
    if command == crypto_page.ENDPOINT_COMMAND:
        # Without targets: every endpoint target, and only those
        return target.kind == "endpoint"
    # As the inventory reads it: without case
    if target.name.strip().lower() in {
            n.strip().lower() for n in params.get("exclude") or []}:
        return False
    credential = params.get("credential")
    if not credential:
        return True
    from mast.credentials import store
    try:
        return store.bound_to(credential, target.name)
    except store.CredentialError:
        return False


def _endpoints(target, who):
    from mast import registry
    if target.kind == "endpoint":
        return _step("endpoints", "Probe its TLS ports", NOT_NEEDED,
                     "It is a TLS port itself.", True)
    from mast import permissions
    # Only those that `who` sees
    ids = permissions.visible_target_ids(who)
    found = sorted(t.name for t in registry.list_targets("endpoint")
                   if t.address == target.address and
                   (ids is None or t.id in ids))
    may = _may(who, "core.add-target")
    if found:
        return _step("endpoints", "Probe its TLS ports", DONE,
                     "Endpoint targets: {}.".format(", ".join(found)), may,
                     endpoints=found)
    return _step("endpoints", "Probe its TLS ports", OPTIONAL,
                 "Add its TLS ports (443, 8443) as endpoint targets, so "
                 "that the crypto inventory reads them as a client does.",
                 may, endpoints=[])


def _access(target, who):
    # The page shows the groups from /api/v1/targets/NAME/permissions
    # (mast.permissions.relevant)
    return _step("access", "Who can see it", INFO,
                 "The groups whose rules on mast/core/list-targets cover "
                 "it see it, and the rules on the commands of its kind "
                 "say who may run them.", True)


def checklist(name, principal):
    """
    _function_: `mast.onboarding.checklist(name, principal)`

    Return the steps of the setup of the target `name`, in the order of
    `STEPS`: dicts with `id`, `title`, `state` (`DONE`, `TODO`,
    `COVERED`, `OPTIONAL`, `NOT_NEEDED` or `INFO`), `detail` (what to do,
    or what does it) and `may` (whether `principal` may do it), and for
    some `command`, `job` (the newest job of the step on the target),
    `by` (the schedules that cover it), `credentials` and `fleets`.
    Raises `mast.registry.UnknownName`.
    """
    from mast import registry
    target = registry.get(name)
    kind = target.kind
    steps = [_identity(target, principal)]
    steps += _credential_steps(target, principal, kind)
    steps += [_setup(target, principal, kind), _fleet(target, principal, kind),
              _monitoring(target, principal, kind),
              _scheduled("index", "Collect its index", target, principal,
                         "Its kind has no index."),
              _crypto(target, principal, kind),
              _endpoints(target, principal),
              _scheduled("backup", "Back it up", target, principal,
                         "Its kind has no backup."),
              _access(target, principal)]
    return steps


def left(steps):
    """The ids of the steps of `checklist` that are still to do."""
    return [step["id"] for step in steps if step["state"] == TODO]


# Doing the steps
# ===============

def _task_of(target, step, command=None):
    """`(command, params)` of the step on the target: its task of that
    role (the one of `command`, else the first), or the command of core
    for `status` and `crypto`."""
    kind = target.kind
    if step in plugins.TASK_ROLES:
        tasks = plugins.tasks_of(kind, step)
        if command:
            tasks = [t for t in tasks if t.command == command]
        if not tasks:
            raise OnboardingError("The kind {} has no {} task{}.".format(
                kind, step, " " + command if command else ""))
        return tasks[0].command, tasks[0].values()
    if step == "status" and plugins.monitor_of(kind):
        return "core.collect-status", {}
    if step == "crypto" and kind == "endpoint":
        from mast.crypto import page as crypto_page
        return crypto_page.ENDPOINT_COMMAND, {}
    if step == "crypto" and plugins.collector_of(kind):
        return "core.crypto-inventory", {}
    if step not in RUNNABLE:
        raise OnboardingError("{} is not a step that runs a job; it is "
                              "one of {}.".format(step, ", ".join(RUNNABLE)))
    raise OnboardingError("The kind {} has no command for the step "
                          "{}.".format(kind, step))


def run(name, step, principal, credential=None, credentials=None,
        user=None, command=None):
    """
    _function_: `mast.onboarding.run(name, step, principal,
    credential=None, credentials=None, user=None, command=None)`

    Submit the job of `step` (one of `RUNNABLE`; for a role of a task,
    the task of `command`, else the first) on the target `name`,
    as `principal`, and return its id. It logs in with the stored
    `credential`, or with `credentials` (`username:password`, not
    stored: for `setup`, a login that may change the target). `user` is
    the user that the setup prepares the target for (the `--user` of
    `linux.install-helper`), if its command takes one; by default the
    user of a stored credential bound to the target. Raises
    `OnboardingError`, `mast.registry.UnknownName` and
    `mast.jobs.auth.Forbidden`.
    """
    from pydantic import ValidationError
    from mast import registry
    from mast.cli import params as cli_params
    from mast.jobs import client as jobs_client
    target = registry.get(name)
    command, extra = _task_of(target, step, command)
    found, field = _target_field(command)
    values = dict(extra)
    values[field] = [target.name]
    if credentials:
        values["credentials"] = [credentials]
    elif credential:
        values["credential"] = credential
    elif "credential" in found.model.model_fields or \
            "credentials" in found.model.model_fields:
        raise OnboardingError("Give a stored credential, or a login.")
    if "user" in found.model.model_fields:
        # Else the user of the stored credential bound to it, if one is
        user = user or _bound_user(target, principal)
        if user:
            values["user"] = user
    try:
        params = found.model(**values)
    except ValidationError as exc:
        raise OnboardingError("; ".join(cli_params.error_messages(
            found.model, exc, flags=False)))
    jobs_auth.authorize(principal, "submit", command=command,
                        targets=[target.name])
    return jobs_client.start(command, params, principal=principal)


def _bound_user(target, who):
    """The user name of the first stored credential bound to `target`
    that `who` may see, or None."""
    for found in _credentials(target, who)[0]:
        if found.username:
            return found.username
    return None


def schedule_name(step, fleet, task=None):
    """
    _function_: `mast.onboarding.schedule_name(step, fleet, task=None)`

    The name of the schedule of `step` (`index` or `backup`) for the
    fleet named `fleet`: `index-FLEET` or `backup-FLEET`; with `task`
    (the name of its command without its provider, for a kind with more
    than one task of the role), `backup-TASK-FLEET`. A name that a
    schedule cannot hold is made safe, with a hash of the whole.
    """
    from mast.jobs import schedules
    head = _PREFIX[step] + (task + "-" if task else "")
    name = head + fleet
    if schedules._NAME.match(name):
        return name
    whole = (task + "/" if task else "") + fleet
    safe = re.sub(r"[^A-Za-z0-9_.-]", "-", name)[:53]
    return "{}-{}".format(safe, hashlib.sha256(
        whole.encode("utf-8")).hexdigest()[:10])


def schedule(name, step, principal, fleet, credential, cron=None,
             command=None):
    """
    _function_: `mast.onboarding.schedule(name, step, principal, fleet,
    credential, cron=None, command=None)`

    Make the schedule of `step` (one of `SCHEDULED`; its task of
    `command`, else the first) for `fleet`, a fleet of the target
    `name`: the command of the task on the fleet, with the
    stored `credential`, at `cron` (UTC; a daily default). A schedule of
    that name that runs the same command is changed and enabled. Return
    its `mast.jobs.schedules.ScheduleInfo`. Raises `OnboardingError`, the
    errors of `mast.jobs.schedules` and `mast.jobs.auth.Forbidden`.
    """
    from mast import registry
    from mast.jobs import schedules
    if step not in SCHEDULED:
        raise OnboardingError("Only {} can be scheduled here.".format(
            " and ".join(SCHEDULED)))
    target = registry.get(name)
    if fleet not in target.fleets:
        raise OnboardingError("{} is not in the fleet {}.".format(
            target.name, fleet))
    if not credential:
        raise OnboardingError("A schedule needs a stored credential.")
    command, extra = _task_of(target, step, command)
    _, field = _target_field(command)
    why = _unusable(credential, [fleet])
    if why:
        # The queue would refuse each of its jobs, for every member
        raise OnboardingError(
            "A schedule of the fleet {} runs on each member with {}: {} "
            "Bind {} to the fleet (Admin → Credentials), or to each "
            "member.".format(fleet, credential, why, credential))
    params = dict(extra)
    params.update({field: [fleet], "credential": credential})
    cron = cron or DEFAULT_CRON[step]
    several = len(plugins.tasks_of(target.kind, step)) > 1
    title = schedule_name(step, fleet,
                          command.partition(".")[2] if several else None)
    try:
        existing = schedules.get(title, principal=principal)
    except schedules.UnknownSchedule:
        existing = None
    if existing is None:
        return schedules.add(
            title, command, params, cron, principal=principal,
            description="{} of the fleet {} (made by Add a target)".format(
                "The index" if step == "index" else "The backups", fleet))
    if existing.command != command:
        raise OnboardingError(
            "The schedule {} runs {}, not {}: rename or remove it "
            "first.".format(title, existing.command, command))
    return schedules.update(title, principal=principal, cron_text=cron,
                            params=params, enabled=True)


def crypto_schedule(name, principal, credential, hour=2):
    """
    _function_: `mast.onboarding.crypto_schedule(name, principal,
    credential, hour=2)`

    Make the Crypto page read the target `name` each day: the schedule
    `crypto-inventory-CREDENTIAL` of its stored `credential` (which must
    be bound to it); for an endpoint target, which takes no credential,
    the schedule `crypto-endpoint-inventory`. One that exists is enabled, and stops leaving the
    target out; a new one reads the targets that the credential is bound
    to, but not those that another schedule of the page reads. Return
    its `ScheduleInfo`.
    """
    from mast import registry
    from mast.crypto import page as crypto_page
    from mast.credentials import store
    from mast.jobs import schedules
    target = registry.get(name)
    if target.kind == "endpoint":
        return _endpoint_schedule(target, principal, hour)
    if not credential:
        raise OnboardingError("The crypto inventory needs a stored "
                              "credential.")
    if not store.bound_to(credential, target.name):
        raise OnboardingError("{} is not bound to {}: bind it first.".format(
            credential, target.name))
    title = "{}-{}".format(crypto_page.SCHEDULE, credential)
    try:
        existing = schedules.get(title, principal=principal)
    except schedules.UnknownSchedule:
        existing = None
    if existing is not None:
        params = dict(existing.params or {})
        params["exclude"] = [
            n for n in params.get("exclude") or []
            if n.strip().lower() != target.name.strip().lower()]
        if not params["exclude"]:
            del params["exclude"]
        # One that names its targets reads only those: name it too
        for field in ("targets", "appliances"):
            names = list(params.get(field) or [])
            if names and not _covers({field: names}, target):
                params[field] = names + [target.name]
        return schedules.update(title, principal=principal, params=params,
                                enabled=True)
    others = set()
    for other, enabled, _, params in _schedules_of(crypto_page.COMMAND):
        if enabled and other != title:
            others.update(t.name for t in registry.list_targets()
                          if _crypto_reads(other, params, t))
    exclude = [n for n in store.bound_targets(credential)
               if n in others and n != target.name]
    params = {"credential": credential}
    if exclude:
        params["exclude"] = exclude
    return crypto_page._set_schedule(
        title, params, "0 {} * * *".format(int(hour)), principal)


def _endpoint_schedule(target, principal, hour):
    """The schedule `crypto-endpoint-inventory` of the Crypto page, which
    reads endpoint targets without a credential: made for `target`, or
    made to read it too. One that reads every endpoint target is only
    enabled."""
    from mast.crypto import page as crypto_page
    from mast.jobs import schedules
    title = crypto_page.ENDPOINT_SCHEDULE
    try:
        existing = schedules.get(title, principal=principal)
    except schedules.UnknownSchedule:
        existing = None
    if existing is not None:
        params = dict(existing.params or {})
        names = list(params.get("targets") or [])
        if names and target.name not in names:
            params["targets"] = names + [target.name]
        return schedules.update(title, principal=principal, params=params,
                                enabled=True)
    return crypto_page._set_schedule(
        title, {"targets": [target.name]}, "0 {} * * *".format(int(hour)),
        principal, crypto_page.ENDPOINT_COMMAND)


def add_endpoints(name, ports, principal):
    """
    _function_: `mast.onboarding.add_endpoints(name, ports, principal)`

    Add an endpoint target for each TLS port in `ports` of the target
    `name`, at its address: `NAME-tls-PORT`. Return their names. One
    that is there already is left as it is.
    """
    from mast import registry
    from mast.registry import auth as registry_auth
    target = registry.get(name)
    titles = []
    for port in ports:
        try:
            titles.append("{}-tls-{}".format(target.name, int(port)))
        except (TypeError, ValueError):
            pass
    # w on each endpoint target that it adds (mast.registry.auth)
    registry_auth.authorize_change(principal, "core.add-target",
                                   new_targets=[
                                       t for t in titles
                                       if registry.by_name(t) is None])
    made = []
    for port in ports:
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise OnboardingError("{!r} is not a port.".format(port))
        if not 0 < port < 65536:
            raise OnboardingError("{} is not a port.".format(port))
        title = "{}-tls-{}".format(target.name, port)
        try:
            registry.get(title)
        except registry.UnknownName:
            registry.add(title, "endpoint", target.address, {"port": port},
                         notes="TLS port {} of {}".format(port, target.name))
        made.append(title)
    return made
