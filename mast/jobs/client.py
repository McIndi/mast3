# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.jobs.client`

What a program does to run a command as a job: put it in the queue,
show its progress, and show its result.

The MAST command line uses this (see `mast.cli.Cli`). The user sees
what a command printed before there was a queue: the progress and the
result on standard output. Messages about the queue go to standard
error.

If no worker is alive, the program does the job itself, so that an
installation with no worker still works. The job goes through the
queue all the same: it waits for its turn, and its progress and
result are stored.
"""
import sys
import threading
import time

from mast.jobs import config, queue, runner
from mast.jobs.models import CANCELLED, FAILED, QUEUED, SUCCEEDED
from mast.logging import make_logger

__all__ = ["run", "follow", "start"]

# The exit status of a program that was stopped with Ctrl-C
INTERRUPTED = 130


def _out(message):
    print(message, flush=True)


def _note(message):
    print(message, file=sys.stderr, flush=True)


def run(command, params, detach=False, local=False, principal=queue.SYSTEM):
    """
    _function_: `mast.jobs.client.run(command, params, detach=False,
    local=False, principal=SYSTEM)`

    Put a job in the queue and, unless `detach` is given, show it
    until it ends (see `follow`). Return the exit status for the
    program.

    Parameters:

    * `command`: The id of the command, for example
    `backups.normal-backup`.
    * `params`: The parameters, see `mast.jobs.queue.submit`.
    * `detach`: If True, print the id of the job and return 0.
    * `local`: If True, do the job in this process, also if a worker
    is alive.
    * `principal`: Who submits the job.
    """
    if not detach:
        # With local, no worker may take the job before this process does
        worker_id = runner.new_worker_id()
        job_id = queue.submit(
            command, params, principal=principal, attached=True,
            reserved_for=worker_id if local else None)
        return follow(job_id, local=local, principal=principal,
                      worker_id=worker_id)
    job_id = queue.submit(command, params, principal=principal)
    _out(job_id)
    if not queue.workers():
        _note("No worker is running. The job waits until one starts "
              "(mast worker). Until then, the commands that do their own "
              "job do not wait for it.")
    _note("To see the job: mast jobs show -j {}".format(job_id[:8]))
    return 0


def follow(job_id, local=False, poll_seconds=0.25, principal=queue.SYSTEM,
           worker_id=None):
    """
    _function_: `mast.jobs.client.follow(job_id, local=False,
    poll_seconds=0.25, principal=SYSTEM, worker_id=None)`

    Show a job until it ends: print its progress as it is reported,
    then its result. Return the exit status for the program: 0 if the
    job succeeded, 130 if the user stopped it, otherwise 1. A job that
    is `partial` (the command failed on some of the appliances) is
    also 1.

    While the job waits in the queue and no worker is alive (or
    `local` is True), this process takes the job and does it, as the
    worker `worker_id`.

    The first Ctrl-C asks to cancel the job, and the job is still
    shown until it ends. It stops at its next step, see
    `mast.jobs.runner`. The second Ctrl-C returns at once:

    * A job on a worker then continues without this program.
    * A job that this process does cannot continue, because it stops
    with the process. It is declared `lost`, as nobody knows how much
    of it was done.
    """
    last_event = 0
    local_job = None
    interrupted = False
    next_attach = 0
    told_waiting = False
    started = time.monotonic()
    while True:
        try:
            info = queue.reap_if_expired(
                queue.get(job_id, principal), principal)
            for event in queue.events(job_id, last_event, principal):
                last_event = event.id
                if event.kind == "say":
                    _out(event.message)
            if info.finished:
                break
            if info.status == QUEUED and time.monotonic() >= next_attach:
                queue.attach(job_id)
                next_attach = time.monotonic() + config.lease_seconds() / 3.0
            if info.status == QUEUED and local_job is None \
                    and (local or not queue.workers()):
                worker_id = worker_id or runner.new_worker_id()
                candidate = _Local(job_id, worker_id)
                if candidate.try_start():
                    local_job = candidate
                    continue
            if (info.status == QUEUED and not told_waiting
                    and time.monotonic() - started > 2):
                told_waiting = True
                _note("The job {} waits in the queue. Press Ctrl-C to "
                      "cancel it.".format(job_id[:8]))
            time.sleep(poll_seconds)
        except KeyboardInterrupt:
            if interrupted:
                if local_job is not None and local_job.running:
                    # The job ends with this process. If it cannot be
                    # declared lost now, its lease ends soon.
                    _abandon(local_job)
                    _note("The job {} was stopped before it ended. It is "
                          "not known how much of it was done.".format(
                              job_id[:8]))
                else:
                    _note("The job {} continues. To see it: mast jobs show "
                          "-j {}".format(job_id[:8], job_id[:8]))
                return INTERRUPTED
            interrupted = True
            if local_job is not None:
                # The job runs here: it stops at its next step now, not
                # when it next looks at the queue
                local_job.cancel()
            if queue.cancel(job_id, principal).finished:
                continue
            _note("Asked to cancel the job {}. It stops at its next "
                  "step. Press Ctrl-C again to stop waiting for "
                  "it.".format(job_id[:8]))
    if local_job is not None:
        # The job is stored. The thread only has to end.
        local_job.join()
    return _show_end(info, queue.result(job_id, principal), interrupted)


_STOPPED = ("The program that ran the job was stopped (Ctrl-C) before the "
            "job ended. It is not known how much of it was done.")


def _abandon(local_job):
    """Declare a job of this process lost. Return True if it was."""
    try:
        return local_job.abandon(_STOPPED)
    except Exception:
        make_logger("mast.jobs").exception(
            "Could not declare the job {} lost".format(local_job.job_id))
        return False


def _show_end(info, result, interrupted):
    """Print the result of a finished job. Return the exit status."""
    # A command that raised an exception has no result: its history
    # is the traceback
    returned = result is not None and bool(result.html)
    if returned and result.text:
        _out(result.text)
    if info.status == SUCCEEDED:
        return 0
    # Only a traceback is shown here. The requests of the history are
    # in `mast jobs show --history`, and a refusal of the trust layer
    # (nothing was sent) has none
    if info.status == FAILED and not returned \
            and result is not None and result.history \
            and "Traceback (most recent call last)" in result.history:
        _note(result.history.rstrip())
    _note("The job {} {}{}".format(
        info.id[:8], info.status, ": " + info.error if info.error else "."))
    if interrupted or info.status == CANCELLED:
        return INTERRUPTED
    return 1


def start(command, params, principal=queue.SYSTEM, job_id=None,
          passive=False, ref=None, audit_detail=None):
    """
    _function_: `mast.jobs.client.start(command, params,
    principal=SYSTEM, job_id=None, passive=False, ref=None,
    audit_detail=None)`

    Put a job in the queue, make sure that it will be done, and return
    its id at once. The web GUI uses this. The caller then asks the
    queue for the progress and the result of the job.

    A thread of this process watches the job while it waits (see
    `_Monitor`). While a worker is alive, the thread leaves the job to
    the workers. When no worker is alive, the thread does the job
    itself, so that a web server with no worker still works, and a job
    is still done when the last worker stops before it takes the job.

    The job belongs to this process until it starts: if the process
    stops before that, the job is cancelled. The browser that shows
    the job does not have to stay open.

    `job_id` is the id for the job, `passive` makes a job that neither
    waits for nor holds up the other jobs of its appliances, `ref`
    says what the job is for, and `audit_detail` adds to its event in the
    audit trail; see `mast.jobs.queue.submit`.
    """
    worker_id = runner.new_worker_id()
    job_id = queue.submit(
        command, params, principal=principal, attached=True, job_id=job_id,
        passive=passive, ref=ref, audit_detail=audit_detail)
    monitor = _Monitor(job_id, worker_id)
    threading.Thread(
        target=monitor.run, name="mast-job-{}".format(job_id[:8]),
        daemon=True).start()
    return job_id


class _Local(object):
    """
    A job that this process runs itself, in a thread of its own.

    The thread does what a worker does: it runs the job with
    `mast.jobs.runner.run_job` and stores its progress and its result.
    The program shows the progress as it does for a job on a worker,
    from the queue.
    """
    def __init__(self, job_id, worker_id):
        self.job_id = job_id
        self.worker_id = worker_id
        self._thread = None
        # Tells the job to stop at its next step, without the database
        self._cancel = threading.Event()

    def try_start(self):
        """Claim the job if it can start now, and start the thread.
        Return True if the thread runs."""
        # Taken before the claim, see runner.run_job
        claimed_at = time.monotonic()
        if not queue.claim(self.worker_id, job_id=self.job_id):
            return False
        self._thread = threading.Thread(
            target=self._run, args=(claimed_at,), name="mast-job-{}".format(self.job_id[:8]),
            daemon=True)
        self._thread.start()
        return True

    def _run(self, claimed_at):
        try:
            runner.run_job(self.job_id, self.worker_id, claimed_at=claimed_at,
                           cancel=self._cancel)
        except Exception:
            make_logger("mast.jobs").exception(
                "The job {} could not be completed in this process".format(
                    self.job_id))

    @property
    def running(self):
        """True while the thread runs."""
        return self._thread is not None and self._thread.is_alive()

    def join(self, timeout=None):
        """Wait until the thread ends."""
        if self._thread is not None:
            self._thread.join(timeout)

    def cancel(self):
        """Stop the job at its next step. Store the request to cancel
        in the queue too (`mast.jobs.queue.cancel`): this only tells the
        thread at once."""
        self._cancel.set()

    def abandon(self, reason):
        """Declare the job lost, because this process stops before the
        job ends. Return False if the job is not running here any
        more."""
        return queue.abandon(self.job_id, self.worker_id, reason)


class _Monitor(object):
    """
    Watches a job that `start` submitted, until the job leaves the
    queue.

    While the job is queued, the monitor says that this process still
    waits for it (`mast.jobs.queue.attach`). While no worker is alive,
    it tries to take the job and do it in this process (`_Local`). A
    worker that comes back can try to take the job at the same time:
    `mast.jobs.queue.claim` gives the job to only one of them. Once a
    worker has the job, the monitor stops, and the lease of the worker
    decides what happens if the worker dies.
    """
    def __init__(self, job_id, worker_id):
        self.job_id = job_id
        self.local = _Local(job_id, worker_id)
        self._next_attach = 0

    def step(self):
        """Do one round. Return True when there is nothing more to
        do: the job ran here, a worker took it, or it was cancelled."""
        if time.monotonic() >= self._next_attach:
            queue.attach(self.job_id)
            self._next_attach = time.monotonic() + config.lease_seconds() / 3.0
        if queue.get(self.job_id).status != QUEUED:
            return True
        if not queue.workers() and self.local.try_start():
            self.local.join()
            return True
        return False

    def run(self, poll_seconds=0.25):
        """Do rounds until there is nothing more to do."""
        while True:
            try:
                if self.step():
                    return
            except Exception:
                # The database can be away. Keep trying.
                make_logger("mast.jobs").exception(
                    "Could not watch the job {} in this process".format(
                        self.job_id))
            time.sleep(poll_seconds)
