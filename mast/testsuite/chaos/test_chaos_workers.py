# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Chaos tests of the job queue: real worker processes (`mast worker`)
share one job database while the test kills them (SIGKILL) at random,
or takes the database away, and the queue must keep its promises
(`mast.jobs.queue`):

* Each job ends: it succeeded, or it was lost because its worker died.
* No job runs twice, and no two jobs hold one device at the same time.
* The jobs that no killed worker held all succeed, and the workers that
  were not killed are still running when the database comes back.

The jobs are `conformance.hold`, which writes when it starts and ends
with each device in a file that the test reads.

They take minutes and are not in the testpaths. Run them with

    MAST_CHAOS=1 uv run pytest mast/testsuite/chaos

and set MAST_TEST_JOBS_DB_URL to run them against PostgreSQL too. To
take PostgreSQL away, the test pauses its container:
MAST_CHAOS_PG_CONTAINER names it (podman or docker, see
MAST_TEST_CONTAINER_RUNTIME).
"""
import collections
import os
import random
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import unittest

from mast import jobs
from mast.config import MAST_HOME
from mast.testsuite.unit.test_mast_jobs import (
    POSTGRES_URL, PostgresMixin, SqliteCase, wait_for)

CHAOS = os.environ.get("MAST_CHAOS") == "1"
PG_CONTAINER = os.environ.get("MAST_CHAOS_PG_CONTAINER")
RUNTIME = os.environ.get("MAST_TEST_CONTAINER_RUNTIME", "podman")

DEVICES = ["dev{}".format(n) for n in range(1, 6)]
LEASE_SECONDS = 3
JOBS_CONF = """[worker]
lease_seconds = {}
recheck_seconds = 1
cancel_poll_seconds = 0.2
schedules = false
""".format(LEASE_SECONDS)


def _read_log(path):
    """{(job, device): [start, end or None]}, and the jobs that started
    with a device more than once."""
    spans, twice = {}, []
    if not os.path.exists(path):
        return spans, twice
    with open(path, encoding="utf-8") as fin:
        for line in fin:
            what, job, device, at = line.split(" ", 3)
            device = device.strip("'")
            key = (job, device)
            if what == "start":
                if key in spans:
                    twice.append(key)
                spans[key] = [float(at), None]
            else:
                spans[key][1] = float(at)
    return spans, twice


@unittest.skipUnless(CHAOS, "chaos tests: set MAST_CHAOS=1")
class WorkersCase(SqliteCase):
    """The workers of each test run in the test home with a short
    lease (JOBS_CONF)."""

    known_targets = ()

    def setUp(self):
        super().setUp()
        from mast import registry
        for name in DEVICES:
            registry.add(name, "device", "127.0.0.1")
        conf = os.path.join(MAST_HOME, "etc", "local", "jobs.conf")
        if os.path.exists(conf):
            shutil.copy(conf, conf + ".chaos")
            self.addCleanup(shutil.move, conf + ".chaos", conf)
        else:
            self.addCleanup(os.remove, conf)
        with open(conf, "w", encoding="utf-8") as fout:
            fout.write(JOBS_CONF)
        self.log = os.path.join(self.tmp, "hold.log")
        self.workers = []
        self.killed = set()
        self.addCleanup(self.stop_workers)
        self.random = random.Random(os.environ.get("MAST_CHAOS_SEED"))

    def spawn(self):
        env = dict(os.environ, MAST_JOBS_DB_URL=self.url)
        process = subprocess.Popen(
            [sys.executable, "-m", "mast", "worker", "-p", "0.05", "-c", "2"],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.workers.append(process)
        return process

    def kill_one(self):
        alive = [p for p in self.workers if p.poll() is None]
        if alive:
            victim = self.random.choice(alive)
            victim.send_signal(signal.SIGKILL)
            victim.wait(10)
            self.killed.add(victim.pid)

    def stop_workers(self):
        for process in self.workers:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
        for process in self.workers:
            try:
                process.wait(30)
            except subprocess.TimeoutExpired:
                process.kill()

    def submit_jobs(self, count):
        submitted = []
        for _ in range(count):
            devices = self.random.sample(DEVICES, self.random.choice((1, 2)))
            submitted.append(jobs.submit("conformance.hold", {
                "appliances": devices,
                "seconds": self.random.uniform(0.1, 0.4),
                "log": self.log}))
        return submitted

    def settled(self, submitted):
        return all(jobs.get(job_id).status in jobs.FINISHED
                   for job_id in submitted)

    def check(self, submitted, *, may_be_lost=True):
        """The promises of the queue, from the jobs and the log."""
        spans, twice = _read_log(self.log)
        self.assertEqual(twice, [], "a job held a device twice")
        infos = {job_id: jobs.get(job_id) for job_id in submitted}
        statuses = collections.Counter(i.status for i in infos.values())
        allowed = {jobs.SUCCEEDED} | ({jobs.LOST} if may_be_lost else set())
        self.assertLessEqual(set(statuses), allowed, statuses)
        for job_id, info in infos.items():
            held = [(device, span) for (job, device), span in spans.items()
                    if job == job_id]
            if info.status == jobs.SUCCEEDED:
                # It held each of its devices, start to end
                self.assertEqual(
                    sorted(device for device, _ in held),
                    sorted(info.params["appliances"]), job_id)
                self.assertTrue(all(end is not None for _, (_, end) in held))
        # No two jobs held a device at the same time, but for one case
        # that the queue allows: a job that was lost while its worker
        # lives (it could not renew its lease) gives up its devices when
        # the lease runs out, and its command stops at its next check
        # (before a request to a device, or a line of progress). What it
        # was doing goes on: hold sleeps between two checks, so it can
        # overlap the next job by at most one sleep (0.4 s).
        self.overlaps = []
        by_device = collections.defaultdict(list)
        for (job, device), (start, end) in spans.items():
            by_device[device].append((start, end, job))
        for device, held in by_device.items():
            held.sort()
            for (start, end, job), (next_start, _, next_job) in zip(
                    held, held[1:]):
                if end is None or end <= next_start:
                    continue
                self.overlaps.append((device, job, next_job, end - next_start))
                self.assertIn(jobs.LOST, (infos[job].status,
                                          infos[next_job].status), (
                    "two jobs held a device", device, job, next_job))
                self.assertLess(end - next_start, 0.5, (device, job, next_job))
        return statuses


class KilledWorkers(WorkersCase):

    def test_workers_killed_at_random(self):
        submitted = self.submit_jobs(60)
        for _ in range(4):
            self.spawn()
        deadline = time.monotonic() + 240
        while not self.settled(submitted) and time.monotonic() < deadline:
            time.sleep(self.random.uniform(0.5, 1.5))
            if len(self.killed) < 6:
                self.kill_one()
                self.spawn()
        self.assertTrue(self.settled(submitted), collections.Counter(
            jobs.get(j).status for j in submitted))
        statuses = self.check(submitted)
        self.assertGreater(statuses[jobs.SUCCEEDED], 0)
        # Only the jobs of the killed workers are lost
        self.assertLessEqual(statuses[jobs.LOST], len(self.killed) * 2)
        pids = {w.id: w.pid for w in jobs.workers(alive=False)}
        # A job names the slot of its worker: <worker id>/<slot>
        lost_by = {pids.get(jobs.get(j).worker_id.rsplit("/", 1)[0])
                   for j in submitted if jobs.get(j).status == jobs.LOST}
        self.assertLessEqual(lost_by, self.killed, pids)

    def test_every_worker_killed_then_new_ones(self):
        submitted = self.submit_jobs(20)
        for _ in range(3):
            self.spawn()
        self.assertTrue(wait_for(lambda: any(
            jobs.get(j).status == jobs.RUNNING for j in submitted), 60))
        for _ in range(3):
            self.kill_one()
        # Nobody runs a job now; new workers reap the lost ones and go on
        for _ in range(2):
            self.spawn()
        self.assertTrue(wait_for(lambda: self.settled(submitted), 240))
        statuses = self.check(submitted)
        self.assertGreater(statuses[jobs.SUCCEEDED], 0)


@unittest.skipUnless(CHAOS, "chaos tests: set MAST_CHAOS=1")
class KilledWorkersPostgres(PostgresMixin, KilledWorkers):
    pass


class DatabaseAway(WorkersCase):

    def take_database_away(self, seconds):
        """Hold an exclusive lock on the SQLite database for `seconds`:
        no worker can read or write it."""
        path = self.url[len("sqlite:///"):]
        connection = sqlite3.connect(path, timeout=30)
        connection.execute("BEGIN EXCLUSIVE")
        time.sleep(seconds)
        connection.rollback()
        connection.close()

    def test_the_workers_survive_while_the_database_is_away(self):
        submitted = self.submit_jobs(30)
        workers = [self.spawn() for _ in range(3)]
        self.assertTrue(wait_for(lambda: any(
            jobs.get(j).status == jobs.SUCCEEDED for j in submitted), 60))
        # In this thread: if the database cannot be taken away, the test
        # fails (in a thread of its own, the error was lost and the test
        # passed with the database there all along)
        self.take_database_away(8)
        self.assertTrue(wait_for(lambda: self.settled(submitted), 240))
        self.assertEqual([p.poll() for p in workers], [None] * len(workers),
                         "a worker died while the database was away")
        # A job may be lost: its worker could not renew its lease
        self.check(submitted)


@unittest.skipUnless(CHAOS and PG_CONTAINER,
                     "set MAST_CHAOS=1 and MAST_CHAOS_PG_CONTAINER")
class DatabaseAwayPostgres(PostgresMixin, DatabaseAway):

    def take_database_away(self, seconds):
        """Pause the container of PostgreSQL: connections hang."""
        subprocess.run([RUNTIME, "pause", PG_CONTAINER], check=True)
        try:
            time.sleep(seconds)
        finally:
            subprocess.run([RUNTIME, "unpause", PG_CONTAINER], check=True)
