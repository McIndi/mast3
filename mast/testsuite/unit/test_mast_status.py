# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Status monitoring in core (step 15a of docs/design/mast-4.0.md): the
monitors of the plugins, `core.collect-status`, what it keeps and sums
up, the health of a target, which fleet polls it, who may read it, and
the retention.
"""
import contextlib
import csv
import io
import json
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from sqlalchemy import func, select, text

from mast import permissions, plugins, registry
from mast.auth import users
from mast.jobs import db
from mast.jobs.auth import principal_of
from mast.plugins import Metric, Monitor
from mast.status import commands, readable_targets, store, writer
from mast.status.models import (
    DAY, HOUR, OK_METRIC, MonitorLatest, MonitorRollup, MonitorSample,
    MonitorSetting)
from mast.testsuite.conformance import monitor as device_monitor
from mast.testsuite.unit.test_mast_jobs import SqliteCase
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase

T0 = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)


def _monitor():
    return plugins.monitor_of("device")[1]


class StatusCase(SqliteCase):
    def setUp(self):
        super().setUp()
        for name in ("dev1", "dev2", "bad1"):
            registry.add(name, "device")
        device_monitor.VALUES.clear()
        del device_monitor.CALLS[:]
        self.addCleanup(device_monitor.VALUES.clear)

    def collect(self, *targets, **options):
        params = dict(options)
        params.setdefault("credentials", ["admin:right"])
        if targets:
            params["targets"] = list(targets)
        return commands.collect(commands.Collect(**params))

    def set_polling(self, fleet, every, thresholds=None, enabled=True):
        found = registry.fleet_get(fleet)
        with db.session() as session:
            session.merge(MonitorSetting(
                fleet_id=found.id, enabled=enabled, every_minutes=every,
                credential=None, thresholds=thresholds or {}, owner="admin",
                updated_by="admin", updated_at=T0))


class TestTheManifest(unittest.TestCase):
    def check(self, monitors):
        manifest = plugins.Manifest(
            provider="x", title="X", version="1", api=1, core=">=0",
            commands="x:cli", monitors=monitors)
        return plugins._monitors_problem(manifest)

    def test_a_good_monitor(self):
        self.assertIsNone(self.check((Monitor(
            ("x",), "x.m:read", metrics=(Metric("a", "A"),),
            facts=("os",)),)))

    def test_what_is_refused(self):
        for monitors, said in (
                (Monitor(("x",), "x.m:read"), "not a tuple"),
                (("read",), "not a Monitor"),
                ((Monitor((), "x.m:read"),), "kinds"),
                ((Monitor(("x",), "read"),), "module:function"),
                ((Monitor(("x",), "x:r", panel="panel"),), "module:function"),
                ((Monitor(("x",), "x:r", metrics=(
                    Metric("a", "A"), Metric("a", "B"))),), "two metrics"),
                ((Monitor(("x",), "x:r", metrics=(
                    Metric("A b", "A"),)),), "lower case"),
                ((Monitor(("x",), "x:r", metrics=(
                    Metric("a", "A", rollup="sum"),)),), "rollup"),
                ((Monitor(("x",), "x:r", metrics=(
                    Metric("a", "A", warn="high"),)),), "numbers"),
                ((Monitor(("x",), "x:r", facts=("Bad Fact",)),), "fact"),
                ((Monitor(("x",), "x:r"), Monitor(("x",), "x:s")),
                 "two of its monitors")):
            with self.subTest(said=said):
                self.assertIn(said, self.check(monitors) or "")

    def test_the_monitor_of_a_kind(self):
        provider, monitor = plugins.monitor_of("device")
        self.assertEqual(provider, "conformance")
        self.assertEqual([m.name for m in monitor.metrics],
                         ["load", "free_mb"])
        self.assertIsNone(plugins.monitor_of("host"))
        self.assertIn(plugins.COLLECT_STATUS, plugins.capabilities("device"))


class TestCollect(StatusCase):
    def test_a_poll_keeps_the_values_and_a_sample(self):
        device_monitor.VALUES["dev1"] = {"load": 42.5, "free_mb": 300,
                                         "unknown": 1}
        result = self.collect("dev1", "dev2", "bad1")
        self.assertEqual(result.outcomes(), [True, True, False])
        self.assertIn("the device said no", result.rows[2][4])
        dev1 = registry.get("dev1")
        with db.session(write=False) as session:
            latest = session.get(MonitorLatest, dev1.id)
            self.assertTrue(latest.ok)
            # A metric that the monitor does not declare is not kept
            self.assertEqual(latest.values, {"load": 42.5, "free_mb": 300.0})
            self.assertEqual(latest.facts, {"version": "1.0"})
            self.assertEqual(latest.detail, {"polls": 1})
            bad = session.get(MonitorLatest, registry.get("bad1").id)
            self.assertFalse(bad.ok)
            self.assertIn("the device said no", bad.error)
            self.assertEqual(session.scalar(
                select(func.count()).select_from(MonitorSample)), 3)

    def test_a_read_that_hangs_does_not_hold_the_process(self):
        """Past its timeout a read is given up, and its thread is a
        daemon: it does not keep the process from exiting."""
        import threading
        release = threading.Event()
        self.addCleanup(release.set)
        seen = []

        def hangs(target, login, timeout, previous):
            seen.append(threading.current_thread())
            release.wait(60)
        with mock.patch.object(device_monitor, "read", hangs), \
                mock.patch.object(commands, "_GRACE", 0):
            result = self.collect("dev1", timeout=1)
        self.assertEqual(result.outcomes(), [False])
        self.assertIn("TimeoutError", result.rows[0][4])
        self.assertTrue(seen and all(t.daemon for t in seen))

    def test_reads_that_hang_together_time_out_together(self):
        """The timeout of each read is counted from when it started: two
        reads that hang at once take one timeout, not two."""
        import threading
        import time
        release = threading.Event()
        self.addCleanup(release.set)

        def hangs(target, login, timeout, previous):
            release.wait(60)
        began = time.monotonic()
        with mock.patch.object(device_monitor, "read", hangs), \
                mock.patch.object(commands, "_GRACE", 0):
            result = self.collect("dev1", "dev2", timeout=1)
        self.assertEqual(result.outcomes(), [False, False])
        self.assertLess(time.monotonic() - began, 1.9)
        # One thread, held by a read that hangs: the next read, which
        # never starts, still times out
        with mock.patch.object(device_monitor, "read", hangs), \
                mock.patch.object(commands, "_GRACE", 0):
            result = self.collect("dev1", "dev2", timeout=1, workers=1)
        self.assertEqual(result.outcomes(), [False, False])

    def test_a_cancel_is_seen_while_the_reads_run(self):
        """A read that never looks for a cancel: the poll still stops,
        and keeps nothing after the cancel."""
        import threading
        from mast.cli.results import guarded
        from mast.jobs.runner import JobCancelled
        cancelled = threading.Event()
        real = device_monitor.read

        def read(target, login, timeout, previous):
            cancelled.set()
            return real(target, login, timeout, previous)

        def guard():
            if cancelled.is_set():
                raise JobCancelled()
        with mock.patch.object(device_monitor, "read", read), \
                guarded(guard), self.assertRaises(JobCancelled):
            self.collect("dev1", "dev2")
        with db.session(write=False) as session:
            self.assertEqual(session.scalar(
                select(func.count()).select_from(MonitorSample)), 0)

    def test_the_error_that_is_kept_has_no_secret(self):
        """A monitor that puts the password in its error: the status,
        which viewers read, has it redacted."""
        def leaky(target, login, timeout, previous):
            raise RuntimeError("login {}:{} refused".format(
                login.username, login.password))
        with mock.patch.object(device_monitor, "read", leaky):
            result = self.collect("dev1", credentials=["admin:s3cret-pw"])
        self.assertNotIn("s3cret-pw", repr(result.rows))
        with db.session(write=False) as session:
            latest = session.get(MonitorLatest, registry.get("dev1").id)
        self.assertNotIn("s3cret-pw", latest.error)
        self.assertIn("RuntimeError: login ", latest.error)

    def test_the_read_gets_a_login_a_timeout_and_the_last_detail(self):
        self.collect("dev1", timeout=7)
        self.collect("dev1", timeout=7)
        name, login, timeout, previous = device_monitor.CALLS[-1]
        self.assertEqual((name, login.username, login.password, timeout),
                         ("dev1", "admin", "right", 7))
        self.assertNotIn("right", repr(login))
        self.assertEqual(previous, {"polls": 1})

    def test_a_failed_poll_keeps_the_last_values(self):
        self.collect("dev1")
        result = self.collect("dev1", credentials=["admin:wrong"])
        self.assertEqual(result.outcomes(), [False])
        with db.session(write=False) as session:
            latest = session.get(MonitorLatest, registry.get("dev1").id)
            self.assertFalse(latest.ok)
            self.assertEqual(latest.values["load"], 10.0)
            self.assertIsNotNone(latest.last_ok_at)

    def test_no_credential_is_a_problem_of_each_target(self):
        result = self.collect("dev1", credentials=[])
        self.assertEqual(result.outcomes(), [False])
        self.assertIn("no credential", result.rows[0][4])

    def test_a_kind_without_a_monitor_is_reported(self):
        registry.add("host1", "host")
        result = self.collect("host1", "dev1")
        self.assertEqual(result.outcomes(), [False, True])
        self.assertIn("reads the status of a host", result.rows[0][4])

    def test_the_default_targets_are_those_that_a_monitor_reads(self):
        registry.add("host1", "host")
        params = commands.Collect(credentials=["admin:right"])
        self.assertEqual(sorted(params.targets), ["bad1", "dev1", "dev2"])

    def test_a_read_that_does_not_end_is_given_up(self):
        import threading
        release = threading.Event()
        self.addCleanup(release.set)

        def slow(*args):
            release.wait(30)
        with mock.patch.object(commands, "_GRACE", 0), \
                mock.patch.object(device_monitor, "read", slow):
            result = self.collect("dev1", timeout=1)
        self.assertEqual(result.outcomes(), [False])
        self.assertIn("no answer in 1 seconds", result.rows[0][4])

    def test_values_that_are_not_numbers_are_none(self):
        for value in (True, "12", float("nan"), float("inf"), None):
            self.assertIsNone(writer.number(value), value)
        self.assertEqual(writer.number(3), 3.0)


class TestWhichFleetPolls(StatusCase):
    def setUp(self):
        super().setUp()
        registry.fleet_add("prod", "device", members=["dev1", "dev2"])
        registry.fleet_add("dev", "device", members=["dev2", "bad1"])

    def test_the_shortest_interval_then_the_lowest_fleet_id(self):
        self.set_polling("prod", 5)
        self.set_polling("dev", 1)
        found = store.owners()
        self.assertEqual({n: o.fleet for n, o in found.items()},
                         {"dev1": "prod", "dev2": "dev", "bad1": "dev"})
        self.set_polling("dev", 5)
        self.assertEqual(store.owners()["dev2"].fleet, "prod")

    def test_a_fleet_that_is_off_polls_nothing(self):
        self.set_polling("prod", 5, enabled=False)
        self.assertEqual(store.owners(), {})

    def test_a_poll_of_a_fleet_leaves_a_target_to_the_other(self):
        self.set_polling("prod", 5)
        self.set_polling("dev", 1)
        result = self.collect(fleet="prod")
        self.assertEqual([r[0] for r in result.rows], ["dev1"])
        with db.session(write=False) as session:
            self.assertEqual(session.get(
                MonitorLatest, registry.get("dev1").id).fleet, "prod")

    def test_a_poll_of_a_fleet_that_still_runs_is_skipped(self):
        with mock.patch.object(commands, "_still_running",
                               return_value="job1"):
            result = self.collect(fleet="prod")
        self.assertIn("still runs", result.text())
        self.assertEqual(device_monitor.CALLS, [])


class TestHealth(unittest.TestCase):
    def latest(self, ok=True, values=None, at=T0, error=None):
        return MonitorLatest(ok=ok, values=values or {}, collected_at=at,
                             error=error)

    def test_thresholds(self):
        monitor = _monitor()
        for values, wanted in (
                ({"load": 10, "free_mb": 500}, "ok"),
                ({"load": 80, "free_mb": 500}, "warn"),
                ({"load": 99, "free_mb": 50}, "critical"),
                ({"load": 10, "free_mb": 50}, "warn"),
                ({"load": 10, "free_mb": 5}, "critical"),
                ({"load": None, "free_mb": None}, "ok")):
            with self.subTest(values=values):
                self.assertEqual(store.health(
                    monitor, self.latest(values=values), now=T0)[0], wanted)
        state, reasons = store.health(
            monitor, self.latest(values={"load": 99, "free_mb": 500}), now=T0)
        self.assertEqual(reasons, ["Load 99% (critical 95)"])

    def test_the_fleet_changes_the_thresholds(self):
        owner = store.Owner("prod", 1, 5, thresholds={"load": [20, 30]})
        self.assertEqual(store.health(
            _monitor(), self.latest(values={"load": 25}), owner, T0)[0],
            "warn")

    def test_unreachable_and_unknown(self):
        monitor = _monitor()
        self.assertEqual(store.health(monitor, None, now=T0),
                         ("unknown", ["never polled"]))
        self.assertEqual(store.health(
            monitor, self.latest(ok=False, error="refused"), now=T0),
            ("unreachable", ["refused"]))
        owner = store.Owner("prod", 1, 5)
        later = T0 + timedelta(minutes=16)
        self.assertEqual(store.health(monitor, self.latest(), owner,
                                      later)[0], "unknown")
        self.assertEqual(store.health(monitor, self.latest(), owner,
                                      T0 + timedelta(minutes=14))[0], "ok")
        # Without a fleet that polls it (a poll by hand), a status gets
        # old after a day
        self.assertEqual(store.health(monitor, self.latest(), None,
                                      later)[0], "ok")
        self.assertEqual(store.health(
            monitor, self.latest(), None,
            T0 + timedelta(hours=store.STALE_UNPOLLED_HOURS, minutes=1)),
            ("unknown", ["not polled since {}".format(
                T0.isoformat(timespec="seconds"))]))


class TestRollups(StatusCase):
    def poll(self, at, **values):
        device_monitor.VALUES["dev1"] = values
        with mock.patch.object(commands, "_now", return_value=at):
            self.collect("dev1")

    def rollups(self, period):
        with db.session(write=False) as session:
            return {(r.start, r.metric): r for r in session.scalars(
                select(MonitorRollup).where(MonitorRollup.period == period))}

    def test_an_hour_is_summed_up_when_it_ended(self):
        self.poll(T0, load=10, free_mb=500)
        self.poll(T0 + timedelta(minutes=30), load=30, free_mb=400)
        self.assertEqual(self.rollups(HOUR), {})
        self.poll(T0 + timedelta(hours=1), load=50, free_mb=300)
        found = self.rollups(HOUR)
        load = found[(T0, "load")]
        self.assertEqual((load.samples, load.avg, load.min, load.max,
                          load.last), (2, 20.0, 10.0, 30.0, 30.0))
        self.assertEqual(found[(T0, OK_METRIC)].avg, 1.0)

    def test_a_failed_poll_counts_in_the_ratio(self):
        self.poll(T0, load=10, free_mb=500)
        with mock.patch.object(commands, "_now",
                               return_value=T0 + timedelta(minutes=5)):
            self.collect("dev1", credentials=["admin:wrong"])
        self.poll(T0 + timedelta(hours=1), load=10, free_mb=500)
        found = self.rollups(HOUR)
        self.assertEqual(found[(T0, OK_METRIC)].avg, 0.5)
        self.assertEqual(found[(T0, OK_METRIC)].samples, 2)
        # The samples of a metric are those that had a value of it
        self.assertEqual(found[(T0, "load")].samples, 1)

    def test_a_late_sample_is_in_its_hour_and_day(self):
        """A poll that ends after a later one made the rollups of its
        hour: the hour (and its day) are made again with it, and the
        latest status stays the later poll's."""
        self.poll(T0, load=10, free_mb=500)
        self.poll(T0 + timedelta(hours=1), load=50, free_mb=500)
        writer.roll_up_days(T0 + timedelta(days=1))
        self.poll(T0 + timedelta(minutes=59), load=30, free_mb=500)
        hour = self.rollups(HOUR)[(T0, "load")]
        self.assertEqual((hour.samples, hour.avg, hour.last),
                         (2, 20.0, 30.0))
        day = self.rollups(DAY)[(T0.replace(hour=0), "load")]
        self.assertEqual((day.samples, day.max), (3, 50.0))
        with db.session(write=False) as session:
            latest = session.get(MonitorLatest, registry.get("dev1").id)
        self.assertEqual(latest.values["load"], 50.0)

    def test_a_day_weighs_each_metric_by_its_own_samples(self):
        """An hour of 10 and a failed poll, and an hour of 30: the day
        is 20, not 16.67."""
        self.poll(T0, load=10, free_mb=500)
        with mock.patch.object(commands, "_now",
                               return_value=T0 + timedelta(minutes=5)):
            self.collect("dev1", credentials=["admin:wrong"])
        self.poll(T0 + timedelta(hours=1), load=30, free_mb=500)
        writer.roll_up_days(T0 + timedelta(days=1))
        day = self.rollups(DAY)[(T0.replace(hour=0), "load")]
        self.assertEqual((day.avg, day.samples), (20.0, 2))
        self.assertEqual(
            self.rollups(DAY)[(T0.replace(hour=0), OK_METRIC)].samples, 3)

    def test_a_day_has_its_last_hour_when_polling_stopped(self):
        """The last hour of a day has no rollup when no poll came after
        it: the daily rollup sums it up first, and is complete."""
        late = T0.replace(hour=23, minute=10)
        self.poll(T0, load=10, free_mb=500)
        self.poll(late, load=50, free_mb=500)
        writer.roll_up_days(T0 + timedelta(days=1, hours=3, minutes=30))
        self.assertIn((late.replace(minute=0), "load"), self.rollups(HOUR))
        day = self.rollups(DAY)[(T0.replace(hour=0), "load")]
        self.assertEqual((day.max, day.samples), (50.0, 2))

    def test_the_days_and_the_history(self):
        for hour in range(0, 26):
            self.poll(T0 + timedelta(hours=hour), load=hour, free_mb=500)
        writer.roll_up_days(T0 + timedelta(days=2))
        day = self.rollups(DAY)[(T0.replace(hour=0), "load")]
        # 10:00 to 23:00 of the first day
        self.assertEqual((day.min, day.max, day.samples), (0.0, 13.0, 14))
        dev1 = registry.get("dev1")
        now = T0 + timedelta(hours=25)
        found = store.history(dev1, 3, now=now)
        self.assertEqual(found["period"], "sample")
        self.assertEqual([p["load"] for p in found["points"]],
                         [22.0, 23.0, 24.0, 25.0])
        found = store.history(dev1, 72, metric="free_mb", now=now)
        self.assertEqual(found["period"], HOUR)
        self.assertEqual(set(found["points"][0]), {"at", "ok", "free_mb"})
        found = store.history(dev1, 24 * 40, now=now + timedelta(days=1))
        self.assertEqual(found["period"], DAY)
        with self.assertRaises(ValueError):
            store.history(dev1, 3, metric="nothing")


class TestRetention(StatusCase):
    def test_old_samples_and_rollups_are_deleted(self):
        from mast.jobs import retention
        for days in (10, 0):
            at = T0 - timedelta(days=days)
            with mock.patch.object(commands, "_now", return_value=at):
                self.collect("dev1")
            with mock.patch.object(commands, "_now",
                                   return_value=at + timedelta(hours=1)):
                self.collect("dev1")
        counts = retention.prune(T0 + timedelta(hours=2), dry_run=True)
        self.assertEqual(counts["status_samples_days"], 2)
        retention.prune(T0 + timedelta(hours=2))
        with db.session(write=False) as session:
            self.assertEqual(session.scalar(
                select(func.count()).select_from(MonitorSample)), 2)
            # The daily rollups of the days that ended were made first
            self.assertTrue(session.scalar(
                select(func.count()).select_from(MonitorRollup).where(
                    MonitorRollup.period == DAY)))


class TestWhoReads(StatusCase):
    def setUp(self):
        super().setUp()
        registry.fleet_add("lab", "device", members=["dev1"])
        users.add("lab-viewer", "secret-password-1", [])
        permissions.add_set("lab-status", [
            {"path": "mast/core/read-status", "allow": ["r"],
             "scope": {"fleets": ["lab"]}}])
        permissions.add_group("lab-status", sets=["lab-status"])
        permissions.add_member("lab-status", "lab-viewer")
        users.add("viewer1", "secret-password-1", [])
        permissions.add_member("viewer", "viewer1")
        self.collect("dev1", "dev2")

    def as_user(self, name):
        return mock.patch.object(commands, "current_principal",
                                 return_value=principal_of(name))

    def test_the_targets_that_a_user_may_read(self):
        ids = {registry.get(n).id: n for n in ("dev1", "dev2", "bad1")}
        self.assertEqual({ids[i] for i in readable_targets(
            principal_of("lab-viewer"))}, {"dev1"})
        self.assertEqual({ids[i] for i in readable_targets(
            principal_of("viewer1"))}, {"dev1", "dev2", "bad1"})
        self.assertIsNone(readable_targets(None))

    def test_the_list_and_show_leave_out_the_others(self):
        with self.as_user("lab-viewer"):
            found = commands.list_status(commands.ListStatus())
            self.assertEqual([s["target"] for s in found.statuses], ["dev1"])
            commands.show_status(commands.TargetParams(target="dev1"))
            for name in ("dev2", "nothing"):
                # Said on standard error, with exit status 1
                for run in (
                        lambda: commands.show_status(
                            commands.TargetParams(target=name)),
                        lambda: commands.status_history(
                            commands.HistoryParams(target=name))):
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err), \
                            self.assertRaises(SystemExit) as exited:
                        run()
                    self.assertEqual(exited.exception.code, 1)
                    self.assertEqual(err.getvalue().strip(),
                                     "mast status: There is no target {}."
                                     .format(name))
            lines = commands.export_status(commands.ExportParams(
                since="2000-01-01")).text().splitlines()
            self.assertEqual({json.loads(x)["target"] for x in lines},
                             {"dev1"})
        with self.as_user("viewer1"):
            found = commands.list_status(commands.ListStatus())
            self.assertEqual([s["target"] for s in found.statuses],
                             ["bad1", "dev1", "dev2"])

    def test_the_filters_of_the_list(self):
        found = commands.list_status(commands.ListStatus(fleet="lab"))
        self.assertEqual([s["target"] for s in found.statuses], ["dev1"])
        found = commands.list_status(commands.ListStatus(health="unknown"))
        self.assertEqual([s["target"] for s in found.statuses], ["bad1"])
        with self.assertRaises(ValueError):
            commands.ListStatus(health="fine")

    def test_show_and_export(self):
        text = commands.show_status(
            commands.TargetParams(target="dev1")).text()
        self.assertIn("dev1: ok (device)", text)
        self.assertIn("Load: 10% (warn 80, critical 95)", text)
        found = commands.export_status(commands.ExportParams(
            since="2000-01-01", format="csv")).text()
        rows = list(csv.reader(io.StringIO(found)))
        self.assertEqual(rows[0], ["target", "at", "ok", "free_mb", "load"])
        self.assertEqual(sorted(r[0] for r in rows[1:]), ["dev1", "dev2"])

    def test_a_new_home_and_an_upgrade_let_a_viewer_read_every_status(self):
        from mast.jobs import schemas
        added = {"mast/core/read-status", "mast/core/list-status",
                 "mast/core/show-status", "mast/core/status-history",
                 "mast/core/export-status", "mast/core/list-monitoring"}
        self.assertLessEqual(added, {r.path for r in permissions.get_set(
            "mast-viewer").rules})
        # A home of rc2: back to 0007, with the viewer set of then
        from mast.testsuite.unit.test_mast_schemas import downgrade_core
        downgrade_core("0007", db.engine())
        with db.session() as session:
            rules = session.execute(text(
                "SELECT rules FROM permission_sets WHERE name = 'viewer'"
            )).scalar_one()
            if isinstance(rules, str):
                rules = json.loads(rules)
            self.assertFalse(added & {r["path"] for r in rules})
            # An admin may have changed the set: that is kept
            session.execute(text(
                "UPDATE permission_sets SET rules = :rules "
                "WHERE name = 'viewer'"), {"rules": json.dumps(
                    rules + [{"path": "mast/core/list-jobs",
                              "deny": ["x"]}])})
        schemas.upgrade(db.engine())
        rules = permissions.get_set("viewer").rules
        self.assertLessEqual(added, {r.path for r in rules})
        self.assertIn(("mast/core/list-jobs", ("x",)),
                      [(r.path, r.deny) for r in rules])
        status = [r for r in rules if r.path == "mast/core/read-status"]
        self.assertEqual(status[0].scope, {"all": True})
        self.assertEqual(readable_targets(principal_of("viewer1")),
                         {registry.get(n).id
                          for n in ("dev1", "dev2", "bad1")})


class TestAPollAsAJob(StatusCase):
    """A poll on the queue, as a schedule runs it: with a stored
    credential, which the runner opens for each target."""

    def setUp(self):
        super().setUp()
        import os
        import tempfile
        from mast.testsuite.unit.test_mast_credentials import role_users
        role_users(self)
        key_file = os.path.join(tempfile.mkdtemp(dir=self.tmp), "key")
        patcher = mock.patch("mast.jobs.config.credentials_key_file",
                             return_value=key_file)
        patcher.start()
        self.addCleanup(patcher.stop)
        registry.fleet_add("lab", "device", members=["dev1", "dev2"])

    def test_the_stored_credential_is_the_login_of_each_target(self):
        from mast.credentials import store as credentials
        from mast.jobs import queue, run_next
        from mast.jobs.models import SUCCEEDED
        from mast.testsuite.unit.test_mast_credentials import ADMIN
        credentials.create("poller", "reader", "right", "collect", ["lab"],
                           principal=ADMIN)
        job_id = queue.submit(commands.COMMAND, {
            "targets": ["lab"], "fleet": "lab", "credential": "poller"},
            principal=ADMIN, passive=True)
        self.assertEqual(run_next("w1"), job_id)
        info = queue.get(job_id)
        self.assertEqual(info.status, SUCCEEDED, info.error)
        self.assertEqual(sorted((c[0], c[1].username, c[1].stored)
                                for c in device_monitor.CALLS),
                         [("dev1", "reader", "poller"),
                          ("dev2", "reader", "poller")])
        with db.session(write=False) as session:
            latest = session.get(MonitorLatest, registry.get("dev1").id)
            self.assertEqual((latest.ok, latest.credential, latest.fleet),
                             (True, "poller", "lab"))
        # The password is in no job's parameters
        self.assertNotIn("right", json.dumps(self.raw_params(job_id)))


class MonitoringCase(StatusCase):
    """Fleets polled on a schedule, with a stored credential."""

    def setUp(self):
        super().setUp()
        import os
        import tempfile
        from mast.credentials import store as credentials
        from mast.testsuite.unit.test_mast_credentials import ADMIN, role_users
        role_users(self)
        key_file = os.path.join(tempfile.mkdtemp(dir=self.tmp), "key")
        patcher = mock.patch("mast.jobs.config.credentials_key_file",
                             return_value=key_file)
        patcher.start()
        self.addCleanup(patcher.stop)
        registry.fleet_add("prod", "device", members=["dev1", "dev2"])
        registry.fleet_add("lab", "device", members=["bad1"])
        credentials.create("poller", "reader", "right", "collect",
                           ["prod", "lab"], principal=ADMIN)
        self.admin = ADMIN

    def set(self, fleet="prod", who=None, **kwargs):
        from mast.status import monitoring
        kwargs.setdefault("every", 5)
        kwargs.setdefault("credential", "poller")
        return monitoring.set_polling(fleet, who or self.admin, **kwargs)


class TestMonitoringSettings(MonitoringCase):
    def test_any_fleet_name_gets_a_schedule(self):
        """A fleet name that a schedule name cannot hold (":", "@", "[",
        "]", more than 56 characters) still gets a schedule of its
        own."""
        from mast.credentials import store as credentials
        from mast.jobs import schedules
        from mast.status import monitoring
        names = ("lab:a@b[1]", "x" * 200)
        for name in names:
            registry.fleet_add(name, "device", members=["dev1"])
        credentials.rebind("poller", ["prod", "lab"] + list(names),
                           principal=self.admin)
        found = {monitoring.schedule_name(n) for n in names}
        self.assertEqual(len(found), 2)
        for name in names:
            setting = self.set(name)
            self.assertIsNone(setting.paused)
            schedule = schedules.get(monitoring.schedule_name(name))
            self.assertEqual(schedule.params["fleet"], name)
        self.assertEqual(monitoring.schedule_name("prod"), "monitor-prod")

    def test_a_schedule_of_another_kind_is_not_taken_over(self):
        from mast.jobs import schedules
        from mast.jobs.auth import SYSTEM
        from mast.status import monitoring
        schedules.add("monitor-prod", "conformance.greet", {}, "0 * * * *",
                      principal=SYSTEM)
        with self.assertRaisesRegex(monitoring.MonitoringError,
                                    "not the polling of the fleet prod"):
            self.set()
        self.assertEqual(schedules.get("monitor-prod").command,
                         "conformance.greet")

    def test_a_fleet_gets_a_schedule(self):
        from mast.jobs import schedules
        found = self.set(thresholds={"load": [50, 70]})
        self.assertEqual((found.fleet, found.every_minutes, found.credential,
                          found.owner, found.enabled, found.paused,
                          found.targets),
                         ("prod", 5, "poller", "alice", True, None, 2))
        schedule = schedules.get("monitor-prod")
        self.assertEqual((schedule.command, schedule.cron, schedule.run_as,
                          schedule.enabled),
                         ("core.collect-status", "*/5 * * * *", "alice",
                          True))
        self.assertEqual(schedule.params["fleet"], "prod")
        self.assertEqual(schedule.params["credential"], "poller")
        self.assertEqual(store.owners()["dev1"].thresholds,
                         {"load": [50.0, 70.0]})

    def test_a_change_keeps_what_is_not_given(self):
        from mast.jobs import schedules
        self.set(thresholds={"load": [50, 70]})
        found = self.set(every=1, credential=None,
                         thresholds={"free_mb": [None, 20]})
        self.assertEqual((found.every_minutes, found.credential),
                         (1, "poller"))
        self.assertEqual(found.thresholds, {"load": [50.0, 70.0],
                                            "free_mb": [None, 20.0]})
        self.assertEqual(schedules.get("monitor-prod").cron, "* * * * *")
        found = self.set(every=None, credential=None, enabled=False,
                         clear_thresholds=True)
        self.assertEqual((found.enabled, found.thresholds), (False, {}))
        self.assertFalse(schedules.get("monitor-prod").enabled)
        self.assertEqual(store.owners(), {})

    def test_the_timeout_of_its_schedule_stays(self):
        from mast.jobs import schedules
        from mast.jobs.auth import SYSTEM
        self.set()
        schedules.update("monitor-prod", principal=SYSTEM, params=dict(
            schedules.get("monitor-prod").params, timeout=90))
        self.set(every=10, credential=None)
        self.assertEqual(schedules.get("monitor-prod").params["timeout"], 90)

    def test_it_stops_when_its_credential_is_gone(self):
        """A credential that was removed: polling can still be stopped,
        and its settings are kept."""
        from mast.credentials import store as credentials
        from mast.jobs import schedules
        self.set(thresholds={"load": [50, 70]})
        credentials.delete_credential("poller", principal=self.admin)
        found = self.set(every=None, credential=None, enabled=False)
        self.assertEqual((found.enabled, found.credential, found.thresholds),
                         (False, "poller", {"load": [50.0, 70.0]}))
        self.assertFalse(schedules.get("monitor-prod").enabled)

    def test_what_is_refused(self):
        from mast.jobs import schedules
        from mast.status import monitoring
        for kwargs, said in (
                ({"every": 7}, "evenly spaced"),
                ({"every": None}, "Give how often"),
                ({"thresholds": {"nothing": [1, 2]}}, "no metric nothing"),
                ({"thresholds": {"load": [1]}}, "[warn, critical]"),
                ({"thresholds": {"load": ["a", 2]}}, "numbers"),
                ({"thresholds": {"load": [float("nan"), 2]}}, "finite"),
                ({"thresholds": {"load": [1, float("inf")]}}, "finite"),
                ({"thresholds": {"load": [90, 80]}}, "past its warning"),
                ({"thresholds": {"free_mb": [10, 100]}}, "past its warning")):
            with self.subTest(said=said):
                with self.assertRaisesRegex(monitoring.MonitoringError,
                                            said.replace("[", "\\[")):
                    self.set(**kwargs)
        with self.assertRaisesRegex(monitoring.MonitoringError, "no fleet"):
            self.set("nothing")
        registry.fleet_add("hosts", "host")
        with self.assertRaisesRegex(monitoring.MonitoringError,
                                    "reads the status of a host"):
            self.set("hosts")
        # A credential that is not bound to the fleet's targets
        registry.fleet_add("other", "device", members=["dev1"])
        from mast.credentials import store as credentials
        credentials.create("lab-only", "reader", "right", "collect",
                           ["lab"], principal=self.admin)
        with self.assertRaises(Exception):
            self.set("other", credential="lab-only")
        with self.assertRaises(schedules.UnknownSchedule):
            schedules.get("monitor-other")
        self.assertEqual(monitoring.list_settings(), [])

    def test_the_right_to_manage_a_fleet(self):
        from mast.jobs.auth import Forbidden, principal_of
        users.add("lab-admin", "secret-password-1", [])
        permissions.add_set("lab-monitoring", [
            {"path": "mast/core/manage-monitoring", "allow": ["w"],
             "scope": {"fleets": ["lab"]}},
            {"path": "mast/core/collect-status", "allow": ["x"],
             "scope": {"fleets": ["lab"]}},
            {"path": "mast/credentials/poller", "allow": ["x"],
             "scope": {"fleets": ["lab"]}}])
        permissions.add_group("lab-monitoring", sets=["lab-monitoring"])
        permissions.add_member("lab-monitoring", "lab-admin")
        who = principal_of("lab-admin")
        with self.assertRaisesRegex(Forbidden, "manage-monitoring"):
            self.set("prod", who=who)
        self.assertEqual(self.set("lab", who=who).owner, "lab-admin")

    def test_another_owner_needs_a_delegation(self):
        from mast.jobs.auth import Forbidden, principal_of
        self.set()
        users.add("helper", "secret-password-1", [])
        permissions.add_set("monitoring-all", [
            {"path": "mast/core/manage-monitoring", "allow": ["w"],
             "scope": {"all": True}}])
        permissions.add_group("monitoring-all", sets=["monitoring-all"])
        permissions.add_member("monitoring-all", "helper")
        with self.assertRaises(Forbidden):
            self.set(who=principal_of("helper"), every=1)
        self.assertEqual(store.owners()["dev1"].every_minutes, 5)

    def test_a_paused_owner_is_shown_and_a_new_admin_takes_over(self):
        from mast.jobs import queue, run_next, schedules
        from mast.jobs.auth import principal_of
        from mast.status import monitoring
        self.set()
        users.disable("alice")
        _, reason = schedules._fire(schedules.get("monitor-prod"))
        self.assertIn("Paused", reason)
        found = monitoring.list_settings()[0]
        self.assertIn("alice", found.paused)
        users.add("bob", "secret-password-1", ["admin"])
        found = self.set(who=principal_of("bob"), every=None,
                         credential=None)
        self.assertEqual((found.owner, found.paused), ("bob", None))
        self.assertEqual(schedules.get("monitor-prod").run_as, "bob")
        job_id, _ = schedules._fire(schedules.get("monitor-prod"))
        self.assertEqual(run_next("w1"), job_id)
        info = queue.get(job_id)
        self.assertEqual(info.status, "succeeded", info.error)
        self.assertTrue(info.passive)

    def test_a_scheduled_poll_reads_its_fleet(self):
        from mast.jobs import queue, run_next, schedules
        self.set("prod", every=5)
        self.set("lab", every=1)
        job_id, _ = schedules._fire(schedules.get("monitor-prod"))
        self.assertEqual(run_next("w1"), job_id)
        self.assertEqual(queue.get(job_id).status, "succeeded",
                         queue.get(job_id).error)
        self.assertEqual(sorted(c[0] for c in device_monitor.CALLS),
                         ["dev1", "dev2"])
        found = {s["target"]: s for s in store.statuses()}
        self.assertEqual((found["dev1"]["health"],
                          found["dev1"]["polled_by"]), ("ok", "prod"))
        self.assertEqual(found["bad1"]["health"], "unknown")
        # The Jobs page leaves the polls out with the jobs of schedules
        self.assertEqual(queue.list_jobs(scheduled=False), [])

    def test_remove(self):
        from mast.jobs import schedules
        from mast.status import monitoring
        self.set()
        monitoring.remove("prod", self.admin)
        self.assertEqual(monitoring.list_settings(), [])
        with self.assertRaises(schedules.UnknownSchedule):
            schedules.get("monitor-prod")
        with self.assertRaisesRegex(monitoring.MonitoringError, "not polled"):
            monitoring.remove("prod", self.admin)

    def test_the_commands(self):
        with mock.patch.object(commands, "current_principal",
                               return_value=self.admin):
            commands.set_monitoring(commands.SetMonitoring(
                fleet="prod", every=10, credential="poller",
                threshold=["load=60,", "free_mb=,5"]))
            found = commands.list_monitoring(commands.Params())
            self.assertEqual(found.rows[0][:6],
                             ["prod", "device", "on", "10", "poller", "2"])
            self.assertEqual(found.rows[0][6], "free_mb=,5 load=60,")
            commands.set_monitoring(commands.SetMonitoring(
                fleet="prod", disable=True))
            self.assertEqual(commands.list_monitoring(
                commands.Params()).rows[0][2], "off")
            commands.remove_monitoring(commands.FleetParams(fleet="prod"))
        for bad in (["load"], ["load=1"], ["load=a,b"]):
            with self.assertRaises(ValueError):
                commands.SetMonitoring(fleet="prod", threshold=bad)
        with self.assertRaises(ValueError):
            commands.SetMonitoring(fleet="prod", enable=True, disable=True)


class TestTheApi(WebCase):
    def let_list(self, user, *paths):
        """Let `user` see the fleet lab and its targets in the lists (P1:
        read-status alone shows nothing)."""
        name = user + "-lists"
        permissions.add_set(name, [
            {"path": "mast/core/" + path, "allow": ["r", "x"],
             "scope": {"fleets": ["lab"]}}
            for path in paths or ("list-targets", "list-fleets")])
        permissions.add_group(name, sets=[name])
        permissions.add_member(name, user)

    def setUp(self):
        super().setUp()
        for name in ("dev1", "dev2"):
            registry.add(name, "device")
        registry.fleet_add("lab", "device", members=["dev1"])
        commands.collect(commands.Collect(targets=["dev1", "dev2"],
                                          credentials=["admin:right"]))
        users.add("lab-viewer", PASSWORD, [])
        users.set_password("lab-viewer", PASSWORD)
        permissions.add_set("lab-status", [
            {"path": "mast/core/read-status", "allow": ["r"],
             "scope": {"fleets": ["lab"]}},
            *({"path": "mast/core/" + name, "allow": ["r", "x"]}
              for name in ("list-status", "show-status",
                           "status-history"))])
        permissions.add_group("lab-status", sets=["lab-status"])
        permissions.add_member("lab-status", "lab-viewer")

    def test_a_viewer_reads_every_status(self):
        self.login("viewer")
        found = self.client.get("/api/v1/status").get_json()
        self.assertEqual([s["target"] for s in found["statuses"]],
                         ["dev1", "dev2"])
        found = self.client.get("/api/v1/status/dev2").get_json()
        self.assertEqual(found["health"], "ok")
        found = self.client.get(
            "/api/v1/status/dev2/history?hours=2&metric=load").get_json()
        self.assertEqual(found["period"], "sample")
        self.assertEqual(found["points"][0]["load"], 10.0)

    def test_a_scoped_user_reads_only_its_targets(self):
        self.login("lab-viewer")
        found = self.client.get("/api/v1/status").get_json()
        self.assertEqual([s["target"] for s in found["statuses"]], ["dev1"])
        for path in ("/api/v1/status/dev2", "/api/v1/status/dev2/history",
                     "/api/v1/status/nothing"):
            self.assertEqual(self.client.get(path).status_code, 404, path)
        self.assertEqual(self.client.get("/api/v1/status/dev1")
                         .status_code, 200)

    def test_the_fleets_page_adds_a_fleet(self):
        # A user who may add a fleet gets Add a fleet, with the kinds and
        # the kind of the fleet shown chosen
        self.login("admin")
        text = self.client.get("/fleets/lab").get_data(as_text=True)
        self.assertIn('data-bs-target="#fleet-editor"', text)
        self.assertIn("data-new-fleet", text)
        self.assertIn('<option selected>device</option>', text)
        self.assertIn('data-complete="target" data-complete-many', text)
        # What it sends adds the fleet, with its members
        answer = self.client.post(
            "/api/v1/fleets", json={"name": "more", "kind": "device",
                                    "members": ["dev1"], "description": "",
                                    "production": False},
            headers={"X-CSRF-Token": self.token()})
        self.assertIn(answer.status_code, (200, 201), answer.get_data())
        self.assertEqual(registry.fleet_get("more").members, ["dev1"])
        # A viewer does not get it
        self.login("viewer")
        text = self.client.get("/fleets/lab").get_data(as_text=True)
        self.assertNotIn("data-new-fleet", text)
        self.assertNotIn("#fleet-editor", text)

    def test_the_fleets_page(self):
        from mast.status import network
        with db.session() as session:
            latest = session.get(MonitorLatest, registry.get("dev1").id)
            latest.detail = dict(latest.detail or {}, network=network.made(
                addresses=[{"interface": "eth0", "address": "10.0.0.5",
                            "prefix": 24},
                           {"interface": "lo", "address": "127.0.0.1",
                            "prefix": 8}],
                routes=[{"destination": "default", "gateway": "10.0.0.1",
                         "interface": "eth0"}],
                listening=[{"port": 22, "service": "<sshd>"}]))
        self.login("viewer")
        self.assertEqual(self.client.get("/fleets").location, "/fleets/lab")
        page = self.client.get("/fleets/lab")
        self.assertEqual(page.status_code, 200)
        text = page.get_data(as_text=True)
        self.assertIn("js/fleet-page.js", text)
        self.assertIn('data-fleet-choice', text)
        self.assertIn('data-target="dev1"', text)
        # dev2 is in no fleet
        self.assertNotIn('data-target="dev2"', text)
        # Each metric over the members
        self.assertIn('data-tab-panel="metrics"', text)
        # The network of the members, escaped, without loopback
        self.assertIn("10.0.0.5/24", text)
        self.assertNotIn("127.0.0.1/8", text)
        self.assertIn("&lt;sshd&gt;", text)
        self.assertIn("1 of 1", text)
        self.assertEqual(self.client.get("/fleets/nothing").status_code, 404)
        # The charts: a line for each member whose status one may read
        self.assertIn('data-fleet-charts="lab"', text)
        found = self.client.get("/api/v1/fleets/lab/history?hours=2")
        self.assertEqual(found.status_code, 200, found.get_json())
        found = found.get_json()
        self.assertEqual((found["fleet"], found["hours"], found["period"]),
                         ("lab", 2, "sample"))
        self.assertEqual([s["target"] for s in found["series"]], ["dev1"])
        self.assertEqual(found["series"][0]["points"][0]["load"], 10.0)
        load = next(m for m in found["metrics"] if m["name"] == "load")
        self.assertFalse(load["mixed"])
        for path, code in (("/api/v1/fleets/nothing/history", 404),
                           ("/api/v1/fleets/lab/history?hours=0", 422),
                           ("/api/v1/fleets/lab/history?hours=x", 422)):
            self.assertEqual(self.client.get(path).status_code, code, path)
        # Before its first poll and inventory, the parts that a refresh
        # fills are there
        registry.add("dev3", "device")
        registry.fleet_add("new", "device", members=["dev3"])
        text = self.client.get("/fleets/new").get_data(as_text=True)
        # The view is there, and says that there is nothing yet
        self.assertIn("No metrics yet", text)
        for part in ("fleet-metrics", "fleet-rows"):
            self.assertIn('data-refresh="{}"'.format(part), text)
        # A user who sees the Crypto page gets its panel (which loads
        # itself) in the Crypto view, not the summary of the fleet
        self.assertIn('data-scope-crypto data-targets="dev3" '
                      'data-run-on="new"', text)
        self.assertNotIn('data-refresh="fleet-crypto"', text)
        self.assertEqual(self.client.get("/fleets?fleet=lab").location,
                         "/fleets/lab")
        # Reading the status of a fleet's targets does not show the
        # fleet (P1): a rule on list-fleets scoped to it does
        self.login("lab-viewer")
        self.assertEqual(self.client.get("/fleets/lab").status_code, 404)
        self.let_list("lab-viewer")
        page = self.client.get("/fleets/lab")
        self.assertEqual(page.status_code, 200)
        self.assertIn('data-target="dev1"', page.get_data(as_text=True))
        # A fleet that a rule covers, with no member that the user sees
        registry.fleet_add("other", "device", members=["dev2"])
        permissions.add_rule("lab-viewer-lists", {
            "path": "mast/core/list-fleets", "allow": ["x"],
            "scope": {"fleets": ["other"]}})
        text = self.client.get("/fleets/other").get_data(as_text=True)
        self.assertNotIn('data-target="dev2"', text)
        self.assertIn("No member that you may see.", text)

    def test_bad_arguments(self):
        self.login("viewer")
        for path in ("/api/v1/status?health=fine",
                     "/api/v1/status/dev1/history?hours=0",
                     "/api/v1/status/dev1/history?hours=x",
                     "/api/v1/status/dev1/history?metric=nothing"):
            self.assertEqual(self.client.get(path).status_code, 422, path)

    def test_the_settings_of_the_fleets(self):
        import os
        import tempfile
        from mast.credentials import store as credentials
        from mast.jobs.auth import Principal
        key_file = os.path.join(tempfile.mkdtemp(dir=self.tmp), "key")
        patcher = mock.patch("mast.jobs.config.credentials_key_file",
                             return_value=key_file)
        patcher.start()
        self.addCleanup(patcher.stop)
        credentials.create("poller", "reader", "right", "collect", ["lab"],
                           principal=Principal("admin"))
        self.login("admin")
        answer = self.client.put("/api/v1/monitoring/lab", json={
            "every": 5, "credential": "poller",
            "thresholds": {"load": [50, 60]}},
            headers={"X-CSRF-Token": self.token()})
        self.assertEqual(answer.status_code, 200, answer.get_json())
        self.assertEqual(answer.get_json()["owner"], "admin")
        for body, code in (({"every": "5"}, 422), ({"every": 7}, 422),
                           ({"enabled": "no"}, 422),
                           ({"thresholds": [1]}, 422)):
            self.assertEqual(self.client.put(
                "/api/v1/monitoring/lab", json=body,
                headers={"X-CSRF-Token": self.token()}).status_code, code,
                body)
        self.assertEqual(self.client.put(
            "/api/v1/monitoring/nothing", json={"every": 5},
            headers={"X-CSRF-Token": self.token()}).status_code, 404)
        found = self.client.get("/api/v1/monitoring").get_json()
        self.assertEqual([s["fleet"] for s in found["settings"]], ["lab"])
        self.assertEqual(found["settings"][0]["credential"], "poller")
        self.login("viewer")
        found = self.client.get("/api/v1/monitoring")
        self.assertEqual(found.status_code, 200)
        # Not one whose polling the viewer may change: no credential
        self.assertIsNone(found.get_json()["settings"][0]["credential"])
        # Nor a fleet that the user does not see
        self.login("lab-viewer")
        permissions.add_rule("lab-status", {
            "path": "mast/core/list-monitoring", "allow": ["x"]})
        self.assertEqual(self.client.get("/api/v1/monitoring").get_json()[
            "settings"], [])
        self.let_list("lab-viewer", "list-fleets")
        self.assertEqual([s["fleet"] for s in self.client.get(
            "/api/v1/monitoring").get_json()["settings"]], ["lab"])
        self.login("viewer")
        self.assertEqual(self.client.put(
            "/api/v1/monitoring/lab", json={"every": 1},
            headers={"X-CSRF-Token": self.token()}).status_code, 403)
        self.login("admin")
        self.assertEqual(self.client.delete(
            "/api/v1/monitoring/lab",
            headers={"X-CSRF-Token": self.token()}).status_code, 204)
        self.assertEqual(self.client.delete(
            "/api/v1/monitoring/lab",
            headers={"X-CSRF-Token": self.token()}).status_code, 404)

    def test_the_lists_of_a_scoped_user(self):
        """The API and the command line list only the targets and fleets
        that a rule on list-targets and list-fleets shows (P1)."""
        import mast.status
        from mast.registry import cli
        registry.fleet_add("other", "device", members=["dev1", "dev2"])
        self.login("lab-viewer")
        self.let_list("lab-viewer")
        found = self.client.get("/api/v1/targets").get_json()["targets"]
        self.assertEqual([t["name"] for t in found], ["dev1"])
        found = self.client.get("/api/v1/fleets").get_json()["fleets"]
        self.assertEqual([(f["name"], f["members"]) for f in found],
                         [("lab", ["dev1"])])
        with mock.patch.object(mast.status, "current_principal",
                               return_value=principal_of("lab-viewer")):
            self.assertEqual([r[0] for r in cli.list_targets(
                cli.ListTargets()).rows], ["dev1"])
            self.assertEqual([(r[0], r[3]) for r in cli.fleet_list(
                cli.Params()).rows], [("lab", "dev1")])
            with self.assertRaises(SystemExit):
                cli.show(cli.NameParams(name="dev2"))
        self.login("viewer")
        found = self.client.get("/api/v1/fleets").get_json()["fleets"]
        self.assertEqual([(f["name"], f["members"]) for f in found],
                         [("lab", ["dev1"]), ("other", ["dev1", "dev2"])])

    def test_the_admin_page(self):
        self.login("admin")
        page = self.client.get("/admin/monitoring")
        self.assertEqual(page.status_code, 200)
        self.assertIn("admin-monitoring.js", page.get_data(as_text=True))
        found = self.client.get("/api/v1/monitoring").get_json()
        self.assertIn(5, found["intervals"])
        (device,) = [m for m in found["monitors"]
                     if "device" in m["kinds"]]
        self.assertEqual([m["name"] for m in device["metrics"]],
                         ["load", "free_mb"])
        index = found["monitors"].index(device)
        self.assertEqual(found["monitor_of_kind"]["device"], index)
        self.assertNotIn("host", found["monitor_of_kind"])
        # A kind that extends another is read by its monitor: the page
        # shows its metrics
        real = plugins.monitor_of
        with mock.patch.object(plugins, "monitor_of", lambda kind: real(
                "device" if kind == "host" else kind)):
            found = self.client.get("/api/v1/monitoring").get_json()
        self.assertEqual(found["monitor_of_kind"]["host"], index)

    def test_the_status_pages(self):
        self.login("viewer")
        page = self.client.get("/targets")
        self.assertEqual(page.status_code, 200)
        text = page.get_data(as_text=True)
        self.assertIn("js/target-list.js", text)
        # The health of each target, and the filter by health
        self.assertIn('data-target="dev2" data-health="ok"', text)
        self.assertIn('data-health-filter="problems"', text)
        # Its values, as people read them
        from mast.web.pages.targets import rows
        from mast.jobs.auth import principal_of
        found = {r["name"]: r for r in rows(principal_of("viewer"))}
        self.assertIn("10", found["dev2"]["readings"])
        self.assertNotIn("built-in method", text)
        page = self.client.get("/targets/dev2")
        self.assertEqual(page.status_code, 200)
        text = page.get_data(as_text=True)
        self.assertIn("mast-health-ok", text)
        self.assertIn("js/status-target.js", text)
        # The panel of the plugin, and its facts
        self.assertIn("<p>Polled 1 times</p>", text)
        # A fact by its readable label, with its raw name and value on hover
        self.assertIn('<dt>Version</dt><dd><span title="version: 1.0">'
                      '1.0</span></dd>', text)
        self.assertEqual(self.client.get("/targets/nothing").status_code, 404)
        # The Overview counts the health, and links to the targets of each
        text = self.client.get("/overview").get_data(as_text=True)
        self.assertIn('href="/targets?health=ok"', text)
        self.assertIn("every target is ok", text)
        # The old addresses lead to the new pages
        self.assertEqual(self.client.get("/status").location, "/targets")
        self.assertEqual(self.client.get("/status/dev2").location,
                         "/targets/dev2")
        # A user who may only read the status of some targets sees no
        # target in the lists (P1)
        self.login("lab-viewer")
        page = self.client.get("/targets")
        self.assertEqual(page.status_code, 200)
        self.assertIn("data-no-targets", page.get_data(as_text=True))
        self.assertEqual(self.client.get("/targets/dev1").status_code, 404)
        # With list-targets scoped to their fleet, those
        self.let_list("lab-viewer", "list-targets")
        text = self.client.get("/targets").get_data(as_text=True)
        self.assertIn('data-target="dev1"', text)
        self.assertNotIn('data-target="dev2"', text)
        self.assertEqual(self.client.get("/targets/dev2").status_code, 404)
        self.assertEqual(self.client.get("/targets/dev1").status_code, 200)

    def test_the_overview_lists_the_certificates_that_expire(self):
        from datetime import datetime, timezone
        from mast.web.pages.overview import _expiring
        now = datetime(2026, 12, 3, tzinfo=timezone.utc)
        rows = [{"name": name, "crypto": {"nearest_expiry": {
            "name": name + "-cert", "not_after": when}}}
            for name, when in (("soon", "2026-12-20T00:00:00+00:00"),
                               ("later", "2027-06-01T00:00:00+00:00"),
                               ("gone", "2026-11-01T00:00:00+00:00"))]
        rows.append({"name": "none", "crypto": None})
        found = _expiring(rows, now)
        self.assertEqual([item["target"] for item in found], ["gone", "soon"])
        self.assertTrue(found[0]["expired"])
        self.assertFalse(found[1]["expired"])

    def test_the_page_of_a_target_shows_its_network(self):
        from mast.status import network
        found = network.made(
            addresses=[{"interface": "eth0", "address": "10.0.0.5",
                        "prefix": 24}],
            routes=[{"destination": "default", "gateway": "10.0.0.1",
                     "interface": "eth0", "metric": 100}],
            listening=[{"port": 5550, "service": "<default>/xml-mgmt"}])
        with db.session() as session:
            latest = session.get(MonitorLatest, registry.get("dev2").id)
            latest.detail = dict(latest.detail or {}, network=found)
        self.login("viewer")
        text = self.client.get("/targets/dev2").get_data(as_text=True)
        self.assertIn('data-tab-panel="network"', text)
        for part in ("10.0.0.5/24", "0.0.0.0/0", "10.0.0.1", "5550"):
            self.assertIn(part, text)
        # What the target says is text, not markup
        self.assertIn("&lt;default&gt;/xml-mgmt", text)
        # A target whose monitor reads no network has no such part
        self.assertNotIn('data-tab-panel="network"', self.client.get(
            "/targets/dev1").get_data(as_text=True))

    def test_a_panel_that_fails_is_left_out(self):
        self.login("viewer")
        with mock.patch.object(device_monitor, "panel",
                               side_effect=RuntimeError("broken")):
            page = self.client.get("/targets/dev1")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn("Polled 1 times", page.get_data(as_text=True))

    def test_the_targets_page_shows_the_health(self):
        from mast.web.pages.targets import overview
        from mast.jobs.auth import principal_of
        rows = {r["name"]: r for r in overview(principal_of("viewer"))}
        self.assertEqual(rows["dev1"]["status"][0]["provider"], "core")
        self.assertEqual(rows["dev1"]["status"][0]["summary"], "ok")
        rows = {r["name"]: r for r in overview(principal_of("lab-viewer"))}
        self.assertNotIn("core", [s["provider"]
                                  for s in rows.get("dev2", {}).get(
                                      "status", [])])

    def test_the_fleet_controls_follow_the_rights(self):
        self.login("admin")
        html = self.client.get("/targets").get_data(as_text=True)
        # Rows can be selected, and the action bar and the Fleets drawer
        # are there
        self.assertIn("selectable", html)
        self.assertIn('data-actions-for="targets"', html)
        self.assertIn("data-fleet-editor", html)
        self.assertIn('data-may-update="1"', html)
        # Each row says which kinds it is, for the fleets it may join
        self.assertIn('data-target="dev1"', html)
        self.assertIn('data-is-a="device"', html)
        self.client.get("/logout")
        # A viewer of core alone runs no command of a plugin
        permissions.grant("viewer", "mast-viewer", providers=[])
        self.login("viewer")
        html = self.client.get("/targets").get_data(as_text=True)
        self.assertNotIn('data-actions-for="targets"', html)
        self.assertNotIn('data-may-update="1"', html)

    def test_without_the_right_to_list(self):
        users.add("nobody", PASSWORD, [])
        users.set_password("nobody", PASSWORD)
        self.login("nobody")
        self.assertEqual(self.client.get("/api/v1/status").status_code, 403)


if __name__ == "__main__":
    unittest.main()


class TestFleetSummaries(unittest.TestCase):
    """What the Fleets page says of the members of a fleet."""

    def test_each_metric_over_the_members(self):
        from mast.web.pages.fleets import metric_summary

        def status(name, load, free):
            return {"target": name, "metrics": [
                {"name": "load", "title": "Load", "unit": "", "value": load,
                 "warn": 50, "critical": 90, "lower_is_worse": False},
                {"name": "free", "title": "Free", "unit": "MB",
                 "value": free, "warn": 100, "critical": 10,
                 "lower_is_worse": True}]}
        found = metric_summary([status("a", 10, 500), status("b", 60, 50),
                                status("c", None, 5)])
        load, free = found
        self.assertEqual((load["count"], load["min"], load["max"],
                          load["avg"], load["worst"], load["health"]),
                         (2, 10.0, 60.0, 35.0, "b", "warn"))
        # Lower is worse: the worst is the lowest
        self.assertEqual((free["worst"], free["health"]), ("c", "critical"))
        self.assertEqual((load["warn"], load["critical"], load["mixed"]),
                         (50, 90, False))
        self.assertEqual(metric_summary([]), [])

    def test_members_polled_with_other_thresholds(self):
        """Each member against the thresholds of the fleet that polls it:
        b is critical at 60 with its own critical 50, though a, with a
        critical of 90, has the higher value."""
        from mast.web.pages.fleets import metric_summary

        def status(name, load, warn, critical):
            return {"target": name, "metrics": [
                {"name": "load", "title": "Load", "unit": "", "value": load,
                 "warn": warn, "critical": critical,
                 "lower_is_worse": False}]}
        (load,) = metric_summary([status("a", 80, 70, 90),
                                  status("b", 60, 40, 50)])
        self.assertEqual((load["worst"], load["health"]), ("b", "critical"))
        self.assertEqual((load["warn"], load["critical"], load["mixed"]),
                         (None, None, True))

    def test_the_network_of_the_members(self):
        from mast.status import network
        from mast.web.pages.fleets import network_summary
        a = network.made(
            listening=[{"port": 443, "service": "web"}, {"port": 22}],
            routes=[{"destination": "default", "gateway": "10.0.0.1",
                     "interface": "eth0"}],
            addresses=[{"interface": "eth0", "address": "10.0.0.5"},
                       {"interface": "lo", "address": "::1"}])
        b = network.made(
            listening=[{"port": 443, "service": "api"}],
            routes=[{"destination": "default", "gateway": "10.0.0.2",
                     "interface": "eth0"}])
        found = network_summary({"a": a, "b": b, "c": network.failed("no")},
                                ["a", "b", "c", "d"])
        ports = {p["port"]: p for p in found["listening"]}
        self.assertEqual(ports[443]["members"], ["a", "b"])
        self.assertEqual(ports[443]["services"], ["api", "web"])
        # c was read too (it failed): 443 is not on every member
        self.assertFalse(ports[443]["everywhere"])
        self.assertEqual(ports[22]["members"], ["a"])
        self.assertEqual([r["gateway"] for r in found["routes"]],
                         ["10.0.0.1", "10.0.0.2"])
        self.assertEqual([a["address"] for a in found["addresses"]],
                         ["10.0.0.5"])
        self.assertEqual(found["missing"], ["d"])
        self.assertEqual(found["errors"], {"c": "no"})
        self.assertEqual(found["total"], 4)
