# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Tests for the setup of a target (mast.onboarding), its JSON routes
(mast.web.onboarding) and the tasks of a kind (mast.plugins.Task), with
the kinds of the conformance plugin: a device has a setup, an index and
a backup task; a host has none.
"""
from unittest import mock

from mast import onboarding, permissions, plugins, registry
from mast.auth import users
from mast.credentials import store
from mast.jobs import schedules
from mast.jobs.auth import SYSTEM, Forbidden
from mast.plugins import Kind, Task
from mast.testsuite.conformance.commands import PASSWORD as DEVICE_PASSWORD
from mast.testsuite.unit.test_mast_jobs import SqliteCase
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase
from mast.web import onboarding as web_onboarding


def _states(steps):
    return {step["id"]: step["state"] for step in steps}


class TestTasks(SqliteCase):

    def test_the_tasks_of_a_kind(self):
        self.assertEqual([t.command for t in plugins.tasks_of("device", "setup")],
                         ["conformance.add-item"])
        self.assertEqual([t.command for t in plugins.tasks_of("device", "backup")],
                         ["conformance.backup"])
        self.assertEqual(plugins.tasks_of("host", "index"), [])

    def test_values_give_tuples_as_lists(self):
        task = Task("backup", "acme.backup", params=(("Domain", ("all-domains",)),
                                                     ("comment", "nightly")))
        self.assertEqual(task.values(), {"Domain": ["all-domains"], "comment": "nightly"})

    def test_bad_tasks_are_refused(self):
        for tasks, words in (
                (Task("backup", "acme.backup"), "tuple of mast.plugins.Task"),
                (("acme.backup",), "tuple of mast.plugins.Task"),
                ((Task("cleanup", "acme.cleanup"),), "role 'cleanup'"),
                ((Task("backup", "backup"),), "not the id of a command"),
                ((Task("backup", "acme.backup"), Task("backup", "acme.backup")), "twice"),
                ((Task("backup", "acme.backup", params={"a": 1}),), "(name, value) pairs")):
            with self.subTest(tasks=tasks):
                self.assertIn(words, plugins._schema_problem(Kind("acme", "Acme", tasks=tasks)))
        self.assertIsNone(plugins._schema_problem(Kind("acme", "Acme", tasks=(
            Task("backup", "acme.backup"), Task("backup", "acme.secure-backup", "Secure"),
            Task("index", "acme.index")))))


class TestTheTasksOfThePlugins(SqliteCase):

    def test_each_task_is_a_command_that_takes_its_params(self):
        """The tasks of the installed plugins (Linux, DataPower and the
        conformance plugin) name commands that are jobs, whose model
        takes the targets, a stored credential and the params of the
        task."""
        from mast.jobs import registry as commands
        seen = 0
        for name, kind in plugins.kinds().items():
            for task in kind.tasks:
                with self.subTest(kind=name, task=task.command):
                    found, field = onboarding._target_field(task.command)
                    self.assertTrue(getattr(found, "queued", True))
                    if task.role == "restore":
                        # It takes the backup in an upload option
                        from mast.cli import params as cli_params
                        self.assertIn("upload", [
                            spec.widget for spec in
                            cli_params.options(found.model)])
                        seen += 1
                        continue
                    login = {"credentials": ["root:secret"]} if task.role == "setup" \
                        else {"credential": "a-credential"}
                    if "user" in found.model.model_fields:
                        login["user"] = "mast"
                    found.model(**dict(task.values(), **{field: ["t1"]}, **login))
                    seen += 1
        self.assertGreaterEqual(seen, 3)
        self.assertTrue(commands)


class OnboardingCase(SqliteCase):

    def setUp(self):
        super().setUp()
        registry.add("dp1", "device", "10.0.0.1")
        registry.add("dp2", "device", "10.0.0.2")
        registry.add("web1", "host", "10.0.0.7")
        registry.fleet_add("lab", "device", members=["dp1"])
        store.create("lab-read", "reader", password=DEVICE_PASSWORD, bindings=["lab"])


class TestChecklist(OnboardingCase):

    def test_a_new_target(self):
        states = _states(onboarding.checklist("dp2", SYSTEM))
        self.assertEqual(states, {
            "identity": "todo", "credential": "todo", "test": "todo", "setup": "todo",
            "fleet": "todo", "monitoring": "todo", "index": "todo", "crypto": "todo",
            "endpoints": "optional", "backup": "optional", "access": "info"})

    def test_what_its_kind_does_not_have_is_not_needed(self):
        states = _states(onboarding.checklist("web1", SYSTEM))
        for step in ("setup", "monitoring", "index", "backup"):
            self.assertEqual(states[step], "not-needed", step)

    def test_a_target_in_a_fleet_with_schedules(self):
        onboarding.schedule("dp1", "index", SYSTEM, "lab", "lab-read")
        onboarding.schedule("dp1", "backup", SYSTEM, "lab", "lab-read")
        onboarding.crypto_schedule("dp1", SYSTEM, "lab-read")
        steps = {s["id"]: s for s in onboarding.checklist("dp1", SYSTEM)}
        self.assertEqual(steps["credential"]["state"], "done")
        self.assertEqual(steps["credential"]["credentials"], ["lab-read"])
        self.assertEqual(steps["fleet"]["state"], "done")
        for step, schedule in (("index", "index-lab"), ("backup", "backup-lab"),
                               ("crypto", "crypto-inventory-lab-read")):
            self.assertEqual(steps[step]["state"], "covered", step)
            self.assertIn(schedule, steps[step]["by"])
        # A target added to the fleet later is covered too
        registry.fleet_set_members("lab", ["dp1", "dp2"])
        store.rebind("lab-read", ["lab"])
        states = _states(onboarding.checklist("dp2", SYSTEM))
        self.assertEqual((states["index"], states["backup"], states["crypto"]),
                         ("covered", "covered", "covered"))

    def test_a_schedule_whose_credential_is_not_bound_to_it(self):
        """The queue refuses the job of a fleet if one member is not bound
        to its credential: such a schedule does not cover that member,
        and the step says why, until the credential is bound to it."""
        from mast.status import monitoring
        store.rebind("lab-read", ["dp1"])
        onboarding.schedule("dp1", "index", SYSTEM, "lab", "lab-read")
        monitoring.set_polling("lab", SYSTEM, every=5, credential="lab-read", enabled=True)
        registry.fleet_set_members("lab", ["dp1", "dp2"])
        steps = {s["id"]: s for s in onboarding.checklist("dp2", SYSTEM)}
        for step in ("index", "monitoring"):
            self.assertEqual(steps[step]["state"], "todo", step)
            self.assertIn("not bound", steps[step]["detail"])
        self.assertEqual(steps["index"]["by"], [])
        # The wizard does not make another one like it
        with self.assertRaises(onboarding.OnboardingError) as caught:
            onboarding.schedule("dp2", "index", SYSTEM, "lab", "lab-read")
        self.assertIn("Bind lab-read to the fleet", str(caught.exception))
        # Bound: covered
        store.rebind("lab-read", ["dp1", "dp2"])
        states = _states(onboarding.checklist("dp2", SYSTEM))
        self.assertEqual((states["index"], states["monitoring"]), ("covered", "covered"))

    def test_a_login_test_counts_for_the_secret_that_it_tested(self):
        from mast.jobs import db, queue
        from mast.jobs.models import Job
        job = queue.submit("conformance.check-credentials", {"appliances": ["dp1"], "credential": "lab-read"})
        with db.session() as session:
            session.get(Job, job).status = "succeeded"
        store.record_test("lab-read", True, appliance="dp1", job_id=job)
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["test"], "done")
        # A new secret clears the test
        store.replace_secret("lab-read", password=DEVICE_PASSWORD)
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["test"], "todo")
        # A new credential of the same name is not the one tested
        store.record_test("lab-read", True, appliance="dp1")
        store.delete_credential("lab-read")
        store.create("lab-read", "reader", password=DEVICE_PASSWORD, bindings=["lab"])
        store.record_test("lab-read", True, appliance="dp1")
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["test"], "todo")

    def test_an_exclusion_is_read_without_case(self):
        store.rebind("lab-read", ["lab", "dp2"])
        schedules.add("crypto-inventory-lab-read", "core.crypto-inventory",
                      {"credential": "lab-read", "exclude": ["DP1 "]}, "0 2 * * *")
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["crypto"], "todo")
        info = onboarding.crypto_schedule("dp1", SYSTEM, "lab-read")
        self.assertEqual(info.params.get("exclude") or [], [])
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["crypto"], "covered")

    def test_a_setup_for_a_user_counts_for_that_user(self):
        """A setup that takes --user (the root helper of Linux) counts
        only for the users of the credentials bound to the target."""
        from pydantic import BaseModel
        from mast.jobs import db, queue
        from mast.jobs.models import Job

        class Model(BaseModel):
            appliances: list[str]
            user: str
        command = mock.Mock(model=Model)
        job = queue.submit("conformance.add-item", {"appliances": ["dp1"], "credentials": ["root:x"]})
        with db.session() as session:
            found = session.get(Job, job)
            found.status = "succeeded"
            found.params = dict(found.params, user="reader")
        with mock.patch.object(onboarding, "_target_field", return_value=(command, "appliances")):
            self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["setup"], "done")
            store.create("lab-ops", "operator", password=DEVICE_PASSWORD, bindings=["dp1"])
            self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["setup"], "todo")

    def test_a_disabled_schedule_covers_nothing(self):
        onboarding.schedule("dp1", "index", SYSTEM, "lab", "lab-read")
        schedules.update("index-lab", enabled=False)
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["index"], "todo")

    def test_jobs_count_for_the_targets_that_they_ran_on(self):
        """A setup that ran counts for the members of the fleet of that
        time, and not for a new target of the same name."""
        from mast.jobs import db, queue
        from mast.jobs.models import Job
        job = queue.submit("conformance.add-item", {"appliances": ["lab"], "credentials": ["root:x"]})
        with db.session() as session:
            session.get(Job, job).status = "succeeded"
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["setup"], "done")
        registry.fleet_set_members("lab", ["dp1", "dp2"])
        self.assertEqual(_states(onboarding.checklist("dp2", SYSTEM))["setup"], "todo")
        registry.remove("dp1")
        registry.add("dp1", "device", "10.0.0.9")
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["setup"], "todo")

    def test_left(self):
        steps = onboarding.checklist("dp1", SYSTEM)
        self.assertIn("identity", onboarding.left(steps))
        self.assertNotIn("fleet", onboarding.left(steps))
        self.assertNotIn("endpoints", onboarding.left(steps))

    def test_what_a_user_may_do(self):
        users.add("viewer", PASSWORD, ["viewer"], temporary=False)
        from mast.jobs.auth import Principal
        steps = {s["id"]: s for s in onboarding.checklist("dp1", Principal("viewer"))}
        self.assertFalse(steps["identity"]["may"])
        self.assertFalse(steps["index"]["may"])


    def test_a_paused_polling_covers_nothing(self):
        from mast.status import monitoring
        monitoring.set_polling("lab", SYSTEM, every=5, credential="lab-read", enabled=True)
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["monitoring"], "covered")
        schedules.update(monitoring.schedule_name("lab"), enabled=False)
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["monitoring"], "todo")

    def test_endpoints_that_a_user_may_not_see(self):
        from mast.jobs.auth import Principal
        onboarding.add_endpoints("dp1", [443], SYSTEM)
        users.add("carol", PASSWORD, [], temporary=False)
        permissions.add_set("carol", [{"path": "mast/core/list-targets", "allow": ["x"],
                                       "scope": {"targets": ["dp1"]}}])
        permissions.add_group("carol", sets=["carol"])
        permissions.add_member("carol", "carol")
        step = {s["id"]: s for s in onboarding.checklist("dp1", Principal("carol"))}["endpoints"]
        self.assertEqual((step["state"], step["endpoints"]), ("optional", []))
        self.assertNotIn("dp1-tls-443", step["detail"])
        step = {s["id"]: s for s in onboarding.checklist("dp1", SYSTEM)}["endpoints"]
        self.assertEqual(step["endpoints"], ["dp1-tls-443"])

    def test_credentials_that_a_user_may_not_see(self):
        """Who may not list the store sees only the names of the
        credentials that they may use; the others are counted."""
        from mast.jobs.auth import Principal
        store.create("lab-ops", "operator", password=DEVICE_PASSWORD, bindings=["lab"])
        users.add("bob", PASSWORD, [], temporary=False)
        permissions.add_set("bob", [{"path": "mast/credentials/lab-ops", "allow": ["x"],
                                     "scope": {"all": True}}])
        permissions.add_group("bob", sets=["bob"])
        permissions.add_member("bob", "bob")
        steps = {s["id"]: s for s in onboarding.checklist("dp1", Principal("bob"))}
        self.assertEqual(steps["credential"]["state"], "done")
        self.assertEqual(steps["credential"]["credentials"], ["lab-ops"])
        self.assertNotIn("lab-read", steps["credential"]["detail"])
        self.assertIn("1 that you may not use", steps["credential"]["detail"])
        self.assertEqual(onboarding._bound_user(registry.get("dp1"), Principal("bob")), "operator")


class TestSchedules(OnboardingCase):

    def test_the_index_of_a_fleet(self):
        info = onboarding.schedule("dp1", "index", SYSTEM, "lab", "lab-read")
        self.assertEqual((info.name, info.command, info.cron),
                         ("index-lab", "conformance.list-items", onboarding.DEFAULT_CRON["index"]))
        self.assertEqual(info.params["appliances"], ["lab"])
        self.assertEqual(info.params["credential"], "lab-read")
        # Again: changed and enabled, not a second one
        schedules.update("index-lab", enabled=False)
        info = onboarding.schedule("dp1", "index", SYSTEM, "lab", "lab-read", cron="0 4 * * *")
        self.assertEqual((info.cron, info.enabled), ("0 4 * * *", True))
        self.assertEqual(len(schedules.list_schedules()), 1)

    def test_the_params_of_a_task(self):
        task = Task("backup", "conformance.backup", params=(("out_dir", "var/backups/x"),))
        with mock.patch.object(plugins, "tasks_of", return_value=[task]):
            info = onboarding.schedule("dp1", "backup", SYSTEM, "lab", "lab-read")
        self.assertEqual(info.name, "backup-lab")

    def test_more_than_one_task_of_a_role(self):
        tasks = [Task("backup", "conformance.backup"), Task("backup", "conformance.list-items")]
        with mock.patch.object(plugins, "tasks_of", return_value=tasks):
            first = onboarding.schedule("dp1", "backup", SYSTEM, "lab", "lab-read")
            second = onboarding.schedule("dp1", "backup", SYSTEM, "lab", "lab-read",
                                         command="conformance.list-items")
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.schedule("dp1", "backup", SYSTEM, "lab", "lab-read",
                                    command="conformance.hold")
        self.assertEqual((first.name, first.command), ("backup-backup-lab", "conformance.backup"))
        self.assertEqual((second.name, second.command), ("backup-list-items-lab", "conformance.list-items"))

    def test_a_schedule_without_the_params_of_the_task_does_not_cover_it(self):
        task = Task("backup", "conformance.backup", params=(("out_dir", "var/backups/all"),))
        with mock.patch.object(plugins, "tasks_of", side_effect=lambda kind, role: [task] if role == "backup" else []):
            schedules.add("backup-lab", "conformance.backup",
                          {"appliances": ["lab"], "credential": "lab-read", "out_dir": "var/backups/one"},
                          "0 3 * * *")
            self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["backup"], "optional")
            # Scheduled again by the wizard: with the params of the task
            onboarding.schedule("dp1", "backup", SYSTEM, "lab", "lab-read")
            self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["backup"], "covered")

    def test_what_cannot_be_scheduled(self):
        for args, words in (
                (("dp2", "index", SYSTEM, "lab", "lab-read"), "not in the fleet"),
                (("dp1", "setup", SYSTEM, "lab", "lab-read"), "can be scheduled"),
                (("dp1", "index", SYSTEM, "lab", None), "stored credential"),
                (("web1", "index", SYSTEM, "lab", "lab-read"), "not in the fleet")):
            with self.subTest(args=args):
                with self.assertRaises(onboarding.OnboardingError) as caught:
                    onboarding.schedule(*args)
                self.assertIn(words, str(caught.exception))

    def test_a_schedule_of_that_name_that_runs_another_command(self):
        schedules.add("index-lab", "conformance.backup", {"appliances": ["lab"], "credential": "lab-read"},
                      "0 1 * * *")
        with self.assertRaises(onboarding.OnboardingError) as caught:
            onboarding.schedule("dp1", "index", SYSTEM, "lab", "lab-read")
        self.assertIn("rename or remove", str(caught.exception))

    def test_names_that_a_schedule_cannot_hold(self):
        self.assertEqual(onboarding.schedule_name("index", "lab"), "index-lab")
        self.assertEqual(onboarding.schedule_name("backup", "lab", "normal-backup"), "backup-normal-backup-lab")
        long = onboarding.schedule_name("index", "x" * 80)
        odd = onboarding.schedule_name("index", "env:prod")
        for name in (long, odd):
            self.assertRegex(name, schedules._NAME)
        self.assertNotEqual(onboarding.schedule_name("index", "env:prod"),
                            onboarding.schedule_name("index", "env@prod"))

    def test_the_crypto_inventory(self):
        info = onboarding.crypto_schedule("dp1", SYSTEM, "lab-read", hour=5)
        self.assertEqual((info.name, info.cron), ("crypto-inventory-lab-read", "0 5 * * *"))
        self.assertEqual(info.params["credential"], "lab-read")
        # One that left it out reads it now (and dp2, so that it reads
        # something without it)
        store.rebind("lab-read", ["lab", "dp2"])
        schedules.update(info.name, params={"credential": "lab-read", "exclude": ["dp1"]}, enabled=False)
        info = onboarding.crypto_schedule("dp1", SYSTEM, "lab-read")
        self.assertTrue(info.enabled)
        self.assertNotIn("dp1", info.params.get("exclude") or [])

    def test_a_crypto_schedule_that_names_its_targets(self):
        store.rebind("lab-read", ["lab", "dp2"])
        schedules.add("crypto-inventory-lab-read", "core.crypto-inventory",
                      {"credential": "lab-read", "targets": ["dp1"]}, "0 2 * * *")
        info = onboarding.crypto_schedule("dp2", SYSTEM, "lab-read")
        self.assertEqual(info.params["targets"], ["dp1", "dp2"])
        self.assertEqual(_states(onboarding.checklist("dp2", SYSTEM))["crypto"], "covered")
        # Again: left as it is
        info = onboarding.crypto_schedule("dp2", SYSTEM, "lab-read")
        self.assertEqual(info.params["targets"], ["dp1", "dp2"])

    def test_an_endpoint_schedule_reads_only_endpoints(self):
        from mast.crypto import page as crypto_page
        onboarding.add_endpoints("dp1", [443], SYSTEM)
        schedules.add("my-endpoints", crypto_page.ENDPOINT_COMMAND, {}, "0 2 * * *")
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["crypto"], "todo")
        self.assertEqual(_states(onboarding.checklist("dp1-tls-443", SYSTEM))["crypto"], "covered")

    def test_the_crypto_inventory_of_an_endpoint(self):
        """An endpoint target takes no credential: the endpoint schedule of
        the Crypto page reads it."""
        from mast.crypto import page as crypto_page
        onboarding.add_endpoints("dp1", [443, 8443], SYSTEM)
        info = onboarding.crypto_schedule("dp1-tls-443", SYSTEM, None, hour=4)
        self.assertEqual((info.name, info.command, info.cron),
                         (crypto_page.ENDPOINT_SCHEDULE, crypto_page.ENDPOINT_COMMAND, "0 4 * * *"))
        self.assertEqual(info.params["targets"], ["dp1-tls-443"])
        info = onboarding.crypto_schedule("dp1-tls-8443", SYSTEM, None)
        self.assertEqual(info.params["targets"], ["dp1-tls-443", "dp1-tls-8443"])
        states = _states(onboarding.checklist("dp1-tls-8443", SYSTEM))
        self.assertEqual((states["credential"], states["crypto"], states["fleet"]),
                         ("not-needed", "covered", "optional"))
        # One that reads every endpoint stays so
        schedules.update(info.name, params={}, enabled=False)
        info = onboarding.crypto_schedule("dp1-tls-443", SYSTEM, None)
        self.assertEqual((info.params.get("targets"), info.enabled), ([], True))

    def test_the_crypto_inventory_needs_a_bound_credential(self):
        with self.assertRaises(onboarding.OnboardingError) as caught:
            onboarding.crypto_schedule("dp2", SYSTEM, "lab-read")
        self.assertIn("bind it first", str(caught.exception))

    def test_endpoints(self):
        self.assertEqual(onboarding.add_endpoints("dp1", [443, "8443"], SYSTEM),
                         ["dp1-tls-443", "dp1-tls-8443"])
        found = registry.get("dp1-tls-443")
        self.assertEqual((found.kind, found.address, found.attr("port")), ("endpoint", "10.0.0.1", 443))
        # Again: left as it is
        self.assertEqual(onboarding.add_endpoints("dp1", [443], SYSTEM), ["dp1-tls-443"])
        self.assertEqual(_states(onboarding.checklist("dp1", SYSTEM))["endpoints"], "done")
        for bad in ([0], [70000], ["https"]):
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.add_endpoints("dp1", bad, SYSTEM)


class TestRun(OnboardingCase):

    def setUp(self):
        super().setUp()
        patcher = mock.patch("mast.jobs.client.start", return_value="job1")
        self.start = patcher.start()
        self.addCleanup(patcher.stop)

    def params(self):
        return self.start.call_args[0][1]

    def test_the_jobs_of_the_steps(self):
        for step, command in (("setup", "conformance.add-item"), ("index", "conformance.list-items"),
                              ("backup", "conformance.backup"), ("status", "core.collect-status"),
                              ("crypto", "core.crypto-inventory")):
            with self.subTest(step=step):
                self.assertEqual(onboarding.run("dp1", step, SYSTEM, credential="lab-read"), "job1")
                self.assertEqual(self.start.call_args[0][0], command)
                params = self.params()
                names = getattr(params, "appliances", None) or getattr(params, "targets", None)
                self.assertEqual(list(names), ["dp1"])
                self.assertEqual(params.credential, "lab-read")

    def test_an_endpoint_is_read_without_a_credential(self):
        from mast.crypto import page as crypto_page
        onboarding.add_endpoints("dp1", [443], SYSTEM)
        onboarding.run("dp1-tls-443", "crypto", SYSTEM)
        self.assertEqual(self.start.call_args[0][0], crypto_page.ENDPOINT_COMMAND)
        self.assertEqual(list(self.params().targets), ["dp1-tls-443"])

    def test_a_login_that_is_not_stored(self):
        onboarding.run("dp1", "setup", SYSTEM, credentials="root:" + DEVICE_PASSWORD)
        self.assertEqual(list(self.params().credentials), ["root:" + DEVICE_PASSWORD])
        self.assertIsNone(self.params().credential)

    def test_the_user_of_a_setup(self):
        """A setup that takes --user gets the one given, else the user of
        the credential bound to the target."""
        from pydantic import BaseModel

        class Model(BaseModel):
            targets: list[str]
            credentials: list[str]
            user: str
        found = mock.Mock(model=Model)
        with mock.patch.object(onboarding, "_target_field", return_value=(found, "targets")):
            onboarding.run("dp1", "setup", SYSTEM, credentials="root:x", user="ops")
            self.assertEqual(self.params().user, "ops")
            onboarding.run("dp1", "setup", SYSTEM, credentials="root:x")
            self.assertEqual(self.params().user, "reader")
            with self.assertRaises(onboarding.OnboardingError):
                onboarding.run("dp2", "setup", SYSTEM, credentials="root:x")

    def test_what_cannot_run(self):
        for args, kwargs, words in (
                (("dp1", "fleet", SYSTEM), {"credential": "lab-read"}, "not a step that runs"),
                (("web1", "index", SYSTEM), {"credential": "lab-read"}, "no index task"),
                (("dp1", "index", SYSTEM), {}, "stored credential, or a login")):
            with self.subTest(args=args):
                with self.assertRaises(onboarding.OnboardingError) as caught:
                    onboarding.run(*args, **kwargs)
                self.assertIn(words, str(caught.exception))
        self.start.assert_not_called()

    def test_who_may_not_run_it(self):
        users.add("viewer", PASSWORD, ["viewer"], temporary=False)
        from mast.jobs.auth import Principal
        with self.assertRaises(Forbidden):
            onboarding.run("dp1", "setup", Principal("viewer"), credential="lab-read")
        self.start.assert_not_called()


class TestRoutes(WebCase):

    def setUp(self):
        super().setUp()
        registry.add("dp1", "device", "10.0.0.1")
        registry.add("dp2", "device", "10.0.0.2")
        registry.add("dp3", "device", "10.0.0.3")
        registry.fleet_add("lab", "device", members=["dp1"])
        store.create("lab-read", "reader", password=DEVICE_PASSWORD, bindings=["lab"])
        # bob sees the fleet lab only
        users.add("bob", PASSWORD, [], temporary=False)
        lab = {"fleets": ["lab"]}
        permissions.add_set("lab-team", [
            {"path": "mast/core/list-targets", "allow": ["x"], "scope": lab},
            {"path": "mast/core/list-fleets", "allow": ["x"], "scope": lab}])
        permissions.add_group("lab-team", sets=["lab-team"])
        permissions.add_member("lab-team", "bob")
        patcher = mock.patch("mast.jobs.client.start", return_value="job1")
        self.start = patcher.start()
        self.addCleanup(patcher.stop)

    def api(self, method, path, body=None):
        if method == "get":
            return self.client.get("/api/v1" + path)
        call = self.post if method == "post" else None
        if call is None:
            from mast.web import security
            return getattr(self.client, method)("/api/v1" + path, json=body,
                                                headers={security.CSRF_HEADER: self.token()})
        return call("/api/v1" + path, json=body)

    def test_the_checklist(self):
        self.login("admin")
        answer = self.api("get", "/targets/dp1/setup")
        self.assertEqual(answer.status_code, 200, answer.get_data())
        found = answer.get_json()
        self.assertEqual([s["id"] for s in found["steps"]], list(onboarding.STEPS))
        self.assertIn("identity", found["left"])
        self.assertEqual(found["test"], "conformance.check-credentials")
        self.assertEqual(found["defaults"], onboarding.DEFAULT_CRON)
        setup = next(s for s in found["steps"] if s["id"] == "setup")
        self.assertEqual(setup["tasks"][0]["command"], "conformance.add-item")
        self.assertEqual(self.api("get", "/targets/nothing/setup").status_code, 404)

    def test_a_target_that_one_does_not_see(self):
        self.login("bob")
        self.assertEqual(self.api("get", "/targets/dp1/setup").status_code, 200)
        self.assertEqual(self.api("get", "/targets/dp2/setup").status_code, 404)

    def test_the_changes(self):
        self.login("admin")
        answer = self.api("post", "/targets/dp1/setup/run", {"step": "index", "credential": "lab-read"})
        self.assertEqual((answer.status_code, answer.get_json()), (201, {"job_id": "job1"}))
        answer = self.api("post", "/targets/dp1/setup/schedule",
                          {"step": "backup", "fleet": "lab", "credential": "lab-read", "cron": "0 5 * * *"})
        self.assertEqual(answer.status_code, 201, answer.get_data())
        self.assertEqual((answer.get_json()["name"], answer.get_json()["cron"]), ("backup-lab", "0 5 * * *"))
        answer = self.api("post", "/targets/dp1/setup/crypto", {"credential": "lab-read", "hour": 3})
        self.assertEqual(answer.status_code, 201, answer.get_data())
        answer = self.api("post", "/targets/dp1/setup/endpoints", {"ports": [443]})
        self.assertEqual((answer.status_code, answer.get_json()), (201, {"targets": ["dp1-tls-443"]}))
        for path, body in (("/targets/dp1/setup/run", {"step": "nope", "credential": "lab-read"}),
                           ("/targets/dp1/setup/schedule", {"step": "index", "fleet": "other", "credential": "x"}),
                           ("/targets/dp1/setup/crypto", {"credential": "lab-read", "hour": 24}),
                           ("/targets/dp1/setup/endpoints", {"ports": []})):
            with self.subTest(path=path):
                self.assertEqual(self.api("post", path, body).status_code, 422)
        self.assertEqual(self.api("post", "/targets/nothing/setup/run",
                                  {"step": "index", "credential": "lab-read"}).status_code, 404)

    def test_a_viewer_changes_nothing(self):
        # A viewer of core alone: the steps are commands of a plugin
        permissions.grant("viewer", "mast-viewer", providers=[])
        self.login("viewer")
        self.assertEqual(self.api("post", "/targets/dp1/setup/run",
                                  {"step": "index", "credential": "lab-read"}).status_code, 403)
        self.assertEqual(self.api("post", "/targets/dp1/setup/schedule",
                                  {"step": "index", "fleet": "lab", "credential": "lab-read"}).status_code, 403)
        self.assertEqual(self.api("post", "/targets/dp1/setup/endpoints", {"ports": [443]}).status_code, 403)
        self.start.assert_not_called()
        self.assertEqual(schedules.list_schedules(), [])

    def test_members_that_one_does_not_see_stay(self):
        registry.fleet_set_members("lab", ["dp1", "dp2"])
        # The command, and w on the fleet and on the targets that join or
        # leave it (mast.registry.auth)
        permissions.add_set("lab-changer", [
            {"path": "mast/core/update-fleet", "allow": ["w", "x"]},
            {"path": "mast/fleets/lab", "allow": ["w"]},
            {"path": "mast/targets/*", "allow": ["w"], "scope": {"targets": ["dp1", "dp3"]}}])
        permissions.add_group("lab-changer", sets=["lab-changer"])
        permissions.add_member("lab-changer", "bob")
        permissions.update_set("lab-team", rules=[
            {"path": "mast/core/list-targets", "allow": ["x"], "scope": {"targets": ["dp1", "dp3"]}},
            {"path": "mast/core/list-fleets", "allow": ["x"], "scope": {"fleets": ["lab"]}}])
        self.login("bob")
        # bob does not see dp2
        self.assertEqual(self.api("get", "/fleets").get_json()["fleets"][0]["members"], ["dp1"])
        answer = self.api("patch", "/fleets/lab", {"add_members": ["dp3"]})
        self.assertEqual(answer.status_code, 200, answer.get_data())
        self.assertEqual(registry.fleet_get("lab").members, ["dp1", "dp2", "dp3"])
        answer = self.api("patch", "/fleets/lab", {"remove_members": ["dp1"]})
        self.assertEqual(answer.status_code, 200, answer.get_data())
        self.assertEqual(registry.fleet_get("lab").members, ["dp2", "dp3"])
        self.assertEqual(self.api("patch", "/fleets/lab", {"members": ["dp1"], "add_members": ["dp3"]}).status_code,
                         400)

    def test_member_names_are_exact(self):
        registry.add("DP1", "device", "10.0.0.11")
        self.login("admin")
        answer = self.api("patch", "/fleets/lab", {"add_members": ["DP1", "DP1"]})
        self.assertEqual(answer.status_code, 200, answer.get_data())
        self.assertEqual(registry.fleet_get("lab").members, ["dp1", "DP1"])
        self.api("patch", "/fleets/lab", {"remove_members": ["dp1"]})
        self.assertEqual(registry.fleet_get("lab").members, ["DP1"])

    def test_the_page(self):
        self.login("admin")
        page = self.client.get("/add-target")
        self.assertEqual(page.status_code, 200)
        self.assertIn('data-target-name=""', page.get_data(as_text=True))
        page = self.client.get("/add-target?target=dp1")
        self.assertIn('data-target-name="dp1"', page.get_data(as_text=True))
        self.assertEqual(self.client.get("/add-target?target=nothing").status_code, 404)

    def test_the_page_for_who_may_not_add_targets(self):
        self.login("bob")
        self.assertEqual(self.client.get("/add-target").status_code, 403)
        self.assertEqual(self.client.get("/add-target?target=dp1").status_code, 200)
        self.assertEqual(self.client.get("/add-target?target=dp2").status_code, 404)


# The module of the routes is loaded with the app
assert web_onboarding
