# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests of DataPower in the jobs of core (moved from core's tests,
step 14): a request to an appliance is a checkpoint, the outcome of
each appliance of an environment, and xor, which is not queued.
"""
from unittest import mock

from mast import jobs
from mast.testsuite.unit.test_mast_jobs import CliCase, JobsCase


class TestRunner(JobsCase):

    def test_a_request_to_an_appliance_is_a_checkpoint(self):
        # A real command: the request is stopped before it is sent
        from mast.cli import guarded
        from mast_datapower.datapower import WSClientLib

        class Stop(BaseException):
            pass

        def stop():
            raise Stop()

        command = jobs.resolve("datapower.add-user")
        params = command.model(
            appliances=["dp.example.test"], credentials=["user:pass"],
            username="new", password="hunter2", privileged=True)
        with mock.patch.object(
                WSClientLib.Request, "send",
                side_effect=AssertionError("a request was sent")) as send:
            with guarded(stop), self.assertRaises(Stop):
                command.fn(params)
        send.assert_not_called()


class TestCommandLine(CliCase):

    def test_xor_is_not_queued(self):
        from mast_datapower.system import cli as system
        self.assertFalse(system.commands["xor"].queued)
        status, out, _ = self.run_cli("xor", "-s", "admin:hunter2", cli=system)
        self.assertEqual(status, 0)
        self.assertTrue(out.strip())
        self.assertEqual(jobs.list_jobs(), [])

    def test_xor_needs_no_identity(self):
        # A script runs it before it logs in (the release workflow does,
        # in a new installation)
        from mast.jobs.auth import Forbidden
        from mast_datapower.system import cli as system
        nobody = Forbidden("MAST does not know who you are")
        with mock.patch("mast.jobs.auth.cli_principal", side_effect=nobody):
            status, out, err = self.run_cli(
                "xor", "-s", "admin:hunter2", cli=system)
            self.assertEqual(status, 0, err)
            self.assertTrue(out.strip())

    def test_commands_that_only_read_are_not_exclusive(self):
        self.assertFalse(jobs.resolve("datapower.get-status").exclusive)
        self.assertFalse(jobs.resolve("datapower.list-users").exclusive)
        self.assertTrue(jobs.resolve("datapower.save").exclusive)
        self.assertTrue(jobs.resolve("datapower.normal-backup").exclusive)

    def test_every_plugin_command_can_be_a_job(self):
        from mast_datapower.commands import cli
        self.assertEqual(cli.provider, "datapower")
        for name in cli.commands:
            self.assertIs(jobs.resolve("datapower." + name),
                          cli.commands[name])


class TestTheOutcomeOfEachTarget(JobsCase):

    def test_the_appliances_of_an_environment(self):
        # DataPower goes through Environment.each: the name of an
        # appliance in the registry, else its hostname
        from types import SimpleNamespace
        from mast.cli.results import tracking_targets
        from mast_datapower.datapower.environment import Environment
        env = SimpleNamespace(appliances=[
            SimpleNamespace(hostname="10.0.0.1",
                            _record=SimpleNamespace(name="dp1")),
            SimpleNamespace(hostname="10.0.0.2")])
        with tracking_targets() as tracker:
            with self.assertRaises(RuntimeError):
                for appliance in Environment.each(env):
                    if appliance.hostname == "10.0.0.2":
                        raise RuntimeError("no")
        self.assertEqual((tracker.progress.done, tracker.progress.current),
                         (["dp1"], "10.0.0.2"))
