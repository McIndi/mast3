# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The test harness of the plugins, `mast.testing` (B1 of
docs/design/mast-4.1.md), with the conformance plugin."""
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

from mast import registry
from mast.testing import (
    Forbidden, PluginCase, PostgresMixin, Principal, check_fixtures)


class TestPluginCase(PluginCase):
    def test_a_database_of_its_own(self):
        from mast.jobs import db
        from sqlalchemy.engine import make_url
        # The parsed URLs: on Windows a printed URL escapes ":" and "\\"
        self.assertEqual(db.engine().url, make_url(self.url))
        self.assertEqual(registry.list_targets(), [])

    def test_targets_and_fleets(self):
        first = self.register_target("w1", "device", api_port=8443)
        self.assertEqual(self.register_target("w1", "device").id, first.id)
        self.assertEqual(first.address, "192.0.2.1")
        self.register_target("w2", "device", "192.0.2.2")
        fleet = self.register_fleet("widgets", "device", ["w1", "w2"])
        self.assertEqual(sorted(fleet.members), ["w1", "w2"])

    def test_a_command_runs_as_a_job_and_is_recorded(self):
        self.register_target("w1", "device")
        reader = self.as_user("rita", roles=["viewer"],
                             providers=["conformance"])
        self.assertEqual(reader, Principal("rita"))
        result, job = self.run_command("conformance.list-items",
                                       user=reader, appliances=["w1"])
        self.assertEqual(job.status, "succeeded", job.error)
        self.assertEqual(job.submitted_by, "rita")
        event = self.assert_audited("core.job.submit", "job:" + job.id)
        self.assertEqual(event.principal, "rita")
        self.assert_audited("core.job.end", "job:" + job.id, "ok")

    def test_a_reader_cannot_change(self):
        self.register_target("w1", "device")
        reader = self.as_user("rita", roles=["viewer"],
                             providers=["conformance"])
        with self.assertRaises(Forbidden):
            self.run_command("conformance.add-item", user=reader,
                             appliances=["w1"], item="x")
        self.assert_audited("core.permission.deny",
                            outcome="denied")

    def test_a_scope_with_upper_case_or_many_names_makes_a_group(self):
        names = ["Lab-{:02d}".format(n) for n in range(40)]
        for name in names:
            self.register_target(name, "device")
        user = self.as_user("sam", roles=["viewer"],
                            scope={"targets": names})
        self.assertEqual(user, Principal("sam"))

    def test_other_providers_or_scopes_are_other_groups(self):
        for name in ("a_b", "a", "b"):
            self.register_target(name, "device")
        one = self._role_group("viewer", None, {"targets": ["a_b"]})
        two = self._role_group("viewer", None, {"targets": ["a", "b"]})
        three = self._role_group("viewer", ["conformance"],
                                 {"targets": ["a", "b"]})
        self.assertEqual(len({one, two, three}), 3)
        # The same again is the same group
        self.assertEqual(two, self._role_group(
            "viewer", None, {"targets": ["b", "a"]}))

    def test_assert_audited_says_what_there_is(self):
        with self.assertRaises(AssertionError) as raised:
            self.assert_audited("core.nothing")
        self.assertIn("core.nothing", str(raised.exception))


class TestPluginCasePostgres(PostgresMixin, TestPluginCase):
    pass


class TestCheckFixtures(unittest.TestCase):
    def test_a_secret_in_a_fixture(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "ok.txt"), "w") as out:
                out.write("name = dp1\n")
            check_fixtures(folder)
            with open(os.path.join(folder, "bad.conf"), "w") as out:
                out.write("password = Xq7-real-looking-9Lp\n")
            with self.assertRaises(AssertionError) as raised:
                check_fixtures(folder)
            self.assertIn("bad.conf", str(raised.exception))
            check_fixtures(folder, allowed=["Xq7-real-looking-9Lp"])


class TestTheHome(unittest.TestCase):
    def test_a_plugin_without_a_home_gets_a_private_one(self):
        env = {key: value for key, value in os.environ.items()
               if key not in ("MAST_HOME", "MAST_TESTING_HOME",
                              "MAST_SELFTEST_ISOLATED")}
        code = textwrap.dedent("""
            import os, mast.testing
            from mast import config
            print(config.MAST_HOME)
            print(os.getcwd())
        """)
        with tempfile.TemporaryDirectory() as folder:
            done = subprocess.run([sys.executable, "-c", code], cwd=folder,
                                  env=env, capture_output=True, text=True,
                                  timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        home, cwd = done.stdout.split()
        self.assertIn("mast-testing-", home)
        # The tests stay in their folder: pytest resolves `testpaths`
        # from there after conftest.py imports mast.testing
        self.assertEqual(os.path.realpath(cwd), os.path.realpath(folder))
        self.assertFalse(os.path.exists(home), "removed at exit")


if __name__ == "__main__":
    unittest.main()
