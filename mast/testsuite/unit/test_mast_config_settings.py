# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests of mast.config.settings: reading the configuration files
of a home, and changing etc/local without losing its comments."""
import os
import stat
import tempfile
import unittest
from unittest import mock

from mast.config import settings

JOBS = """# The job queue.

[database]
# The URL of the database
url = postgresql+psycopg://mast:s3cret@db/mast

[worker]
# The number of jobs that a worker runs at the same time.
concurrency = 1
# Whether mastd hosts a worker.
mastd = true

poll_seconds = 2
lease_seconds = 60
"""

LOCAL = """# Ours: two at a time
[worker]
concurrency = 2

[extra]
thing = here
"""


class HomeCase(unittest.TestCase):

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.home)
        for where in ("default", "local"):
            os.makedirs(os.path.join(self.home, "etc", where))
        self.write("default", "jobs.conf", JOBS)
        self.write("local", "jobs.conf", LOCAL)
        self.write("default", "xor.conf", "[global]\nkey: abc\n")
        patch = mock.patch("mast.config.MAST_HOME", self.home)
        patch.start()
        self.addCleanup(patch.stop)

    def write(self, where, name, text):
        with open(os.path.join(self.home, "etc", where, name), "w") as out:
            out.write(text)

    def read(self, name):
        with open(os.path.join(self.home, "etc", "local", name)) as handle:
            return handle.read()


class TestEntries(HomeCase):

    def test_values_defaults_and_sources(self):
        found = {(e.section, e.option): e
                 for e in settings.entries("jobs")}
        self.assertEqual(found[("worker", "concurrency")].value, "2")
        self.assertEqual(found[("worker", "concurrency")].default, "1")
        self.assertEqual(found[("worker", "concurrency")].source, "local")
        self.assertEqual(found[("worker", "concurrency")].kind, "number")
        self.assertEqual(found[("worker", "mastd")].source, "default")
        self.assertEqual(found[("worker", "mastd")].kind, "boolean")
        self.assertEqual(found[("extra", "thing")].source, "local only")
        self.assertIsNone(found[("extra", "thing")].default)

    def test_the_help_is_the_comment_above_the_option(self):
        found = settings.entry("jobs", "worker", "concurrency")
        self.assertEqual(found.help, "The number of jobs that a worker "
                                     "runs at the same time.")
        self.assertEqual(settings.entry("jobs", "worker",
                                        "poll_seconds").help, "")

    def test_options_under_one_comment_share_it(self):
        self.write("default", "crypto.conf", "[pqc]\n# The years\n"
                   "deprecated_year: 2030\ndisallowed_year: 2035\n\n"
                   "lead_years: 2\n")
        found = {e.option: e.help for e in settings.entries("crypto")}
        self.assertEqual(found, {"deprecated_year": "The years",
                                 "disallowed_year": "The years",
                                 "lead_years": ""})

    def test_secrets_are_hidden(self):
        url = settings.entry("jobs", "database", "url")
        self.assertEqual(url.value, "postgresql+psycopg://mast:***@db/mast")
        self.assertTrue(url.protected)
        key = settings.entry("xor", "global", "key")
        self.assertEqual(key.value, settings.HIDDEN)
        self.assertTrue(key.secret)

    def test_every_file(self):
        self.assertEqual(settings.files(), ["jobs.conf", "xor.conf"])
        with self.assertRaises(settings.ConfigError):
            settings.entries("nothing")
        with self.assertRaises(settings.ConfigError):
            settings.entries("../jobs")


class TestSet(HomeCase):

    def test_it_replaces_a_value_and_keeps_the_comments(self):
        found = settings.set_option("jobs", "worker", "concurrency", "4")
        self.assertEqual((found.value, found.source), ("4", "local"))
        self.assertEqual(self.read("jobs.conf"),
                         LOCAL.replace("concurrency = 2", "concurrency = 4"))

    def test_it_adds_an_option_to_its_section_or_a_new_section(self):
        settings.set_option("jobs", "worker", "mastd", "false")
        settings.set_option("jobs", "database", "url", "sqlite:///x.db")
        text = self.read("jobs.conf")
        self.assertIn("[worker]\nconcurrency = 2\nmastd = false\n\n[extra]",
                      text)
        self.assertTrue(text.endswith("\n\n[database]\nurl = sqlite:///x.db\n"))

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_a_new_local_file_is_private(self):
        settings.set_option("xor", "global", "key", "xyz")
        mode = stat.S_IMODE(os.stat(os.path.join(
            self.home, "etc", "local", "xor.conf")).st_mode)
        self.assertEqual(mode, 0o600)

    def test_the_value_must_be_of_the_kind_of_its_default(self):
        with self.assertRaisesRegex(settings.ConfigError, "whole number"):
            settings.set_option("jobs", "worker", "concurrency", "two")
        with self.assertRaisesRegex(settings.ConfigError, "true or false"):
            settings.set_option("jobs", "worker", "mastd", "maybe")
        with self.assertRaisesRegex(settings.ConfigError, "one line"):
            settings.set_option("jobs", "extra", "thing", "a\nb")
        self.assertEqual(self.read("jobs.conf"), LOCAL)

    def test_an_unknown_option_needs_new(self):
        with self.assertRaisesRegex(settings.ConfigError, "--new"):
            settings.set_option("jobs", "worker", "speed", "9")
        found = settings.set_option("jobs", "worker", "speed", "9", new=True)
        self.assertEqual(found.source, "local only")

    def test_no_new_file_and_no_long_name(self):
        with self.assertRaisesRegex(settings.ConfigError, "no configuration"):
            settings.set_option("other", "a", "b", "c", new=True)
        self.assertFalse(os.path.exists(os.path.join(
            self.home, "etc", "local", "other.conf")))
        with self.assertRaises(settings.ConfigError):
            settings.set_option("jobs", "x" * 300, "b", "c", new=True)
        with self.assertRaises(settings.ConfigError):
            settings.set_option("x" * 300, "a", "b", "c", new=True)

    def test_the_web_may_not_change_a_protected_option(self):
        with self.assertRaisesRegex(settings.ConfigError, "command line"):
            settings.set_option("jobs", "database", "url", "sqlite://",
                                web=True)
        with self.assertRaisesRegex(settings.ConfigError, "command line"):
            settings.unset_option("xor", "global", "key", web=True)

    def test_the_web_may_not_change_where_the_audit_trail_goes(self):
        self.write("default", "audit.conf",
                   "[syslog]\nenabled = true\nhost = 127.0.0.1\n")
        for section, option, value, new in (
                ("syslog", "enabled", "false", False),
                ("syslog", "host", "evil.example", False),
                ("webhook_out", "url", "https://evil.example/", True)):
            with self.subTest(section=section, option=option):
                with self.assertRaisesRegex(settings.ConfigError,
                                            "command line"):
                    settings.set_option("audit", section, option, value,
                                        new=new, web=True)
        with self.assertRaisesRegex(settings.ConfigError, "command line"):
            settings.unset_option("audit", "syslog", "enabled", web=True)
        # The command line may
        self.assertEqual(settings.set_option(
            "audit", "syslog", "enabled", "false").source, "local")


    def test_an_indented_option_is_found(self):
        # configparser reads an indented option line as an option, and a
        # line indented more than it as the rest of its value
        self.write("local", "jobs.conf", "[worker]\n    concurrency = 4\n"
                   "    poll_seconds = 5\n      and more\n    mastd = true\n")
        settings.set_option("jobs", "worker", "concurrency", "3")
        settings.set_option("jobs", "worker", "lease_seconds", "90")
        self.assertEqual(self.read("jobs.conf"), "[worker]\n    concurrency = 3\n"
                         "    poll_seconds = 5\n      and more\n"
                         "    mastd = true\nlease_seconds = 90\n")
        settings.unset_option("jobs", "worker", "poll_seconds")
        self.assertEqual(self.read("jobs.conf"), "[worker]\n    concurrency = 3\n"
                         "    mastd = true\nlease_seconds = 90\n")
        found = settings.unset_option("jobs", "worker", "mastd")
        self.assertEqual((found.value, found.source), ("true", "default"))
        self.assertEqual(settings.entry("jobs", "worker", "concurrency").value,
                         "3")


class TestUnset(HomeCase):

    def test_it_goes_back_to_the_default(self):
        found = settings.unset_option("jobs", "worker", "concurrency")
        self.assertEqual((found.value, found.source), ("1", "default"))
        # The section had nothing else: it goes, the other stays
        self.assertEqual(self.read("jobs.conf"),
                         "# Ours: two at a time\n[extra]\nthing = here\n")

    def test_a_file_left_empty_is_removed(self):
        self.write("local", "jobs.conf", "[worker]\nconcurrency = 2\n")
        settings.unset_option("jobs", "worker", "concurrency")
        self.assertFalse(os.path.exists(os.path.join(
            self.home, "etc", "local", "jobs.conf")))

    def test_an_option_with_no_default_is_gone(self):
        self.assertIsNone(settings.unset_option("jobs", "extra", "thing"))
        with self.assertRaisesRegex(settings.ConfigError, "default"):
            settings.unset_option("jobs", "extra", "thing")


class TestDatabase(unittest.TestCase):

    def test_the_polling_of_each_fleet(self):
        from mast.status.monitoring import Setting
        polled = Setting(fleet="lab", kind="datapower", enabled=True,
                         every_minutes=5, credential="dp",
                         thresholds={"cpu_pct": [80, 95]})
        with mock.patch("mast.status.monitoring.list_settings",
                        return_value=[polled]):
            found = {e.option: e for e in settings.database_entries()}
        self.assertEqual(found["every_minutes"].value, "5")
        self.assertEqual(found["enabled"].value, "true")
        self.assertEqual(found["credential"].section, "monitoring lab")
        self.assertEqual(found["thresholds"].value, "cpu_pct 80/95")
        self.assertTrue(found["thresholds"].protected)

    def test_set_goes_through_the_monitoring(self):
        with mock.patch("mast.status.monitoring.set_polling") as set_polling, \
                mock.patch.object(settings, "database_entries",
                                  return_value=[
                                      mock.Mock(option="every_minutes"),
                                      mock.Mock(option="enabled")]):
            settings.set_database("lab", "every_minutes", "10", "who")
            settings.set_database("lab", "enabled", "false", "who")
        self.assertEqual(set_polling.call_args_list, [
            mock.call("lab", "who", every=10),
            mock.call("lab", "who", enabled=False)])
        with self.assertRaisesRegex(settings.ConfigError, "thresholds"):
            settings.set_database("lab", "thresholds", "x", "who")


if __name__ == "__main__":
    unittest.main()
