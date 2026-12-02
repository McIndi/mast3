# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for `mast setup` (mast.setup, step 12 of
docs/design/mast-4.0.md): a home made from the files of the installed
packages, the owner of each file, and an upgrade that keeps what was
changed here.
"""
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest import mock

from mast import home, setup
from mast.setup import cli


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class SetupCase(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mast-setup-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.path = os.path.join(self.tmp, "a home")
        # A Python of its own, so that nothing is recorded in the real one
        self.prefix = os.path.join(self.tmp, "venv")
        patcher = mock.patch.object(sys, "prefix", self.prefix)
        patcher.start()
        self.addCleanup(patcher.stop)

    def file(self, relative):
        return os.path.join(self.path, *relative.split("/"))


class TestInstall(SetupCase):

    def test_a_new_home(self):
        count = setup.install(self.path)
        self.assertTrue(home.is_home(self.path))
        found = setup.contributions()
        self.assertEqual(count, len(found))
        # Core's files and those of the plugins (the conformance plugin's)
        self.assertEqual(found["etc/default/server.conf"][0], "core")
        self.assertEqual(found["etc/default/conformance.conf"][0],
                         "conformance")
        self.assertTrue(os.path.exists(self.file(
            "etc/default/conformance.conf")))
        self.assertTrue(os.path.exists(self.file("etc/local/.empty")))
        record = json.loads(Path(self.file(setup.RECORD)).read_text())
        self.assertEqual(record["files"]["etc/default/jobs.conf"]["sha256"],
                         sha(self.file("etc/default/jobs.conf")))
        # Recorded as the home of this Python, which mast then finds
        self.assertEqual(setup.recorded_home(), os.path.abspath(self.path))
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MAST_HOME", None)
            self.assertEqual(home.find_home(), os.path.abspath(self.path))

    def test_a_second_home_does_not_take_the_place_of_the_first(self):
        # A review found mast setup install quietly re-pointing the
        # commands of the environment to the new home
        setup.install(self.path)
        second = os.path.join(self.tmp, "second")
        with self.assertRaises(setup.SetupError) as found:
            setup.install(second)
        self.assertIn("--replace-record", str(found.exception))
        self.assertFalse(os.path.exists(second))
        self.assertEqual(setup.recorded_home(), os.path.abspath(self.path))
        setup.install(second, record=False)
        self.assertEqual(setup.recorded_home(), os.path.abspath(self.path))
        third = os.path.join(self.tmp, "third")
        setup.install(third, replace=True)
        self.assertEqual(setup.recorded_home(), os.path.abspath(third))
        # A recorded home that is gone is replaced without asking
        shutil.rmtree(third)
        setup.install(os.path.join(self.tmp, "fourth"))

    def test_core_gives_what_core_names(self):
        # The web server tells to run contrib/gen-cert.py: core gives it,
        # so a home with no plugin has it too
        found = setup.contributions()
        self.assertEqual(found["contrib/gen-cert.py"][0], "core")
        self.assertEqual(found["contrib/gendocs.py"][0], "core")

    def test_not_over_a_home_or_a_folder_with_files(self):
        setup.install(self.path, record=False)
        with self.assertRaises(setup.SetupError) as found:
            setup.install(self.path)
        self.assertIn("mast setup upgrade", str(found.exception))
        other = os.path.join(self.tmp, "full")
        os.makedirs(other)
        Path(other, "x").write_text("x")
        with self.assertRaises(setup.SetupError):
            setup.install(other)

    def test_two_owners_of_one_file(self):
        folder = Path(self.tmp, "other", "_home", "etc", "default")
        folder.mkdir(parents=True)
        (folder / "server.conf").write_text("[server]\n")
        owners = setup._owners() + [("acme", "1.0", folder.parents[1])]
        with mock.patch.object(setup, "_owners", return_value=owners):
            with self.assertRaises(setup.SetupError) as found:
                setup.contributions()
        self.assertIn("core and acme both give the file "
                      "etc/default/server.conf", str(found.exception))


class TestUpgrade(SetupCase):

    def setUp(self):
        super().setUp()
        setup.install(self.path, record=False)

    def test_what_an_upgrade_does(self):
        # A file that nobody changed, of an older package: replaced
        jobs = self.file("etc/default/jobs.conf")
        Path(jobs).write_text("# an older default\n")
        record_path = self.file(setup.RECORD)
        record = json.loads(Path(record_path).read_text())
        record["files"]["etc/default/jobs.conf"]["sha256"] = sha(jobs)
        Path(record_path).write_text(json.dumps(record))
        # One that was changed here: kept, with the new one next to it
        ssh = self.file("etc/default/ssh.conf")
        Path(ssh).write_text(Path(ssh).read_text() + "# mine\n")
        # One that is missing: added
        os.remove(self.file("etc/default/crypto.conf"))
        # The installation's own: never written over
        local = self.file("etc/local/.empty")
        Path(local).write_text("mine")
        found = setup.upgrade(self.path)
        self.assertEqual(found["updated"], ["etc/default/jobs.conf"])
        self.assertEqual(found["kept"], ["etc/default/ssh.conf"])
        self.assertEqual(found["added"], ["etc/default/crypto.conf"])
        self.assertNotIn("# an older default", Path(jobs).read_text())
        self.assertIn("# mine", Path(ssh).read_text())
        self.assertNotIn("# mine", Path(ssh + ".new").read_text())
        self.assertEqual(Path(local).read_text(), "mine")
        # The file kept is still changed here at the next upgrade
        self.assertEqual(setup.upgrade(self.path)["kept"],
                         ["etc/default/ssh.conf"])

    def test_a_file_of_here_that_setup_never_wrote(self):
        # A file of the home that setup has no record of, where a package
        # now gives one: kept, again and again, never taken for setup's
        ssh = self.file("etc/default/ssh.conf")
        Path(ssh).write_text("# mine\n")
        record_path = self.file(setup.RECORD)
        record = json.loads(Path(record_path).read_text())
        del record["files"]["etc/default/ssh.conf"]
        Path(record_path).write_text(json.dumps(record))
        for _ in range(3):
            self.assertEqual(setup.upgrade(self.path)["kept"],
                             ["etc/default/ssh.conf"])
            self.assertEqual(Path(ssh).read_text(), "# mine\n")

    def test_a_file_that_no_package_gives(self):
        record_path = self.file(setup.RECORD)
        record = json.loads(Path(record_path).read_text())
        record["files"]["etc/default/old.conf"] = {
            "owner": "core", "version": "3", "sha256": "0" * 64}
        Path(record_path).write_text(json.dumps(record))
        self.assertEqual(setup.upgrade(self.path)["gone"],
                         ["etc/default/old.conf"])

    def test_not_a_home(self):
        with self.assertRaises(setup.SetupError):
            setup.upgrade(os.path.join(self.tmp, "nothing"))


class TestCommand(SetupCase):

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = cli.main(list(argv))
        return status, out.getvalue(), err.getvalue()

    def test_install_and_upgrade(self):
        status, out, _ = self.run_cli("install", self.path)
        self.assertEqual(status, 0)
        self.assertIn("Made the home", out)
        status, out, _ = self.run_cli("upgrade", "--home", self.path)
        self.assertEqual(status, 0)
        self.assertIn("0 added, 0 updated", out)
        status, _, err = self.run_cli("install", self.path)
        self.assertEqual(status, 1)
        self.assertIn("is a MAST home already", err)

    def test_it_needs_no_home(self):
        # mast setup is a root that does not enter a home
        from mast import main
        with mock.patch.dict(os.environ, {"MAST_HOME": ""}):
            out = io.StringIO()
            with redirect_stdout(out):
                status = main.main(["setup", "install", self.path])
        self.assertEqual(status, 0, out.getvalue())
        self.assertTrue(home.is_home(self.path))

    def test_develop_and_build_are_the_tool_of_the_checkout(self):
        from mast.setup.build import cli as build
        with mock.patch.object(build, "main", return_value=0) as run:
            self.assertEqual(self.run_cli("develop", "--recreate")[0], 0)
            self.assertEqual(self.run_cli("build", "--log-level", "30")[0], 0)
        self.assertEqual([c.args[0] for c in run.call_args_list],
                         [["--development-mode", "--recreate"],
                          ["--log-level", "30"]])
        # Another command takes no option of the tool
        with self.assertRaises(SystemExit):
            self.run_cli("upgrade", "--recreate")

    def test_build_needs_a_checkout(self):
        from mast.setup.build import cli as build
        err = io.StringIO()
        with mock.patch.object(build, "find_repo", return_value=None), \
                redirect_stderr(err):
            self.assertEqual(build.main([]), 2)
        self.assertIn("in a checkout of MAST only", err.getvalue())

