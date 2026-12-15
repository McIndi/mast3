# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The version of the root helper: MAST refuses a helper older than
`privileged.MIN_VERSION`, and a change to the script cannot skip a bump
of its VERSION.

When you change mast-helper, `test_the_helper_and_its_version` fails on
purpose. Then (see "Changing the root helper" in the Contributor's
Guide):

1. Bump VERSION= in mast_linux/helper/mast-helper.
2. Decide: can an installed copy of the OLD version still be used safely
   and with the same arguments? If not (a security fix, or a changed
   operation), set privileged.MIN_VERSION to the new VERSION.
3. Add a release note. If MIN_VERSION changed, the note goes in
   "Changes that need your attention": "Run mast linux install-helper
   again on every Linux host."
4. Put the new VERSION and SHA-256 in KNOWN below (keep the old lines).
"""
import hashlib
import unittest
from unittest import mock

from mast_linux import commands, privileged

# The SHA-256 of mast-helper (privileged.script(), LF line endings) of
# each VERSION. One line per version: a change to the script that keeps
# its VERSION fails too.
KNOWN = {
    3: "9ef97683ea2c96fdcb8d2cf0fcaa1e3def2506792dc230105cdc773b8c6a4918",
}

STEPS = """mast-helper changed. Before this test passes:
1. Bump VERSION= in mast_linux/helper/mast-helper (it is {version}).
2. Decide whether an installed copy of the old version is still safe and
   compatible. If not, set privileged.MIN_VERSION (it is {minimum}) to the
   new VERSION.
3. Add a release note. If MIN_VERSION changed, in "Changes that need your
   attention": "Run mast linux install-helper again on every Linux host."
4. Add the new VERSION and this SHA-256 to KNOWN in this test:
   {version}: "{digest}"
See "Changing the root helper" in the Contributor's Guide."""


def _digest(script):
    return hashlib.sha256(script).hexdigest()


def check_known(script, version, known=KNOWN):
    """Raise AssertionError, with the steps, unless `script` is the one
    that `known` names for `version`."""
    digest = _digest(script)
    if known.get(version) != digest:
        raise AssertionError(STEPS.format(
            version=version, minimum=privileged.MIN_VERSION, digest=digest))


class TestTheVersionGuard(unittest.TestCase):

    def test_the_helper_and_its_version(self):
        check_known(privileged.script(), privileged.VERSION)

    def test_the_minimum_is_not_newer_than_the_helper(self):
        self.assertLessEqual(privileged.MIN_VERSION, privileged.VERSION)

    def test_a_changed_script_fails_the_guard(self):
        changed = privileged.script() + b"# a change\n"
        with self.assertRaises(AssertionError) as caught:
            check_known(changed, privileged.VERSION)
        self.assertIn("Bump VERSION=", str(caught.exception))
        self.assertIn(_digest(changed), str(caught.exception))


class _Host(object):
    name = "web1"
    username = "mast"

    def __init__(self, version):
        self.helper_state = {"version": version, "users": ["mast"]}
        self.commands = []

    def exchange(self, command, data=None, timeout=None, **history):
        self.commands.append(command)
        return 0, b"ok\n", b""


class _Target(object):
    name = "web1"

    def attr(self, name, default=None):
        return default


class TestOutdatedHelpers(unittest.TestCase):

    def call(self, version):
        host = _Host(version)
        said = []
        with mock.patch.object(privileged, "say", said.append):
            privileged.call(host, _Target(), "packages")
            privileged.call(host, _Target(), "packages")
        return host, said

    def test_older_than_the_minimum_is_refused(self):
        for version in (privileged.MIN_VERSION - 1, 1):
            with self.subTest(version=version):
                host = _Host(version)
                with self.assertRaises(privileged.HelperOutdated) as caught:
                    privileged.call(host, _Target(), "packages")
                self.assertIn("web1", str(caught.exception))
                self.assertIn("install-helper", str(caught.exception))
                self.assertEqual(host.commands, [])
                # Still a HelperMissing, which inventory and index degrade on
                self.assertIsInstance(caught.exception,
                                      privileged.HelperMissing)

    def test_a_version_that_is_not_a_number_is_refused(self):
        host = _Host(None)
        host.helper_state["raw"] = "x"
        with self.assertRaises(privileged.HelperOutdated):
            privileged.call(host, _Target(), "packages")
        with self.assertRaises(privileged.HelperOutdated):
            privileged.call(_Host("x"), _Target(), "packages")

    def test_the_minimum_and_the_current_version_work(self):
        for version in (privileged.MIN_VERSION, privileged.VERSION):
            with self.subTest(version=version):
                host, said = self.call(version)
                self.assertEqual(len(host.commands), 2)
                if version == privileged.VERSION:
                    self.assertEqual(said, [])

    def test_an_older_helper_than_the_current_one_warns_once(self):
        with mock.patch.object(privileged, "MIN_VERSION", 3), \
                mock.patch.object(privileged, "VERSION", 4):
            host, said = self.call(3)
        self.assertEqual(len(host.commands), 2)
        self.assertEqual(len(said), 1)
        self.assertIn("version 4 is available", said[0])

    def test_a_newer_helper_works_with_a_warning(self):
        host, said = self.call(privileged.VERSION + 1)
        self.assertEqual(len(host.commands), 2)
        self.assertEqual(len(said), 1)

    def test_a_missing_helper(self):
        host = _Host(None)
        with self.assertRaises(privileged.HelperMissing) as caught:
            privileged.call(host, _Target(), "packages")
        self.assertNotIsInstance(caught.exception, privileged.HelperOutdated)

    def test_install_does_not_check_the_version(self):
        host = _Host(privileged.MIN_VERSION - 1)
        host.username = "root"
        host.exchange = mock.Mock(side_effect=[
            (0, b"/tmp/x\n", b""), (0, b"installed 3\n", b"")])
        lines = privileged.install(host, "mast")
        self.assertEqual(lines, ["installed 3"])

    def test_install_helper_runs_on_an_outdated_host(self):
        from mast_linux import files
        host = _Host(privileged.MIN_VERSION - 1)

        class Connected(object):
            def __enter__(self):
                return host

            def __exit__(self, *exc):
                return False
        with mock.patch("mast_linux.host.connect",
                        return_value=Connected()), \
                mock.patch("mast_linux.commands._logins", return_value=[
                    (_Target(), "root", "pw", None)]), \
                mock.patch.object(privileged, "install",
                                  return_value=["installed 3"]):
            result = files.install_helper(files.InstallHelper(
                targets=["web1"], user="mast"))
        self.assertEqual(result.outcomes(), [True], result.rows)
        self.assertEqual(result.rows[0][1:3],
                         [str(privileged.MIN_VERSION - 1), "3"])


class TestCheckCredentialsCell(unittest.TestCase):

    def cell(self, version, users=("mast",), raw=None):
        found = {"version": version, "users": list(users)}
        if raw:
            found["raw"] = raw
        return commands._helper_cell(found, "mast")

    def test_the_cells(self):
        with mock.patch.object(privileged, "MIN_VERSION", 3), \
                mock.patch.object(privileged, "VERSION", 4):
            self.assertEqual(self.cell(2), "outdated (2, needs 3)")
            self.assertEqual(self.cell(None, raw="x"), "outdated (x, needs 3)")
            self.assertEqual(self.cell(3), "update available (3 < 4)")
            self.assertEqual(self.cell(4), "installed (4)")
            self.assertEqual(self.cell(5), "newer (5 > 4)")
            self.assertEqual(self.cell(None), "not installed")
            self.assertEqual(self.cell(4, users=()), "not for mast")
