# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Checks that the installed DataPower plugin is complete (moved from
core's test_mast_packaging, step 14): its distribution, its entry point,
its packages and the files of its pages.
"""
import importlib
import importlib.metadata as metadata
import pkgutil
import unittest
from pathlib import Path

from mast import roots
from mast.web.page import Page

DISTRIBUTION = "mcindi-mast-datapower"
PAGES = ("mast_datapower.status.page:page", "mast_datapower.ssh.page:page")
PAGE_PACKAGES = ("mast_datapower.ssh", "mast_datapower.status")


def _installed():
    try:
        return metadata.distribution(DISTRIBUTION)
    except metadata.PackageNotFoundError:
        return None


class TestPackaging(unittest.TestCase):

    def setUp(self):
        if _installed() is None:
            self.skipTest(DISTRIBUTION + " is not installed")

    def test_its_entry_point(self):
        found = {ep.name: ep.value for ep in _installed().entry_points
                 if ep.group == "mast_plugin"}
        self.assertEqual(found, {"datapower": "mast_datapower.plugin:manifest"})

    def test_its_pages(self):
        from mast_datapower.plugin import manifest
        self.assertEqual(manifest.pages, PAGES)
        for target in PAGES:
            with self.subTest(page=target):
                self.assertIsInstance(roots.load(target), Page)

    def test_the_files_of_the_pages_are_installed(self):
        for name in PAGE_PACKAGES:
            module = importlib.import_module(name)
            for folder in ("templates", "static"):
                with self.subTest(package=name, folder=folder):
                    path = Path(module.__file__).parent / folder
                    files = [p for p in path.glob("*") if p.is_file()]
                    self.assertTrue(files, "no files in {}".format(path))

    def test_expected_subpackages_are_present(self):
        import mast_datapower
        names = {m.name for m in pkgutil.walk_packages(
            mast_datapower.__path__, "mast_datapower.") if m.ispkg}
        names.add("mast_datapower")
        expected = {"mast_datapower", "mast_datapower.plugin_utils",
                    "mast_datapower.migrations"} | {
            "mast_datapower." + n for n in (
                "accounts", "backups", "crypto", "datapower", "deployment",
                "developer", "network", "ssh", "status", "system")}
        self.assertEqual(expected - names, set())

    def test_no_classic_files_are_installed(self):
        for name in ("accounts", "backups", "crypto", "deployment",
                     "developer", "network", "ssh", "status", "system"):
            module = importlib.import_module("mast_datapower." + name)
            with self.subTest(package=name):
                self.assertFalse(
                    (Path(module.__file__).parent / "docroot").exists())
