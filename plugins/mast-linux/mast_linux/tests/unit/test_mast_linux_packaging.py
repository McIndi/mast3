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
Checks that the installed Linux plugin is its own distribution, with its
entry point (moved from core's test_mast_packaging, step 14).
"""
import importlib.metadata as metadata
import unittest


class TestPackaging(unittest.TestCase):

    def test_its_entry_point(self):
        try:
            dist = metadata.distribution("mcindi-mast-linux")
        except metadata.PackageNotFoundError:
            self.skipTest("mcindi-mast-linux is not installed")
        found = {ep.name: ep.value for ep in dist.entry_points
                 if ep.group == "mast_plugin"}
        self.assertEqual(found, {"linux": "mast_linux.plugin:manifest"})
