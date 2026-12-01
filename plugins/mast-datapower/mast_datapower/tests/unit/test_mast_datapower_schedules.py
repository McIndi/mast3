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
The commands of DataPower that write backups, which the test of
retention in core's tests (test_mast_jobs_schedules) checks when
DataPower is installed: they write to var/backups, which retention never
empties.
"""
import os
import unittest

BACKUPS = {"datapower.normal-backup", "datapower.secure-backup",
           "datapower.export", "datapower.del-file", "datapower.clean-up",
           "datapower.predeploy", "datapower.deploy",
           "datapower.firmware-upgrade"}


class TestBackups(unittest.TestCase):

    def test_the_backups_dir_is_the_same_as_the_conformance_plugin_s(self):
        from mast_datapower.plugin_utils.params import BACKUPS_DIR
        from mast.testsuite.conformance import commands
        self.assertEqual(os.path.normpath(BACKUPS_DIR), commands.BACKUPS_DIR)
