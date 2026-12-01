# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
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
