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
Unit tests of DataPower with the home and the results of core (moved
from core's tests, step 14): a relative SOMA spec file is in the home,
and the outcomes of the results of the DataPower commands.
"""
import os
import unittest
from unittest import mock

import mast.config
from mast.testsuite.unit.test_mast_home import HomeTestCase


class TestSomaSpecFile(HomeTestCase):

    @mock.patch("mast_datapower.datapower.DataPower.Request")
    def test_relative_spec_file_is_in_mast_home(self, request):
        from mast_datapower.datapower import DataPower
        os.chdir(self.outside)
        DataPower("test", "user:pass", test_case="etc/v11.0.0.3-C.xml")
        spec_file = request.call_args.args[-1]
        self.assertEqual(spec_file, os.path.join(
            mast.config.MAST_HOME, "etc", "v11.0.0.3-C.xml"))
        self.assertTrue(os.path.isfile(spec_file))

    @mock.patch("mast_datapower.datapower.DataPower.Request")
    def test_absolute_spec_file_is_unchanged(self, request):
        from mast_datapower.datapower import DataPower
        spec_file = os.path.join(self.outside, "spec.xml")
        DataPower("test", "user:pass", test_case=spec_file)
        self.assertEqual(request.call_args.args[-1], spec_file)


class TestOutcome(unittest.TestCase):

    def test_the_results_of_the_datapower_commands(self):
        from mast_datapower.plugin_utils.results import (
            ActionResults, ListResults, Report, SeeDownload, StatusResults)
        good = ActionResults({"dp1": True, "dp2": True})
        mixed = ActionResults({"dp1": True, "dp2": None})
        bad = ActionResults({"dp1": False, "dp2": None})
        self.assertEqual(
            [good.outcome, mixed.outcome, bad.outcome],
            ["succeeded", "partial", "failed"])
        self.assertEqual(mixed.outcomes(), [True, False])

        status = StatusResults(
            {"a": "Verified", "b": "Failed", "c": "Error", "d": "Corrupt",
             "e": "Succeeded"})
        self.assertEqual(status.outcomes(), [True, False, False, False, True])
        # A command with statuses in other words says which keys failed
        status = StatusResults({"a": "it broke", "b": "fine"}, failed=["a"])
        self.assertEqual(status.outcomes(), [False, True])
        self.assertEqual(
            StatusResults({"a": "Failed"}, failed=[]).outcome, "succeeded")

        # A report has the outcomes of its steps, also of a report in it
        inner = Report()
        inner.steps.append(bad)
        report = Report()
        report.steps.extend([good, inner, SeeDownload(["dp1"])])
        self.assertEqual(report.outcomes(), [True, True, False, False])
        self.assertEqual(report.outcome, "partial")
        self.assertEqual(Report().outcome, "succeeded")
        self.assertEqual(ListResults({"dp1": []}).outcome, "succeeded")
