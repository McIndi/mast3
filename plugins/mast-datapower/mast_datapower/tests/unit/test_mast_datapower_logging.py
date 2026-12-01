# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unittests for the log methods of mast_datapower.datapower.DataPower
"""
import unittest
from unittest import mock

from mast_datapower.datapower import DataPower


class TestDataPowerLogMethods(unittest.TestCase):

    def setUp(self):
        self.dp = DataPower("test", "user:secret")
        self.logger = mock.Mock()
        patcher = mock.patch.object(
            self.dp, "get_logger", return_value=self.logger)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_each_method_logs_at_its_own_level(self):
        self.dp.log_debug("one")
        self.logger.debug.assert_called_once()
        self.dp.log_info("two")
        self.logger.info.assert_called_once()
        self.dp.log_warn("three")
        self.logger.warning.assert_called_once()
        self.dp.log_error("four")
        self.logger.error.assert_called_once()
        self.dp.log_critical("five")
        self.logger.critical.assert_called_once()

    def test_messages_have_the_appliance_context(self):
        for name, level in (
                ("log_info", "info"),
                ("log_warn", "warning"),
                ("log_error", "error"),
                ("log_critical", "critical")):
            with self.subTest(method=name):
                getattr(self.dp, name)("the message")
                logged = getattr(self.logger, level).call_args[0][0]
                self.assertIn('"hostname": "test"', logged)
                self.assertIn('"message": "the message"', logged)

    def test_the_password_is_not_logged(self):
        self.dp.log_critical("the password is secret")
        logged = self.logger.critical.call_args[0][0]
        self.assertNotIn("secret", logged)
        self.assertIn("********", logged)


if __name__ == "__main__":
    unittest.main()
