# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The Windows daemon command, with a mock service manager."""
import contextlib
import io
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

from mast._daemon import mast_daemon
from mast._daemon.program import program


class ServiceError(Exception):
    def __init__(self, code, message):
        super().__init__(code, message)
        self.winerror = code
        self.strerror = message


class TestWindowsDaemon(unittest.TestCase):
    def setUp(self):
        def usage():
            print("pywin32 options")
            raise SystemExit(1)

        self.service = SimpleNamespace(
            QueryServiceStatus=mock.Mock(return_value=(16, 4, 0, 0, 0, 0, 0)),
            HandleCommandLine=mock.Mock(),
            usage=mock.Mock(side_effect=usage),
        )
        self.enterContext(mock.patch.dict(sys.modules, {
            "win32serviceutil": self.service,
            "win32service": SimpleNamespace(SERVICE_RUNNING=4, error=ServiceError),
            "winerror": SimpleNamespace(ERROR_SERVICE_DOES_NOT_EXIST=1060),
        }))
        self.enterContext(mock.patch("platform.system", return_value="Windows"))
        self.enterContext(mock.patch.object(
            mast_daemon, "MASTd", SimpleNamespace(_svc_name_="mastd")))

    def run_daemon(self, argv):
        self.service.QueryServiceStatus.reset_mock()
        self.service.HandleCommandLine.reset_mock()
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = program(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_help(self):
        for argv in (["--help"], ["-h"], ["install", "/?"]):
            with self.subTest(argv=argv):
                code, output, _ = self.run_daemon(argv)
                self.assertEqual(code, 0)
                self.assertIn("mast.bat daemon", output)
                self.assertLess(output.index("status"),
                                output.index("pywin32 options"))
                self.service.QueryServiceStatus.assert_not_called()
                self.service.HandleCommandLine.assert_not_called()

    def test_installed_status(self):
        for state, expected_code, message in (
                (4, 0, "mastd is installed and running."),
                (1, 3, "mastd is installed and is not running."),
                (2, 3, "mastd is installed and is not running.")):
            with self.subTest(state=state):
                self.service.QueryServiceStatus.return_value = (
                    16, state, 0, 0, 0, 0, 0)
                code, output, _ = self.run_daemon(["status"])
                self.assertEqual(code, expected_code)
                self.assertEqual(output.strip(), message)
                self.service.QueryServiceStatus.assert_called_once_with("mastd")
                self.service.HandleCommandLine.assert_not_called()

    def test_missing_service(self):
        self.service.QueryServiceStatus.side_effect = ServiceError(1060, "Missing")
        for argv in (
                ["status"], ["start"], ["stop"], ["restart"], ["debug"],
                ["--wait", "2", "start", "extra"], ["--wait=2", "stop"]):
            with self.subTest(argv=argv):
                code, output, _ = self.run_daemon(argv)
                self.assertEqual(code, 3)
                self.assertEqual(len(output.splitlines()), 1)
                self.assertIn("mastd is not installed.", output)
                if argv != ["status"]:
                    for text in ("administrator", "mast.bat daemon install",
                                 "mast.bat web", "mast.bat worker", "two terminals"):
                        self.assertIn(text, output)
                self.service.HandleCommandLine.assert_not_called()

    def test_query_error_is_not_a_missing_service(self):
        self.service.QueryServiceStatus.side_effect = ServiceError(5, "Access denied")
        code, _, error = self.run_daemon(["status"])
        self.assertEqual(code, 1)
        self.assertIn("Access denied", error)
        self.service.HandleCommandLine.assert_not_called()

    def test_service_options_are_forwarded(self):
        for argv, queries in (
                (["--wait=2", "start", "extra"], 1),
                (["--wait", "2", "stop"], 1),
                (["restart"], 1), (["debug", "extra"], 1),
                (["--startup", "auto", "install"], 0),
                (["update"], 0), (["remove"], 0), (["--unknown", "start"], 0)):
            with self.subTest(argv=argv):
                code, _, _ = self.run_daemon(argv)
                self.assertEqual(code, 0)
                self.assertEqual(self.service.QueryServiceStatus.call_count, queries)
                self.service.HandleCommandLine.assert_called_once_with(
                    mast_daemon.MASTd, argv=["mast daemon"] + argv)
