# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The Windows daemon command, with a mock service manager."""
import sys
from types import SimpleNamespace
from unittest import mock

import pytest

from mast._daemon import mast_daemon
from mast._daemon.program import program


class ServiceError(Exception):
    def __init__(self, code, message):
        super().__init__(code, message)
        self.winerror = code
        self.strerror = message


@pytest.fixture
def service(monkeypatch):
    def usage():
        print("pywin32 options")
        raise SystemExit(1)

    util = SimpleNamespace(
        QueryServiceStatus=mock.Mock(return_value=(16, 4, 0, 0, 0, 0, 0)),
        HandleCommandLine=mock.Mock(),
        usage=mock.Mock(side_effect=usage),
    )
    monkeypatch.setitem(sys.modules, "win32serviceutil", util)
    monkeypatch.setitem(sys.modules, "win32service", SimpleNamespace(
        SERVICE_RUNNING=4, error=ServiceError))
    monkeypatch.setitem(sys.modules, "winerror", SimpleNamespace(
        ERROR_SERVICE_DOES_NOT_EXIST=1060))
    monkeypatch.setattr("platform.system", lambda: "Windows")
    monkeypatch.setattr(mast_daemon, "MASTd", SimpleNamespace(_svc_name_="mastd"))
    return util


@pytest.mark.parametrize("argv", [["--help"], ["-h"], ["install", "/?"]])
def test_help(service, argv, capsys):
    assert program(argv) == 0
    output = capsys.readouterr().out
    assert "mast.bat daemon" in output
    assert output.index("status") < output.index("pywin32 options")
    service.QueryServiceStatus.assert_not_called()
    service.HandleCommandLine.assert_not_called()


@pytest.mark.parametrize("state, code, message", [
    (4, 0, "mastd is installed and running."),
    (1, 3, "mastd is installed and is not running."),
    (2, 3, "mastd is installed and is not running."),
])
def test_installed_status(service, state, code, message, capsys):
    service.QueryServiceStatus.return_value = (16, state, 0, 0, 0, 0, 0)
    assert program(["status"]) == code
    assert capsys.readouterr().out.strip() == message
    service.QueryServiceStatus.assert_called_once_with("mastd")
    service.HandleCommandLine.assert_not_called()


@pytest.mark.parametrize("argv", [
    ["status"], ["start"], ["stop"], ["restart"], ["debug"],
    ["--wait", "2", "start", "extra"], ["--wait=2", "stop"],
])
def test_missing_service(service, argv, capsys):
    service.QueryServiceStatus.side_effect = ServiceError(1060, "Missing")
    assert program(argv) == 3
    output = capsys.readouterr().out.splitlines()
    assert len(output) == 1
    assert "mastd is not installed." in output[0]
    if argv != ["status"]:
        for text in ("administrator", "mast.bat daemon install", "mast.bat web",
                     "mast.bat worker", "two terminals"):
            assert text in output[0]
    service.HandleCommandLine.assert_not_called()


def test_query_error_is_not_a_missing_service(service, capsys):
    service.QueryServiceStatus.side_effect = ServiceError(5, "Access denied")
    assert program(["status"]) == 1
    assert "Access denied" in capsys.readouterr().err
    service.HandleCommandLine.assert_not_called()


@pytest.mark.parametrize("argv, queries", [
    (["--wait=2", "start", "extra"], 1),
    (["--wait", "2", "stop"], 1),
    (["restart"], 1), (["debug", "extra"], 1),
    (["--startup", "auto", "install"], 0), (["update"], 0), (["remove"], 0),
    (["--unknown", "start"], 0),
])
def test_service_options_are_forwarded(service, argv, queries):
    assert program(argv) == 0
    assert service.QueryServiceStatus.call_count == queries
    service.HandleCommandLine.assert_called_once_with(
        mast_daemon.MASTd, argv=["mast daemon"] + argv)
