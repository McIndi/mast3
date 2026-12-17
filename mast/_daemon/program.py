# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
import getopt
import os
import sys
import platform

from mast import home


USAGE = "usage: mast daemon {start | stop | restart | status}"
WINDOWS_HELP = """\
usage: mast.bat daemon [options] ACTION

Manage mastd, the Windows service that runs the web server, worker and scheduler.

  install   Install the service from an administrator terminal.
  update    Change the service configuration.
  remove    Remove the service.
  start     Start the service.
  stop      Stop the service.
  restart   Stop and start the service.
  debug     Run the installed service in this terminal for debugging.
  status    Show whether mastd is installed and running. Exit 0 if running.
  -h, --help  Show this help.

Options and arguments accepted by pywin32:"""


def _service_command(args):
    """Find the action after the options that pywin32 accepts."""
    # HandleCommandLine still validates and handles the original arguments.
    try:
        _, positional = getopt.getopt(args, "", [
            "password=", "username=", "startup=", "perfmonini=",
            "perfmondll=", "interactive", "wait=",
        ])
    except getopt.GetoptError:
        return None
    return positional[0] if positional else None


def _windows_help(win32serviceutil):
    print(WINDOWS_HELP)
    # pywin32's usage() uses sys.argv[0] and exits with an error.
    original = sys.argv
    try:
        sys.argv = ["mast.bat daemon"] + original[1:]
        win32serviceutil.usage()
    except SystemExit:
        pass
    finally:
        sys.argv = original


def _windows_main(argv):
    import win32service
    import win32serviceutil
    import winerror

    # The service manager starts pythonservice.exe, under
    # MAST_HOME/python/<version>/Lib/site-packages/win32, without MAST_HOME.
    if os.environ.get("MAST_HOME"):
        home.enter()
    else:
        home.enter(home.find_from(sys.executable))

    from .mast_daemon import MASTd

    service_argv = sys.argv if argv is None else ["mast daemon"] + list(argv)
    args = service_argv[1:]
    if args in (["--help"], ["-h"], ["install", "/?"]):
        _windows_help(win32serviceutil)
        return 0

    status = args == ["status"]
    if status or _service_command(args) in ("start", "stop", "restart", "debug"):
        try:
            _, state, *_ = win32serviceutil.QueryServiceStatus(MASTd._svc_name_)
        except win32service.error as exc:
            if exc.winerror == winerror.ERROR_SERVICE_DOES_NOT_EXIST:
                message = "mastd is not installed."
                if not status:
                    message += (
                        " Run `mast.bat daemon install` as an administrator, "
                        "or run `mast.bat web` and `mast.bat worker` in two "
                        "terminals.")
                print(message)
                return 3
            if status:
                print("Cannot query mastd: {}".format(exc.strerror),
                      file=sys.stderr)
                return 1
        else:
            if status:
                if state == win32service.SERVICE_RUNNING:
                    print("mastd is installed and running.")
                    return 0
                print("mastd is installed and is not running.")
                return 3

    win32serviceutil.HandleCommandLine(MASTd, argv=service_argv)
    return 0


def main(argv=None):
    """Run the daemon command for the current platform."""
    if "Windows" in platform.system():
        return _windows_main(argv)

    from .mast_daemon import MASTd
    from mast.config import MAST_HOME as mast_home

    pid_file = os.path.join(mast_home, "var", "run", "mastd.pid")
    mastd = MASTd(pid_file)
    argv = sys.argv[1:] if argv is None else list(argv)
    if len(argv) != 1:
        print(USAGE)
        sys.exit(1)

    command = argv[0]
    if command == "start":
        mastd.start()
    elif command == "stop":
        mastd.stop()
    elif command == "restart":
        mastd.restart()
    elif command == "status":
        sys.exit(mastd.status())
    else:
        print(USAGE)
        sys.exit(1)

    sys.exit(0)


def program(argv):
    """
    _function_: `mast._daemon.program.program(argv)`

    `mast daemon`: start, stop, restart or show mastd. On Windows, also
    manage the service (`install`, `update`, `remove`, `debug`).
    """
    return main(argv)
