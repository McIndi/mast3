# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.support.cli`

`mast support export`: make a support bundle of this home (see
`mast.support`).

It is a program, as `mast version` and `mast selftest` are, not a
command of the queue: it needs no login, because a bundle is most
needed when MAST is broken (a database that does not answer, a user who
cannot log in). It reads only the files of the home, which the user of
the system who runs it can read already. On the web, Admin → Support
needs `r` on `mast/core/export-support`.
"""
import argparse
import os
import sys

__all__ = ["program", "ADVICE"]

ADVICE = ("Send it only to the support of McIndi Solutions, or keep it as "
          "a snapshot of this home. It has no secret, but the "
          "configuration and the logs say much about your network: do not "
          "attach it to a public issue, such as an issue on GitHub.")

DESCRIPTION = """\
Write a support bundle: one zip file with the version of MAST and of
each plugin, the system, the configuration (etc/default, etc/local and
the database), the health of mastd, the workers and the jobs, the
targets with their last status, and the logs of the last days. It has
no key, token, credential, password or parameter of a job, and what
looks like a secret in a log is replaced with **REDACTED**. Only its
owner may read the file. It needs no login, and it is made even if the
database does not answer: manifest.json says what could not be read.

Send it with a request for support, or keep it as a snapshot of this
home. Do not attach it to a public issue."""


def _size(count):
    for unit in ("bytes", "KiB", "MiB"):
        if count < 1024 or unit == "MiB":
            return ("{} {}" if unit == "bytes" else "{:.1f} {}").format(
                count, unit)
        count /= 1024


def _who():
    """The user of MAST, if the command line is logged in, else the
    user of the system."""
    import getpass
    try:
        from mast.jobs.auth import cli_principal
        return cli_principal().name
    except BaseException:
        return "{} (system user)".format(getpass.getuser())


def _parser():
    from mast import support
    parser = argparse.ArgumentParser(
        prog="mast support", description="The support bundle of this "
        "home: its versions, configuration, health and logs, without "
        "secrets.")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    export = commands.add_parser(
        "export", help="Write a support bundle.", description=DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    export.add_argument(
        "-o", "--out", help="The file to write. The default is "
        "var/support/mast-support-HOST-TIME.zip in the home.")
    export.add_argument(
        "-d", "--days", type=int, default=support.DAYS,
        help="The logs and the jobs of how many days, 1 to {} (default: "
             "{}).".format(support.MAX_DAYS, support.DAYS))
    export.add_argument("--no-logs", action="store_true",
                        help="Leave the log files out.")
    return parser


def program(argv):
    """
    _function_: `mast.support.cli.program(argv)`

    `mast support export [-o FILE] [-d DAYS] [--no-logs]`. Return 0, or
    1 if the bundle could not be written.
    """
    from mast import support
    from mast.logging import make_logger
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command != "export":
        parser.print_help()
        return 1 if args.command is None and argv else 0
    who = _who()
    try:
        path, manifest = support.write(args.out, days=args.days,
                                       logs=not args.no_logs, by=who)
    except (ValueError, OSError) as exc:
        print("mast support: {}".format(exc), file=sys.stderr)
        return 1
    make_logger("mast.support").info(
        "Wrote the support bundle {} (by {} on the command line)".format(
            path, who))
    print("Wrote {} ({}).".format(path, _size(os.path.getsize(path))))
    for problem in manifest["problems"]:
        print("Could not read: " + problem)
    print(ADVICE)
    return 0
