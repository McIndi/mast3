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
_module_: `mast.setup.cli`

`mast setup`: make a MAST home, or bring one up to date, from the
installed packages (see `mast.setup`). It needs no home.

    mast setup install PATH
    mast setup upgrade [--home PATH]
"""
import argparse
import sys

__all__ = ["main"]


def _parser():
    parser = argparse.ArgumentParser(
        prog="mast setup",
        description="Make a MAST home, or bring one up to date, with the "
                    "files of the installed packages (core and its "
                    "plugins). It needs no home.")
    commands = parser.add_subparsers(dest="command", metavar="command")
    found = commands.add_parser(
        "install", help="Make a new home in an empty folder.",
        description="Make a new home at PATH, an empty folder or one that "
                    "does not exist, and record it as the home of this "
                    "virtual environment, so that mast finds it.")
    found.add_argument("path", help="The folder of the new home.")
    found.add_argument("--no-record", action="store_true",
                       help="Do not record it as the home of this "
                            "virtual environment.")
    found = commands.add_parser(
        "upgrade", help="Bring a home up to date.",
        description="Add the files that the installed packages give a "
                    "home and it lacks, and replace those that nobody "
                    "changed. A file that was changed here is kept, and "
                    "the new one put next to it as NAME.new. Nothing of "
                    "etc/local is written over. Then run mast jobs "
                    "upgrade-db.")
    found.add_argument("--home", help="The home (the default: --home of "
                                      "mast, MAST_HOME, or the home of "
                                      "this virtual environment).")
    return parser


def main(argv=None):
    """
    _function_: `mast.setup.cli.main(argv=None)`

    Run `mast setup` with `argv`. Return the exit status.
    """
    from mast import home, setup
    parser = _parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        if args.command == "install":
            count = setup.install(args.path, record=not args.no_record)
            print("Made the home {} ({} files).".format(args.path, count))
            print("Next: mast users add-first-admin NAME, then mast web.")
            return 0
        path = args.home
        if not path:
            try:
                path = home.find_home()
            except home.MastHomeNotFound as exc:
                print("mast setup: {}".format(exc), file=sys.stderr)
                return 2
        found = setup.upgrade(path)
    except setup.SetupError as exc:
        print("mast setup: {}".format(exc), file=sys.stderr)
        return 1
    print("Upgraded the home {}: {} added, {} updated, {} unchanged.".format(
        path, len(found["added"]), len(found["updated"]),
        found["unchanged"]))
    for relative in found["kept"]:
        print("  kept {}, changed here; the new one is {}.new".format(
            relative, relative))
    for relative in found["gone"]:
        print("  {} is no longer given by any package; it was left".format(
            relative))
    print("Next: mast jobs upgrade-db.")
    return 0
