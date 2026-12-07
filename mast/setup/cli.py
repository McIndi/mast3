# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.setup.cli`

`mast setup`: make a MAST home, or bring one up to date, from the
installed packages (see `mast.setup`). It needs no home.

    mast setup install PATH
    mast setup upgrade [--home PATH]
    mast setup develop [OPTIONS]     (in a checkout)
    mast setup build [OPTIONS]       (in a checkout)
"""
import argparse
import os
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
    found.add_argument("--replace-record", action="store_true",
                       help="Record it as the home of this virtual "
                            "environment also if another home is "
                            "recorded (which stays as it is).")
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
    found = commands.add_parser(
        "import-v3", help="Import a MAST 3.x installation (a rehearsal, "
                          "unless --apply).",
        description="Show what the import of the 3.x installation at "
                    "SOURCE would bring into this new 4.0 home, and with "
                    "--apply import it: users, targets, fleets, stored "
                    "credentials and, as disabled drafts, schedules. A "
                    "released 3.x (3.15.2.1 and older) has only appliances "
                    "and environments, in its files. The source is only "
                    "read.")
    found.add_argument("source", help="The home of the 3.x installation.")
    found.add_argument("--apply", action="store_true",
                       help="Import, into a home with no targets, users, "
                            "credentials or schedules yet.")
    found.add_argument("--home", help="The 4.0 home (the default: --home "
                                      "of mast, MAST_HOME, or the home of "
                                      "this virtual environment).")
    for name, text in (
            ("develop", "Make or update the development home of this "
                        "checkout (.dev/mast_home), which runs its code."),
            ("build", "Build the installer of this checkout (a zip in "
                      "dist).")):
        found = commands.add_parser(
            name, help=text, description=text + " In a checkout only; "
            "./mast-setup does the same before MAST is installed. The "
            "options are those of ./mast-setup --help.")
        found.add_argument("options", nargs=argparse.REMAINDER,
                           help="The options of ./mast-setup.")
    return parser


def main(argv=None):
    """
    _function_: `mast.setup.cli.main(argv=None)`

    Run `mast setup` with `argv`. Return the exit status.
    """
    from mast import home, setup
    parser = _parser()
    # develop and build give their options to ./mast-setup's parser
    args, extra = parser.parse_known_args(
        sys.argv[1:] if argv is None else argv)
    if extra and args.command not in ("develop", "build"):
        parser.error("unrecognized arguments: {}".format(" ".join(extra)))
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "import-v3":
        return _import(args)
    if args.command in ("develop", "build"):
        from mast.setup.build import cli as build
        options = list(extra) + list(args.options)
        if args.command == "develop":
            options = ["--development-mode"] + options
        return build.main(options)
    try:
        if args.command == "install":
            old = setup.recorded_home()
            count = setup.install(args.path, record=not args.no_record,
                                  replace=args.replace_record)
            print("Made the home {} ({} files).".format(args.path, count))
            if not args.no_record and old and os.path.abspath(old) != \
                    os.path.abspath(args.path):
                print("This environment's home was {}; it is now {}.".format(
                    old, os.path.abspath(args.path)))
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


def _import(args):
    """mast setup import-v3: in the 4.0 home, which it enters."""
    import os
    from mast import home
    # Before entering the home, which changes the current folder
    args.source = os.path.abspath(args.source)
    try:
        home.enter(args.home or None)
    except home.MastHomeNotFound as exc:
        print("mast setup: {}".format(exc), file=sys.stderr)
        return 2
    from mast.jobs import db
    from mast.setup import import_v3
    try:
        db.engine()
        found = import_v3.apply(args.source) if args.apply \
            else import_v3.plan(args.source)
    except import_v3.ImportRefused as exc:
        print("mast setup: {}".format(exc), file=sys.stderr)
        return 1
    print("{} the MAST 3.x installation {} ({}):".format(
        "Imported" if args.apply else "The import would bring in",
        found.source, "revision {}".format(found.revision)
        if found.revision else "no database"))
    for title, items in (("Users", found.users), ("Targets", found.targets),
                         ("Fleets", found.fleets),
                         ("Stored credentials", found.credentials),
                         ("Schedules", found.schedules),
                         ("Not imported, unsupported", found.unsupported),
                         ("Left in the 3.x installation", found.left)):
        print("\n{} ({}):".format(title, len(items)))
        for name, what in items:
            print("  {}: {}".format(name, what))
    if args.apply:
        if found.schedules:
            print("\nThe schedules are disabled: review each one and enable "
                  "it (mast schedules enable -n NAME).")
        if not found.users:
            print("\nThis 3.x had no users and no stored credentials. Next: "
                  "mast users add-first-admin -u NAME (if there is no admin "
                  "yet), then mast credentials add.")
    else:
        print("\nNothing was changed. Run again with --apply to import.")
    return 0

