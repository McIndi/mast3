# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.main`

The `mast` command, the one command line of MAST:

    mast [--home PATH] ROOT [ARGUMENTS ...]

`ROOT` is a root of core (`mast targets`, `mast jobs`, `mast web`, see
`mast.roots`) or the provider of a plugin (`mast datapower`). Every
plugin command is `mast PROVIDER COMMAND`.

MAST runs in its home. The home is `--home`, else the `MAST_HOME`
environment variable, else the current folder or the folder of the
interpreter (see `mast.home`). `mast`, `mast --help` and
`mast ROOT --help` for a plugin need no home.

`--as NAME` acts for the service account `NAME`, with its token file
(see `mast.auth.identity`): `mast --as nightly datapower normal-backup
...` in a cron job.
"""
import os
import sys

from mast import home, plugins, roots

__all__ = ["main", "entry"]

PROG = "mast"


def _usage():
    lines = ["usage: mast [--home PATH] [--as NAME] ROOT [ARGUMENTS ...]",
             "",
             "McIndi's Automated Solutions Tool.", "", "core:"]
    width = max(len(name) for name in roots.ROOTS) + 2
    for name, root in roots.ROOTS.items():
        lines.append("  {}{}".format(name.ljust(width), root.summary))
    found = plugins.manifests()
    lines += ["", "plugins:"]
    if found:
        width = max([width] + [len(name) + 2 for name in found])
        for name, manifest in sorted(found.items()):
            lines.append("  {}{}".format(name.ljust(width), manifest.title))
    else:
        lines.append("  (none installed)")
    failed = plugins.failures()
    if failed:
        lines += ["", "left out (see mast plugins list):"]
        lines += ["  {}".format(f.name) for f in failed]
    lines += ["", "Run `mast ROOT --help` for the commands of a root."]
    return "\n".join(lines) + "\n"


def _fail(message):
    sys.stderr.write("{}: error: {}\n".format(PROG, message))
    return 2


# The service account that `--as` named, for _enter
_as = None


def _split(argv):
    """Return (home or None, root or None, the rest). Raises ValueError.
    `--as NAME` is kept for _enter."""
    global _as
    argv = list(argv)
    home_path = None
    _as = None
    while argv and argv[0].startswith("-"):
        option = argv.pop(0)
        if option in ("-h", "--help"):
            return home_path, None, []
        if option in ("--home", "--as"):
            if not argv:
                raise ValueError("{} needs a value".format(option))
            value = argv.pop(0)
            if option == "--home":
                home_path = value
            else:
                _as = value
        elif option.startswith("--home="):
            home_path = option.partition("=")[2]
        elif option.startswith("--as="):
            _as = option.partition("=")[2]
        elif option == "--version":
            return home_path, "version", []
        else:
            raise ValueError("unknown option {}".format(option))
    if not argv:
        return home_path, None, []
    return home_path, argv[0], argv[1:]


def _enter(home_path):
    try:
        home.enter(home_path)
    except home.MastHomeNotFound as exc:
        sys.stderr.write("{}\n".format(exc))
        raise SystemExit(2)
    if _as is not None:
        # The token file of the service account, which only the owner
        # of the home can read (mast.auth.identity)
        from mast.auth import identity, users
        try:
            path = identity.service_token_file(_as)
        except users.InvalidName as exc:
            raise SystemExit(_fail("--as: {}".format(exc)))
        if not os.path.exists(path):
            raise SystemExit(_fail(
                "there is no token file of the service account {} ({}). "
                "Make one with mast users add-service or mast users "
                "rotate-token.".format(_as, path)))
        os.environ["MAST_TOKEN_FILE"] = path
        os.environ.pop("MAST_TOKEN", None)


def private_files():
    """
    _function_: `mast.main.private_files()`

    Make the files and directories that MAST makes unreadable to other
    users of the system (the umask keeps its bits, and adds 007): the
    job database, the logs, the uploads, the backups and the files that
    commands write. The group keeps what the umask gives it. Does
    nothing on Windows, where the folder of the home decides.
    """
    if os.name == "posix":
        os.umask(os.umask(0o077) | 0o007)


def main(argv=None):
    """
    _function_: `mast.main.main(argv=None)`

    Run the `mast` command with `argv` (the default is
    `sys.argv[1:]`). Return the exit status, or raise `SystemExit`.
    """
    argv = sys.argv[1:] if argv is None else argv
    private_files()
    try:
        home_path, root, rest = _split(argv)
    except ValueError as exc:
        return _fail(exc)
    if root is None:
        sys.stdout.write(_usage())
        return 0

    try:
        return _run(home_path, root, rest)
    except Exception as exc:
        # No identity, or a token that does not work
        # (mast.auth.identity.IdentityError). Imported only now: it
        # needs no home, but a failure here must not hide exc
        # A database that this MAST cannot use (mast.jobs.schemas) says
        # what to do, as an error with no traceback
        try:
            from mast.auth.identity import IdentityError
            from mast.jobs.schemas import SchemaError
        except Exception:
            raise exc
        if isinstance(exc, (IdentityError, SchemaError)):
            return _fail(exc)
        raise


def _cli_actor():
    """The events that the command line records are of its user, which
    is found only when an event needs it (mast.audit)."""
    from mast import audit

    def resolve():
        from mast.jobs.auth import cli_principal
        return cli_principal()
    return audit.acting(source="cli", resolve=resolve)


def _run(home_path, root, rest):
    found = roots.ROOTS.get(root)
    if found is not None and rest and rest[0] in found.local:
        # A command that needs no home and no identity (mast plugins
        # check, in the CI of a plugin)
        program = roots.load(found.local[rest[0]])
        return program(rest[1:]) or 0
    if found is not None:
        if found.program:
            if root == "setup" and home_path:
                # mast --home PATH setup upgrade: the home to upgrade,
                # which setup reads from MAST_HOME (find_home)
                os.environ["MAST_HOME"] = os.path.abspath(home_path)
            elif root == "remote" and _as is not None:
                # Its token is in this home, not for another server
                return _fail("--as is for this home. Give the token for "
                             "the server of mast remote in MAST_TOKEN.")
            elif root not in ("version", "setup", "remote"):
                _enter(home_path)
                program = roots.load(found.target)
                with _cli_actor():
                    return program(rest) or 0
            program = roots.load(found.target)
            return program(rest) or 0
        _enter(home_path)
        cli = roots.load(found.target)
        with _cli_actor():
            return cli.run(rest) or 0

    if root in plugins.manifests():
        _enter(home_path)
        # Imported here: the registry imports the configuration
        from mast.jobs import registry
        try:
            cli = registry.cli_for(root)
            # Check every command of the plugin before one runs
            registry.commands(root)
        except registry.UnknownCommand as exc:
            return _fail(exc)
        if plugins.failure(root) is None:
            with _cli_actor():
                return cli.run(rest) or 0

    failed = plugins.failure(root)
    if failed is not None:
        return _fail("the plugin {} was left out: {}. {}".format(
            root, failed.reason, failed.fix))
    return _fail("{!r} is not a root of mast. Run `mast --help`.".format(root))


def entry():
    """
    _function_: `mast.main.entry()`

    The console script `mast`. A Ctrl-C that no command took (one that
    comes as a command ends, say) exits with 130, the status of a
    command that the user stopped, with no traceback.
    """
    try:
        status = main()
    except KeyboardInterrupt:
        status = 130
    sys.exit(status)
