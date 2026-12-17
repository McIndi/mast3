# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.files`

The root helper and the files of a Linux host (LX1 and LX3 of
docs/design/mast-4.x-linux.md): `install-helper`, and the file commands.
Every file command goes through the helper, on any absolute path but
those of the deny list (`file_deny`, the helper's own list and
/etc/mast-helper.conf). `get-file` and `get-directory` never send a
file that holds a private key.

The helper acts as root only where root alone can change every
directory on the way to a file. In a directory that a user or a group
can change, it acts as a user who may write there (the owner given, else
the owner of the directory), or refuses. `check-paths` (and
`who_writes`) says which, and changes nothing.
"""
import os
import posixpath
from datetime import datetime, timezone

import re

from mast.cli import Option, say
from mast_linux import privileged
from mast_linux.actions import OUT_DIR, for_each_host
from mast_linux.commands import LinuxParams, cli

__all__ = ["install_helper", "list_files", "get_file", "get_directory",
           "set_file", "copy_file", "del_file", "create_dir", "check_paths",
           "who_writes", "OUT_DIR"]

admin = cli.section("helper")
files = cli.section("files")


def _stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _absolute(path):
    if not path.startswith("/") or any(ord(c) < 32 for c in path):
        raise ValueError("{!r} is not an absolute path".format(path))
    return path


# The helper
# ==========

class InstallHelper(LinuxParams):
    user: str = Option(
        help="The user that MAST logs in as on these hosts (that of its "
             "stored credential): the sudoers rule lets it run the helper, "
             "and only it, as root.")


@admin.command("install-helper", effect="change", access="privileged", group="helper")
def install_helper(params: InstallHelper):
    """Install the root helper of MAST on each host
(/usr/local/libexec/mast-helper), and a sudoers rule that lets --user run
it as root, and nothing else. Log in as root, or as a user that sudo lets
in with its password. The commands that change a host need the helper.
Installing it again updates it, and keeps its configuration
(/etc/mast-helper.conf, where the owner of a host can deny more paths,
and allow MAST to grant access to privileged accounts with the line
allow_privileged_accounts yes; only root on the host can set it). Give a
fleet to update every host of it; the table shows the version that each
host had and has now."""
    def install(host, target, login):
        _, password, _ = login
        # What was there: never through privileged.call, which refuses
        # an outdated helper (the one that this updates)
        before = privileged.state(host)
        was = before.get("raw") or before["version"]
        lines = privileged.install(host, params.user, password)
        version = ""
        notes = []
        for line in lines:
            if line.startswith("installed "):
                version = line.split()[1]
            elif line.startswith("warning "):
                notes.append(line[len("warning "):])
        return ["" if was is None else was, version, params.user,
                "; ".join(notes)]
    return for_each_host(params, "Installing the helper on", install,
                         ("was", "version", "for user", "notes"),
                         change=True)


# Files
# =====

class Path(LinuxParams):
    path: str = Option(short="p", help="An absolute path on the hosts.")


def _stat_rows(text):
    rows = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1] == "denied":
            rows.append([parts[0], "denied", "", "", "", "", ""])
        elif len(parts) >= 7:
            when = ""
            try:
                when = datetime.fromtimestamp(
                    int(parts[6]), timezone.utc).strftime("%Y-%m-%d %H:%M")
            except ValueError:
                pass
            rows.append([parts[0], parts[1], parts[2], parts[3], parts[4],
                         parts[5], when])
    return rows


STAT_HEADER = ("path", "type", "owner", "group", "mode", "size", "modified")


@files.command("list-files", effect="read", access="read", exclusive=False, group="files")
def list_files(params: Path):
    """The files of a directory on each host: type, owner, group, mode,
size and when each was changed. A file of the deny list is shown as
denied, with nothing else."""
    path = _absolute(params.path)

    def read(host, target, login):
        return _stat_rows(privileged.call(host, target, "list", path)) or \
            [[path, "(empty)"]]
    return for_each_host(params, "Listing {} on".format(path), read,
                         STAT_HEADER)


class GetFile(Path):
    out_dir: str = Option(OUT_DIR, short="o", widget="out_dir",
                          help="Where to write the files.")


@files.command("get-file", effect="read", access="sensitive", exclusive=False, group="files")
def get_file(params: GetFile):
    """Copy a file of each host to out_dir, as
HOST-TIME-NAME. A file of the deny list, or one that holds a private
key, is refused."""
    path = _absolute(params.path)
    os.makedirs(params.out_dir, exist_ok=True)
    stamp = _stamp()

    def fetch(host, target, login):
        data = privileged.call(host, target, "read-file", path, binary=True)
        name = os.path.join(params.out_dir, "{}-{}-{}".format(
            target.name, stamp, posixpath.basename(path) or "file"))
        with open(name, "wb") as handle:
            handle.write(data)
        say("Wrote {} of {} to {}".format(path, target.name, name))
        return [path, len(data), name]
    return for_each_host(params, "Reading {} on".format(path), fetch,
                         ("path", "bytes", "written to"))


@files.command("get-directory", effect="read", access="sensitive", exclusive=False,
               group="files")
def get_directory(params: GetFile):
    """Copy a directory of each host, with what is under it, to out_dir as
a gzip tar (HOST-TIME-NAME.tar.gz). The files of the deny list, and
those that hold a private key, are left out, and listed."""
    path = _absolute(params.path)
    os.makedirs(params.out_dir, exist_ok=True)
    stamp = _stamp()

    def fetch(host, target, login):
        data, notes = privileged.notes(host, target, "read-dir", path,
                                       timeout=600)
        name = os.path.join(params.out_dir, "{}-{}-{}.tar.gz".format(
            target.name, stamp, posixpath.basename(path.rstrip("/")) or
            "root"))
        with open(name, "wb") as handle:
            handle.write(data)
        left = [line[len("left out "):] for line in notes
                if line.startswith("left out ")]
        say("Wrote {} of {} to {}".format(path, target.name, name))
        return [path, len(data), name, "\n".join(left)]
    return for_each_host(params, "Reading {} on".format(path), fetch,
                         ("path", "bytes", "written to", "left out"))


class SetFile(LinuxParams):
    file_in: str = Option(short="f", widget="upload",
                          help="The file to put on the hosts.")
    path: str = Option(short="p", help="Its absolute path on the hosts.")
    mode: str = Option("", short="m",
                       help="Its mode, in octal (0644). The default is that "
                            "of the file it replaces, else 644.")
    owner: str = Option("", complete="linux.user", help="Its owner. The default is that of the "
                                 "file it replaces, else root. In a "
                                 "directory that a user or a group can "
                                 "change, the helper writes as this user "
                                 "(else as the owner of the directory), "
                                 "or refuses: see check-paths.")
    group: str = Option("", complete="linux.group", help="Its group, as for the owner.")


@files.command("set-file", effect="change", access="change", group="files")
def set_file(params: SetFile):
    """Put a file on each host, at path: written to a new file in the same
directory, then moved over the old one, so that a reader never sees
half of it. A path of the deny list is refused."""
    path = _absolute(params.path)
    with open(params.file_in, "rb") as handle:
        data = handle.read()

    def put(host, target, login):
        line = privileged.call(host, target, "write-file", path,
                               params.mode, params.owner, params.group,
                               data=data)
        return _stat_rows(line)[0][1:] if _stat_rows(line) else []
    return for_each_host(params, "Writing {} on".format(path), put,
                         STAT_HEADER[1:], change=True)


class CopyFile(LinuxParams):
    source: str = Option(short="s", help="The absolute path of the file.")
    destination: str = Option(
        short="d", help="Where to copy it: a path, or a directory.")


@files.command("copy-file", effect="change", access="change", group="files")
def copy_file(params: CopyFile):
    """Copy a file to another path on each host, with its owner, group and
mode."""
    source = _absolute(params.source)
    destination = _absolute(params.destination)

    def copy(host, target, login):
        rows = _stat_rows(privileged.call(host, target, "copy-file", source,
                                          destination))
        return rows[0] if rows else []
    return for_each_host(params, "Copying {} on".format(source), copy,
                         STAT_HEADER, change=True)


@files.command("del-file", effect="change", access="change", group="files")
def del_file(params: Path):
    """Remove a file (not a directory) from each host."""
    path = _absolute(params.path)

    def remove(host, target, login):
        privileged.call(host, target, "delete-file", path)
        return [path, "removed"]
    return for_each_host(params, "Removing {} on".format(path), remove,
                         ("path", "done"), change=True)


class CreateDir(Path):
    mode: str = Option("", short="m", help="Its mode, in octal (0755).")
    owner: str = Option("", complete="linux.user", help="Its owner.")
    group: str = Option("", complete="linux.group", help="Its group.")


@files.command("create-dir", effect="change", access="change", group="files")
def create_dir(params: CreateDir):
    """Make a directory on each host, with its parents."""
    path = _absolute(params.path)

    def make(host, target, login):
        rows = _stat_rows(privileged.call(host, target, "make-dir", path,
                                          params.mode, params.owner,
                                          params.group))
        return rows[0] if rows else []
    return for_each_host(params, "Making {} on".format(path), make,
                         STAT_HEADER, change=True)


# Who writes
# ==========

_ACCOUNT = re.compile(r"[a-z_][a-z0-9._-]{0,31}")


def who_writes(host, target, items):
    """
    _function_: `mast_linux.files.who_writes(host, target, items)`

    Ask the helper of `host` (it changes nothing) who would write each
    file of `items`, `(path, owner, group)` tuples (owner and group may
    be empty), as set-file and deploy do: a list of `(path, verdict)`,
    where verdict is "as root", "as USER" or "refused: why". The helper
    acts as root only where root alone can change the way to a file.
    """
    lines = []
    for path, owner, group in items:
        _absolute(path)
        for name in (owner, group):
            if name and not _ACCOUNT.fullmatch(name):
                raise ValueError("{!r} is not a user or group name".format(
                    name))
        lines.append("\t".join((path, owner or "", group or "")))
    out = privileged.call(host, target, "check-paths",
                          data="\n".join(lines) + "\n")
    found = []
    for line in out.splitlines():
        path, _, verdict = line.partition("\t")
        found.append((path, verdict))
    return found


def refused_paths(found):
    """The `(path, verdict)` of `who_writes` that are refused."""
    return [(path, verdict) for path, verdict in found
            if not verdict.startswith("as ")]


class CheckPaths(LinuxParams):
    path: list[str] = Option(
        short="p", help="The paths to check, absolute: PATH, or PATH:OWNER "
                        "to check a file of that owner (as --owner of "
                        "set-file).")


def _path_owner(text):
    path, sep, owner = text.rpartition(":")
    if sep and _ACCOUNT.fullmatch(owner):
        return path, owner
    return text, ""


@files.command("check-paths", effect="read", access="sensitive", exclusive=False, group="files")
def check_paths(params: CheckPaths):
    """Who the root helper would write each path as, on each host, and
changes nothing: "as root" where root alone can change every directory on
the way to it, "as USER" (the owner given, or the owner of the directory)
where a user or a group can change one, or "refused" and why. Run it after
install-helper, before a deployment, to see which files set-file, copy-file,
create-dir, deploy and restore would refuse."""
    items = []
    for text in params.path:
        path, owner = _path_owner(text)
        items.append((_absolute(path), owner, ""))

    def check(host, target, login):
        return [[path, verdict] for path, verdict in
                who_writes(host, target, items)]
    return for_each_host(params, "Checking the paths on", check,
                         ("path", "written"))
