# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.backups`

Backups and deployments of Linux hosts (LX7 and LX8 of
docs/design/mast-4.x-linux.md).

A backup is a gzip tar of the files under the host's `backup_paths`,
read as root by the helper, with no path of the deny list. MAST adds
`MAST-MANIFEST.json` as its first member: the host, the time, the paths
and the SHA-256 of each file. `restore` checks it before it sends the
files back. A backup can hold private keys: it is written with mode
0600, and is a secret.

A deployment bundle is a gzip tar with `mast-deploy.json`:

    {"files": [{"path": "/etc/nginx/nginx.conf",
                "source": "files/nginx.conf",
                "mode": "0644", "owner": "root", "group": "root"}],
     "packages": ["nginx"], "services": ["nginx"]}

`predeploy` backs up the files that it replaces, `deploy` installs its
packages and puts its files, and `postdeploy` restarts its services.
`deploy --all` runs the three.
"""
import hashlib
import io
import json
import os
import tarfile
import tempfile
from datetime import datetime, timezone

from mast import backups as kept
from mast.cli import Option, say
from mast_linux import privileged
from mast_linux.actions import for_each_host
from mast_linux.commands import LinuxParams, cli

__all__ = ["backup", "restore", "predeploy", "deploy", "postdeploy",
           "MANIFEST", "BUNDLE", "with_manifest", "check_backup",
           "read_bundle"]

MANIFEST = "MAST-MANIFEST.json"
BUNDLE = "mast-deploy.json"
# Where backups go: var/backups, which retention never empties, as for
# the other plugins
BACKUPS_DIR = os.path.join("var", "backups")

backups = cli.section("backups")
deployment = cli.section("deployment")


def _stamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _paths(target, given=()):
    paths = list(given) or [p.strip() for p in str(
        target.attr("backup_paths", "") or "").splitlines() if p.strip()]
    for path in paths:
        if not path.startswith("/"):
            raise ValueError("{} is not an absolute path".format(path))
    if not paths:
        raise ValueError("{}: no backup_paths".format(target.name))
    return paths


# Read and write the files of a backup in parts of this size
CHUNK = 1 << 20
DEFAULT_MAX_BYTES = 10 * 1024 ** 3


class TooLarge(ValueError):
    """A backup that unpacks to more than `max_backup_bytes`."""


def max_backup_bytes():
    """
    _function_: `mast_linux.backups.max_backup_bytes()`

    The largest backup of one host, in bytes once unpacked:
    `max_backup_bytes` of `[backups]` in `linux.conf` (10 GiB).
    """
    from mast.config import get_config
    try:
        value = get_config("linux.conf").getint(
            "backups", "max_backup_bytes", fallback=DEFAULT_MAX_BYTES)
    except ValueError:
        return DEFAULT_MAX_BYTES
    return value if value > 0 else DEFAULT_MAX_BYTES


def temporary_file():
    """A file in MAST_HOME/tmp that is removed when it is closed, for
    a backup on its way: it is a secret, so it is not in the /tmp of
    the system."""
    from mast.config import MAST_HOME
    directory = os.path.join(MAST_HOME, "tmp")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    return tempfile.TemporaryFile(dir=directory)


class _Budget(object):
    """The bytes that a backup may still unpack to."""

    def __init__(self, limit):
        self.limit = max_backup_bytes() if limit is None else limit
        self.left = self.limit

    def take(self, size):
        self.left -= size
        if self.left < 0:
            raise TooLarge("the backup unpacks to more than {} bytes "
                           "(max_backup_bytes of linux.conf)".format(
                               self.limit))


class _Reader(object):
    """A member of a tar as it is read: its SHA-256, and the budget."""

    def __init__(self, handle, budget):
        self.handle = handle
        self.budget = budget
        self.sha = hashlib.sha256()

    def read(self, size=-1):
        # As much as asked: tarfile copies a member in reads of a fixed
        # size, and takes a shorter one for the end of the data
        chunk = self.handle.read(CHUNK if size is None or size < 0
                                 else size)
        self.budget.take(len(chunk))
        self.sha.update(chunk)
        return chunk


def _source(data):
    return io.BytesIO(data) if isinstance(data, (bytes, bytearray)) \
        else data


def with_manifest(data, host_name, paths, out=None, limit=None):
    """
    _function_: `mast_linux.backups.with_manifest(data, host_name, paths,
    out=None, limit=None)`

    A gzip tar: `data` (a gzip tar from the helper, bytes or a binary
    file that can seek) with `MAST-MANIFEST.json` first. It is written
    to `out` (a binary file), or returned as bytes. Returns `(bytes or
    out, manifest)`. The files are read in parts, twice (the manifest
    comes first). Raises `TooLarge` past `limit` bytes unpacked (the
    default is `max_backup_bytes()`).
    """
    source = _source(data)
    budget = _Budget(limit)
    files = {}
    with tarfile.open(fileobj=source, mode="r:gz") as tin:
        for member in tin:
            if member.isfile():
                if member.size > budget.left:
                    # Too large by its header already: not read
                    budget.take(member.size)
                reader = _Reader(tin.extractfile(member), budget)
                while reader.read(CHUNK):
                    pass
                files["/" + member.name.lstrip("./")] = \
                    reader.sha.hexdigest()
    manifest = {"host": host_name, "made": datetime.now(
        timezone.utc).isoformat(), "paths": list(paths), "files": files}
    target = io.BytesIO() if out is None else out
    source.seek(0)
    with tarfile.open(fileobj=source, mode="r:gz") as tin, \
            tarfile.open(fileobj=target, mode="w:gz") as tout:
        text = json.dumps(manifest, indent=1, sort_keys=True).encode()
        # The manifest counts against the limit too, as check_backup
        # counts it: what is made can be restored
        budget.take(len(text))
        info = tarfile.TarInfo(MANIFEST)
        info.size = len(text)
        info.mode = 0o600
        info.mtime = int(datetime.now(timezone.utc).timestamp())
        tout.addfile(info, io.BytesIO(text))
        for member in tin:
            tout.addfile(member, tin.extractfile(member)
                         if member.isfile() else None)
    return (target.getvalue() if out is None else out), manifest


def check_backup(data, out=None, limit=None):
    """
    _function_: `mast_linux.backups.check_backup(data, out=None,
    limit=None)`

    Check a backup (bytes or a binary file): its manifest, and the
    SHA-256 of each file. Returns `(manifest, archive)`: the archive
    without the manifest, as the helper restores it, as bytes or written
    to `out` (a binary file). Raises `ValueError` (`TooLarge` past
    `limit` bytes unpacked, `max_backup_bytes()` by default).
    """
    budget = _Budget(limit)
    try:
        tin = tarfile.open(fileobj=_source(data), mode="r:gz")
    except tarfile.TarError as exc:
        raise ValueError("not a gzip tar: {}".format(exc)) from None
    manifest = None
    target = io.BytesIO() if out is None else out
    seen = {}
    with tin, tarfile.open(fileobj=target, mode="w:gz") as tout:
        for member in tin:
            if member.name == MANIFEST:
                # It is read whole: it counts against the limit, as when
                # the backup was made (with_manifest)
                budget.take(member.size)
                manifest = json.loads(tin.extractfile(member).read())
                continue
            name = member.name.lstrip("./")
            if member.name.startswith("/") or ".." in name.split("/"):
                raise ValueError("a member leaves /: {}".format(member.name))
            if member.issym() or member.islnk():
                raise ValueError("a member is a link: {}".format(member.name))
            if member.isfile():
                if member.size > budget.left:
                    budget.take(member.size)
                reader = _Reader(tin.extractfile(member), budget)
                tout.addfile(member, reader)
                seen["/" + name] = reader.sha.hexdigest()
            else:
                tout.addfile(member)
    if manifest is None:
        raise ValueError("not a backup of MAST: it has no {}".format(
            MANIFEST))
    wanted = manifest.get("files", {})
    if seen != wanted:
        changed = sorted(set(seen) ^ set(wanted)) + sorted(
            p for p in set(seen) & set(wanted) if seen[p] != wanted[p])
        raise ValueError("the files are not those of the manifest: {}".format(
            ", ".join(changed[:5])))
    return manifest, (target.getvalue() if out is None else out)


def raw_limit(limit):
    """
    _function_: `mast_linux.backups.raw_limit(limit)`

    The most bytes of the gzip tar that the helper may send for a backup
    that may unpack to `limit` bytes. The tar has a header of 512 bytes
    for each file, which `limit` does not count, and gzip cannot shrink
    every file: a tenth more, and 64 MiB.
    """
    return limit + limit // 10 + 64 * CHUNK


def _write_backup(host, target, paths, name):
    """Back up `paths` of the host to the file `name` (mode 0600), with
    its manifest, in parts: no part of it is kept in memory whole.
    The helper may send at most `raw_limit(max_backup_bytes())` bytes,
    so that a large or hostile host cannot fill the disk of MAST.
    Returns `(manifest, notes)`. On an error, `name` is not left."""
    from mast_linux.host import OutputTooLarge
    limit = max_backup_bytes()
    with temporary_file() as raw:
        try:
            data, notes = privileged.notes(
                host, target, "backup", *paths, timeout=1800, out_file=raw,
                out_limit=raw_limit(limit))
        except OutputTooLarge:
            raise TooLarge("the backup of {} is larger than {} bytes "
                           "(max_backup_bytes of linux.conf)".format(
                               target.name, limit)) from None
        if data:
            raw.write(data)
        raw.seek(0)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                _, manifest = with_manifest(raw, target.name, paths,
                                            out=handle, limit=limit)
        except BaseException:
            os.remove(name)
            raise
    return manifest, notes


class Backup(LinuxParams):
    path: list[str] = Option(
        default_factory=list, short="p",
        help="What to back up (repeat it). The default is the host's "
             "backup_paths.")
    out_dir: str = Option(BACKUPS_DIR, short="o", widget="out_dir",
                          help="Where to write the backups.")


@backups.command("backup", effect="read", access="sensitive", exclusive=False, group="backups")
def backup(params: Backup):
    """Write a backup of each host to out_dir (HOST-TIME.tar.gz): the
files under its backup_paths (or --path), read as root, with no path of
the deny list, and a manifest of the SHA-256 of each file. It can hold
private keys: keep it as a secret."""
    os.makedirs(params.out_dir, exist_ok=True)
    stamp = _stamp()

    def save(host, target, login):
        paths = _paths(target, params.path)
        name = os.path.join(params.out_dir, "{}-{}.tar.gz".format(
            target.name, stamp))
        manifest, notes = _write_backup(host, target, paths, name)
        left = [line.split(" ", 2)[-1] for line in notes
                if line.startswith(("left out ", "missing "))]
        say("Wrote the backup of {} to {}".format(target.name, name))
        # The page of the host lists it, with Restore
        kept.record(target.name, name, "linux.backup",
                       label=", ".join(paths))
        return [name, len(manifest["files"]), "\n".join(left)]
    return for_each_host(params, "Backing up", save,
                         ("written to", "files", "left out"))


class Restore(LinuxParams):
    file_in: str = Option(short="f", widget="upload",
                          help="A backup that mast linux backup wrote.")
    force: bool = Option(False, help="Restore a backup of another host.")


@backups.command("restore", effect="change", access="change", group="backups")
def restore(params: Restore):
    """Restore a backup on each host: its manifest is checked first (the
SHA-256 of each file, no link, nothing outside /), then its files are
written over those of the host, as root. A path of the deny list is
refused. A backup of another host needs --force."""
    archive = temporary_file()
    try:
        with open(params.file_in, "rb") as handle:
            manifest, _ = check_backup(handle, out=archive)
    except BaseException:
        archive.close()
        raise

    def put(host, target, login):
        if manifest.get("host") != target.name and not params.force:
            raise ValueError("the backup is of {}, not {} (--force)".format(
                manifest.get("host"), target.name))
        out = privileged.call(host, target, "restore", data=archive,
                              timeout=1800)
        return [manifest.get("host"), manifest.get("made"),
                len([line for line in out.splitlines() if line.strip()])]
    # The archive is sent from the file to each host, in parts
    with archive:
        return for_each_host(params, "Restoring on", put,
                             ("backup of", "made", "files"), change=True,
                             refresh=("users", "groups", "services"))


# Deployment
# ==========

def read_bundle(path):
    """The description of a deployment bundle and the content of its
    files: `(bundle, {source: bytes})`. Raises `ValueError`."""
    try:
        tin = tarfile.open(path, mode="r:*")
    except (tarfile.TarError, OSError) as exc:
        raise ValueError("not a tar: {}".format(exc)) from None
    with tin:
        try:
            bundle = json.loads(tin.extractfile(BUNDLE).read())
        except (KeyError, ValueError, AttributeError):
            raise ValueError("the bundle has no {} that can be read".format(
                BUNDLE)) from None
        contents = {}
        for item in bundle.get("files", []):
            for key in ("path", "source"):
                if not isinstance(item.get(key), str):
                    raise ValueError("a file of the bundle has no {}".format(
                        key))
            if not item["path"].startswith("/"):
                raise ValueError("{} is not an absolute path".format(
                    item["path"]))
            try:
                member = tin.getmember(item["source"])
            except KeyError:
                raise ValueError("the bundle has no {}".format(
                    item["source"])) from None
            if not member.isfile():
                raise ValueError("{} is not a file".format(item["source"]))
            contents[item["source"]] = tin.extractfile(member).read()
    for key in ("packages", "services"):
        if not all(isinstance(v, str) for v in bundle.get(key, [])):
            raise ValueError("{} of the bundle are names".format(key))
    return bundle, contents


class Bundle(LinuxParams):
    file_in: str = Option(short="f", widget="upload",
                          help="The deployment bundle: a tar with "
                               "mast-deploy.json.")
    out_dir: str = Option(BACKUPS_DIR, short="o", widget="out_dir",
                          help="Where predeploy writes its backups.")


def _predeploy(host, target, bundle, out_dir, stamp):
    paths = [item["path"] for item in bundle.get("files", [])]
    name = os.path.join(out_dir, "{}-{}-predeploy.tar.gz".format(
        target.name, stamp))
    try:
        manifest, _ = _write_backup(host, target, paths, name)
    except privileged.NotFound:
        return "", 0
    return name, len(manifest["files"])


def _check_files(host, target, bundle):
    """Refuse the whole deployment, before anything is written, if the
    helper would refuse a file of it: every refused file, in one
    message."""
    from mast_linux.files import refused_paths, who_writes
    items = [(item["path"], item.get("owner", "") or "",
              item.get("group", "") or "")
             for item in bundle.get("files", [])]
    if not items:
        return
    refused = refused_paths(who_writes(host, target, items))
    if refused:
        raise privileged.Denied("{}: nothing was written: {}".format(
            target.name, "; ".join("{}: {}".format(path, verdict)
                                   for path, verdict in refused)),
            privileged.DENIED)


def _deploy(host, target, bundle, contents):
    _check_files(host, target, bundle)
    names = bundle.get("packages", [])
    if names:
        privileged.call(host, target, "package", "install", *names,
                        timeout=1800)
    for item in bundle.get("files", []):
        privileged.call(host, target, "write-file", item["path"],
                        str(item.get("mode", "")), item.get("owner", ""),
                        item.get("group", ""),
                        data=contents[item["source"]])
    return len(bundle.get("files", []))


def _postdeploy(host, target, bundle):
    for name in bundle.get("services", []):
        privileged.call(host, target, "service", name, "restart",
                        timeout=300)
    return len(bundle.get("services", []))


@deployment.command("predeploy", effect="change", access="change", group="deployment")
def predeploy(params: Bundle):
    """Back up, to out_dir, the files of each host that a deployment
bundle will replace (HOST-TIME-predeploy.tar.gz; restore puts them
back)."""
    bundle, _ = read_bundle(params.file_in)
    os.makedirs(params.out_dir, exist_ok=True)
    stamp = _stamp()

    def act(host, target, login):
        return list(_predeploy(host, target, bundle, params.out_dir, stamp))
    return for_each_host(params, "Backing up for the deployment on", act,
                         ("backup", "files"), change=True)


class Deploy(Bundle):
    all: bool = Option(
        False, help="Run the three steps: predeploy, deploy and postdeploy.")


@deployment.command("deploy", effect="change", access="change", group="deployment")
def deploy(params: Deploy):
    """Install the packages of a deployment bundle on each host, then put
its files, each with its mode, owner and group. With --all, back up the
files first (predeploy) and restart its services after (postdeploy). A
path of the deny list is refused."""
    bundle, contents = read_bundle(params.file_in)
    os.makedirs(params.out_dir, exist_ok=True)
    stamp = _stamp()

    def act(host, target, login):
        saved, count = "", ""
        if params.all:
            saved, count = _predeploy(host, target, bundle, params.out_dir,
                                      stamp)
        files = _deploy(host, target, bundle, contents)
        restarted = _postdeploy(host, target, bundle) if params.all else ""
        return [saved, count, files, restarted]
    return for_each_host(params, "Deploying on", act,
                         ("backup", "backed up", "files", "restarted"),
                         change=True, refresh=("packages", "services"))


@deployment.command("postdeploy", effect="change", access="change", group="deployment")
def postdeploy(params: Bundle):
    """Restart the services that a deployment bundle names, on each
host."""
    bundle, _ = read_bundle(params.file_in)

    def act(host, target, login):
        return [_postdeploy(host, target, bundle),
                ", ".join(bundle.get("services", []))]
    return for_each_host(params, "Restarting for the deployment on", act,
                         ("restarted", "services"), change=True,
                         refresh=("services",))

