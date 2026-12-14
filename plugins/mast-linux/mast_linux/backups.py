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


def with_manifest(data, host_name, paths):
    """A gzip tar (bytes): `data` (a gzip tar from the helper) with
    `MAST-MANIFEST.json` first. Returns `(bytes, manifest)`."""
    files = {}
    members = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tin:
        for member in tin.getmembers():
            content = None
            if member.isfile():
                content = tin.extractfile(member).read()
                files["/" + member.name.lstrip("./")] = \
                    hashlib.sha256(content).hexdigest()
            members.append((member, content))
    manifest = {"host": host_name, "made": datetime.now(
        timezone.utc).isoformat(), "paths": list(paths), "files": files}
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tout:
        text = json.dumps(manifest, indent=1, sort_keys=True).encode()
        info = tarfile.TarInfo(MANIFEST)
        info.size = len(text)
        info.mode = 0o600
        info.mtime = int(datetime.now(timezone.utc).timestamp())
        tout.addfile(info, io.BytesIO(text))
        for member, content in members:
            tout.addfile(member, io.BytesIO(content) if content is not None
                         else None)
    return out.getvalue(), manifest


def check_backup(data):
    """Check a backup (bytes): its manifest, and the SHA-256 of each
    file. Returns `(manifest, archive)`: the archive without the
    manifest, as the helper restores it. Raises `ValueError`."""
    try:
        tin = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
    except tarfile.TarError as exc:
        raise ValueError("not a gzip tar: {}".format(exc)) from None
    manifest = None
    out = io.BytesIO()
    seen = {}
    with tin, tarfile.open(fileobj=out, mode="w:gz") as tout:
        for member in tin.getmembers():
            if member.name == MANIFEST:
                manifest = json.loads(tin.extractfile(member).read())
                continue
            name = member.name.lstrip("./")
            if member.name.startswith("/") or ".." in name.split("/"):
                raise ValueError("a member leaves /: {}".format(member.name))
            if member.issym() or member.islnk():
                raise ValueError("a member is a link: {}".format(member.name))
            content = None
            if member.isfile():
                content = tin.extractfile(member).read()
                seen["/" + name] = hashlib.sha256(content).hexdigest()
            tout.addfile(member, io.BytesIO(content) if content is not None
                         else None)
    if manifest is None:
        raise ValueError("not a backup of MAST: it has no {}".format(
            MANIFEST))
    wanted = manifest.get("files", {})
    if seen != wanted:
        changed = sorted(set(seen) ^ set(wanted)) + sorted(
            p for p in set(seen) & set(wanted) if seen[p] != wanted[p])
        raise ValueError("the files are not those of the manifest: {}".format(
            ", ".join(changed[:5])))
    return manifest, out.getvalue()


class Backup(LinuxParams):
    path: list[str] = Option(
        default_factory=list, short="p",
        help="What to back up (repeat it). The default is the host's "
             "backup_paths.")
    out_dir: str = Option(BACKUPS_DIR, short="o", widget="out_dir",
                          help="Where to write the backups.")


@backups.command("backup", effect="read", exclusive=False, group="backups")
def backup(params: Backup):
    """Write a backup of each host to out_dir (HOST-TIME.tar.gz): the
files under its backup_paths (or --path), read as root, with no path of
the deny list, and a manifest of the SHA-256 of each file. It can hold
private keys: keep it as a secret."""
    os.makedirs(params.out_dir, exist_ok=True)
    stamp = _stamp()

    def save(host, target, login):
        paths = _paths(target, params.path)
        data, notes = privileged.notes(host, target, "backup", *paths,
                                       timeout=1800)
        archive, manifest = with_manifest(data, target.name, paths)
        name = os.path.join(params.out_dir, "{}-{}.tar.gz".format(
            target.name, stamp))
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(archive)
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


@backups.command("restore", effect="change", group="backups")
def restore(params: Restore):
    """Restore a backup on each host: its manifest is checked first (the
SHA-256 of each file, no link, nothing outside /), then its files are
written over those of the host, as root. A path of the deny list is
refused. A backup of another host needs --force."""
    with open(params.file_in, "rb") as handle:
        manifest, archive = check_backup(handle.read())

    def put(host, target, login):
        if manifest.get("host") != target.name and not params.force:
            raise ValueError("the backup is of {}, not {} (--force)".format(
                manifest.get("host"), target.name))
        out = privileged.call(host, target, "restore", data=archive,
                              timeout=1800)
        return [manifest.get("host"), manifest.get("made"),
                len([line for line in out.splitlines() if line.strip()])]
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
    try:
        data, notes = privileged.notes(host, target, "backup", *paths,
                                       timeout=1800)
    except privileged.NotFound:
        return "", 0
    archive, manifest = with_manifest(data, target.name, paths)
    name = os.path.join(out_dir, "{}-{}-predeploy.tar.gz".format(
        target.name, stamp))
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(archive)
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


@deployment.command("predeploy", effect="change", group="deployment")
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


@deployment.command("deploy", effect="change", group="deployment")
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


@deployment.command("postdeploy", effect="change", group="deployment")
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

