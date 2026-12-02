# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.setup`

A MAST home from the installed packages (step 12 of
docs/design/mast-4.0.md): `mast setup install PATH` makes one, and
`mast setup upgrade` brings one up to date. They need no home, so they
import nothing that reads one (`mast.config`).

The files of a home come from the packages: core's `mast/_home`, and the
`_home` folder of the package that each plugin names
(`mast.plugins.Manifest.home`). Two that give the same file are refused.

Setup keeps a record of the files it wrote (`var/lib/setup.json`): their
owner, the version of the owner, and their SHA-256. An upgrade adds a
file that is missing, replaces one that nobody changed, and keeps one
that was changed here: the new one is put next to it as `NAME.new`.
Nothing of `etc/local` (the keys and the settings of this installation)
is ever written over.

The home of a virtual environment is recorded in it (`mast-home` in
`sys.prefix`), so that `mast` finds it there (`mast.home.find_home`).
"""
import hashlib
import json
import os
import shutil
import sys
from importlib import resources

__all__ = ["SetupError", "contributions", "install", "upgrade",
           "record_home", "recorded_home", "RECORD", "VENV_RECORD"]

RECORD = os.path.join("var", "lib", "setup.json")
# The file of a virtual environment that names its home
VENV_RECORD = "mast-home"
# What setup never writes over: the keys and the settings of this
# installation
LOCAL = "etc/local/"
CORE = "core"


class SetupError(RuntimeError):
    """A home cannot be made or brought up to date."""


def _owners():
    """`[(owner, version, folder)]`: core and each plugin that gives
    files to a home."""
    from mast import __version__, plugins
    found = [(CORE, __version__, resources.files("mast") / "_home")]
    for name, manifest in sorted(plugins.manifests().items()):
        if manifest.home:
            found.append((name, manifest.version,
                          resources.files(manifest.home) / "_home"))
    return found


def _walk(folder, prefix=""):
    for item in sorted(folder.iterdir(), key=lambda p: p.name):
        relative = prefix + item.name
        if item.is_dir():
            if item.name == "__pycache__":
                continue
            yield from _walk(item, relative + "/")
        else:
            yield relative, item


def contributions():
    """
    _function_: `mast.setup.contributions()`

    Every file of a home: `{relative path: (owner, version, source)}`.
    Raises `SetupError` if two owners give the same file.
    """
    found = {}
    for owner, version, folder in _owners():
        if not folder.is_dir():
            continue
        for relative, source in _walk(folder):
            if relative in found:
                raise SetupError(
                    "{} and {} both give the file {} of a home: uninstall "
                    "one of them".format(found[relative][0], owner,
                                         relative))
            if "/" not in relative:
                raise SetupError(
                    "{} gives the file {} at the top of a home, which has "
                    "only folders".format(owner, relative))
            found[relative] = (owner, version, source)
    return found


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _file_sha(path):
    with open(path, "rb") as handle:
        return _sha(handle.read())


def _write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)


def _load(home):
    path = os.path.join(home, RECORD)
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as handle:
        return json.load(handle).get("files", {})


def _save(home, files):
    from mast import __version__
    _write(os.path.join(home, RECORD), json.dumps(
        {"mast": __version__, "files": files}, indent=1,
        sort_keys=True).encode("utf-8"))


def _is_home(path):
    from mast import home
    return home.is_home(path)


def install(path, record=True, replace=False):
    """
    _function_: `mast.setup.install(path, record=True, replace=False)`

    Make a new home at `path` (which must be empty or missing) with the
    files of the installed packages, and with `record`, record it as the
    home of this virtual environment. Return the number of files.
    Raises `SetupError`, before it writes anything, also when another
    home that is still there is recorded and `replace` is not given:
    the commands of this environment would quietly use the new home.
    """
    path = os.path.abspath(path)
    old = recorded_home() if record else None
    if old and os.path.abspath(old) != path and _is_home(old) \
            and not replace:
        raise SetupError(
            "this environment's home is {}: its commands would use {} "
            "instead. Give --replace-record to make {} its home, or "
            "--no-record to make a home that it does not use".format(
                old, path, path))
    if os.path.exists(path) and (not os.path.isdir(path) or os.listdir(path)):
        if _is_home(path):
            raise SetupError("{} is a MAST home already: mast setup upgrade "
                             "--home {} brings it up to date".format(path, path))
        raise SetupError("{} is not an empty folder".format(path))
    files = contributions()
    written = {}
    for relative, (owner, version, source) in files.items():
        data = source.read_bytes()
        _write(os.path.join(path, *relative.split("/")), data)
        written[relative] = {"owner": owner, "version": version,
                             "sha256": _sha(data)}
    _save(path, written)
    if record:
        record_home(path)
    return len(written)


def upgrade(path):
    """
    _function_: `mast.setup.upgrade(path)`

    Bring the home at `path` up to date with the installed packages.
    Return `{"added": [...], "updated": [...], "kept": [...],
    "unchanged": n, "gone": [...]}`: a file that was changed here is
    kept, and the new one put next to it as `NAME.new`; a file that no
    package gives any more is left (`gone`). Raises `SetupError`.
    """
    path = os.path.abspath(path)
    if not _is_home(path):
        raise SetupError("{} is not a MAST home".format(path))
    files = contributions()
    record = _load(path)
    found = {"added": [], "updated": [], "kept": [], "unchanged": 0,
             "gone": []}
    for relative, (owner, version, source) in files.items():
        data = source.read_bytes()
        new = _sha(data)
        target = os.path.join(path, *relative.split("/"))
        entry = {"owner": owner, "version": version, "sha256": new}
        if not os.path.exists(target):
            _write(target, data)
            found["added"].append(relative)
        elif relative.startswith(LOCAL):
            # The installation's own: never written over
            found["unchanged"] += 1
            entry["sha256"] = _file_sha(target)
        else:
            current = _file_sha(target)
            known = (record.get(relative) or {}).get("sha256")
            if current == new:
                found["unchanged"] += 1
            elif current == known or known is None and not record:
                # Nobody changed it since setup wrote it (or a home
                # made before setup kept a record)
                _write(target, data)
                found["updated"].append(relative)
            else:
                _write(target + ".new", data)
                found["kept"].append(relative)
                # What setup wrote, if it wrote it, else nothing: never
                # the file of here, which would then look untouched and
                # be written over at the next upgrade
                entry["sha256"] = known
        record[relative] = entry
    for relative in sorted(set(record) - set(files)):
        found["gone"].append(relative)
    _save(path, {k: v for k, v in record.items() if k in files})
    return found


def record_home(path):
    """
    _function_: `mast.setup.record_home(path)`

    Record `path` as the home of this virtual environment (or Python),
    in `sys.prefix`. A Python that cannot be written to is left as it is.
    """
    try:
        _write(os.path.join(sys.prefix, VENV_RECORD),
               (os.path.abspath(path) + "\n").encode("utf-8"))
    except OSError:
        pass


def recorded_home():
    """
    _function_: `mast.setup.recorded_home()`

    The home recorded in this virtual environment, or None.
    """
    path = os.path.join(sys.prefix, VENV_RECORD)
    try:
        with open(path, encoding="utf-8") as handle:
            found = handle.read().strip()
    except OSError:
        return None
    return found or None
