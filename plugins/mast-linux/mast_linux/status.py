# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.status`

What the output of the fixed operations means (`mast_linux.host`).
Each function reads text and never runs anything: `/etc/os-release` is
read as data, as its specification says, not as shell.
"""
import re
import shlex

__all__ = ["os_release", "uptime", "loadavg", "meminfo", "swap", "nproc",
           "df_free_pct", "describe_uptime"]

_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


def os_release(text):
    """
    _function_: `mast_linux.status.os_release(text)`

    The variables of an `os-release` file, as a dict. A quoted value is
    unquoted; a line that is not `NAME=value` is skipped.
    """
    found = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = _LINE.match(line)
        if not match:
            continue
        name, value = match.groups()
        try:
            parts = shlex.split(value, posix=True)
        except ValueError:
            continue
        found[name] = " ".join(parts) if parts else ""
    return found


def uptime(text):
    """
    _function_: `mast_linux.status.uptime(text)`

    The seconds since the host started, from `/proc/uptime`, or None.
    """
    try:
        return float(text.split()[0])
    except (IndexError, ValueError):
        return None


def loadavg(text):
    """
    _function_: `mast_linux.status.loadavg(text)`

    The load averages of 1, 5 and 15 minutes, from `/proc/loadavg`, or
    None.
    """
    try:
        return tuple(float(part) for part in text.split()[:3])
    except ValueError:
        return None


def meminfo(text):
    """
    _function_: `mast_linux.status.meminfo(text)`

    `(total, available)` in kB from `/proc/meminfo` (`MemTotal`,
    `MemAvailable`), each None if it is not there.
    """
    values = {}
    for line in text.splitlines():
        name, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            values[name.strip()] = int(parts[0])
    return values.get("MemTotal"), values.get("MemAvailable")


def _kb(text):
    values = {}
    for line in text.splitlines():
        name, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            values[name.strip()] = int(parts[0])
    return values


def swap(text):
    """
    _function_: `mast_linux.status.swap(text)`

    `(total, free)` of the swap in kB from `/proc/meminfo` (`SwapTotal`,
    `SwapFree`), each None if it is not there.
    """
    values = _kb(text)
    return values.get("SwapTotal"), values.get("SwapFree")


def nproc(text):
    """
    _function_: `mast_linux.status.nproc(text)`

    The number of CPUs from `nproc`, or None.
    """
    try:
        found = int(text.strip())
    except ValueError:
        return None
    return found if found > 0 else None


def df_free_pct(text):
    """
    _function_: `mast_linux.status.df_free_pct(text)`

    The percentage of the file system that is free, from the output of
    `df -kP` for one path (a header, then one line: the file system,
    its size, used, available, the capacity and the mount point), or
    None. Free is available over used plus available, as `df` counts its
    capacity.
    """
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return None
    parts = lines[-1].split()
    try:
        used, available = int(parts[-4]), int(parts[-3])
    except (IndexError, ValueError):
        return None
    if used + available <= 0:
        return None
    return 100.0 * available / (used + available)


def describe_uptime(seconds):
    """
    _function_: `mast_linux.status.describe_uptime(seconds)`

    `3d 4h 5m`, for people.
    """
    if seconds is None:
        return ""
    minutes = int(seconds) // 60
    days, minutes = divmod(minutes, 24 * 60)
    hours, minutes = divmod(minutes, 60)
    return "{}d {}h {}m".format(days, hours, minutes)


# The groups whose members can become root: by sudo (wheel, sudo,
# admin), or as good as root (docker, lxd, incus-admin, disk)
ADMIN_GROUPS = ("root", "wheel", "sudo", "admin", "docker", "lxd",
                "incus-admin", "disk")


def privileges(text):
    """
    _function_: `mast_linux.status.privileges(text)`

    Whether the user of MAST can change the host, from the output of
    the operation `privileges`: `(True, why)` if it is root, is in a
    group of `ADMIN_GROUPS`, or can write a system file such as
    /etc/sudoers; `(False, "")` if none of those; `(None, "")` if the
    output cannot be read. A sudo rule that names the user alone, in a
    file that it cannot read, is not seen.
    """
    lines = [line.strip() for line in (text or "").split("\n")
             if line.strip()]
    if len(lines) < 2 or not lines[0].isdigit():
        return None, ""
    if lines[0] == "0":
        return True, "it is root"
    groups = [g for g in lines[1].split() if g in ADMIN_GROUPS]
    if groups:
        return True, "it is in the group " + ", ".join(groups)
    files = [line.split(" ", 1)[1] for line in lines[2:]
             if line.startswith("writable ")]
    if files:
        return True, "it can write " + ", ".join(files)
    return False, ""
