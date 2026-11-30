# -*- coding: utf-8 -*-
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
_module_: `mast_linux.status`

What the output of the fixed operations means (`mast_linux.host`).
Each function reads text and never runs anything: `/etc/os-release` is
read as data, as its specification says, not as shell.
"""
import re
import shlex

__all__ = ["os_release", "uptime", "loadavg", "meminfo", "describe_uptime"]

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
