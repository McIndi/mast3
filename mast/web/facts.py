# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.facts`

The facts of a status poll (`uptime_seconds`, `fs_free_temporary_mb`) as
one reads them on a page: `label(name)` is "Uptime", `value(name, value)`
is "6 days 3 h". The name says the unit: `_seconds`, `_pct`, `_mb`. A
name or a value that it does not know comes as it is.
"""

__all__ = ["label", "value"]

_UNITS = ("_seconds", "_pct", "_mb")
# Words that are written in capitals
_UPPER = {"cpu", "ip", "os", "fs", "mb", "tls", "id", "dns", "ntp"}
_SPECIAL = {"cpus": "CPUs", "ips": "IPs"}


def label(name):
    """
    _function_: `mast.web.facts.label(name)`

    The name of a fact as words: `fs_free_temporary_mb` is "FS free
    temporary (MB)".
    """
    name = str(name)
    unit = ""
    for suffix in _UNITS:
        if name.endswith(suffix):
            name = name[:-len(suffix)]
            unit = {"_pct": " (%)", "_mb": " (MB)"}.get(suffix, "")
            break
    words = [_SPECIAL.get(w) or (w.upper() if w in _UPPER else w)
             for w in name.split("_") if w]
    if not words:
        return str(name)
    first = words[0]
    words[0] = first if first.isupper() else first[:1].upper() + first[1:]
    return " ".join(words) + unit


def _duration(seconds):
    seconds = int(seconds)
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        return "{} day{} {} h".format(days, "" if days == 1 else "s", hours)
    if hours:
        return "{} h {} min".format(hours, minutes)
    return "{} min".format(minutes)


def value(name, found):
    """
    _function_: `mast.web.facts.value(name, value)`

    The value of the fact `name` as one reads it: a duration for
    `_seconds`, a percent for `_pct`, MB with thousands for `_mb`.
    """
    if found is None or isinstance(found, bool):
        return "" if found is None else found
    if not isinstance(found, (int, float)):
        return found
    name = str(name)
    try:
        if name.endswith("_seconds"):
            return _duration(found)
        if name.endswith("_pct"):
            return "{:g}%".format(round(found, 2))
        if name.endswith("_mb"):
            return "{:,} MB".format(int(found))
    except (TypeError, ValueError, OverflowError):
        return found
    return found
