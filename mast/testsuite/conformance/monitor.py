# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.testsuite.conformance.monitor`

The monitor of the conformance devices (`mast.plugins.Monitor`). A
device named `bad...` cannot be read, and the password must be that of
the conformance plugin. The tests set what a device reads in `VALUES`.
"""
from markupsafe import Markup, escape

from mast.status import Reading

__all__ = ["read", "panel", "VALUES", "CALLS"]

# {target name: {metric: value}}: what each device reads; the default is
# a load of 10 and 500 MB free
VALUES = {}
# The calls to read: (target name, login, timeout, previous)
CALLS = []


def read(target, login, timeout, previous):
    from mast.testsuite.conformance.commands import PASSWORD
    CALLS.append((target.name, login, timeout, previous))
    if target.name.startswith("bad"):
        raise ConnectionError("the device said no")
    if login.identity is None and login.password != PASSWORD:
        raise PermissionError("the password is wrong")
    values = dict(VALUES.get(target.name, {"load": 10, "free_mb": 500}))
    count = (previous or {}).get("polls", 0) + 1
    return Reading(values=values, facts={"version": "1.0"},
                   detail={"polls": count})


def panel(target, detail):
    return Markup("<p>Polled {} times</p>").format(
        escape((detail or {}).get("polls", 0)))
