# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Targets for the tests that run commands: jobs run only on registered
targets of a kind that the command accepts."""
from mast import registry


def register(*names, kind="datapower"):
    """Register each name as a target of `kind` in the current database,
    unless it is there already. The address is a reserved one."""
    for name in names:
        if registry.by_name(name) is None:
            registry.add(name, kind, "192.0.2.1")
