# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_datapower.provider`

The one `mast.cli.Cli` of the DataPower plugin. Every DataPower command
is `mast datapower NAME`, with the id `datapower.NAME`. Each module of
the plugin registers its commands in its own section (`cli.section`):
`system`, `backups`, `crypto` and so on are categories, not parts
of the name.

`mast_datapower.commands` imports every module, so that the `Cli` has
all the commands.
"""
from mast.cli import Cli

__all__ = ["PROVIDER", "KIND", "cli"]

PROVIDER = "datapower"
# The kind of target of the plugin: a DataPower appliance. A command
# that acts on no appliance gives `targets=()`.
KIND = "datapower"

cli = Cli(
    description="Manage IBM DataPower appliances: system, backups, "
                "deployment, accounts, network, developer, crypto, status "
                "and terminal commands.",
    provider=PROVIDER,
    targets=(KIND,))
