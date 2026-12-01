# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.crypto.cli`

The `mast.cli.Cli` of `mast crypto`. Its commands belong to core, so
each one has a canonical name: `mast crypto inventory` is
`core.crypto-inventory`.
"""
from mast.cli import Cli
from mast.roots import CORE

__all__ = ["cli", "section"]

cli = Cli(
    description="The crypto inventory: read the crypto of the targets, "
                "assess it, keep exceptions, export a CBOM and probe TLS "
                "endpoints.",
    provider=CORE, prog="mast crypto")

# The commands of mast crypto are in the category crypto
section = cli.section("crypto")
