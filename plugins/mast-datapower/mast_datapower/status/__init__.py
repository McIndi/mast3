# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The status of the appliances, for the status monitoring of core
(`mast.status`): `monitor` reads an appliance with `collector.poll`, and
`mast datapower collect-status` polls appliances now.
"""
from .collector import cli  # noqa: F401
from mast_datapower.plugin import __version__  # noqa: F401
