# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2024, McIndi Solutions, All rights reserved.
"""
mast status: the status of the appliances. `mast datapower collect-status` keeps
it in the job database for the Appliances page of the web UI
(`mast_datapower.status.page`).
"""
from .collector import cli  # noqa: F401
from mast_datapower.plugin import __version__  # noqa: F401

