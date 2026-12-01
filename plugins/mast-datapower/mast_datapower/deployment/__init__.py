# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2024, McIndi Solutions, All rights reserved.
"""
mast deployment

A set of utilities which can simplify, automate and audit
your DataPower service deployments and migrations.
"""
from .deployment import *
import os
from mast_datapower.plugin import __version__
