# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2024, McIndi Solutions, All rights reserved.
"""
mast backups:

A set of tools for automating routine backup/checkpoint
related tasks associated with IBM DataPower appliances.
"""
from .backups import *
import os
from mast_datapower.plugin import __version__
