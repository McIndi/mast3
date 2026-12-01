# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2024, McIndi Solutions, All rights reserved.
from importlib.metadata import PackageNotFoundError, version

try:
	__version__ = version("mcindi-mast")
except PackageNotFoundError:
	__version__ = "0.0.0"
