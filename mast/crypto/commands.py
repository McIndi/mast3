# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.crypto.commands`

The commands of `mast crypto`.

Most of the code of the crypto inventory is still in
`mast.datapower.crypto`; it moves to this package in step 8c.
"""
from mast.crypto.cli import cli

from mast.crypto import export  # noqa: E402,F401
from mast.datapower.crypto import inventory  # noqa: E402,F401
from mast.datapower.crypto import posture, probe  # noqa: E402,F401

__all__ = ["cli"]
