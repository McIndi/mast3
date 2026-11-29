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
_module_: `mast.datapower.crypto.rules`

The posture rules of DataPower (`mast.datapower.crypto.rules.datapower`,
named in its manifest). The framework and the rules of core are in
`mast.crypto.rules`; this package gives its names to the code of the
DataPower plugin that still imports them from here, until step 8c moves
that code to core.
"""
from mast.crypto.rules import (  # noqa: F401
    ADVICE, ALIASES, PACKS, RULES, SEVERITIES, Finding, Rule, Settings,
    Setup, View, _load, advice, check, load, qualified, rule, self_checks,
    settings, snapshot_rules)
