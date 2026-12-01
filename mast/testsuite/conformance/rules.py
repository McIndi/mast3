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
_module_: `mast.testsuite.conformance.rules`

The rule pack of the conformance plugin (`conformance.`): a key of a
device that is named `weak` is a finding.
"""
from mast.crypto.rules import Finding, rule

__all__ = ["weak_key"]


@rule("conformance.weak-key", "low", "A key named weak", kinds=("device",))
def weak_key(view):
    """A private key whose name has `weak`."""
    for asset in view.active("private-key"):
        if "weak" in (asset.name or ""):
            yield Finding(asset=asset,
                          message="The key {} is weak.".format(asset.name),
                          remediation="Make a new key.")
