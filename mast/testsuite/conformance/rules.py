# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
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
