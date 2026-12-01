# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Checks that the installed Linux plugin is its own distribution, with its
entry point (moved from core's test_mast_packaging, step 14).
"""
import importlib.metadata as metadata
import unittest


class TestPackaging(unittest.TestCase):

    def test_its_entry_point(self):
        try:
            dist = metadata.distribution("mcindi-mast-linux")
        except metadata.PackageNotFoundError:
            self.skipTest("mcindi-mast-linux is not installed")
        found = {ep.name: ep.value for ep in dist.entry_points
                 if ep.group == "mast_plugin"}
        self.assertEqual(found, {"linux": "mast_linux.plugin:manifest"})
