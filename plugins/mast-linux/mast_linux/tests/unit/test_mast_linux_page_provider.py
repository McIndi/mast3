# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit test: the page of the plugin is for those who have a role for it."""
import unittest


class TestPageProvider(unittest.TestCase):

    def test_the_page_asks_for_its_provider(self):
        from mast_linux import index_page
        self.assertEqual(index_page.page.requires, "provider:linux")


if __name__ == "__main__":
    unittest.main()
