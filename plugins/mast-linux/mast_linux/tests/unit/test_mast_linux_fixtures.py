# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The fixtures of the Linux plugin's tests hold no secret (step 14 of
docs/design/mast-4.0.md, `mast.testsuite.fixtures`): the container of
its integration tests gets its password when it starts.
"""
import os
import unittest

from mast.testsuite import fixtures

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestFixtures(unittest.TestCase):

    def test_the_fixtures_hold_no_secret(self):
        found = fixtures.scan(HERE)
        self.assertEqual(found, [], "\n".join(map(str, found)))


if __name__ == "__main__":
    unittest.main()
