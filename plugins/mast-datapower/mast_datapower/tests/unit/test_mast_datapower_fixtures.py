# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The fixtures of DataPower's tests hold no secret but their canaries
(step 14 of docs/design/mast-4.0.md, `mast.testsuite.fixtures`).
"""
import os
import unittest

from mast.testsuite import fixtures
from mast_datapower.tests.integration.crypto_lab import PLAINTEXT_PASSWORD

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The secrets of the lab's configuration (data/crypto, made by
# crypto_lab), which the tests of the inventory check are never kept:
# the password of the key lab-old-key, and the password of the alias
# lab-alias as DataPower encrypts it
CANARIES = (
    PLAINTEXT_PASSWORD,
    "bJqtJFNeRgyjmiRiJX9oBC6G0FLKIsuvJvOAomL9ZCP37vKEbppkWeTR0xZdpMUi",
)


class TestFixtures(unittest.TestCase):

    def test_the_fixtures_hold_no_secret_but_the_canaries(self):
        found = fixtures.scan(HERE, allowed=CANARIES)
        self.assertEqual(found, [], "\n".join(map(str, found)))

    def test_the_canaries_are_still_there(self):
        """A canary that is gone would excuse nothing: drop it here."""
        with open(os.path.join(HERE, "data", "crypto",
                               "config-running.xml")) as fp:
            running = fp.read()
        for canary in CANARIES:
            self.assertIn(canary, running)


if __name__ == "__main__":
    unittest.main()
