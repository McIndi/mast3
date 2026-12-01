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
