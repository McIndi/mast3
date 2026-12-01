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
Unit tests of the manifest of the DataPower plugin (moved from core's
tests, step 14): its rule pack, the ids of its rules from before 4.0,
and its group of readers.
"""
import unittest

from mast.crypto.rules import ALIASES, RULES, load


class TestManifest(unittest.TestCase):

    def test_its_rule_pack(self):
        from mast_datapower.plugin import manifest
        self.assertEqual(manifest.rule_packs,
                         ("mast_datapower.crypto.rules.datapower",))

    def test_the_ids_from_before_are_its_rules(self):
        load()
        for old, new in ALIASES.items():
            if new.startswith("datapower."):
                self.assertIn(new, RULES, old)

    def test_the_reader_has_exactly_the_commands_that_read(self):
        from mast_datapower.plugin import READ_COMMANDS
        from mast.jobs import registry as commands
        self.assertEqual(
            sorted(READ_COMMANDS),
            sorted(c.name for c in commands.commands("datapower")
                   if c.effect == "read"))

    def test_the_files_that_it_gives_a_home(self):
        from mast import setup
        found = setup.contributions()
        self.assertEqual(found["etc/default/appliances.conf"][0], "datapower")
        self.assertEqual(found["etc/v7000-xi52.xml"][0], "datapower")
