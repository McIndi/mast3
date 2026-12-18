# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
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

    def test_every_command_that_reads_has_an_access_that_reads(self):
        from mast.jobs import registry as commands
        for command in commands.commands("datapower"):
            with self.subTest(command=command.name):
                if command.effect == "read":
                    self.assertIn(command.access, ("read", "sensitive"))
                else:
                    self.assertIn(command.access, ("change", "privileged"))

    def test_the_files_that_it_gives_a_home(self):
        from mast import setup
        found = setup.contributions()
        self.assertEqual(found["etc/default/appliances.conf"][0], "datapower")
        self.assertEqual(found["etc/v7000-xi52.xml"][0], "datapower")
