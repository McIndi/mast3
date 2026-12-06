# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests of the catalog of the DataPower commands (moved from core's
test_mast_commands, step 14): their ids, effects and targets, what the
web offers of them, and the names of MAST 3.x.
"""
import unittest

from mast import v3
from mast.jobs import registry
from mast.web import catalog
from mast.testsuite.unit.test_mast_commands import run_mast


class TestIdentity(unittest.TestCase):

    def test_every_plugin_command(self):
        commands = registry.commands("datapower")
        self.assertGreater(len(commands), 90)
        for command in commands:
            with self.subTest(command=command.name):
                self.assertEqual(command.id, "datapower." + command.name)
                self.assertEqual(command.path, "mast/datapower/" + command.name)
                self.assertEqual(command.invocation,
                                 "mast datapower " + command.name)
                self.assertIs(registry.resolve(command.id), command)

    def test_categories_are_not_part_of_the_name(self):
        self.assertEqual(registry.resolve("datapower.normal-backup").category,
                         "backups")
        self.assertEqual(registry.resolve("datapower.cert-audit").category,
                         "crypto")
        self.assertEqual(registry.resolve("datapower.flush-aaa-cache").group,
                         "caches")


class TestDeclarations(unittest.TestCase):

    def test_the_effect_of_the_commands_that_matter(self):
        # A wildcard grant such as mast/datapower/get-* rests on these
        # (D16 in docs/design/mast-4.0.md)
        for name, effect in (
                ("get-status", "read"), ("get-config", "read"),
                ("get-file", "read"), ("get-filestore", "read"),
                ("get-encrypted-filesystem", "read"),
                ("get-temporary-filesystem", "read"),
                ("get-error-reports", "read"),
                # It makes an error report on the appliance
                ("get-pmr-info", "change"),
                ("generate-error-report", "change"),
                # Each certificate is written to temporary: first
                ("export-certs", "change"),
                # The backup is written on the appliance
                ("secure-backup", "change"),
                ("normal-backup", "read"),
                ("export", "read"), ("import", "change"),
                ("terminal", "change"), ("ssh", "change"),
                ("list-users", "read"), ("change-password", "change")):
            with self.subTest(command=name):
                self.assertEqual(
                    registry.resolve("datapower." + name).effect, effect)

    def test_the_get_wildcard_of_the_design(self):
        matched = sorted(c.name for c in registry.commands("datapower")
                         if c.name.startswith("get-"))
        self.assertEqual(matched, [
            "get-config", "get-encrypted-filesystem", "get-error-reports",
            "get-file", "get-filestore", "get-network", "get-pmr-info",
            "get-status", "get-temporary-filesystem"])

    def test_datapower_commands_take_datapower_targets(self):
        for command in registry.commands("datapower"):
            with self.subTest(command=command.id):
                expected = () if command.name == "xor" else ("datapower",)
                self.assertEqual(command.targets, expected)

    def test_no_command_sends_an_empty_domain(self):
        # DataPower answers a request for the domain "" with
        # "Authentication failure" (RBM: access denied), whoever asks: a
        # command whose Domain defaulted to "" seemed to have a bad
        # credential when the domain was not given
        for command in registry.commands("datapower"):
            field = command.model.model_fields.get("Domain")
            if field is not None and field.annotation is str:
                with self.subTest(command=command.id):
                    self.assertNotEqual(field.default, "")
        code, _, err = run_mast(
            "datapower", "del-file", "-a", "dp1", "-c", "u:p",
            "-f", "local:///a")
        self.assertEqual(code, 2)
        self.assertIn("Domain", err)

    def test_secret_parameters(self):
        self.assertEqual(
            registry.resolve("datapower.get-status").secret_params,
            ("credentials",))
        self.assertIn("password",
                      registry.resolve("datapower.add-user").secret_params)
        self.assertEqual(
            registry.resolve("datapower.get-status").target_params,
            ("appliances",))

    def test_the_help_says_what_the_command_does(self):
        help_text = registry.resolve("datapower.get-pmr-info") \
            .parser.format_help()
        self.assertIn("Effect: it changes its targets or MAST. "
                      "Targets: datapower.", " ".join(help_text.split()))
        help_text = registry.resolve("core.list-targets").parser.format_help()
        self.assertIn("Effect: it only reads.", help_text)


class TestCatalog(unittest.TestCase):

    def test_what_the_web_offers(self):
        offered = {c["id"] for c in catalog.all_commands()}
        self.assertIn("datapower.get-status", offered)
        self.assertIn("core.crypto-inventory", offered)
        # Not a job, but a plugin command: it runs now
        self.assertIn("datapower.xor", offered)
        # Core management, a terminal, and what MAST runs itself
        for command_id in ("core.add-target", "core.add-user",
                           "datapower.ssh", "datapower.terminal"):
            self.assertNotIn(command_id, offered)
            with self.assertRaises(catalog.CommandNotFound):
                catalog.find(command_id)


class TestMastCommand(unittest.TestCase):

    def test_its_root(self):
        code, out, _ = run_mast("datapower", "xor", "-s", "user:pass")
        self.assertEqual(code, 0)
        self.assertTrue(out.strip())
        code, out, _ = run_mast("plugins", "list")
        self.assertRegex(out, r"(?m)^datapower +IBM DataPower .* loaded")


class TestV3Names(unittest.TestCase):

    def test_every_3x_command_has_a_4_0_command(self):
        # The 119 commands of 3.x: git-deploy was removed
        self.assertEqual(len(v3.COMMANDS), 118)
        self.assertEqual(len(v3.COMMANDS) + len(v3.REMOVED), 119)
        for old, new in sorted(v3.COMMANDS.items()):
            with self.subTest(command=old):
                self.assertIsNotNone(registry.resolve(new))

    def test_every_datapower_command_came_from_3x_but_ssh(self):
        targets = set(v3.COMMANDS.values())
        new = [c.id for c in registry.commands("datapower")
               if c.id not in targets]
        # New in 4.x: the SSH shell, the network of an appliance, its
        # Statistics and its index
        self.assertEqual(sorted(new), ["datapower.collect-index",
                                       "datapower.disable-statistics",
                                       "datapower.enable-statistics",
                                       "datapower.get-network",
                                       "datapower.ssh"])

    def test_renamed_parameters_exist(self):
        for old, renames in v3.PARAMETERS.items():
            command = registry.resolve(v3.command(old))
            for _, new in renames.items():
                self.assertIn(new, command.model.model_fields)
