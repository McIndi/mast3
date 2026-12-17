# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The permission matrix: what each built-in profile may run (`x`) and
change (`w`) among the commands of core, DataPower and Linux, which
actions of core it has, and which pages it opens. It is pinned in
`mast/testsuite/data/permission_matrix.json`, so that no change to a
rule, a role or a command moves a permission without a reviewer seeing
it in the diff of that file.

When the test fails on purpose (a permission changed), regenerate it:

    python tools/permref.py --matrix > mast/testsuite/data/permission_matrix.json
"""
import importlib.util
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
PINNED = os.path.join(os.path.dirname(HERE), "data", "permission_matrix.json")
TOOL = os.path.join(ROOT, "tools", "permref.py")


def _plugins_installed():
    return all(importlib.util.find_spec(name) is not None
               for name in ("mast_datapower", "mast_linux"))


def _tool():
    spec = importlib.util.spec_from_file_location("permref", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(os.path.exists(TOOL) and _plugins_installed(),
                     "needs tools/permref.py and the plugins datapower and "
                     "linux")
class TestMatrix(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.found = _tool().matrix()
        with open(PINNED, encoding="utf-8") as stream:
            cls.pinned = json.load(stream)

    def test_the_matrix_is_what_is_pinned(self):
        self.assertEqual(self.found["commands"], self.pinned["commands"])
        self.assertEqual(sorted(self.found["profiles"]),
                         sorted(self.pinned["profiles"]))
        for name, entry in self.found["profiles"].items():
            for key in ("x", "w", "actions", "pages"):
                with self.subTest(profile=name, key=key):
                    now, before = set(entry[key]), set(
                        self.pinned["profiles"][name][key])
                    self.assertEqual(
                        (sorted(now - before), sorted(before - now)),
                        ([], []),
                        "{} {}: (gained, lost) differs from the pinned "
                        "matrix".format(name, key))

    def test_it_covers_every_command_of_core_and_the_two_plugins(self):
        self.assertEqual(self.found["commands"], 294)
