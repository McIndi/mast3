# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests of mast.web.facts: the facts of a status poll as one reads
them."""
import unittest

from mast.web import facts


class TestFacts(unittest.TestCase):

    def test_label(self):
        for name, text in (("uptime_seconds", "Uptime"),
                           ("fs_free_temporary_mb", "FS free temporary (MB)"),
                           ("mem_used_pct", "Mem used (%)"),
                           ("cpu_1m", "CPU 1m"), ("cpus", "CPUs"), ("firmware", "Firmware"),
                           ("appliance_time", "Appliance time")):
            with self.subTest(name=name):
                self.assertEqual(facts.label(name), text)

    def test_value(self):
        for name, found, text in (
                ("uptime_seconds", 58741, "16 h 19 min"),
                ("uptime_seconds", 489072, "5 days 15 h"),
                ("uptime_seconds", 86400, "1 day 0 h"),
                ("uptime_seconds", 59, "0 min"),
                ("mem_used_pct", 21.0, "21%"),
                ("fs_free_temporary_mb", 102928, "102,928 MB"),
                ("firmware", "IDG.11.0.0.3", "IDG.11.0.0.3"),
                ("load", 2, 2), ("x_seconds", None, ""),
                ("x_seconds", "soon", "soon")):
            with self.subTest(name=name, value=found):
                self.assertEqual(facts.value(name, found), text)
