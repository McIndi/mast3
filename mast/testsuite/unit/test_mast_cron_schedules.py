# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Examples of the cron expressions of the schedules (`mast.cron`); the
properties are in test_mast_cron_properties.

* An expression that is never due is answered quickly: the web UI
  previews the text a user types (`/api/v1/schedules/preview`).
* Sunday is 0 or 7 in the day of the week.
"""
import datetime
import time
import unittest

from mast import cron

UTC = datetime.timezone.utc
START = datetime.datetime(2026, 2, 26, 22, 30, tzinfo=UTC)


class NeverDue(unittest.TestCase):

    def test_a_schedule_that_is_never_due_is_answered_quickly(self):
        for text in ("* * 31 2 *", "* * 30 2 *", "*/5 */2 31 4,6,9,11 *"):
            started = time.monotonic()
            self.assertEqual(cron.next_runs(text, START), [], text)
            # It checked every minute of two years: seconds
            self.assertLess(time.monotonic() - started, 0.5, text)


class Sunday(unittest.TestCase):
    """Sunday is 0 or 7 in the day of the week."""

    def days(self, dow):
        expression = cron.parse_schedule("0 0 * * " + dow)
        # 2026-03-01 is a Sunday; the week that follows
        return {when.strftime("%a") for when in cron.next_runs(
            expression, datetime.datetime(2026, 2, 28, 12, tzinfo=UTC),
            count=7, days=7)}

    def test_seven_is_sunday(self):
        week = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"}
        self.assertEqual(self.days("7"), {"Sun"})
        self.assertEqual(self.days("0"), {"Sun"})
        self.assertEqual(self.days("0-7"), week)
        self.assertEqual(self.days("1-7"), week)
        self.assertEqual(self.days("5-7"), {"Fri", "Sat", "Sun"})
        # Codex: a range that wraps past Sunday counts it once before
        # the step, as before 7 was allowed
        self.assertEqual(self.days("5-2/2"), {"Fri", "Sun", "Tue"})
        self.assertEqual(self.days("5-7/2"), {"Fri", "Sun"})
        self.assertEqual(self.days("7-2"), {"Sun", "Mon", "Tue"})
        self.assertEqual(self.days("*/7"), {"Sun"})
        self.assertEqual(self.days("6,7"), {"Sat", "Sun"})
