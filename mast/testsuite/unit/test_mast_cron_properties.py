# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Properties of the cron expressions of the schedules (`mast.cron`), with
generated expressions and text (Hypothesis):

* `parse_schedule` takes any text and either gives an expression or
  raises ValueError, never another exception.
* `next_runs` gives the times that checking every minute gives.
* An expression that is never due is answered quickly: the web UI
  previews the text a user types (`/api/v1/schedules/preview`).
"""
import datetime
import time
import unittest

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from mast import cron

UTC = datetime.timezone.utc
START = datetime.datetime(2026, 2, 26, 22, 30, tzinfo=UTC)
FIELDS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))


@st.composite
def atom(draw, low, high):
    kind = draw(st.sampled_from(["*", "n", "a-b", "*/s", "a-b/s"]))
    a = draw(st.integers(low, high))
    b = draw(st.integers(low, high))
    s = draw(st.integers(1, high - low + 1))
    return {"*": "*", "n": str(a), "a-b": "{}-{}".format(a, b),
            "*/s": "*/{}".format(s), "a-b/s": "{}-{}/{}".format(a, b, s)}[kind]


@st.composite
def field(draw, low, high):
    first = draw(atom(low, high))
    if first == "*":
        return first
    more = draw(st.lists(atom(low, high).filter(lambda a: a != "*"),
                         max_size=2))
    return ",".join([first] + more)


expressions = st.tuples(*(field(low, high) for low, high in FIELDS)).map(
    " ".join)


def brute_force(expression, after, count, minutes):
    """The first `count` due minutes after `after`, checking each of
    the next `minutes`."""
    found = []
    when = after
    for _ in range(minutes):
        when += datetime.timedelta(minutes=1)
        if cron.is_due(expression, when):
            found.append(when)
            if len(found) == count:
                break
    return found


class Properties(unittest.TestCase):

    @settings(max_examples=300, deadline=None)
    @given(st.text(max_size=60))
    def test_any_text_parses_or_raises_value_error(self, text):
        try:
            cron.parse_schedule(text)
        except ValueError:
            pass

    @settings(max_examples=300, deadline=None)
    @given(st.lists(st.sampled_from(
        ["*", "/", "-", ",", "0", "1", "5", "60", "-1", "99", "L", "W", "#",
         "%", "@daily", " "]), max_size=14).map("".join))
    def test_cron_like_text_parses_or_raises_value_error(self, text):
        try:
            cron.parse_schedule(text)
        except ValueError:
            pass

    @settings(max_examples=150, deadline=None,
              suppress_health_check=[HealthCheck.too_slow])
    @given(expressions)
    def test_next_runs_are_the_due_minutes(self, text):
        expression = cron.parse_schedule(text)
        # Three days of minutes, across the end of February
        expected = brute_force(expression, START, 3, 3 * 24 * 60)
        found = cron.next_runs(expression, START, count=3, days=3)
        self.assertEqual(found[:len(expected)], expected, text)

    @settings(max_examples=50, deadline=None)
    @given(st.integers(-60, 0))
    def test_a_step_below_one_is_refused(self, step):
        with self.assertRaises(ValueError):
            cron.parse_schedule("*/{} * * * *".format(step))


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
        self.assertEqual(self.days("*/7"), {"Sun"})
        self.assertEqual(self.days("6,7"), {"Sat", "Sun"})
