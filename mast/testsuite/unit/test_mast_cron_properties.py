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

The examples are in test_mast_cron_schedules.
"""
import datetime
import unittest

try:
    from hypothesis import HealthCheck, given, settings
    from hypothesis import strategies as st
except ImportError:
    # A development dependency: the tests of a bundle run without it
    raise unittest.SkipTest("needs hypothesis (uv sync --dev)")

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
