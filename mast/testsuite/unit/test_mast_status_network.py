# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the network of a target (`mast.status.network`): its
shape, when a monitor reads it again, and the result of the commands
that read it.
"""
import unittest
from datetime import datetime, timedelta, timezone

from mast.status import network

T0 = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)


class Made(unittest.TestCase):

    def test_values_are_cleaned_and_sorted(self):
        found = network.made(
            addresses=[{"interface": "eth0", "address": "10.0.0.1",
                        "prefix": "24"},
                       {"interface": "eth0", "address": "10.0.0.1",
                        "prefix": 24},
                       {"interface": "lo", "address": "::1", "prefix": 128},
                       {"interface": "eth1", "address": " "}],
            routes=[{"destination": "10.0.0.0", "prefix": "24",
                     "gateway": "0.0.0.0", "interface": "eth0"},
                    {"destination": "default", "gateway": "10.0.0.254",
                     "interface": "eth0", "metric": "100"},
                    {"destination": "::", "prefix": 0, "gateway": "fe80::1",
                     "interface": "eth0"}],
            listening=[{"protocol": "TCP", "address": "", "port": "443"},
                       {"protocol": "udp", "address": "::", "port": 53},
                       {"protocol": "tcp", "address": "127.0.0.1",
                        "port": 22, "service": "sshd"},
                       {"protocol": "tcp", "port": "x"}],
            now=T0)
        self.assertEqual(found["read_at"], T0.isoformat())
        self.assertIsNone(found["error"])
        self.assertFalse(found["truncated"])
        self.assertEqual(found["addresses"], [
            {"interface": "eth0", "family": "ipv4", "address": "10.0.0.1",
             "prefix": 24},
            {"interface": "lo", "family": "ipv6", "address": "::1",
             "prefix": 128}])
        # The default route first; no gateway on the link
        self.assertEqual(found["routes"], [
            {"family": "ipv4", "destination": "0.0.0.0/0",
             "gateway": "10.0.0.254", "interface": "eth0", "metric": 100},
            {"family": "ipv4", "destination": "10.0.0.0/24",
             "gateway": None, "interface": "eth0", "metric": None},
            {"family": "ipv6", "destination": "::/0", "gateway": "fe80::1",
             "interface": "eth0", "metric": None}])
        self.assertEqual(found["listening"], [
            {"protocol": "tcp", "address": "127.0.0.1", "port": 22,
             "service": "sshd"},
            {"protocol": "tcp", "address": "0.0.0.0", "port": 443,
             "service": None},
            {"protocol": "udp", "address": "::", "port": 53,
             "service": None}])

    def test_long_lists_are_cut(self):
        found = network.made(listening=[
            {"port": n} for n in range(network.MAX_ROWS + 10)])
        self.assertEqual(len(found["listening"]), network.MAX_ROWS)
        self.assertTrue(found["truncated"])

    def test_failed(self):
        found = network.failed(OSError("refused\nmore"), now=T0)
        self.assertEqual(found["error"], "OSError: refused")
        self.assertEqual(found["addresses"], [])
        self.assertEqual(found["read_at"], T0.isoformat())


class Due(unittest.TestCase):

    def test_due(self):
        read = {"network": network.made(now=T0)}
        self.assertTrue(network.due(None, T0))
        self.assertTrue(network.due({}, T0))
        self.assertTrue(network.due({"network": {"read_at": "soon"}}, T0))
        self.assertFalse(network.due(read, T0 + timedelta(minutes=14)))
        self.assertTrue(network.due(read, T0 + timedelta(minutes=15)))
        self.assertTrue(network.due(read, T0 + timedelta(minutes=5),
                                    minutes=5))

    def test_read_keeps_the_last_until_it_is_due(self):
        calls = []

        def reader():
            calls.append(1)
            return network.made(now=T0)
        first = network.read(None, reader, now=T0)
        again = network.read({"network": first}, reader,
                             now=T0 + timedelta(minutes=5))
        self.assertIs(again, first)
        self.assertEqual(len(calls), 1)
        network.read({"network": first}, reader,
                     now=T0 + timedelta(minutes=15))
        self.assertEqual(len(calls), 2)

    def test_a_failure_is_kept_and_read_again_when_due(self):
        def reader():
            raise TimeoutError("no status in 15 seconds")
        found = network.read(None, reader, now=T0)
        self.assertEqual(found["error"],
                         "TimeoutError: no status in 15 seconds")
        # Not again at the next poll
        self.assertIs(network.read({"network": found}, reader,
                                   now=T0 + timedelta(minutes=5)), found)


class Result(unittest.TestCase):

    def test_the_result_of_a_command(self):
        found = network.made(
            addresses=[{"interface": "eth0", "address": "10.0.0.1",
                        "prefix": 24}],
            routes=[{"destination": "default", "gateway": "10.0.0.254",
                     "interface": "eth0"}],
            listening=[{"port": 22, "service": "sshd"}], now=T0)
        result = network.NetworkResult({"web1": found},
                                       {"web2": "OSError: refused"})
        self.assertEqual(result.outcomes(), [True, False])
        text = result.text()
        for part in ("IP addresses", "10.0.0.1/24", "Routes", "0.0.0.0/0",
                     "Listening ports", "sshd", "Problems",
                     "OSError: refused"):
            self.assertIn(part, text)
        data = result.data()
        self.assertEqual(data["kind"], "items")
        self.assertEqual([i["kind"] for i in data["items"]],
                         ["text", "table"] * 4)
        self.assertEqual(data["items"][1]["rows"],
                         [["web1", "eth0", "ipv4", "10.0.0.1/24"]])
        self.assertIn("<h3>Routes</h3>", result.html())

    def test_a_network_read_in_part(self):
        """A Linux host without ip: its listening ports, and the reason
        why there are no addresses and routes, which fails."""
        found = network.made(listening=[{"port": 22}], now=T0)
        found["error"] = "ip is not installed: install iproute2"
        result = network.NetworkResult({"web1": found})
        self.assertEqual(result.outcomes(), [False])
        text = result.text()
        self.assertIn("Problems", text)
        self.assertIn("install iproute2", text)
        self.assertIn("22", text)


if __name__ == "__main__":
    unittest.main()
