# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for whether a listener of the crypto inventory really listens
(`mast.crypto.listening`), and for what says it: the posture, the probe
and the exports.
"""
import unittest
from types import SimpleNamespace

from mast.crypto import listening
from mast.crypto.rules import View
from mast.status import network

NETWORK = network.made(listening=[
    {"address": "0.0.0.0", "port": 443},
    {"address": "10.0.0.5", "port": 8443},
    {"protocol": "udp", "address": "0.0.0.0", "port": 9443}])


class Verdict(unittest.TestCase):

    def test_the_state_decides_first(self):
        self.assertEqual(listening.verdict("up"), (True, "up"))
        self.assertEqual(
            listening.verdict("down", "Cannot install without a service.",
                              "0.0.0.0", 443, NETWORK),
            (False, "down: Cannot install without a service."))
        self.assertEqual(listening.verdict("disabled")[0], False)

    def test_then_the_network(self):
        for address, port, expected in (
                ("0.0.0.0", 443, True), ("10.0.0.7", 443, True),
                (None, 8443, True), ("10.0.0.5", 8443, True),
                ("10.0.0.7", 8443, False), ("0.0.0.0", 18443, False),
                # UDP is not a TLS listener
                ("0.0.0.0", 9443, False)):
            with self.subTest(address=address, port=port):
                found, why = listening.verdict("unknown", None, address,
                                               port, NETWORK)
                self.assertIs(found, expected)
                self.assertIn(str(port), why)

    def test_nobody_knows(self):
        failed = network.failed("refused")
        for net in (None, failed):
            self.assertEqual(
                listening.verdict("unknown", None, "0.0.0.0", 443, net),
                (None, "not known"))
        self.assertIsNone(listening.listens_on("0.0.0.0", None, NETWORK))


def _asset(id, role, name, state="up", reason=None):
    return SimpleNamespace(id=id, role=role, name=name, state=state,
                           state_reason=reason, native_class=None,
                           scope="lab")


class Posture(unittest.TestCase):

    def view(self, network=None):
        snapshot = SimpleNamespace(firmware=None, collected_at=None,
                                   problems=[])
        assets = [_asset(1, "tls-server", "legacy-server"),
                  _asset(2, "listener", "legacy-https", "down",
                         "Cannot install without a service."),
                  _asset(3, "listener", "web-https", "unknown"),
                  _asset(4, "listener", "old-https", "disabled"),
                  _asset(5, "listener", "api-https")]
        endpoints = [SimpleNamespace(asset_id=i, address="0.0.0.0", port=p,
                                     tls_id=1)
                     for i, p in ((2, 18444), (3, 18443), (4, 18445),
                                  (5, 443))]
        relations = [SimpleNamespace(source_id=i, target_id=1, type="uses",
                                     via=None) for i in (2, 3, 4, 5)]
        return View(snapshot, assets=assets, endpoints=endpoints,
                    relations=relations, network=network)

    def test_the_users_that_do_not_listen_are_marked(self):
        view = self.view()
        text = view.describe_users(view.assets[1], limit=10)
        self.assertIn("listener legacy-https (not listening)", text)
        self.assertIn("listener old-https (disabled)", text)
        self.assertIn("listener api-https,", text + ",")
        # Its state is not known, and there is no network
        self.assertIn("listener web-https,", text + ",")

    def test_the_network_decides_an_unknown_state(self):
        view = self.view(network.made(listening=[{"port": 443}]))
        self.assertIn("listener web-https (not listening)",
                      view.describe_users(view.assets[1], limit=10))


if __name__ == "__main__":
    unittest.main()
