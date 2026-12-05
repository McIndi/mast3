# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests of the views of the DataPower plugin (mast_datapower.views):
the summary, domains and objects down of each appliance, from the detail
of its last status poll, and their actions."""
import unittest
from types import SimpleNamespace
from unittest import mock

from mast_datapower import views

DETAIL = {
    "domains": [{"name": "default", "op_state": "up",
                 "admin_state": "enabled"},
                {"name": "app", "op_state": "down",
                 "admin_state": "enabled"}],
    "objects_down": [{"class": "CRLFetch", "name": "crl",
                      "domain": "default", "event_code": "0x0"}],
    "statistics": "disabled",
    "services": [{"domain": "app", "ServiceName": "mpg",
                  "ServiceClass": "MultiProtocolGateway",
                  "GatewayStatus": "down", "LocalIP": "0.0.0.0",
                  "LocalPort": "8080", "FshClass": "HTTP handler",
                  "Summary": "fine"}]}


def status(name, detail=DETAIL, collected="2026-12-05T15:03:01+00:00"):
    return {"target": name, "health": "warn", "collected_at": collected,
            "detail": detail, "facts": {"firmware": "10.6.4.0"},
            "error": None}


class TestViews(unittest.TestCase):

    def setUp(self):
        patch = mock.patch("mast.status.store.statuses", return_value=[
            status("dp1"), status("dp2", None, None), status("other")])
        patch.start()
        self.addCleanup(patch.stop)
        self.targets = [SimpleNamespace(name="dp1"),
                        SimpleNamespace(name="dp2")]

    def test_summary(self):
        found = views.summary(self.targets, "")
        self.assertEqual([r["target"] for r in found.rows], ["dp1", "dp2"])
        first = found.rows[0]
        self.assertEqual((first["domains"], first["domains_down"],
                          first["objects_down"], first["firmware"]),
                         (2, "app", 1, "10.6.4.0"))
        self.assertIn("No status poll yet of dp2", found.notes[0])

    def test_domains_and_objects(self):
        domains = views.domains(self.targets, "").rows
        self.assertEqual([(r["domain"], r["objects_down"]) for r in domains],
                         [("default", 1), ("app", 0)])
        objects = views.objects(self.targets, "").rows
        self.assertEqual(objects[0]["class"], "CRLFetch")

    def test_services(self):
        rows = views.services(self.targets, "").rows
        self.assertEqual((rows[0]["service"], rows[0]["class"],
                          rows[0]["listens"], rows[0]["handler"],
                          rows[0]["more"]),
                         ("mpg", "MultiProtocolGateway", "0.0.0.0:8080",
                          "HTTP handler", "Summary: fine"))

    def test_actions_name_real_options(self):
        from mast.cli.params import options
        from mast.jobs import registry
        for view in views.VIEWS + (SimpleNamespace(actions=views.ACTIONS),):
            for action in view.actions:
                with self.subTest(action=action.command):
                    command = registry.resolve(action.command)
                    names = {s.name for s in options(command.model)}
                    self.assertLessEqual(set(action.values or {}), names)
