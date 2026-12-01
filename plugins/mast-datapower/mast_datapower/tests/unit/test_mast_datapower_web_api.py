# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests of DataPower in the web API of core (moved from core's tests,
step 14): the data of its results, its choices, its pages and the Test
button with its appliances.
"""
import json
import unittest
from unittest import mock

from mast.cli import Text
from mast_datapower.plugin_utils import results as dp_results
from mast.testsuite.unit.test_mast_web_api import SECRET, ApiCase


class TestResultData(unittest.TestCase):

    def test_the_results_of_the_plugins(self):
        class Response(object):
            def __init__(self, ok):
                self.ok = ok
                self.xml = None

            def __bool__(self):
                return self.ok
        cases = (
            (dp_results.ActionResults({"dp1": Response(True),
                                       "dp2": Response(False)}),
             ["Appliance", "Result"],
             [["dp1", "Succeeded"], ["dp2", "Failed"]]),
            (dp_results.ListResults({"dp1": ["a", "b"]}, title="Domains"),
             ["Appliance", "Domains"], [["dp1", "a\nb"]]),
            (dp_results.StatusResults({"dp1": "Verified"}, suffix="x"),
             ["Appliance", "Result"], [["dp1-x", "Verified"]]),
            (dp_results.CommonItems("Users", {"dp1": ["a", "b"],
                                              "dp2": ["b"]}),
             ["Appliance", "Users"],
             [["dp1", "a\nb"], ["dp2", "b"], ["All", "b"]]),
            (dp_results.SeeDownload(["dp1"]),
             ["Appliance", "Result"], [["dp1", "See Download"]]),
        )
        for result, columns, rows in cases:
            with self.subTest(result=type(result).__name__):
                data = result.data()
                self.assertEqual(data["kind"], "table")
                self.assertEqual(data["columns"], columns)
                self.assertEqual(data["rows"], rows)
                json.dumps(data)

    def test_a_report_is_its_parts(self):
        report = dp_results.Report()
        with mock.patch.object(dp_results, "say"):
            report.add(dp_results.ListResults({"dp1": ["a"]}))
            report.add(Text("a step"))
            report.add(Text(""))
        data = report.data()
        self.assertEqual(data["kind"], "items")
        self.assertEqual([item["kind"] for item in data["items"]],
                         ["table", "text"])
        self.assertEqual(data["items"][1]["text"], "a step")

    def test_xml_and_ethernet_results(self):
        from mast_datapower.network.network import EthernetInterfaceResults
        from mast_datapower.system.system import XMLResults
        for result in (XMLResults("status"), EthernetInterfaceResults({})):
            with self.subTest(result=type(result).__name__):
                data = result.data()
                self.assertEqual(data["kind"], "table")
                self.assertEqual(data["rows"], [])

    def test_html_escapes_appliance_values(self):
        evil = "<script>alert(1)</script>"
        for result in (dp_results.ListResults({evil: [evil]}),
                       dp_results.StatusResults({evil: evil}),
                       dp_results.CommonItems(evil, {evil: [evil]})):
            with self.subTest(result=type(result).__name__):
                self.assertNotIn("<script>", result.html())


class TestApi(ApiCase):
    known_kind = "datapower"

    def test_configured_asks_the_appliances(self):
        self.login("operator")
        from mast_datapower.plugin_utils import choices
        with mock.patch("mast_datapower.datapower.Environment") as env, \
                mock.patch.object(choices, "choices",
                                  return_value=["default", "dev"]) as asked:
            answer = self.api_post("/choices/configured:Domain", {
                "appliances": ["dp1"], "credentials": ["admin:" + SECRET],
                "no_check_hostname": True})
        self.assertEqual(answer.get_json(), {"choices": ["default", "dev"]})
        env.assert_called_once_with(
            ["dp1"], ["admin:" + SECRET], timeout=30, check_hostname=False)
        self.assertEqual(asked.call_args.args[0], "configured:Domain")

    def test_status_providers_and_object_classes(self):
        self.login("viewer")
        for widget in ("status_provider", "object_class"):
            with self.subTest(widget=widget):
                found = self.api_post("/choices/" + widget).get_json()["choices"]
                self.assertGreater(len(found), 50)
        self.assertIn("CPUUsage", self.api_post(
            "/choices/status_provider").get_json()["choices"])

    def test_its_pages(self):
        from mast.web.page import load_pages
        names = [page.name for page in load_pages()]
        for name in ("appliances", "terminal"):
            self.assertIn(name, names)
        self.login("operator")
        page = self.client.get("/terminal").get_data(as_text=True)
        self.assertIn("data-target-test", page)

    def test_the_plugins_page(self):
        self.login("admin")
        page = self.client.get("/admin/plugins").get_data(as_text=True)
        self.assertIn("IBM DataPower", page)
        answer = self.get("/plugins").get_json()
        (datapower,) = [p for p in answer["plugins"]
                        if p["provider"] == "datapower"]
        self.assertEqual(datapower["kinds"], ["datapower"])
        self.assertGreater(datapower["commands"], 90)

    def test_its_commands(self):
        self.login("viewer")
        found = {c["id"]: c for c in self.get("/commands").get_json()["commands"]}
        self.assertEqual(found["datapower.get-status"]["category"], "system")
        self.assertEqual(found["datapower.get-pmr-info"]["effect"], "change")
        self.assertEqual(found["datapower.get-status"]["kinds"], ["datapower"])
