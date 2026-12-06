# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the sidebar of the web UI (`mast.web.nav`): the links of
core, a section for each plugin and for Admin, and which is open.
"""
import unittest
from types import SimpleNamespace

from mast.web import nav


def page(name, title, provider="", plugin="", subpages=()):
    return SimpleNamespace(name=name, title=title, path="/" + name,
                           provider=provider, plugin=plugin,
                           nav=tuple(subpages))


PAGES = [
    page("overview", "Overview"),
    page("targets", "Targets"),
    page("datapower", "DataPower appliances", "datapower", "IBM DataPower"),
    page("linux-index", "Linux hosts", "linux", "Linux"),
    page("jobs", "Jobs"),
    page("admin", "Admin", subpages=(("Users", "/admin/users"),
                                     ("Targets", "/admin/targets"))),
]


class TestSections(unittest.TestCase):

    def test_links_then_plugins_then_admin(self):
        found = nav.sections(PAGES, "/overview")
        self.assertEqual([e["title"] for e in found],
                         ["Overview", "Targets", "Jobs", "IBM DataPower",
                          "Linux", "Admin"])
        datapower = found[3]
        self.assertEqual(datapower["key"], "datapower")
        self.assertEqual([link["path"] for link in datapower["links"]],
                         ["/datapower"])
        self.assertEqual([link["path"] for link in found[5]["links"]],
                         ["/admin/users", "/admin/targets"])

    def test_sections_are_closed_unless_the_page_is_in_them(self):
        found = nav.sections(PAGES, "/overview")
        self.assertFalse(any(e.get("open") for e in found))
        self.assertTrue(found[0]["active"] and found[0]["current"])
        found = nav.sections(PAGES, "/admin/targets")
        admin = found[-1]
        self.assertTrue(admin["open"])
        self.assertEqual([link["active"] for link in admin["links"]],
                         [False, True])
        # /admin/targets is not under /targets
        self.assertFalse(found[1]["active"])
        self.assertFalse(found[3]["open"])

    def test_a_page_under_a_link_marks_it_but_is_not_it(self):
        found = nav.sections(PAGES, "/targets/dp1")
        self.assertTrue(found[1]["active"])
        self.assertFalse(found[1]["current"])
        found = nav.sections(PAGES, "/datapower")
        self.assertTrue(found[3]["open"])
        self.assertTrue(found[3]["links"][0]["current"])
        self.assertFalse(any(link.get("active") for link in found[:3]))


if __name__ == "__main__":
    unittest.main()
