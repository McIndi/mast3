# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests of the views of the plugins in the web UI (mast.web.views):
one view for a target, a fleet and every target, the targets that a
user sees the rows of, the actions over the table and in each row, the
search, and the pages that show them."""
from unittest import mock

from mast import plugins
from mast.web import views
from mast.testsuite.unit.test_mast_web_pages import PagesCase

CALLS = []


def rows(targets, query):
    """The rows of the test view: two items of each target, or those
    whose name has `query`."""
    CALLS.append(([t.name for t in targets], query))
    if query == "bad":
        raise ValueError("I cannot read bad.")
    found = [{"target": t.name, "item": "{}-{}".format(t.name, n),
              "size": n} for t in targets for n in (1, 2)]
    if query:
        found = [r for r in found if query in r["item"]]
    return plugins.Table(columns=(("target", "Target"), ("item", "Item"),
                                  ("size", "Size")),
                         rows=found, notes=("a note",))


VIEW = plugins.View(
    name="items", title="Items", kinds=("device",),
    rows="mast.testsuite.unit.test_mast_web_views:rows",
    requires="conformance.list-items",
    actions=(plugins.Action("conformance.add-item", "Add an item",
                            values={"item": "new"}),
             plugins.Action("conformance.list-items", "List",
                            values={"item": "{item}", "x": "{nothing.attr}"},
                            row=True)),
    search="Part of the name of an item.")


class ViewsCase(PagesCase):

    def setUp(self):
        super().setUp()
        del CALLS[:]
        patch = mock.patch.object(plugins, "views",
                                  return_value=[("conformance", VIEW)])
        patch.start()
        self.addCleanup(patch.stop)

    def get(self, user, path, **args):
        answer = self.client_of(user).get(path, query_string=args)
        return answer.status_code, answer.get_json()


class TestApi(ViewsCase):

    def test_the_same_view_for_a_target_a_fleet_and_all(self):
        for targets, expected in (("dp1", ["dp1"]), ("lab", ["dp1", "dp2"]),
                                  ("", ["dp1", "dp2", "dp3"])):
            with self.subTest(targets=targets):
                status, view = self.get("operator", "/api/v1/views/"
                                        "conformance/items", targets=targets)
                self.assertEqual(status, 200, view)
                self.assertEqual(view["targets"], expected)
                self.assertEqual(len(view["rows"]), 2 * len(expected))
                self.assertEqual(view["notes"], ["a note"])
                self.assertEqual([c["key"] for c in view["columns"]],
                                 ["target", "item", "size"])

    def test_bob_sees_only_the_rows_of_his_fleet(self):
        status, view = self.get("bob", "/api/v1/views/conformance/items")
        self.assertEqual(view["targets"], ["dp1", "dp2"])
        status, view = self.get("bob", "/api/v1/views/conformance/items",
                                targets="dp3")
        self.assertEqual(view["targets"], [])
        self.assertEqual(view["rows"], [])

    def test_actions_only_where_one_may(self):
        status, view = self.get("bob", "/api/v1/views/conformance/items",
                                targets="lab")
        add, listing = view["actions"]
        self.assertFalse(add["allowed"])
        self.assertTrue(listing["row"])
        first = view["rows"][0]
        self.assertEqual(first["actions"], [
            {"index": 1, "values": {"item": "dp1-1", "x": "{nothing.attr}"}}])

    def test_search(self):
        status, view = self.get("operator", "/api/v1/views/conformance/items",
                                targets="lab", q="dp2-")
        self.assertEqual([r["cells"]["item"] for r in view["rows"]],
                         ["dp2-1", "dp2-2"])
        status, view = self.get("operator", "/api/v1/views/conformance/items",
                                q="bad")
        self.assertEqual(status, 400)
        self.assertIn("I cannot read bad.", view["error"])

    def test_list_and_unknown(self):
        status, found = self.get("bob", "/api/v1/views", targets="dp1")
        self.assertEqual([v["name"] for v in found["views"]], ["items"])
        status, found = self.get("bob", "/api/v1/views", targets="dp3")
        self.assertEqual(found["views"], [])
        status, _ = self.get("bob", "/api/v1/views/conformance/nothing")
        self.assertEqual(status, 404)


class TestPages(ViewsCase):

    def test_target_and_fleet_pages_have_the_views(self):
        client = self.client_of("bob")
        for path, scope in (("/targets/dp1", 'data-views-targets="dp1" '
                             'data-views-single'),
                            ("/fleets/lab", 'data-views-targets="lab"')):
            with self.subTest(path=path):
                page = client.get(path).get_data(as_text=True)
                self.assertIn(scope, page)
                self.assertIn('data-view="conformance/items"', page)
                self.assertIn("js/views.js", page)

    def test_no_views_no_tab(self):
        # A viewer of core alone has no command of a plugin, so no view
        from mast import permissions
        permissions.grant("viewer", "mast-viewer", providers=[])
        client = self.client_of("viewer")
        page = client.get("/targets/dp1").get_data(as_text=True)
        self.assertNotIn("data-views", page)


class TestNear(ViewsCase):

    def test_an_action_next_to_a_part_of_core(self):
        action = plugins.Action("conformance.list-items", "List items",
                                near="network.listening")
        with mock.patch.object(plugins, "actions",
                               return_value=[("conformance", action)]):
            who = self.principal_of("bob")
            self.assertEqual(views.near(who, "network.listening", ["lab"]),
                             [{"command": "conformance.list-items",
                               "label": "List items", "values": {}}])
            self.assertEqual(views.near(who, "network.routes", ["lab"]), [])
            self.assertEqual(views.near(who, "network.listening", ["dp3"]),
                             [])

    def principal_of(self, name):
        from mast.jobs.auth import Principal
        return Principal(name=name)


class TestWhen(ViewsCase):

    def test_a_row_action_only_on_the_rows_it_fits(self):
        only_two = plugins.View(
            name="items", title="Items", kinds=("device",),
            rows=VIEW.rows, requires=VIEW.requires,
            actions=(plugins.Action("conformance.list-items", "List",
                                    row=True, when={"size": (2,)}),))
        with mock.patch.object(plugins, "views",
                               return_value=[("conformance", only_two)]):
            status, view = self.get("bob", "/api/v1/views/conformance/items",
                                    targets="dp1")
        self.assertEqual([bool(r["actions"]) for r in view["rows"]],
                         [False, True])


class TestRequiresAPermission(ViewsCase):

    def test_a_view_of_what_the_status_reads(self):
        status_view = plugins.View(
            name="items", title="Items", kinds=("device",), rows=VIEW.rows,
            requires="r:mast/core/read-status")
        with mock.patch.object(plugins, "views",
                               return_value=[("conformance", status_view)]):
            status, view = self.get("bob", "/api/v1/views/conformance/items")
            self.assertEqual(view["targets"], ["dp1", "dp2"])
            status, view = self.get("admin", "/api/v1/views/conformance/items")
            self.assertEqual(view["targets"], ["dp1", "dp2", "dp3"])
