# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests of the autocomplete of the web UI (mast.web.complete and
GET /api/v1/complete/<source>): the order of the names, what each user
may see, the sources of the plugins, and the hint of an option."""
import unittest
from unittest import mock

from mast.web import complete
from mast.testsuite.unit.test_mast_web_pages import PagesCase


class TestMatch(unittest.TestCase):

    def test_start_first_then_inside(self):
        self.assertEqual(complete.match(["xdp", "dp2", "dp1", "lab"], "dp"),
                         ["dp1", "dp2", "xdp"])

    def test_empty_query_is_everything_sorted(self):
        self.assertEqual(complete.match(["b", "A", "c", "b"], ""),
                         ["A", "b", "c"])

    def test_glob_and_limit(self):
        self.assertEqual(complete.match(["dp1", "dp2", "lab"], "d?1"),
                         ["dp1"])
        self.assertEqual(len(complete.match(map(str, range(100)), "")),
                         complete.LIMIT)


class TestApi(PagesCase):

    def names(self, user, source, **args):
        answer = self.client_of(user).get(
            "/api/v1/complete/" + source, query_string=args)
        self.assertEqual(answer.status_code, 200, answer.get_data())
        return answer.get_json()["names"]

    def test_targets_as_each_user_sees_them(self):
        self.assertEqual(self.names("admin", "target"), ["dp1", "dp2", "dp3"])
        self.assertEqual(self.names("bob", "target"), ["dp1", "dp2"])
        self.assertEqual(self.names("bob", "scope", q="l"), ["lab"])

    def test_names_of_admin_only_for_those_who_may_list_them(self):
        self.assertIn("bob", self.names("admin", "user"))
        self.assertEqual(self.names("bob", "user"), [])
        self.assertIn("lab-team", self.names("admin", "group"))
        self.assertEqual(self.names("bob", "group"), [])
        self.assertIn("mast/core/*", self.names("admin", "path", q="mast/core"))

    def test_unknown_source(self):
        answer = self.client_of("admin").get("/api/v1/complete/nothing")
        self.assertEqual(answer.status_code, 404)

    def test_a_source_of_a_plugin_gets_the_targets(self):
        seen = []

        def users(who, query, targets):
            seen.append([t.name for t in targets] if targets else None)
            return ["root", "mast"]
        with mock.patch.object(complete, "sources", return_value={
                "test.user": users}):
            self.assertEqual(self.names("admin", "test.user", q="m",
                                        targets="lab"), ["mast"])
            self.assertEqual(self.names("admin", "test.user"),
                             ["mast", "root"])
            # A name that bob cannot see is no target: nothing to offer
            self.assertEqual(self.names("bob", "test.user", targets="dp3"),
                             [])
        self.assertEqual(seen, [["dp1", "dp2"], None])

    def test_every_source_answers(self):
        for source in complete.sources():
            with self.subTest(source=source):
                self.assertIsInstance(self.names("admin", source), list)


class TestOptionHint(unittest.TestCase):

    def test_the_catalog_sends_it(self):
        from mast.cli.params import Option, Params, options
        from mast.web import catalog

        class Some(Params):
            user: str = Option(complete="user", short="u", help="A user.")
            plain: str = Option("x", help="Nothing to complete.")
        specs = {s.name: catalog.option_json(s) for s in options(Some)}
        self.assertEqual(specs["user"]["complete"], "user")
        self.assertIsNone(specs["plain"]["complete"])

    def test_every_hint_names_a_source(self):
        from mast.jobs import registry
        from mast.cli.params import options
        known = set(complete.CORE)
        from mast import plugins
        for manifest in plugins.manifests().values():
            if manifest.completions:
                module, _, attribute = manifest.completions.partition(":")
                import importlib
                known |= {"{}.{}".format(manifest.provider, name) for name in
                          getattr(importlib.import_module(module), attribute)}
        for command in registry.commands():
            for spec in options(command.model):
                if spec.complete:
                    with self.subTest(command=command.id, option=spec.name):
                        self.assertIn(spec.complete, known)
