# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Requests of the wrong shape get a 4xx answer, never a 500: a body that
is not a JSON object, a field of the wrong type, a number too large for
the database, a name that no user can have.

The sweep sends hostile requests to every route of the web UI, as
nobody, a viewer and an admin. The bugs it found have tests of their
own here. `MAST_FUZZ=full` sends many more.
"""
import inspect
import itertools
import json
import os
import re

from mast.auth import users
from mast.testsuite.unit.test_mast_auth import as_role
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase
from mast.web import page

FULL = os.environ.get("MAST_FUZZ") == "full"


class Helpers(WebCase):
    """The helpers that the routes use to read a request."""

    def call(self, function, data=None, content_type="application/json"):
        with self.app.test_request_context(
                "/api/v1/x", method="POST", data=data,
                content_type=content_type):
            try:
                return function()
            except Exception as exc:  # flask.abort raises HTTPException
                return exc.get_response().status_code

    def test_json_object(self):
        self.assertEqual(self.call(page.json_object), {})
        self.assertEqual(self.call(page.json_object, "  "), {})
        self.assertEqual(self.call(page.json_object, '{"a": 1}'), {"a": 1})
        for body in ('"s"', "[]", "null", "1", "not json", "{"):
            self.assertEqual(self.call(page.json_object, body), 400, body)

    def test_string_list_refuses_a_string_for_a_list(self):
        def names(body):
            return lambda: page.name_list(body, "appliances")
        self.assertEqual(self.call(names({})), [])
        self.assertEqual(self.call(names({"appliances": None})), [])
        self.assertEqual(self.call(names({"appliances": [" dp1 ", ""]})),
                         ["dp1"])
        for wrong in ("dp1", True, 1, {"dp1": 1}, ["dp1", 2], [None]):
            self.assertEqual(
                self.call(names({"appliances": wrong})), 400, wrong)
        # Strings are kept as they are: a credential may end in a space
        self.assertEqual(self.call(
            lambda: page.string_list({"c": ["u:p "]}, "c")), ["u:p "])

    def test_whole_number(self):
        def number(value):
            return lambda: page.whole_number(value, "n", 7, 1, 60)
        for value in (None, ""):
            self.assertEqual(self.call(number(value)), 7)
        self.assertEqual(self.call(number("5")), 5)
        self.assertEqual(self.call(number(60)), 60)
        for wrong in (0, 61, -1, "x", "1.5", 1.5, True, [1], {}, "9" * 5000,
                      10 ** 30):
            self.assertEqual(self.call(number(wrong)), 400, wrong)


class Regressions(WebCase):
    """Each request here was a 500 before."""

    def send(self, role, method, path, body=None):
        if role:
            self.login(role)
        kwargs = {"headers": {"X-CSRF-Token": self.token() or ""}}
        if body is not None:
            kwargs.update(data=body if isinstance(body, str)
                          else json.dumps(body),
                          content_type="application/json")
        return self.client.open(path, method=method, **kwargs)

    def routed(self, path):
        """Whether the app has `path`: the routes of a plugin are there
        only with the plugin (a bundle can have none)."""
        adapter = self.app.url_map.bind("localhost")
        try:
            adapter.match(path, method="POST")
            return True
        except Exception:
            return False

    def assertRefused(self, answer, status=400):
        self.assertEqual(answer.status_code, status, answer.get_data(
            as_text=True))
        if answer.is_json:
            self.assertIn("error", answer.get_json())

    def test_a_list_field_that_is_not_a_list(self):
        self.assertRefused(self.send(
            "viewer", "POST", "/api/v1/connectivity", {"appliances": True}))
        # A string was split into one-letter names
        self.assertRefused(self.send(
            "admin", "POST", "/api/v1/connectivity",
            {"appliances": "dp1", "credential": "c"}))
        self.assertRefused(self.send(
            "admin", "POST", "/api/v1/fleets",
            {"name": "f", "kind": "datapower", "members": True}))

    def test_a_body_that_is_not_an_object(self):
        for path in ("/api/v1/crypto/exceptions", "/api/v1/crypto/run",
                     "/api/v1/crypto/schedule",
                     "/api/v1/appliances-status/polling"):
            if not self.routed(path):
                continue
            with self.subTest(path=path):
                self.assertRefused(self.send("admin", "POST", path, '"s"'))

    def test_the_fields_of_a_lookup_with_typed_credentials(self):
        # Codex: checked inside the try of the lookup, a 400 became 502
        from mast import registry
        registry.add("dp1", "device", "10.0.0.1")
        for body in ({"credentials": "admin:x"},
                     {"credentials": ["admin:x"], "timeout": "x"},
                     {"credentials": ["admin:x"], "timeout": 10 ** 6}):
            with self.subTest(body=body):
                self.assertRefused(self.send(
                    "admin", "POST", "/api/v1/choices/configured:Item",
                    dict(body, appliances=["dp1"])))

    def test_a_number_of_the_wrong_type(self):
        if not self.routed("/api/v1/appliances-status/polling"):
            self.skipTest("the route of mast-datapower is not here")
        self.assertRefused(self.send(
            "admin", "POST", "/api/v1/appliances-status/polling",
            {"credential": "c", "minutes": [5]}))

    def test_an_id_too_large_for_the_database(self):
        huge = "9" * 23
        self.assertRefused(self.send(
            "viewer", "GET", "/api/v1/crypto/assets/" + huge), 404)
        self.assertRefused(self.send(
            "admin", "DELETE", "/api/v1/crypto/exceptions/" + huge), 404)
        self.assertRefused(self.send(
            "viewer", "GET", "/api/v1/crypto/diff?from={}&to=1".format(
                huge)), 404)
        self.assertRefused(self.send(
            "viewer", "GET", "/api/v1/jobs/1/events?after=" + huge))

    def test_a_name_that_no_user_can_have(self):
        self.assertRefused(self.send(
            "admin", "GET", "/api/v1/users/a:b/permissions"))
        self.assertRefused(self.send(
            "admin", "POST", "/api/v1/permissions/check", {}))


# The sweep. Path parameters, values of the wrong type for each key that
# a route reads, and query strings.
PATH_VALUES = ["x", "..", "a" * 3000, "ü-ñ", "<b>", "' OR 1=1 --",
               "configured:CryptoProfile", "a:b", " "]
INT_VALUES = ["0", "1", "9" * 23]
WRONG = [None, True, -1, 10 ** 30, "", [], ["a"], {}, "x" * 5000]
WRONG_FULL = WRONG + [1.5, ["a", 1], {"a": 1}, "../../etc/passwd", "\x00",
                      "ü", [[]], [None], -10 ** 30]
QUERY_WRONG = ["", "abc", "-1", "9" * 23, "[]"]
QUERY_WRONG_FULL = QUERY_WRONG + ["0", "1e9", "%00", "x" * 5000,
                                  "2026-13-45T99:99", "nan", "inf"]
BODIES = [None, "not json", "[]", "null", '"s"', '{"x": {"y": [1]}}']
# The keys a route reads: x.get("key") and x["key"] in its source
KEY = re.compile(r"""(?:\.get\(|\[)\s*["']([A-Za-z_][\w-]*)["']""")


def _keys(view):
    try:
        return sorted(set(KEY.findall(inspect.getsource(
            inspect.unwrap(view)))))
    except (OSError, TypeError):
        return []


def _url(rule, n):
    url = rule.rule
    for argument in rule.arguments:
        converter = type(rule._converters[argument]).__name__
        values = INT_VALUES if "Integer" in converter or "RowId" in \
            converter else PATH_VALUES
        url = re.sub(r"<(?:[^:<>]+:)?{}>".format(argument),
                     values[n % len(values)].replace("\\", "\\\\"), url)
    return url


class Sweep(WebCase):

    def setUp(self):
        super().setUp()
        # The sweep sends many bad logins from one address: the limit
        # of failed logins (mast.web.auth.FailureLimit) would answer its
        # own logins with 429. It is tested in test_mast_web_security
        from mast.web import auth as web_auth
        self.app.config["MAST_LOGIN_LIMIT"] = web_auth.FailureLimit(
            10 ** 9, 300)

    def requests(self, rule, method):
        """`(url, kwargs)` for each hostile request to `rule`."""
        keys = _keys(self.app.view_functions[rule.endpoint])
        if method == "GET":
            wrong = QUERY_WRONG_FULL if FULL else QUERY_WRONG
            queries = [None] + [{key: value} for key in keys
                                for value in wrong]
            for n, query in enumerate(queries):
                yield _url(rule, n), {"query_string": query or {}}
            return
        wrong = WRONG_FULL if FULL else WRONG
        bodies = list(BODIES)
        bodies += [json.dumps({key: value})
                   for key, value in itertools.product(keys, wrong)]
        bodies += [json.dumps({key: value for key in keys})
                   for value in wrong] if keys else []
        for n, body in enumerate(bodies):
            kwargs = {}
            if body is not None:
                kwargs = {"data": body, "content_type": "application/json"}
            yield _url(rule, n), kwargs

    def clients(self):
        """A client for nobody, a viewer and an admin. The users are
        made again: a request of the sweep may delete one or change its
        password."""
        for role in ("admin", "operator", "viewer"):
            if users.get(role) is None:
                users.add(role, PASSWORD, as_role(role))
            users.set_password(role, PASSWORD)
        found = {None: self.app.test_client()}
        for role in ("viewer", "admin"):
            client = self.app.test_client()
            self.assertEqual(self.login(role, client=client).status_code, 302)
            found[role] = client
        return found

    def test_no_request_is_a_server_error(self):
        problems = []
        rules = [rule for rule in self.app.url_map.iter_rules()
                 if not rule.endpoint.endswith("static")]
        self.assertGreater(len(rules), 50)
        for rule in rules:
            for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
                for n, (url, kwargs) in enumerate(self.requests(rule, method)):
                    if n % 20 == 0:
                        clients = self.clients()
                    for role, client in clients.items():
                        headers = {"X-CSRF-Token": self.token(client) or ""}
                        try:
                            answer = client.open(url, method=method,
                                                 headers=headers, **kwargs)
                        except Exception as exc:
                            problems.append((role, method, url[:80], kwargs,
                                             repr(exc)))
                            continue
                        if answer.status_code >= 500:
                            problems.append((role, method, url[:80], kwargs,
                                             answer.status_code))
        self.assertEqual(problems[:10], [], "{} requests failed".format(
            len(problems)))
