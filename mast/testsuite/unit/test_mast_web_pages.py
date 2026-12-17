# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests of the pages of the web UI as each kind of user sees them
(part 3 of the 4.0.0 plan): every page for every user, with no error
of the server; the error pages in the layout of MAST; the note of a user
who may run no command; the Jobs page, which asks for the schedules only
when it may; and the editor of a rule of Admin -> Permissions. The
browser crawl (console errors, narrow screens) is
mast/testsuite/integration/test_web_pages.py."""
import re

from mast import permissions, registry
from mast.auth import users
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase

PAGES = ("/", "/overview", "/targets", "/targets/dp1", "/targets/dp3",
         "/fleets", "/fleets/lab", "/jobs", "/crypto", "/terminal",
         "/admin/users", "/admin/targets", "/admin/credentials",
         "/admin/permissions", "/admin/schedules", "/admin/monitoring",
         "/admin/plugins", "/admin/config", "/admin/support", "/targets/nothing", "/nothing",
         # The wizard Add a target, new and going on with dp1
         "/add-target", "/add-target?target=dp1",
         "/add-target?target=dp1#identity", "/add-target?target=dp1#review",
         # The views that load when they are shown
         "/targets/dp1#crypto", "/fleets/lab#crypto",
         "/crypto?target=dp1#findings")


class PagesCase(WebCase):
    """dp1 and dp2 in the fleet lab, dp3 in none; the users of WebCase,
    and bob, who sees and reads only the fleet lab and runs its list
    commands."""

    def setUp(self):
        super().setUp()
        for name in ("dp1", "dp2", "dp3"):
            registry.add(name, "device")
        registry.fleet_add("lab", "device", members=["dp1", "dp2"])
        lab = {"fleets": ["lab"]}
        users.add("bob", PASSWORD, [], temporary=False)
        permissions.add_set("lab-team", [
            {"path": "mast/core/list-targets", "allow": ["x"], "scope": lab},
            {"path": "mast/core/list-fleets", "allow": ["x"], "scope": lab},
            {"path": "mast/core/read-status", "allow": ["r"], "scope": lab},
            {"path": "mast/conformance/list-*", "allow": ["x"],
             "scope": lab}])
        permissions.add_group("lab-team", sets=["lab-team"])
        permissions.add_member("lab-team", "bob")
        # Reads the targets, and has no plugin: no command to run
        users.add("cora", PASSWORD, [], temporary=False)
        permissions.add_group("core-viewers")
        permissions.grant("core-viewers", "mast-viewer", providers=[])
        permissions.add_member("core-viewers", "cora")

    def client_of(self, user):
        client = self.app.test_client()
        self.login(user, client=client)
        return client


class TestEveryPage(PagesCase):

    def test_no_page_fails_for_any_user(self):
        for user in ("admin", "operator", "viewer", "bob"):
            client = self.client_of(user)
            for path in PAGES:
                with self.subTest(user=user, path=path):
                    answer = client.get(path)
                    self.assertIn(answer.status_code, (200, 302, 403, 404))
                    if answer.status_code in (403, 404):
                        page = answer.get_data(as_text=True)
                        self.assertIn('class="mast-app"', page)
                        self.assertIn("data-history-back", page)

    def test_bob_sees_only_the_fleet_lab(self):
        client = self.client_of("bob")
        page = client.get("/targets").get_data(as_text=True)
        self.assertIn("dp1", page)
        self.assertNotIn("dp3", page)
        self.assertEqual(client.get("/targets/dp3").status_code, 404)
        self.assertEqual(client.get("/targets/dp1").status_code, 200)


class TestErrorPages(PagesCase):

    def test_404_and_403_in_the_layout(self):
        client = self.client_of("viewer")
        answer = client.get("/targets/nothing")
        self.assertEqual(answer.status_code, 404)
        page = answer.get_data(as_text=True)
        self.assertIn("There is no target nothing that you may see.", page)
        self.assertIn('data-error-code="404"', page)
        answer = client.get("/admin/users")
        self.assertEqual(answer.status_code, 403)
        page = answer.get_data(as_text=True)
        self.assertIn("needs one of", page)
        self.assertIn("Permissions view of a target", page)

    def test_the_api_keeps_json(self):
        client = self.client_of("viewer")
        answer = client.get("/api/v1/nothing")
        self.assertEqual(answer.status_code, 404)
        self.assertIn("error", answer.get_json())


class TestRunACommand(PagesCase):

    def test_a_user_who_may_run_nothing_sees_why(self):
        page = self.client_of("cora").get("/targets/dp1").get_data(
            as_text=True)
        self.assertIn("data-no-commands", page)
        self.assertIn("mast-operator", page)
        self.assertNotIn("data-run-command", page)
        # Not an admin: no link to Admin -> Users
        self.assertNotIn('href="/admin/users">Admin', page)

    def test_an_admin_runs_the_jobs_of_core(self):
        # admin is in no group of a plugin, but may take the crypto
        # inventory of every target
        page = self.client_of("admin").get("/targets/dp1").get_data(
            as_text=True)
        self.assertIn("data-run-command", page)
        self.assertNotIn("data-no-commands", page)

    def test_bob_runs_what_his_group_gives(self):
        page = self.client_of("bob").get("/targets/dp1").get_data(
            as_text=True)
        self.assertIn("data-run-command", page)


class TestJobsPage(PagesCase):

    def test_it_asks_for_the_schedules_only_when_it_may(self):
        page = self.client_of("viewer").get("/jobs").get_data(as_text=True)
        self.assertIn("data-list-schedules", page)
        users.add("carol", PASSWORD, [], temporary=False)
        permissions.add_set("jobs-only", [
            {"path": "mast/core/list-jobs", "allow": ["r", "x"]}])
        permissions.add_group("jobs-only", sets=["jobs-only"])
        permissions.add_member("jobs-only", "carol")
        answer = self.client_of("carol").get("/jobs")
        self.assertEqual(answer.status_code, 200)
        page = answer.get_data(as_text=True)
        self.assertIn("data-schedule-filter", page)
        self.assertNotIn("data-list-schedules", page)


class TestAdminPermissions(PagesCase):

    def test_a_rule_can_be_added_with_fields(self):
        page = self.client_of("admin").get("/admin/permissions").get_data(
            as_text=True)
        self.assertIn("data-rule-builder", page)
        for field in ("data-rule-path", "data-rule-cap", "data-rule-effect",
                      "data-rule-scope", "data-rule-names", "data-rule-add"):
            with self.subTest(field=field):
                self.assertIn(field, page)

    def test_core_pages_say_target_not_appliance(self):
        # Words of DataPower stay in its plugin (W5 of the plan)
        client = self.client_of("admin")
        for path in ("/admin/credentials", "/admin/schedules"):
            with self.subTest(path=path):
                html = client.get(path).get_data(as_text=True)
                # The sidebar holds the titles of the plugins' own pages
                # (DataPower appliances), which are the plugin's words
                html = re.sub(r'(?s)<ul[^>]*data-nav-links.*?</ul>\s*<p[^>]*data-nav-none', "", html)
                text = re.sub(r"<[^>]+>", " ", html)
                self.assertNotRegex(text, r"\b[Aa]ppliances?\b")


class TestCryptoView(PagesCase):
    """The Crypto view of a target and of a fleet: the same panel, for
    one target or for the members."""

    def test_an_admin_sees_it(self):
        page = self.client_of("admin").get("/targets/dp1").get_data(
            as_text=True)
        self.assertIn('data-tab="crypto"', page)
        self.assertIn('data-scope-crypto data-targets="dp1"', page)
        self.assertIn("data-may-run", page)
        page = self.client_of("admin").get("/fleets/lab").get_data(
            as_text=True)
        self.assertIn('data-scope-crypto data-targets="dp1 dp2" '
                      'data-run-on="lab"', page)

    def test_not_without_the_crypto_page(self):
        page = self.client_of("bob").get("/targets/dp1").get_data(
            as_text=True)
        self.assertNotIn("data-scope-crypto", page)
        self.assertNotIn('data-tab="crypto"', page)
