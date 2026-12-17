# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The crawl of the web UI in a browser (part 3 of the 4.0.0 plan):
every page as each kind of user, at 1366 and at 390 pixels, with no
error in the console, no request that fails other than the 403 and 404
that a page expects, no page that scrolls sideways, and Run a command
offering only what each user may run.

It needs Playwright and its Firefox. Local runs skip without them
unless `MAST_TEST_STRICT_INTEGRATION=1` is set:

    uv run --with playwright playwright install firefox
    uv run --with playwright pytest mast/testsuite/integration/test_web_pages.py

The web UI runs in this process (as the unit tests make it), on a free
port of 127.0.0.1."""
import re
import threading

from werkzeug.serving import make_server

from mast.testsuite.integration.runtime import integration_unavailable
from mast.testsuite.unit.test_mast_web_pages import PAGES, PagesCase
from mast.testsuite.unit.web_helpers import PASSWORD

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - only without Playwright
    sync_playwright = None

USERS = ("admin", "operator", "viewer", "bob")

# The elements that make the page scroll sideways (none, when it does not)
WIDER = """() => {
    const root = document.documentElement;
    if (root.scrollWidth <= root.clientWidth + 1) return [];
    return [...document.querySelectorAll("body *")]
        .filter((e) => e.getBoundingClientRect().right > root.clientWidth + 1)
        .slice(0, 5).map((e) => e.tagName + "." + e.className);
}"""
WIDTHS = (1366, 390)


class TestWebPagesInABrowser(PagesCase):

    def setUp(self):
        if sync_playwright is None:
            integration_unavailable("Playwright is not installed")
        super().setUp()
        self.app.config["SESSION_COOKIE_SECURE"] = False
        self.server = make_server("127.0.0.1", 0, self.app, threaded=True)
        self.base = "http://127.0.0.1:{}".format(self.server.server_port)
        thread = threading.Thread(target=self.server.serve_forever,
                                  daemon=True)
        thread.start()
        self.addCleanup(self.server.shutdown)
        try:
            self.playwright = sync_playwright().start()
            self.addCleanup(self.playwright.stop)
            self.browser = self.playwright.firefox.launch()
        except Exception as exc:  # pragma: no cover - no browser
            integration_unavailable("Cannot start Playwright Firefox: {}".format(exc))
        self.addCleanup(self.browser.close)

    def page_of(self, user, width):
        context = self.browser.new_context(
            viewport={"width": width, "height": 900})
        self.addCleanup(context.close)
        page = context.new_page()
        page.problems = []
        page.on("console", lambda m: page.problems.append(
            "console: " + m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: page.problems.append(
            "error: " + str(e)))
        page.on("response", lambda r: page.problems.append(
            "{} {}".format(r.status, r.url))
            if r.status >= 400 and "/api/" in r.url
            and r.status not in (403, 404) else None)
        page.goto(self.base + "/login")
        page.fill("input[name=username]", user)
        page.fill("input[name=password]", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_load_state("networkidle")
        return page

    def test_every_page_for_every_user(self):
        for user in USERS:
            for width in WIDTHS:
                page = self.page_of(user, width)
                for path in PAGES:
                    with self.subTest(user=user, width=width, path=path):
                        del page.problems[:]
                        page.goto(self.base + path)
                        page.wait_for_load_state("networkidle")
                        self.assertEqual(page.problems, [])
                        self.assertEqual(page.evaluate(WIDER), [])

    def test_run_a_command_offers_only_what_one_may_run(self):
        page = self.page_of("bob", 1366)
        page.goto(self.base + "/targets/dp1")
        page.wait_for_load_state("networkidle")
        page.click("button[data-run-command]")
        page.wait_for_selector(".mast-command-item")
        offered = page.eval_on_selector_all(
            ".mast-command-item:not(.mast-command-denied)",
            "items => items.map(i => i.dataset.command)")
        self.assertTrue(offered)
        for command in offered:
            self.assertTrue(command.startswith("conformance.list-"), command)
        self.assertTrue(page.locator("[data-command-denied]").count())

    def test_more_rules_of_a_set_show(self):
        page = self.page_of("admin", 1366)
        page.goto(self.base + "/admin/permissions#sets")
        page.wait_for_load_state("networkidle")
        row = page.locator('[data-set-rows] tr[data-set="conformance-reader"]')
        lines = row.locator("td.font-monospace > div")
        total = lines.count()
        self.assertGreater(total, 5)
        self.assertEqual(row.locator("td.font-monospace > div:visible")
                         .count(), 5)
        row.get_by_role("button", name=re.compile(r"^\+\d+ more$")).click()
        self.assertEqual(row.locator("td.font-monospace > div:visible")
                         .count(), total)
