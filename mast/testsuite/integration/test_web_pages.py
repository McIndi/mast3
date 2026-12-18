# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Check the web UI at 1366 and 390 pixels for each test user.

The tests check navigation, console errors, requests, and horizontal
overflow. They also run a job, manage a token, and check permissions.

`MAST_TEST_BROWSER` selects Firefox (the default) or Chromium.
Local runs skip without Playwright or the browser unless strict mode
is enabled with `MAST_TEST_STRICT_INTEGRATION=1`.

    uv run --with playwright playwright install firefox chromium
    uv run --with playwright pytest mast/testsuite/integration/test_web_pages.py
    MAST_TEST_BROWSER=chromium uv run --with playwright pytest mast/testsuite/integration/test_web_pages.py

The web UI runs in this process on a free loopback port."""
import os
import re
import threading
from collections import Counter
from urllib.parse import urldefrag, urlsplit

from werkzeug.serving import make_server

from mast import jobs
from mast.jobs.worker import Worker
from mast.testsuite.integration.runtime import integration_unavailable
from mast.testsuite.unit.test_mast_jobs import wait_for
from mast.testsuite.unit.test_mast_web_pages import (
    PAGES, REDIRECTS, USERS, PagesCase, expected_page)
from mast.testsuite.unit.web_helpers import PASSWORD

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:  # pragma: no cover - only without Playwright
    sync_playwright = None

SETUP_PAGES = {path for path in PAGES if path.startswith("/add-target?")}


def expected_api_errors(user, path):
    """_function_: `mast.testsuite.integration.test_web_pages.expected_api_errors(user, path)`

    Return the API requests that this page expects to be denied.
    """
    if path in SETUP_PAGES:
        if user == "bob":
            return (("GET", "/api/v1/kinds", 403),
                    ("GET", "/api/v1/credentials", 403))
        if user == "viewer":
            return (("GET", "/api/v1/credentials", 403),)
    if path == "/jobs" and user == "bob":
        return (("GET", "/api/v1/workers", 403),)
    return ()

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
        self.addCleanup(self.server.server_close)
        self.base = "http://127.0.0.1:{}".format(self.server.server_port)
        thread = threading.Thread(target=self.server.serve_forever,
                                  daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)
        browser = os.environ.get("MAST_TEST_BROWSER", "firefox")
        self.assertIn(browser, ("firefox", "chromium"))
        try:
            self.playwright = sync_playwright().start()
            self.addCleanup(self.playwright.stop)
            self.browser = getattr(self.playwright, browser).launch()
        except Exception as exc:  # pragma: no cover - no browser
            integration_unavailable("Cannot start Playwright {}: {}".format(
                browser, exc))
        self.addCleanup(self.browser.close)

    def page_of(self, user, width):
        context = self.browser.new_context(
            viewport={"width": width, "height": 900})
        self.addCleanup(context.close)
        page = context.new_page()
        page.console_errors = []
        page.page_errors = []
        page.failed_requests = []
        page.http_errors = []
        page.on("console", lambda message: page.console_errors.append(
            (message.location["url"], message.text))
            if message.type == "error" else None)
        page.on("pageerror", lambda error: page.page_errors.append(str(error)))
        page.on("requestfailed", lambda request: page.failed_requests.append(
            (request.method, request.url, request.failure)))
        page.on("response", lambda response: page.http_errors.append(response)
                if response.status >= 400 else None)
        self.assertEqual(page.goto(self.base + "/login").status, 200)
        page.fill("input[name=username]", user)
        page.fill("input[name=password]", PASSWORD)
        page.click("button[type=submit]")
        page.wait_for_load_state("networkidle")
        expect(page.get_by_role("heading", name="Overview", exact=True)).to_be_visible()
        self.check_requests(page)
        return page

    def check_requests(self, page, expected_api=(), document=None):
        api_errors, other_errors, expected_resources = [], [], {}
        for response in page.http_errors:
            path = urlsplit(response.url).path
            if response.request.is_navigation_request() and response == document:
                expected_resources[response.url] = response.status
            elif response.url.startswith(self.base + "/api/"):
                error = (response.request.method, path, response.status)
                api_errors.append(error)
                if error in expected_api:
                    expected_resources[response.url] = response.status
            elif response.url == self.base + "/favicon.ico" and response.status == 404:
                # Chromium requests a favicon automatically.
                expected_resources[response.url] = response.status
            else:
                other_errors.append((response.url, response.status))
        # Chromium can include the page fragment in the console URL.
        console_errors = [
            (url, text) for url, text in page.console_errors
            if not text.startswith(
                "Failed to load resource: the server responded with a status of "
                "{} ".format(expected_resources.get(urldefrag(url).url)))
        ]
        self.assertEqual(
            {"API errors": Counter(api_errors), "HTTP errors": other_errors,
             "console errors": console_errors, "page errors": page.page_errors,
             "failed requests": page.failed_requests},
            {"API errors": Counter(expected_api), "HTTP errors": [],
             "console errors": [], "page errors": [], "failed requests": []})
        page.http_errors.clear()
        page.console_errors.clear()

    def visit(self, page, user, path):
        # A change to a fragment alone does not issue an HTTP request.
        page.goto("about:blank")
        response = page.goto(self.base + path)
        self.assertIsNotNone(response)
        status, heading = expected_page(user, path)
        self.assertEqual(response.status, status)
        self.assertEqual(urlsplit(response.url).path,
                         urlsplit(REDIRECTS.get(path, path)).path)
        redirected_from = response.request.redirected_from
        if path in REDIRECTS:
            self.assertIsNotNone(redirected_from)
            self.assertEqual(redirected_from.response().status, 302)
            self.assertEqual(redirected_from.url, self.base + path)
            self.assertIsNone(redirected_from.redirected_from)
        else:
            self.assertIsNone(redirected_from)
        expect(page.get_by_role("heading", level=1, name=heading,
                                exact=True)).to_be_visible()
        page.wait_for_load_state("networkidle")
        self.check_requests(page, expected_api_errors(user, path), document=response)

    def test_every_page_for_every_user(self):
        for user in USERS:
            for width in WIDTHS:
                page = self.page_of(user, width)
                for path in PAGES:
                    with self.subTest(user=user, width=width, path=path):
                        self.visit(page, user, path)
                        self.assertEqual(page.evaluate(WIDER), [])

    def test_run_a_command_offers_only_what_one_may_run(self):
        page = self.page_of("bob", 1366)
        self.visit(page, "bob", "/targets/dp1")
        page.click("button[data-run-command]")
        page.wait_for_selector(".mast-command-item")
        offered = page.eval_on_selector_all(
            ".mast-command-item:not(.mast-command-denied)",
            "items => items.map(i => i.dataset.command)")
        self.assertTrue(offered)
        for command in offered:
            self.assertTrue(command.startswith("conformance.list-"), command)
        self.assertTrue(page.locator("[data-command-denied]").count())
        self.check_requests(page)

    def test_restricted_user_cannot_submit_a_change(self):
        for width in WIDTHS:
            with self.subTest(width=width):
                page = self.page_of("bob", width)
                self.visit(page, "bob", "/targets/dp1")
                status, error = page.evaluate("""async () => {
                    const csrf = document.querySelector('meta[name="csrf-token"]').content;
                    const response = await fetch("/api/v1/jobs", {
                        method: "POST",
                        headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf},
                        body: JSON.stringify({command: "conformance.add-item",
                            params: {appliances: ["dp1"], item: "new"}})
                    });
                    return [response.status, (await response.json()).error];
                }""")
                self.assertEqual(status, 403)
                self.assertIn("bob may not run conformance.add-item", error)
                self.assertEqual(jobs.list_jobs(), [])
                self.check_requests(page, (("POST", "/api/v1/jobs", 403),))

    def test_submit_a_job_and_read_its_result(self):
        # PagesCase registers dp1 as a synthetic conformance device.
        worker = Worker(concurrency=1, poll_seconds=0.05, schedules=False)
        thread = threading.Thread(target=worker.run, daemon=True)
        thread.start()

        def stop_worker():
            worker.stop()
            thread.join(15)
            self.assertFalse(thread.is_alive(), "The test worker did not stop")

        self.addCleanup(stop_worker)
        self.assertTrue(wait_for(lambda: any(
            item.id == worker.id for item in jobs.workers()), 20))
        for width in WIDTHS:
            with self.subTest(width=width):
                page = self.page_of("bob", width)
                self.visit(page, "bob", "/targets/dp1")
                page.get_by_role("button", name="Run a command", exact=True).click()
                dialog = page.locator("#mast-command-dialog")
                dialog.locator('button[data-command="conformance.list-items"]').click()
                with page.expect_response(lambda response: (
                        urlsplit(response.url).path == "/api/v1/jobs"
                        and response.request.method == "POST")) as submitted:
                    dialog.get_by_role("button", name="Run", exact=True).click()
                self.assertEqual(submitted.value.status, 201)
                job_id = submitted.value.json()["job_id"]
                dialog.get_by_role("link", name="Open the job").click()
                expect(page.locator("[data-job-id]")).to_have_attribute(
                    "data-job-id", job_id)
                expect(page.locator("[data-status]")).to_have_text(
                    "succeeded", timeout=20000)
                expect(page.locator("[data-summary]")).to_contain_text(worker.id)
                page.get_by_role("tab", name="Result").click()
                expect(page.locator("[data-result]")).to_contain_text("one, two")
                expect(page.locator("[data-result]")).to_contain_text("dp1")
                self.check_requests(page)

    def test_create_and_revoke_a_token(self):
        for width in WIDTHS:
            with self.subTest(width=width):
                page = self.page_of("viewer", width)
                self.visit(page, "viewer", "/tokens")
                name = "Browser token {}".format(width)
                page.get_by_role("button", name="Make a token").click()
                drawer = page.locator("#token-maker")
                drawer.get_by_label("What it is for").fill(name)
                drawer.get_by_role("button", name="Make the token").click()
                token = drawer.get_by_label("The token", exact=True)
                expect(token).to_be_visible()
                self.assertTrue(token.input_value(), "The token value is empty")
                drawer.get_by_role("button", name="Close").click()
                expect(drawer).to_be_hidden()
                row = page.get_by_role("row").filter(has_text=name)
                expect(row.get_by_text("active", exact=True)).to_be_visible()
                page.once("dialog", lambda alert: alert.accept())
                revoke = row.get_by_role("button", name="Revoke", exact=True)
                revoke.click()
                expect(page.locator("[data-notice]")).to_have_text(
                    "Revoked the token for {}.".format(name))
                page.get_by_label("Also revoked and expired").check()
                expect(row.get_by_text("revoked", exact=True)).to_be_visible()
                expect(revoke).to_be_disabled()
                self.check_requests(page)

    def test_more_rules_of_a_set_show(self):
        page = self.page_of("admin", 1366)
        self.assertEqual(page.goto(self.base + "/admin/permissions#sets").status, 200)
        page.wait_for_load_state("networkidle")
        row = page.locator('[data-set-rows] tr[data-set="mast-operator"]')
        lines = row.locator("td.font-monospace > div")
        total = lines.count()
        self.assertGreater(total, 5)
        self.assertEqual(row.locator("td.font-monospace > div:visible")
                         .count(), 5)
        row.get_by_role("button", name=re.compile(r"^\+\d+ more$")).click()
        self.assertEqual(row.locator("td.font-monospace > div:visible")
                         .count(), total)
        self.check_requests(page)
