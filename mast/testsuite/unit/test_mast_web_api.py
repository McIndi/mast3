# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Tests of the new web UI: its JSON API (mast.web.api), its pages
(mast.web.page and mast.web.pages), the structured results
(Result.data), and the parity guard between the commands and the
form builder.
"""
import base64
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import flask

from mast import jobs, permissions
from mast.auth import users
from mast.cli import Cli, Option, Params, Table, Text
from mast.jobs import auth as jobs_auth
from mast.jobs import queue, registry
from mast.testsuite.unit.test_mast_jobs import PostgresMixin, submit
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase
from mast.web import api, catalog, uploads, widgets
from mast.web import app as web_app
from mast.web.page import load_pages

SECRET = "hunter2-very-secret"
WEB = os.path.dirname(web_app.__file__)


class Files(Params):
    appliances: list[str] = Option(
        default_factory=list, short="a", widget="appliances")
    credentials: list[str] = Option(
        default_factory=list, short="c", secret=True, widget="credentials")
    file_in: str = Option(widget="upload", help="A file to read")
    out_file: str = Option("tmp/report.txt", widget="out_file")
    out_dir: str = Option("tmp", widget="out_dir")


class BackUp(Params):
    out_dir: str = Option("var/backups", widget="out_dir")


def make_cli():
    cli = Cli(provider="webtest")

    @cli.command("copy", category="files", effect="change")
    def copy(params: Files):
        """Copy the uploaded file to out_file and out_dir."""
        with open(params.file_in) as fin:
            data = fin.read()
        os.makedirs(os.path.dirname(params.out_file), exist_ok=True)
        with open(params.out_file, "w") as fout:
            fout.write("copied " + data)
        os.makedirs(params.out_dir, exist_ok=True)
        with open(os.path.join(params.out_dir, "one.txt"), "w") as fout:
            fout.write(data)
        return Table(("File", "Data"), [("in", data)])

    @cli.command("back-up", effect="change")
    def back_up(params: BackUp):
        """Write a backup to out_dir."""
        os.makedirs(params.out_dir, exist_ok=True)
        with open(os.path.join(params.out_dir, "dp1.txt"), "w") as fout:
            fout.write("the backup")
        return Text("done")

    return cli


# The pages of core (the plugins add their own)
CORE_PAGES = ("targets", "crypto", "jobs", "admin")


def core_pages(me):
    """The names of the pages of core in the answer of /me, in order."""
    return [p["name"] for p in me["pages"] if p["name"] in CORE_PAGES]


def start_in_queue(command, params, principal, job_id, ref=None):
    """Stands in for jobs.client.start: queue the job, and do not run
    it in a thread."""
    return queue.submit(command, params, principal=principal, job_id=job_id,
                        ref=ref)


class ApiCase(WebCase):

    # Jobs run only on registered targets; the commands of these tests
    # (test.*, conformance.*) accept the devices of the conformance plugin
    known_targets = ("dp1", "dp2", "dp3")
    known_kind = "device"

    def setUp(self):
        super().setUp()
        registry.register("webtest", make_cli())
        self.addCleanup(registry.unregister, "webtest")
        patcher = mock.patch.object(api.jobs_client, "start",
                                    side_effect=start_in_queue)
        self.start = patcher.start()
        self.addCleanup(patcher.stop)
        for directory in (catalog.JOBS_DIR, uploads.UPLOADS_DIR):
            self.addCleanup(shutil.rmtree, directory, ignore_errors=True)

    def get(self, path, client=None):
        return (client or self.client).get("/api/v1" + path)

    def api_post(self, path, body=None, client=None, **kwargs):
        if body is not None:
            kwargs["json"] = body
        return self.post("/api/v1" + path, client=client, **kwargs)

    def run_job(self, command, params, user="operator"):
        """Submit through the API as `user`, run the job, return its id."""
        self.login(user)
        answer = self.api_post("/jobs", {"command": command, "params": params})
        self.assertEqual(answer.status_code, 201, answer.get_json())
        job_id = answer.get_json()["job_id"]
        jobs.run_next("w1")
        return job_id


class TestApiAccess(ApiCase):

    def test_without_a_session_the_api_answers_401(self):
        for path in ("/me", "/commands", "/jobs", "/workers"):
            with self.subTest(path=path):
                answer = self.get(path)
                self.assertEqual(answer.status_code, 401)
                self.assertEqual(answer.get_json(), {"error": "Log in first."})

    def test_a_post_without_the_token_gets_400_json(self):
        self.login("operator")
        answer = self.client.post("/api/v1/jobs", json={})
        self.assertEqual(answer.status_code, 400)
        self.assertIn("CSRF", answer.get_json()["error"])

    def test_a_user_who_must_change_the_password_gets_403(self):
        users.set_password("viewer", PASSWORD, temporary=True)
        self.login("viewer")
        answer = self.get("/me")
        self.assertEqual(answer.status_code, 403)
        self.assertIn("password", answer.get_json()["error"])

    def test_me(self):
        self.login("operator")
        me = self.get("/me").get_json()
        self.assertEqual(me["name"], "operator")
        self.assertIn("operator", me["groups"])
        self.assertEqual(me["csrf_token"], self.token())
        self.assertEqual(core_pages(me), ["targets", "crypto", "jobs"])
        self.assertTrue(me["may"]["submit"])
        self.assertFalse(me["may"]["cancel-any"])

    def test_the_pages_of_each_role(self):
        expected = {"viewer": ["targets", "crypto", "jobs"],
                    "operator": ["targets", "crypto", "jobs"],
                    "admin": ["targets", "crypto", "jobs", "admin"]}
        for role, pages in expected.items():
            with self.subTest(role=role):
                client = self.app.test_client()
                self.login(role, client=client)
                me = self.get("/me", client=client).get_json()
                self.assertEqual(core_pages(me), pages)


class TestPages(ApiCase):

    def test_the_core_registers_its_pages(self):
        found = {page.name: page for page in load_pages()}
        self.assertEqual(found["jobs"].requires, "own-jobs")
        # Commands run from a dialog of the pages, not a page of their own
        self.assertNotIn("commands", found)
        self.assertEqual(found["admin"].requires, "core.list-users")
        self.assertLess(found["jobs"].order, found["admin"].order)

    def test_the_pages_of_the_plugins_come_from_their_manifest(self):
        from mast import plugins
        names = [page.name for page in load_pages()]
        self.assertIn("crypto", names)
        for provider, manifest in plugins.manifests().items():
            for page in manifest.pages:
                with self.subTest(page=page):
                    module, _, attribute = page.partition(":")
                    import importlib
                    self.assertIn(getattr(importlib.import_module(module),
                                          attribute).name, names)

    def test_the_plugins_page(self):
        self.login("admin")
        page = self.client.get("/admin/plugins").get_data(as_text=True)
        self.assertIn("Conformance tests", page)
        self.assertNotIn("data-left-out", page)
        answer = self.get("/plugins").get_json()
        (conformance,) = [p for p in answer["plugins"]
                          if p["provider"] == "conformance"]
        self.assertEqual(conformance["api"], 1)
        self.assertEqual(conformance["kinds"], ["device", "host"])
        self.assertEqual(conformance["unavailable"], [])
        kinds = {k["name"]: k for k in answer["kinds"]}
        self.assertIsNone(kinds["device"]["extends"])
        self.assertIn("collect-crypto", kinds["device"]["capabilities"])
        self.assertEqual(kinds["endpoint"]["provider"], "core")
        self.assertIn("data-kind-rows", page)
        from mast.testsuite.conformance.commands import cli
        self.assertEqual(conformance["commands"], len(cli.commands))
        self.assertEqual(answer["left_out"], [])
        client = self.app.test_client()
        self.login("operator", client=client)
        self.assertEqual(client.get("/admin/plugins").status_code, 403)
        # Viewers (and so operators) may list the plugins, as mast
        # list-plugins does; a review found the API needed core.list-users
        self.assertEqual(client.get("/api/v1/plugins").status_code, 200)
        self.assertEqual(client.get("/api/v1/users").status_code, 403)

    def test_the_permissions_page(self):
        # Admin -> Permissions: the groups, the sets, and the check of
        # why, on the JSON routes of mast.web.permissions
        self.login("admin")
        page = self.client.get("/admin/permissions").get_data(as_text=True)
        for marker in ("data-check-form", "data-group-rows", "data-set-rows",
                       "js/admin-permissions.js"):
            self.assertIn(marker, page)
        self.assertIn('href="/admin/permissions"', page)
        self.assertEqual(self.client.get(
            "/static/js/admin-permissions.js").status_code, 200)
        answer = self.api_post("/permissions/check", {
            "user": "viewer", "command": "core.add-user"}).get_json()
        self.assertFalse(answer["allowed"])
        self.assertIn("no rule allows it", answer["decisions"][0]["reason"])
        client = self.app.test_client()
        self.login("operator", client=client)
        self.assertEqual(client.get("/admin/permissions").status_code, 403)

    def test_a_page_refuses_a_lower_role(self):
        cases = (("viewer", "/jobs", 200), ("viewer", "/admin/users", 403),
                 ("operator", "/admin/users", 403),
                 ("admin", "/admin/users", 200))
        for role, path, status in cases:
            with self.subTest(role=role, path=path):
                client = self.app.test_client()
                self.login(role, client=client)
                self.assertEqual(client.get(path).status_code, status)

    def test_home_goes_to_the_first_page(self):
        self.login("viewer")
        # The Overview page of core comes first: it needs no plugin
        self.assertEqual(self.client.get("/").location, "/overview")

    def test_the_overview_shows_what_needs_a_look(self):
        self.login("admin")
        page = self.client.get("/overview")
        self.assertEqual(page.status_code, 200)
        text = page.get_data(as_text=True)
        self.assertIn("<h1>Overview</h1>", text)
        self.assertIn("Running and waiting", text)
        self.assertIn("Failed lately", text)
        self.assertIn("<mast-refresh", text)
        # A user without a group sees no page, and not this one
        from mast.auth import users
        users.add("no-groups", PASSWORD, [])
        users.set_password("no-groups", PASSWORD)
        self.login("no-groups")
        self.assertEqual(self.client.get("/overview").status_code, 403)

    def test_the_navigation_shows_only_allowed_pages(self):
        self.login("operator")
        page = self.client.get("/jobs").get_data(as_text=True)
        self.assertIn('href="/targets"', page)
        # Commands are run from a dialog, not a page of their own
        self.assertNotIn('href="/commands"', page)
        self.assertNotIn('href="/admin', page)

    def test_every_page_loads_its_scripts_as_modules(self):
        self.login("admin")
        for path, script in (("/jobs", "jobs.js"), ("/jobs/" + "0" * 32, "job.js"),
                             ("/targets", "target-list.js"),
                             ("/admin/users", "admin-users.js")):
            with self.subTest(path=path):
                page = self.client.get(path).get_data(as_text=True)
                self.assertIn('type="module" src="/static/js/{}"'.format(
                    script), page)
                self.assertIn("bootstrap-5.3.3/bootstrap.min.css", page)
        for name in os.listdir(os.path.join(WEB, "static", "js")):
            with self.subTest(script=name):
                self.assertEqual(
                    self.client.get("/static/js/" + name).status_code, 200)

    def test_the_command_dialog_has_the_target_bar(self):
        self.login("operator")
        page = self.client.get("/targets").get_data(as_text=True)
        self.assertIn('id="target-bar"', page)
        self.assertIn("data-target-password", page)
        # Closed, the bar still shows that the TLS check is off
        bar = page[page.index('id="target-bar"'):]
        summary = bar[bar.index("<summary"):bar.index("</summary>")]
        self.assertIn("data-target-no-check-warning", summary)

    def test_the_sidebar_lists_the_pages_and_the_admin_sections(self):
        self.login("admin")
        page = self.client.get("/admin/users").get_data(as_text=True)
        sidebar = page[page.index('id="mast-nav"'):page.index("</nav>", page.index('id="mast-nav"'))]
        for path in ("/jobs", "/admin/users", "/admin/targets", "/admin/plugins"):
            with self.subTest(path=path):
                self.assertIn('href="{}"'.format(path), sidebar)
        # The page that is shown is marked, and only it
        self.assertIn('class="nav-link active" aria-current="page" href="/admin/users"', sidebar)
        self.assertEqual(sidebar.count('aria-current="page"'), 1)
        # Admin is a section, open on one of its pages; a box finds a link
        self.assertIn('data-nav-search', sidebar)
        # Each plugin with pages has a section of its own (a bundle may
        # have no DataPower)
        from mast import plugins
        if "datapower" in plugins.manifests():
            plugin = sidebar[sidebar.index('data-nav-group="datapower"'):]
            self.assertIn('href="/datapower"',
                          plugin[:plugin.index("</details>")])
        admin = sidebar[sidebar.index('data-nav-group="admin"'):]
        self.assertTrue(admin.split(">", 2)[1].strip().startswith(
            "<details open"), admin[:200])
        # Elsewhere it is collapsed
        other = self.client.get("/jobs").get_data(as_text=True)
        other = other[other.index('data-nav-group="admin"'):]
        self.assertTrue(other.split(">", 2)[1].strip() == "<details",
                        other[:200])
        # The user menu stays in the top bar
        top = page[:page.index('id="mast-nav"')]
        self.assertIn('action="/logout"', top)
        self.assertIn("data-theme-cycle", top)

    def test_the_pages_share_one_header(self):
        self.login("admin")
        for path, title in (("/jobs", "Jobs"), ("/targets", "Targets"),
                            ("/admin/users", "Users"),
                            ("/admin/targets", "Targets"),
                            ("/admin/plugins", "Plugins")):
            with self.subTest(path=path):
                page = self.client.get(path).get_data(as_text=True)
                self.assertIn('<header class="mast-page-header">', page)
                self.assertIn("<h1>{}</h1>".format(title), page)
        # Help is there, but hidden until it is asked for
        page = self.client.get("/admin/targets").get_data(as_text=True)
        self.assertIn('class="collapse" id="mast-page-help"', page)

    def test_the_views_of_a_page_are_tabs(self):
        with self.app.test_request_context():
            html = flask.render_template_string(
                '{% import "_components.html" as ui %}'
                '{% call ui.tabs([("one", "One"), ("two", "Two")], default="two") %}'
                '{% call ui.tab_panel("one") %}first{% endcall %}'
                '{% call ui.tab_panel("two") %}second{% endcall %}'
                '{% endcall %}')
        self.assertIn('<mast-tabs default="two">', html)
        # A tab is a link to its hash, which keeps the view in the address
        self.assertIn('href="#one" id="mast-tab-one" aria-controls="mast-panel-one"', html)
        self.assertIn('id="mast-panel-two" aria-labelledby="mast-tab-two" data-tab-panel="two"', html)
        # Without the script, every view is there to read
        self.assertNotIn("hidden", html)
        self.login("admin")
        for path, views in (("/jobs", ("jobs", "workers")),
                            ("/admin/permissions", ("check", "groups", "sets")),
                            ("/admin/targets", ("targets", "fleets")),
                            ("/admin/schedules", ("schedules", "editor")),
                            ("/admin/plugins", ("plugins", "kinds"))):
            page = self.client.get(path).get_data(as_text=True)
            for view in views:
                with self.subTest(path=path, view=view):
                    self.assertIn('data-tab-panel="{}"'.format(view), page)

    def test_a_name_links_to_its_page_for_whom_may_open_it(self):
        def render(name):
            with self.app.test_request_context():
                flask.g.mast_principal = jobs_auth.Principal(name)
                return flask.render_template_string(
                    '{% import "_components.html" as ui %}'
                    '{{ ui.ref("target", "dp1") }}|{{ ui.ref("job", "0123456789abcdef") }}|'
                    '{{ ui.ref("credential", "lab read") }}|{{ ui.refs("fleet", ["a/b", "c"]) }}|'
                    '{{ ui.ref("target", none) }}|{{ refs_json() }}')
        html = render("admin")
        self.assertIn('<a class="mast-ref mast-ref-target" href="/targets/dp1">dp1</a>', html)
        # A job shows its first 8 characters, and the whole id on hover
        self.assertIn('href="/jobs/0123456789abcdef" title="Job 0123456789abcdef">01234567</a>', html)
        # A name is quoted: it cannot change what the address means
        self.assertIn('href="/admin/credentials?credentials.q=lab%20read"', html)
        self.assertIn('href="/fleets/a%2Fb">a/b</a>, <a', html)
        self.assertIn('<span class="text-body-secondary">—</span>', html)
        self.assertIn("&#34;credential&#34;", html)
        # A viewer may not open the Admin pages: the name is plain text
        html = render("viewer")
        self.assertIn('<span class="mast-ref mast-ref-credential">lab read</span>', html)
        self.assertIn('href="/targets/dp1"', html)
        self.assertNotIn("&#34;credential&#34;", html)

    def test_a_page_of_a_plugin_can_use_the_components(self):
        with self.app.test_request_context():
            html = flask.render_template_string(
                '{% import "_components.html" as ui %}'
                '{{ ui.table(["A", "B"], body="data-rows") }}'
                '{{ ui.time("2026-12-03T10:00:00+00:00") }}{{ ui.time(none) }}'
                '{{ ui.health("warn") }}')
        self.assertIn('<tbody data-rows><tr><td colspan="2"', html)
        # It sorts (and with a name keeps its sort in the URL) by default
        self.assertIn("<mast-table>", html)
        with self.app.test_request_context():
            options = flask.render_template_string(
                '{% import "_components.html" as ui %}'
                '{{ ui.table(["A"], name="jobs", filter=true) }}'
                '{{ ui.table(["B"], sortable=false) }}')
        self.assertIn('<mast-table name="jobs">', options)
        # Every table filters; one that keeps its order does not sort
        self.assertIn("<mast-table nosort>", options)
        self.assertEqual(options.count("<mast-table"), 2)
        self.assertIn('<mast-time datetime="2026-12-03T10:00:00+00:00">', html)
        self.assertIn(">never</span>", html)
        self.assertIn('class="badge mast-health-warn"', html)


class TestBootstrap(unittest.TestCase):

    def test_the_vendored_files_are_the_published_ones(self):
        folder = os.path.join(WEB, "static", "vendor", "bootstrap-5.3.3")
        for name, digest in (
                ("bootstrap.min.css", "QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr"
                                      "5pNlyT2bRjXh0JMhjY6hW+ALEwIH"),
                ("bootstrap.bundle.min.js", "YvpcrYf0tY3lHB60NNkmXc5s9fDVZLES"
                                            "aAA55NDzOxhy9GkcIdslK1eN7N6jIeHz")):
            with self.subTest(name=name):
                with open(os.path.join(folder, name), "rb") as fin:
                    found = base64.b64encode(
                        hashlib.sha384(fin.read()).digest()).decode()
                self.assertEqual(found, digest)

    def test_no_page_loads_anything_from_another_site(self):
        folder = os.path.join(WEB, "templates")
        for name in os.listdir(folder):
            with open(os.path.join(folder, name)) as fin:
                text = fin.read()
            with self.subTest(template=name):
                self.assertIsNone(re.search(r'(src|href)="(https?:)?//', text))


class TestCommandsApi(ApiCase):

    def test_every_command_is_listed(self):
        self.login("viewer")
        found = {c["id"]: c for c in self.get("/commands").get_json()["commands"]}
        for command_id in ("test.work", "webtest.copy", "conformance.get-status",
                           "conformance.backup", "conformance.list-items"):
            self.assertIn(command_id, found)
        work = found["test.work"]
        self.assertEqual(work["provider"], "test")
        self.assertEqual(work["invocation"], "mast test work")
        self.assertEqual(work["path"], "mast/test/work")
        self.assertTrue(work["queued"])
        # The management commands of core have pages of their own
        self.assertNotIn("core.add-target", found)
        self.assertIn("core.crypto-inventory", found)
        self.assertEqual(found["conformance.get-status"]["category"],
                         "status")
        options = {o["name"]: o for o in work["options"]}
        self.assertEqual(options["seconds"]["type"], "float")
        self.assertEqual(options["fail"]["kind"], "flag")
        self.assertTrue(options["credentials"]["secret"])
        self.assertIsNone(options["credentials"]["default"])
        self.assertEqual(found["test.look"]["exclusive"], False)
        self.assertFalse(found["test.encode"]["queued"])
        # What the command declares (plugin API 1)
        status = found["conformance.get-status"]
        self.assertEqual((status["effect"], status["targets"]),
                         ("read", ["device", "host"]))
        self.assertTrue({o["name"]: o for o in status["options"]}
                        ["appliances"]["target"])
        self.assertEqual(found["conformance.add-item"]["effect"], "change")
        self.assertEqual(status["kinds"], ["device", "host"])
        inventory = found["core.crypto-inventory"]
        self.assertEqual((inventory["targets"], inventory["needs"]),
                         ([], ["collect-crypto"]))
        # Every kind that can be collected: the conformance plugin's, and
        # those of the plugins that are installed
        from mast import plugins
        self.assertEqual(inventory["kinds"],
                         plugins.accepting(needs=("collect-crypto",)))
        self.assertLessEqual({"device", "host"}, set(inventory["kinds"]))

    def test_one_command(self):
        self.login("viewer")
        answer = self.get("/commands/webtest.copy").get_json()
        self.assertEqual(answer["category"], "files")
        self.assertIn("Copy the uploaded file", answer["doc"])
        self.assertEqual(self.get("/commands/nothing.here").status_code, 404)
        self.assertEqual(self.get("/commands/test.nothing").status_code, 404)

    def test_a_secret_default_is_never_sent(self):
        class Secretive(Params):
            password: str = Option("the default secret", secret=True)
        specs = catalog.cli_params.options(Secretive)
        self.assertIsNone(catalog.option_json(specs[0])["default"])


class TestParityGuard(unittest.TestCase):
    """Every option of every command can be sent as JSON, and every
    widget has a control in the form builder."""

    def test_every_option_serialises_and_every_widget_has_a_control(self):
        commands = catalog.all_commands()
        # Those of core, the conformance plugin's and those of the
        # plugins that are installed
        self.assertIn("conformance.put-file", [c["id"] for c in commands])
        for command in commands:
            with self.subTest(command=command["id"]):
                json.dumps(command)
                for option in command["options"]:
                    if option["widget"]:
                        self.assertIsNotNone(
                            widgets.control(option["widget"]),
                            "{} has no control".format(option["widget"]))

    def test_the_javascript_map_is_the_python_map(self):
        with open(os.path.join(WEB, "static", "js", "forms.js")) as fin:
            text = fin.read()
        block = text.split("// WIDGETS-BEGIN")[1].split("// WIDGETS-END")[0]
        found = dict(re.findall(r'"([^"]+)":\s*"([^"]+)"', block))
        self.assertEqual(found, widgets.WIDGETS)

    def test_control(self):
        self.assertEqual(widgets.control("configured:Domain"), "choices")
        self.assertEqual(widgets.control("appliances"), "target-bar")
        self.assertIsNone(widgets.control("something-new"))
        self.assertIsNone(widgets.control(None))


class TestSubmit(ApiCase):

    def test_an_operator_submits_a_job(self):
        self.login("operator")
        answer = self.api_post("/jobs", {"command": "test.work", "params": {
            "appliances": ["dp1"], "seconds": 0.5}})
        self.assertEqual(answer.status_code, 201)
        info = jobs.get(answer.get_json()["job_id"])
        self.assertEqual(info.submitted_by, "operator")
        self.assertEqual(info.command, "test.work")
        self.assertEqual(info.params["seconds"], 0.5)
        self.assertEqual(info.targets, ["dp1"])

    def test_a_viewer_cannot_submit(self):
        self.login("viewer")
        answer = self.api_post("/jobs", {"command": "test.work", "params": {}})
        self.assertEqual(answer.status_code, 403)
        self.start.assert_not_called()

    def test_bad_parameters_get_422_with_a_message_for_each(self):
        self.login("operator")
        answer = self.api_post("/jobs", {"command": "test.work", "params": {
            "seconds": "soon", "nothing": 1}})
        self.assertEqual(answer.status_code, 422)
        body = answer.get_json()
        self.assertIn("seconds", body["fields"])
        self.assertIn("valid number", body["fields"]["seconds"])
        self.assertIn("", body["fields"])
        self.start.assert_not_called()

    def test_an_unknown_command(self):
        self.login("operator")
        answer = self.api_post("/jobs", {"command": "test.nothing"})
        self.assertEqual(answer.status_code, 404)

    def test_a_command_that_is_not_a_job_runs_now_without_secrets(self):
        self.login("operator")
        answer = self.api_post("/jobs", {"command": "test.encode", "params": {
            "credentials": ["admin:" + SECRET]}})
        self.assertEqual(answer.status_code, 200)
        result = answer.get_json()["result"]
        self.assertIn("encoded", result["text"])
        self.assertNotIn(SECRET, json.dumps(result))
        self.assertEqual(jobs.list_jobs(), [])


class TestJobsApi(ApiCase):

    def test_secret_params_are_never_sent(self):
        job_id = self.run_job("test.work", {
            "appliances": ["dp1"], "credentials": ["admin:" + SECRET]})
        for path in ("/jobs/" + job_id, "/jobs", "/jobs/{}/events".format(job_id),
                     "/jobs/{}/result".format(job_id)):
            with self.subTest(path=path):
                body = self.get(path).get_data(as_text=True)
                self.assertNotIn(SECRET, body)
        job = self.get("/jobs/" + job_id).get_json()
        self.assertEqual(job["params"]["credentials"], "********")

    def test_a_queued_job_does_not_show_its_sealed_secret(self):
        self.login("operator")
        job_id = self.api_post("/jobs", {"command": "test.work", "params": {
            "credentials": ["admin:" + SECRET]}}).get_json()["job_id"]
        job = self.get("/jobs/" + job_id).get_json()
        self.assertEqual(job["status"], "queued")
        self.assertEqual(job["params"]["credentials"], "********")
        self.assertNotIn("$secret", json.dumps(job))

    def test_a_job_its_events_and_its_result(self):
        job_id = self.run_job("test.page", {"credentials": ["admin:" + SECRET]})
        job = self.get("/jobs/" + job_id).get_json()
        self.assertEqual(job["status"], "succeeded")
        self.assertTrue(job["finished"])
        self.assertEqual(job["children"], [])
        events = self.get("/jobs/{}/events".format(job_id)).get_json()
        self.assertEqual([e["message"] for e in events["events"]][-1],
                         "succeeded")
        after = self.get("/jobs/{}/events?after={}".format(
            job_id, events["last_event"])).get_json()
        self.assertEqual(after["events"], [])
        result = self.get("/jobs/{}/result".format(job_id)).get_json()
        self.assertEqual(result["data"]["kind"], "table")
        self.assertIn("********", result["data"]["rows"][1])
        history = self.get("/jobs/{}/history".format(job_id))
        self.assertEqual(history.mimetype, "text/plain")

    def test_a_job_without_a_result(self):
        self.login("viewer")
        job_id = submit("dp1")
        self.assertEqual(self.get("/jobs/{}/result".format(job_id))
                         .status_code, 404)
        self.assertEqual(self.get("/jobs/" + "0" * 32).status_code, 404)

    def test_the_children_of_a_job(self):
        parent = submit("dp1")
        child = jobs.submit("test.work", {"appliances": ["dp2"]},
                            parent_id=parent)
        self.login("viewer")
        job = self.get("/jobs/" + parent).get_json()
        self.assertEqual([c["id"] for c in job["children"]], [child])
        self.assertEqual(job["children"][0]["targets"], ["dp2"])

    def test_filters(self):
        mine = self.run_job("test.work", {"appliances": ["dp1"]})
        theirs = submit("dp2")
        look = jobs.submit("test.look", {"appliances": ["dp3"]})

        def ids(query):
            return [job["id"] for job in self.get("/jobs" + query)
                    .get_json()["jobs"]]
        self.assertEqual(ids(""), [look, theirs, mine])
        self.assertEqual(ids("?mine=1"), [mine])
        self.assertEqual(ids("?command=test.look"), [look])
        self.assertEqual(ids("?appliance=dp2"), [theirs])
        # Part of a name, any case, or a pattern with * and ?
        self.assertEqual(ids("?appliance=dp"), [look, theirs, mine])
        self.assertEqual(ids("?appliance=DP*"), [look, theirs, mine])
        self.assertEqual(ids("?appliance=dp?"), [look, theirs, mine])
        self.assertEqual(ids("?appliance=*3"), [look])
        self.assertEqual(ids("?appliance=p*"), [])
        self.assertEqual(ids("?command=look"), [look])
        self.assertEqual(ids("?command=test.*"), [look, theirs, mine])
        # % and _ are only themselves
        self.assertEqual(ids("?appliance=%25"), [])
        self.assertEqual(ids("?command=test_"), [])
        self.assertEqual(ids("?status=succeeded"), [mine])
        self.assertEqual(ids("?status=succeeded&status=queued"),
                         [look, theirs, mine])
        self.assertEqual(ids("?limit=1"), [look])
        newest = self.get("/jobs/" + look).get_json()["created_at"]
        self.assertEqual(ids("?before=" + newest.replace("+", "%2B")),
                         [theirs, mine])
        self.assertEqual(self.get("/jobs?limit=x").status_code, 400)
        self.assertEqual(self.get("/jobs?before=yesterday").status_code, 400)

    def test_exact_targets_and_fleets(self):
        from mast import registry
        # dp1 is there already (ApiCase)
        registry.add("dp10", registry.get("dp1").kind)
        kind = registry.get("dp1").kind
        registry.fleet_add("lab10", kind, members=["dp10"])
        registry.fleet_add("empty", kind)
        one = submit("dp1")
        ten = submit("dp10")
        self.login("viewer")

        def ids(query):
            return [job["id"] for job in self.get("/jobs" + query)
                    .get_json()["jobs"]]
        # Text that a name contains finds both; an exact name only one
        self.assertEqual(ids("?appliance=dp1"), [ten, one])
        self.assertEqual(ids("?target=dp1"), [one])
        self.assertEqual(ids("?target=dp1&target=dp10"), [ten, one])
        # A fleet: any of its members as they are now
        self.assertEqual(ids("?fleet=lab10"), [ten])
        self.assertEqual(ids("?fleet=empty"), [])
        # A fleet that is not there is told apart from no fleet by nothing
        answer = self.get("/jobs?fleet=nothing")
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.get_json()["jobs"], [])

    def test_an_operator_cancels_only_own_jobs(self):
        self.login("operator")
        mine = self.api_post("/jobs", {"command": "test.work", "params": {
            "appliances": ["dp1"]}}).get_json()["job_id"]
        theirs = submit("dp2")
        self.assertEqual(self.api_post(
            "/jobs/{}/cancel".format(theirs)).status_code, 403)
        answer = self.api_post("/jobs/{}/cancel".format(mine))
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.get_json()["status"], "cancelled")
        self.assertEqual(jobs.get(theirs).status, jobs.QUEUED)

    def test_a_viewer_cannot_cancel(self):
        job_id = submit("dp1")
        self.login("viewer")
        self.assertEqual(self.api_post(
            "/jobs/{}/cancel".format(job_id)).status_code, 403)

    def test_an_admin_cancels_any_job(self):
        job_id = submit("dp1")
        self.login("admin")
        self.assertEqual(self.api_post(
            "/jobs/{}/cancel".format(job_id)).get_json()["status"],
            "cancelled")

    def test_workers(self):
        self.login("viewer")
        jobs.worker_seen("w9", hostname="here", pid=1, concurrency=2)
        found = self.get("/workers").get_json()["workers"]
        self.assertEqual([w["id"] for w in found], ["w9"])


class TestUploadsAndFiles(ApiCase):

    def upload(self, data=b"the data", name="in.txt", client=None):
        return self.api_post("/uploads", client=client, data={
            "file": (io.BytesIO(data), name)},
            content_type="multipart/form-data")

    def test_an_upload_becomes_a_path_on_the_server(self):
        self.login("operator")
        answer = self.upload(name="../../etc/evil.txt")
        self.assertEqual(answer.status_code, 201)
        token = answer.get_json()["token"]
        self.assertEqual(answer.get_json()["name"], "etc_evil.txt")
        path = uploads.path_for(token, "operator")
        self.assertTrue(os.path.abspath(path).startswith(
            os.path.abspath(uploads.UPLOADS_DIR) + os.sep))
        with open(path, "rb") as fin:
            self.assertEqual(fin.read(), b"the data")

    def test_a_token_is_only_for_its_user(self):
        self.login("operator")
        token = self.upload().get_json()["token"]
        with self.assertRaises(uploads.UnknownUpload):
            uploads.path_for(token, "admin")
        for bad in ("0" * 32, "../" + token, token + "x", None, 7):
            with self.subTest(token=bad):
                with self.assertRaises(uploads.UnknownUpload):
                    uploads.path_for(bad, "operator")

    def test_a_viewer_cannot_upload(self):
        # A viewer of core alone runs no command of a plugin
        permissions.grant("viewer", "mast-viewer", providers=[])
        self.login("viewer")
        self.assertEqual(self.upload().status_code, 403)

    def test_an_unknown_token_is_refused(self):
        self.login("operator")
        answer = self.api_post("/jobs", {"command": "webtest.copy", "params": {
            "file_in": "f" * 32}})
        self.assertEqual(answer.status_code, 422)
        self.assertIn("Upload it again", answer.get_json()["fields"]["file_in"])
        other = self.app.test_client()
        self.login("admin", client=other)
        token = self.upload(client=other).get_json()["token"]
        answer = self.api_post("/jobs", {"command": "webtest.copy", "params": {
            "file_in": token}})
        self.assertEqual(answer.status_code, 422)

    def submit_copy(self):
        self.login("operator")
        token = self.upload(b"hello").get_json()["token"]
        answer = self.api_post("/jobs", {"command": "webtest.copy", "params": {
            "file_in": token, "out_file": "/etc/passwd", "out_dir": "/tmp"}})
        self.assertEqual(answer.status_code, 201)
        return answer.get_json()["job_id"]

    def test_out_paths_are_chosen_by_the_server_and_downloaded(self):
        job_id = self.submit_copy()
        info = jobs.get(job_id)
        self.assertTrue(info.params["out_file"].startswith(
            catalog.job_dir(job_id)))
        self.assertTrue(info.params["out_dir"].startswith(
            catalog.job_dir(job_id)))
        self.assertTrue(info.params["file_in"].startswith(uploads.UPLOADS_DIR))
        jobs.run_next("w1")
        self.assertEqual(jobs.get(job_id).status, "succeeded")
        job = self.get("/jobs/" + job_id).get_json()
        names = sorted(f["name"] for f in job["files"])
        self.assertEqual(names, ["copy-{}.txt".format(job_id[:8]), "out.zip"])
        download = self.get("/jobs/{}/files/copy-{}.txt".format(
            job_id, job_id[:8]))
        self.assertEqual(download.get_data(), b"copied hello")
        archive = self.get("/jobs/{}/files/out.zip".format(job_id))
        self.assertEqual(archive.mimetype, "application/zip")
        import zipfile
        with zipfile.ZipFile(io.BytesIO(archive.get_data())) as opened:
            self.assertEqual(opened.read("one.txt"), b"hello")
        self.assertEqual(self.get("/jobs/{}/files/passwd".format(job_id))
                         .status_code, 404)

    @unittest.skipIf(sys.platform == "win32", "symlinks need privileges")
    def test_the_output_archive_does_not_follow_symlinks(self):
        import zipfile

        job_id = self.submit_copy()
        jobs.run_next("w1")
        info = jobs.get(job_id)
        self.assertEqual(info.status, "succeeded")
        secret = os.path.join(self.tmp, "secret")
        with open(secret, "w") as fout:
            fout.write("not for the zip")
        os.symlink(secret, os.path.join(info.params["out_dir"], "link.txt"))

        archive = self.get("/jobs/{}/files/out.zip".format(job_id))
        self.assertEqual(archive.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(archive.get_data())) as opened:
            self.assertEqual(opened.namelist(), ["one.txt"])

    def test_backups_go_to_var_backups_and_are_downloaded(self):
        self.login("operator")
        answer = self.api_post("/jobs", {"command": "webtest.back-up",
                                         "params": {"out_dir": "/tmp"}})
        job_id = answer.get_json()["job_id"]
        directory = os.path.join("var", "backups", "jobs", job_id)
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        self.assertEqual(jobs.get(job_id).params["out_dir"], directory)
        jobs.run_next("w1")
        self.assertTrue(os.path.isfile(os.path.join(directory, "dp1.txt")))
        files = self.get("/jobs/" + job_id).get_json()["files"]
        self.assertEqual([f["name"] for f in files], ["out.zip"])
        archive = self.get("/jobs/{}/files/out.zip".format(job_id))
        import zipfile
        with zipfile.ZipFile(io.BytesIO(archive.get_data())) as opened:
            self.assertEqual(opened.read("dp1.txt"), b"the backup")

    def test_files_outside_the_job_are_not_offered(self):
        # A job that the command line queued, with its own out_file
        source = os.path.join(self.tmp, "in.txt")
        with open(source, "w") as fout:
            fout.write("data")
        job_id = jobs.submit("webtest.copy", {
            "file_in": source, "out_file": os.path.join(self.tmp, "out.txt"),
            "out_dir": os.path.join(self.tmp, "out")})
        self.login("viewer")
        jobs.run_next("w1")
        self.assertEqual(jobs.get(job_id).status, "succeeded")
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, "out.txt")))
        self.assertEqual(self.get("/jobs/" + job_id).get_json()["files"], [])


class TestChoices(ApiCase):

    def test_a_fixed_list(self):
        self.login("viewer")
        self.assertEqual(self.api_post("/choices/colour").get_json(),
                         {"choices": ["red", "green", "blue"]})

    def test_configured_needs_appliances_and_a_role_that_runs_commands(self):
        # A viewer of core alone runs no command of a plugin
        permissions.grant("viewer", "mast-viewer", providers=[])
        self.login("viewer")
        self.assertEqual(self.api_post(
            "/choices/configured:Item").status_code, 403)
        operator = self.app.test_client()
        self.login("operator", client=operator)
        answer = self.api_post("/choices/configured:Item", {},
                               client=operator)
        self.assertEqual(answer.get_json(), {"choices": []})

    def test_configured_asks_the_appliances(self):
        self.login("operator")
        answer = self.api_post("/choices/configured:Item", {
            "appliances": ["dp1", "dp2"], "credentials": ["admin:right"],
            "no_check_hostname": True})
        self.assertEqual(answer.get_json(), {"choices": ["one", "two"]})
        # A device that fails: 502, and the password is not in it
        from mast import registry as targets
        targets.add("bad1", "device", "10.0.0.8")
        answer = self.api_post("/choices/configured:Item", {
            "appliances": ["dp1", "bad1"], "credentials": ["admin:" + SECRET]})
        self.assertEqual(answer.status_code, 502)
        self.assertNotIn(SECRET, answer.get_data(as_text=True))

    def test_a_few_requests_wait_for_the_appliances_at_once(self):
        # From a review: enough of them took every thread of the server
        from mast.web import api
        self.login("operator")
        body = {"appliances": ["dp1"], "credentials": ["admin:right"]}
        held = [api._long_waits.acquire(blocking=False)
                for _ in range(api.LONG_WAITS)]
        try:
            self.assertTrue(all(held))
            self.assertEqual(self.api_post("/choices/configured:Item",
                                           body).status_code, 503)
            # Other requests are still answered
            self.assertEqual(self.api_post("/choices/colour").status_code,
                             200)
        finally:
            for _ in held:
                api._long_waits.release()
        self.assertEqual(self.api_post("/choices/configured:Item",
                                       body).get_json(),
                         {"choices": ["one", "two"]})

    def test_an_unknown_widget(self):
        self.login("viewer")
        self.assertEqual(self.api_post("/choices/upload").status_code, 404)


class TestAdminUsers(ApiCase):

    def test_an_admin_manages_users(self):
        self.login("admin")
        answer = self.api_post("/users", {"name": "Dora", "groups": ["viewer"],
                                          "password": "a temporary password"})
        self.assertEqual(answer.status_code, 201)
        self.assertEqual(answer.get_json()["name"], "dora")
        self.assertTrue(users.get("dora").must_change)
        listed = self.get("/users").get_json()["users"]
        self.assertIn("dora", [u["name"] for u in listed])
        self.assertNotIn("scrypt", json.dumps(listed))
        self.assertNotIn("password_hash", json.dumps(listed))

        def patch(body):
            return self.client.patch(
                "/api/v1/users/dora", json=body,
                headers={"X-CSRF-Token": self.token()})
        self.assertEqual(patch({"groups": ["operator", "viewer"]})
                         .get_json()["groups"], ["operator", "viewer"])
        self.assertTrue(patch({"disabled": True}).get_json()["disabled"])
        self.assertFalse(patch({"disabled": False}).get_json()["disabled"])
        answer = patch({"password": "another temp password"})
        self.assertNotIn("another temp password", answer.get_data(as_text=True))
        users.authenticate("dora", "another temp password")
        self.assertEqual(patch({"groups": ["root"]}).status_code, 422)
        self.assertEqual(users.get("dora").name, "dora")
        self.assertEqual(patch({"password": "short"}).status_code, 422)
        # A change is whole or not made (a review found the groups and
        # the disabling made before a weak password was refused)
        self.assertEqual(patch({"groups": ["viewer"], "disabled": True,
                                "password": "short"}).status_code, 422)
        self.assertEqual(permissions.groups_of("dora"), ["operator", "viewer"])
        self.assertFalse(users.get("dora").disabled)
        # Locked by wrong passwords, and unlocked by an admin
        for _ in range(users.MAX_FAILURES):
            with self.assertRaises(users.LoginFailed):
                users.authenticate("dora", "a wrong password!")
        self.assertTrue(self.get("/users").get_json()["users"][
            [u["name"] for u in self.get("/users").get_json()["users"]]
            .index("dora")]["locked"])
        self.assertFalse(patch({"unlock": True}).get_json()["locked"])
        users.authenticate("dora", "another temp password")
        answer = self.client.delete("/api/v1/users/dora",
                                    headers={"X-CSRF-Token": self.token()})
        self.assertEqual(answer.status_code, 204)
        with self.assertRaises(users.UserNotFound):
            users.get("dora")

    def test_add_refusals(self):
        self.login("admin")
        for body, field in (
                ({"name": "admin", "groups": ["viewer"],
                  "password": "a temporary password"}, "name"),
                ({"name": "os:x", "groups": ["viewer"],
                  "password": "a temporary password"}, "name"),
                ({"name": "eve", "groups": ["root"],
                  "password": "a temporary password"}, "groups"),
                ({"name": "eve", "groups": ["viewer"], "password": "short"},
                 "password")):
            with self.subTest(body=body):
                answer = self.api_post("/users", body)
                self.assertIn(answer.status_code, (409, 422))
                self.assertIn(field, answer.get_json()["fields"])

    def test_an_admin_cannot_lock_themselves_out(self):
        self.login("admin")
        headers = {"X-CSRF-Token": self.token()}
        for body in ({"groups": ["viewer"]}, {"disabled": True}):
            with self.subTest(body=body):
                self.assertEqual(self.client.patch(
                    "/api/v1/users/admin", json=body,
                    headers=headers).status_code, 400)
        self.assertEqual(self.client.delete(
            "/api/v1/users/admin", headers=headers).status_code, 400)
        from mast import permissions
        self.assertIn("admin", permissions.groups_of("admin"))

    def test_only_an_admin(self):
        self.login("operator")
        self.assertEqual(self.get("/users").status_code, 403)
        self.assertEqual(self.api_post("/users", {}).status_code, 403)

    def test_changes_are_logged_without_passwords(self):
        self.login("admin")
        with self.assertLogs("mast.web.auth", "INFO") as logs:
            self.api_post("/users", {"name": "dora", "groups": ["viewer"],
                                     "password": "a temporary password"})
        text = "\n".join(logs.output)
        self.assertIn("Added the user dora in viewer (by admin", text)
        self.assertNotIn("a temporary password", text)


class TestAdminConfig(ApiCase):

    def setUp(self):
        super().setUp()
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, ignore_errors=True)
        for where in ("default", "local"):
            os.makedirs(os.path.join(home, "etc", where))
        with open(os.path.join(home, "etc", "default", "jobs.conf"),
                  "w") as out:
            out.write("[database]\nurl = sqlite:///x.db\n\n[worker]\n"
                      "# Jobs at a time\nconcurrency = 1\n")
        patcher = mock.patch("mast.config.MAST_HOME", home)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.local = os.path.join(home, "etc", "local", "jobs.conf")

    def test_an_admin_lists_sets_and_resets(self):
        self.login("admin")
        self.assertIn("may only take effect after MAST is restarted",
                      self.client.get("/admin/config").get_data(as_text=True))
        answer = self.get("/config").get_json()
        self.assertTrue(answer["may_change"])
        self.assertEqual(answer["files"], ["jobs.conf"])
        found = {(e["section"], e["option"]): e for e in answer["entries"]}
        self.assertEqual(found[("worker", "concurrency")]["help"],
                         "Jobs at a time")
        self.assertTrue(found[("database", "url")]["protected"])
        body = {"file": "jobs", "section": "worker", "option": "concurrency"}
        answer = self.api_post("/config/set", dict(body, value="3"))
        self.assertEqual(answer.status_code, 200, answer.get_json())
        self.assertEqual(answer.get_json()["source"], "local")
        with open(self.local) as handle:
            self.assertEqual(handle.read(), "[worker]\nconcurrency = 3\n")
        self.assertEqual(self.api_post("/config/set", dict(
            body, value="three")).status_code, 422)
        # The web may not change what could lock it out
        self.assertEqual(self.api_post("/config/set", {
            "file": "jobs", "section": "database", "option": "url",
            "value": "sqlite://"}).status_code, 422)
        answer = self.api_post("/config/unset", body)
        self.assertEqual(answer.get_json()["source"], "default")
        self.assertFalse(os.path.exists(self.local))
        self.assertEqual(self.api_post("/config/set", "x").status_code, 400)

    def test_a_viewer_may_not(self):
        self.login("viewer")
        self.assertEqual(self.get("/config").status_code, 403)
        self.assertEqual(self.api_post("/config/set", {
            "file": "jobs", "section": "worker", "option": "concurrency",
            "value": "3"}).status_code, 403)
        self.assertFalse(os.path.exists(self.local))


class TestAdminSupport(ApiCase):

    def setUp(self):
        super().setUp()
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, ignore_errors=True)
        os.makedirs(os.path.join(home, "var", "log", "mast"))
        with open(os.path.join(home, "var", "log", "mast", "a.log"),
                  "w", newline="") as out:
            out.write("token=abc123\n")
        patcher = mock.patch("mast.config.MAST_HOME", home)
        patcher.start()
        self.addCleanup(patcher.stop)

    def bundle(self, query=""):
        import io
        import zipfile
        answer = self.get("/support/bundle" + query)
        self.assertEqual(answer.status_code, 200, answer.get_data())
        self.assertIn("attachment", answer.headers["Content-Disposition"])
        archive = zipfile.ZipFile(io.BytesIO(answer.get_data()))
        return {n: archive.read(n).decode() for n in archive.namelist()}

    def test_an_admin_downloads_a_bundle(self):
        self.login("admin")
        page = self.client.get("/admin/support").get_data(as_text=True)
        self.assertIn("do not attach it to a public issue", page)
        found = self.bundle()
        self.assertEqual(found["logs/mast/a.log"], "token=**REDACTED**\n")
        self.assertEqual(json.loads(found["manifest.json"])["made_by"],
                         "admin")
        # The form sends logs=0, and logs=1 when its box is ticked
        self.assertIn("logs/mast/a.log", self.bundle("?days=7&logs=0&logs=1"))
        self.assertNotIn("logs/mast/a.log", self.bundle("?logs=0"))
        self.assertEqual(self.get("/support/bundle?days=31").status_code,
                         422)
        self.assertEqual(self.get("/support/bundle?days=x").status_code,
                         422)

    def test_a_viewer_may_not(self):
        self.login("viewer")
        self.assertEqual(self.client.get("/admin/support").status_code, 403)
        self.assertEqual(self.get("/support/bundle").status_code, 403)


class TestApiPostgres(PostgresMixin, TestJobsApi):
    pass


class TestResultData(unittest.TestCase):
    """Result.data() of each result class."""

    def test_text_has_none(self):
        self.assertIsNone(Text("x").data())

    def test_table(self):
        self.assertEqual(Table(("a", "b"), [(1, "x\ny")]).data(), {
            "kind": "table", "columns": ["a", "b"], "rows": [["1", "x\ny"]]})

    def test_html_escapes_appliance_values(self):
        evil = "<script>alert(1)</script>"
        for result in (Table(("a",), [(evil,)]), Text(evil)):
            with self.subTest(result=type(result).__name__):
                self.assertNotIn("<script>", result.html())


if __name__ == "__main__":
    unittest.main()


class TestConnectivity(ApiCase):
    """The Test button of the target bar: POST /api/v1/connectivity
    runs a passive job of the test of each kind of its targets
    (conformance.test-connectivity for a device, and its credential test,
    conformance.check-credentials, for a host)."""

    def setUp(self):
        super().setUp()

        def start_and_run(command, params, principal, passive=False,
                          job_id=None):
            job_id = queue.submit(command, params, principal=principal,
                                  job_id=job_id, passive=passive)
            jobs.run_next("w-test")
            return job_id
        self.start.side_effect = start_and_run
        # A device whose name starts with bad fails (the conformance
        # plugin's devices are not real)
        from mast import registry as targets
        targets.add("bad2", "device", "10.0.0.12")

    def test_a_viewer_may_not(self):
        # A viewer of core alone runs no command of a plugin
        permissions.grant("viewer", "mast-viewer", providers=[])
        self.login("viewer")
        self.assertEqual(self.api_post("/connectivity", {
            "appliances": ["dp1"], "credentials": ["a:b"]}).status_code, 403)

    def test_the_rows_and_the_job(self):
        self.login("operator")
        answer = self.api_post("/connectivity", {
            "appliances": ["dp1", "bad2"],
            "credentials": ["admin:right"], "no_check_hostname": True})
        self.assertEqual(answer.status_code, 200, answer.get_json())
        found = answer.get_json()
        self.assertEqual(found["rows"], [
            {"target": "dp1", "ok": True, "firmware": "1.0",
             "problem": "", "details": {"api": "yes", "ssh": "yes",
                                        "firmware": "1.0"}},
            {"target": "bad2", "ok": False, "firmware": "1.0",
             "problem": "SSH: the device said no", "details": {
                 "api": "yes", "ssh": "no", "firmware": "1.0"}}])
        job_id, = found["job_ids"]
        job = jobs.get(job_id)
        self.assertEqual((job.command, job.submitted_by),
                         ("conformance.test-connectivity", "operator"))
        self.assertTrue(job.passive)
        self.assertNotIn(SECRET, answer.get_data(as_text=True))

    def test_each_kind_by_its_test(self):
        # A device and a host: a job of the test of each kind; the
        # host bad-web1 fails
        from mast import registry as targets
        targets.add("bad-web1", "host", "127.0.0.1",
                    attributes={"connect_timeout": 2})
        self.login("operator")
        answer = self.api_post("/connectivity", {
            "appliances": ["dp1", "bad-web1"], "credentials": ["ops:right"]})
        self.assertEqual(answer.status_code, 200, answer.get_json())
        found = answer.get_json()
        self.assertEqual(sorted(jobs.get(j).command for j in found["job_ids"]),
                         ["conformance.check-credentials",
                          "conformance.test-connectivity"])
        rows = {r["target"]: r for r in found["rows"]}
        self.assertTrue(rows["dp1"]["ok"])
        self.assertFalse(rows["bad-web1"]["ok"])
        self.assertTrue(rows["bad-web1"]["problem"])

    def test_one_credential_for_each_target(self):
        # Each job gets the credentials of its own targets, in order; one
        # credential for all goes to every job
        from mast import registry as targets
        from mast.web import api as web_api
        targets.add("web1", "host", "127.0.0.1",
                    attributes={"connect_timeout": 1})
        seen = {}
        real = web_api._run_and_wait

        def keep(command, model, who, seconds):
            seen[command] = (list(model.credentials), seconds)
            return real(command, model, who, seconds)
        self.login("operator")
        with mock.patch.object(web_api, "_run_and_wait", keep):
            self.api_post("/connectivity", {
                "appliances": ["dp1", "web1"],
                "credentials": ["dp:" + SECRET, "ops:other"]})
        self.assertEqual(seen["conformance.test-connectivity"][0],
                         ["dp:" + SECRET])
        self.assertEqual(seen["conformance.check-credentials"][0],
                         ["ops:other"])
        seen.clear()
        with mock.patch.object(web_api, "_run_and_wait", keep):
            self.api_post("/connectivity", {
                "appliances": ["dp1", "web1"], "credentials": ["all:" + SECRET]})
        self.assertEqual({c: v[0] for c, v in seen.items()}, {
            "conformance.test-connectivity": ["all:" + SECRET],
            "conformance.check-credentials": ["all:" + SECRET]})

    def test_the_wait_follows_the_targets(self):
        # Two logins for each target, in turn, each at most the longest
        # timeout that applies to it
        from mast import registry as targets
        from mast.web import api as web_api
        for n in range(4):
            targets.add("web{}".format(n), "host", "10.0.0.{}".format(n),
                        attributes={"connect_timeout": 30})
        self.assertEqual(web_api._test_budget(
            ["web0", "web1", "web2", "web3"], 20),
            4 * 2 * 30 + web_api.LOOKUP_GRACE_SECONDS)
        self.assertEqual(web_api._test_budget(["dp1"], 20),
                         2 * 20 + web_api.LOOKUP_GRACE_SECONDS)

    def test_a_target_that_none_can_test(self):
        from mast import registry as targets
        targets.add("db1", "endpoint", "10.0.0.9", attributes={"port": 5432})
        self.login("operator")
        answer = self.api_post("/connectivity", {
            "appliances": ["db1"], "credentials": ["a:b"]})
        self.assertEqual(answer.status_code, 422)
        self.assertIn("cannot test db1", answer.get_json()["error"])

    def test_it_needs_appliances_and_credentials(self):
        self.login("operator")
        self.assertEqual(self.api_post("/connectivity", {
            "appliances": [], "credentials": ["a:b"]}).status_code, 422)
        self.assertEqual(self.api_post("/connectivity", {
            "appliances": ["dp1"]}).status_code, 422)

    def test_the_target_bar_has_the_button(self):
        self.login("operator")
        # In the command dialog of the Targets page, and on the Terminal
        for path in ("/targets", "/terminal"):
            with self.subTest(path=path):
                page = self.client.get(path).get_data(as_text=True)
                self.assertIn("data-target-test", page)

    def test_commands_run_from_a_dialog(self):
        self.login("operator")
        for path in ("/targets", "/crypto", "/jobs/" + "0" * 32):
            with self.subTest(path=path):
                page = self.client.get(path).get_data(as_text=True)
                self.assertIn('id="mast-command-dialog"', page)
                self.assertIn("js/command-dialog.js", page)
                # One target bar: the dialog's
                self.assertEqual(page.count('id="target-bar"'), 1)
        page = self.client.get("/targets").get_data(as_text=True)
        self.assertIn('data-run-selection="targets"', page)
        self.assertIn('data-run-category="crypto"',
                      self.client.get("/crypto").get_data(as_text=True))
        # The links of the old Commands page open it
        answer = self.client.get("/commands?appliance=dp1&from=abc&x=1")
        self.assertEqual(answer.status_code, 301)
        self.assertEqual(answer.location,
                         "/targets?run=&appliance=dp1&from=abc")
        # A viewer runs nothing: no dialog
        self.client.get("/logout")
        # A viewer of core alone runs no command of a plugin
        permissions.grant("viewer", "mast-viewer", providers=[])
        self.login("viewer")
        page = self.client.get("/targets").get_data(as_text=True)
        self.assertNotIn("mast-command-dialog", page)
        self.assertNotIn("data-run-command", page)


class TestCliParity(ApiCase):
    """The web UI is a superset of the command line (mast.web.parity)."""

    PROVIDERS = ("core", "datapower", "linux")

    def test_every_command_has_a_place_in_the_web_ui(self):
        from mast.web import parity
        ids = set()
        for command in registry.commands():
            command_id = registry.command_id(command)
            if command_id.split(".")[0] not in self.PROVIDERS:
                continue
            ids.add(command_id)
            with self.subTest(command=command_id):
                places = [catalog.offered(command),
                          command_id in parity.PAGES,
                          command_id in parity.CLI_ONLY]
                self.assertEqual(
                    sum(places), 1, "{} needs one place: Run a command, "
                    "parity.PAGES or parity.CLI_ONLY".format(command_id))
        # No entry is left for a command that is gone (of core; the
        # plugins may not be installed)
        for command_id in list(parity.PAGES) + list(parity.CLI_ONLY):
            if command_id.startswith("core."):
                with self.subTest(entry=command_id):
                    self.assertIn(command_id, ids)
        self.assertEqual(parity.place_of("core.list-jobs"), "/jobs#jobs")
        self.assertIsNone(parity.place_of("core.upgrade-db"))
        self.assertIsNone(parity.place_of("nothing.at-all"))

    def test_each_page_and_view_of_the_map_is_there(self):
        from mast.web import parity
        self.login("admin")
        pages = {}
        for place in parity.PAGES.values():
            path, _, view = place.partition("#")
            if "<" in path:
                continue
            if path not in pages:
                answer = self.client.get(path)
                self.assertEqual(answer.status_code, 200, path)
                pages[path] = answer.get_data(as_text=True)
            if view:
                with self.subTest(place=place):
                    self.assertIn('data-tab-panel="{}"'.format(view),
                                  pages[path])

    def test_tokens_are_listed_and_revoked(self):
        from mast.auth import tokens
        users.add_service("robot", [])
        found, secret = tokens.issue("robot", "service account robot",
                                     principal="admin")
        self.login("admin")
        listed = self.get("/tokens").get_json()["tokens"]
        self.assertEqual([t["user"] for t in listed], ["robot"])
        self.assertNotIn(secret, json.dumps(listed))
        answer = self.client.delete(
            "/api/v1/tokens/{}".format(found.id),
            headers={"X-CSRF-Token": self.token()})
        self.assertEqual(answer.status_code, 200)
        self.assertFalse(answer.get_json()["active"])
        self.assertEqual(self.get("/tokens").get_json()["tokens"], [])
        self.assertEqual(len(self.get("/tokens?all=1").get_json()["tokens"]), 1)
        self.assertEqual(self.client.delete(
            "/api/v1/tokens/999", headers={"X-CSRF-Token": self.token()})
            .status_code, 404)
        # An admin makes one for a person, never for a service account
        answer = self.api_post("/tokens", {"user": "viewer", "name": "mcp",
                                           "days": 30})
        self.assertEqual(answer.status_code, 201, answer.get_json())
        made = answer.get_json()
        self.assertTrue(made["token"].startswith("mast_"))
        self.assertEqual((made["user"], made["name"]), ("viewer", "mcp"))
        self.assertEqual(tokens.authenticate(made["token"]).name, "viewer")
        self.assertEqual(self.api_post("/tokens", {
            "user": "robot", "name": "x"}).status_code, 422)
        self.assertEqual(self.api_post("/tokens", {
            "user": "viewer", "name": "x", "days": 400}).status_code, 422)
        self.client.get("/logout")
        self.login("viewer")
        self.assertEqual(self.get("/tokens").status_code, 403)
        self.assertEqual(self.api_post("/tokens", {
            "user": "viewer", "name": "x"}).status_code, 403)

    def test_each_user_makes_and_revokes_their_own_tokens(self):
        from mast.auth import tokens
        self.login("viewer")
        page = self.client.get("/tokens")
        self.assertEqual(page.status_code, 200)
        self.assertIn('id="token-maker"', page.get_data(as_text=True))
        answer = self.api_post("/me/tokens", {"name": "laptop", "days": 7})
        self.assertEqual(answer.status_code, 201, answer.get_json())
        made = answer.get_json()
        self.assertEqual(made["user"], "viewer")
        self.assertIsNotNone(made["expires_at"])
        listed = self.get("/me/tokens").get_json()["tokens"]
        self.assertEqual([t["name"] for t in listed], ["laptop"])
        self.assertNotIn(made["token"], json.dumps(listed))
        # A token cannot make a token, nor see the secrets of others
        bearer = {"Authorization": "Bearer " + made["token"]}
        self.assertEqual(self.client.post(
            "/api/v1/me/tokens", json={"name": "again"}, headers=bearer)
            .status_code, 403)
        self.assertEqual(self.client.get(
            "/api/v1/me/tokens", headers=bearer).status_code, 200)
        # Another user's token is not theirs to revoke
        other, _ = tokens.issue("admin", "admin's", hours=1)
        self.assertEqual(self.client.delete(
            "/api/v1/me/tokens/{}".format(other.id),
            headers={"X-CSRF-Token": self.token()}).status_code, 404)
        answer = self.client.delete(
            "/api/v1/me/tokens/{}".format(made["id"]),
            headers={"X-CSRF-Token": self.token()})
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(self.get("/me/tokens").get_json()["tokens"], [])
        self.assertEqual(self.api_post("/me/tokens", {"name": ""})
                         .status_code, 422)

    def test_status_export_prune_and_the_3x_files(self):
        self.login("admin")
        answer = self.get("/status/export?hours=24")
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.mimetype, "text/csv")
        self.assertIn("attachment", answer.headers["Content-Disposition"])
        self.assertTrue(answer.get_data(as_text=True).startswith("target,at,ok"))
        for query in ("format=xml", "hours=0", "hours=x", "since=yesterday"):
            with self.subTest(query=query):
                self.assertEqual(self.get("/status/export?" + query)
                                 .status_code, 400)
        counted = self.api_post("/jobs/prune", {"dry_run": True})
        self.assertEqual(counted.status_code, 200)
        self.assertTrue(counted.get_json()["dry_run"])
        self.assertIn("jobs_days", counted.get_json()["counts"])
        files = self.get("/targets-export-3x")
        self.assertEqual(files.status_code, 200)
        import zipfile
        with zipfile.ZipFile(io.BytesIO(files.get_data())) as archive:
            self.assertEqual(sorted(archive.namelist()), [
                "appliances.conf", "environments.conf", "hosts.conf"])
        self.client.get("/logout")
        self.login("viewer")
        self.assertEqual(self.api_post("/jobs/prune", {"dry_run": True})
                         .status_code, 403)
        self.assertEqual(self.get("/targets-export-3x").status_code, 403)


class TestHelp(ApiCase):
    """Every view of a page explains itself with a "?" (ui.tab_panel's
    help), and every page has its help."""

    PATHS = ("/overview", "/targets", "/targets/dp1", "/fleets", "/jobs",
             "/jobs/" + "0" * 32, "/admin/users", "/admin/targets",
             "/admin/credentials", "/admin/permissions", "/admin/schedules",
             "/admin/monitoring", "/admin/plugins")

    def test_each_view_and_page_has_help(self):
        self.login("admin")
        for path in self.PATHS:
            with self.subTest(path=path):
                answer = self.client.get(path)
                if answer.status_code == 302:
                    continue
                self.assertEqual(answer.status_code, 200)
                page = answer.get_data(as_text=True)
                self.assertTrue('id="mast-page-help"' in page, path)
                self.assertEqual(page.count("data-tab-panel="),
                                 page.count('class="mast-panel-help"'))

    def test_the_icons_are_shipped(self):
        css = open(os.path.join(WEB, "static", "css", "mast-web.css")).read()
        for name in re.findall(r'url\("\.\./icons/([a-z]+)\.svg"\)', css):
            with self.subTest(icon=name):
                self.assertTrue(os.path.exists(os.path.join(
                    WEB, "static", "icons", name + ".svg")))
