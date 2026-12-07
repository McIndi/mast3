# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Tests of `mast remote run` (mast.remote), against the API of a real
HTTP server, and of the ref of a job.
"""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from unittest import mock

import requests
from werkzeug.serving import make_server

from mast import audit, remote
from mast.auth import tokens
from mast.cli import Option, Params, Text, say
from mast.jobs import queue, registry
from mast.testsuite.unit.test_mast_commands import run_mast
from mast.testsuite.unit.test_mast_web_api import make_cli
from mast.testsuite.unit.web_helpers import WebCase
from mast.web import catalog, uploads


class Greet(Params):
    name: str = Option(short="n", help="Whom to greet: 100% of them")
    times: int = Option(1, short="t")
    loud: bool = Option(True, help="In capitals")
    fail: bool = Option(False)


def more_commands(cli):
    @cli.command("greet", effect="change")
    def greet(params: Greet):
        """Greet somebody."""
        say("about to greet")
        if params.fail:
            raise RuntimeError("no greeting today")
        text = " ".join(["hello " + params.name] * params.times)
        return Text(text.upper() if params.loud else text)
    return cli


class RemoteCase(WebCase):

    def setUp(self):
        super().setUp()
        registry.register("webtest", more_commands(make_cli()))
        self.addCleanup(registry.unregister, "webtest")
        for directory in (catalog.JOBS_DIR, uploads.UPLOADS_DIR):
            self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        self.server = make_server("127.0.0.1", 0, self.app, threaded=True)
        thread = threading.Thread(target=self.server.serve_forever,
                                  daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.url = "http://127.0.0.1:{}".format(self.server.server_port)
        _, token = tokens.issue("admin", "pipeline")
        self.env = {"MAST_URL": self.url, "MAST_TOKEN": token}
        patcher = mock.patch.object(remote, "POLL_SECONDS", 0.05)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_remote(self, *argv, **env):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, dict(self.env, **env)), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            try:
                status = remote.program(["run"] + list(argv))
            except SystemExit as exc:
                status = exc.code
        return status, out.getvalue(), err.getvalue()

    def jobs(self):
        return queue.list_jobs()


class TestRun(RemoteCase):

    def test_a_job_and_its_ref(self):
        sha = "8ad70c3f5947ee9b3c8f7afc8c839e1ff8f8a28d"
        status, out, err = self.run_remote(
            "--ref", sha, "webtest", "greet", "-n", "bob", "--times", "2",
            "--no-loud")
        self.assertEqual((status, out),
                         (0, "about to greet\nhello bob hello bob\n"), err)
        job, = self.jobs()
        self.assertEqual((job.ref, job.submitted_by), (sha, "admin"))
        self.assertIn(job.id, err)
        event, = audit.find(action="core.job.submit")
        self.assertEqual(event.detail["ref"], sha)

    def test_a_job_that_fails(self):
        status, _, err = self.run_remote(
            "webtest", "greet", "-n", "bob", "--fail")
        self.assertEqual(status, 1)
        self.assertIn("failed", err)
        self.assertIn("no greeting today", err)

    def test_a_file_is_sent_and_the_files_come_back(self):
        folder = tempfile.mkdtemp(dir=self.tmp)
        source = os.path.join(folder, "in.txt")
        with open(source, "w") as fout:
            fout.write("from git")
        target = os.path.join(folder, "new", "got")
        status, out, err = self.run_remote(
            "--download", target, "webtest", "copy", "--file-in", source)
        self.assertEqual(status, 0, err)
        self.assertIn("from git", out)
        names = sorted(os.listdir(target))
        self.assertEqual(len(names), 2, names)
        with zipfile.ZipFile(os.path.join(target, "out.zip")) as archive:
            self.assertEqual(archive.read("one.txt"), b"from git")
        report, = [n for n in names if n != "out.zip"]
        with open(os.path.join(target, report)) as fin:
            self.assertEqual(fin.read(), "copied from git")

    def test_detach(self):
        status, out, _ = self.run_remote(
            "--detach", "webtest", "greet", "-n", "bob")
        self.assertEqual(status, 0)
        self.assertEqual(out.strip(), self.jobs()[0].id)
        # Its thread ends before the database of the test goes
        with mock.patch.dict(os.environ, self.env), \
                contextlib.redirect_stdout(io.StringIO()):
            remote._follow(remote.Server(self.url, self.env["MAST_TOKEN"]),
                           out.strip())

    def test_the_help_of_a_command(self):
        status, out, _ = self.run_remote("webtest", "greet", "--help")
        self.assertEqual(status, 0)
        self.assertIn("Greet somebody.", out)
        self.assertIn("100% of them", out)
        self.assertIn("--no-loud", out)
        _, out, _ = self.run_remote("webtest", "copy", "--help")
        self.assertNotIn("--out-dir", out)

    def test_a_command_of_core_by_its_command_line(self):
        server = remote.Server(self.url, self.env["MAST_TOKEN"])
        found = [c for c in catalog.all_commands() if c["provider"] == "core"]
        self.assertTrue(found)
        _, root, name = found[0]["invocation"].split()
        self.assertEqual(server.command(root, name)["id"], found[0]["id"])


class TestRefused(RemoteCase):

    def assert_refused(self, expected, *argv, **env):
        status, _, err = self.run_remote(*argv, **env)
        self.assertEqual(status, 2, err)
        self.assertIn(expected, err)
        self.assertEqual(self.jobs(), [])

    def test_before_a_job_is_queued(self):
        greet = ("webtest", "greet", "-n", "bob")
        self.assert_refused("no command `mast webtest nothing`",
                            "webtest", "nothing")
        self.assert_refused("required: -n/--name", "webtest", "greet")
        self.assert_refused("invalid int value", *greet, "-t", "x")
        self.assert_refused("there is no file", "webtest", "copy",
                            "--file-in", "/no/such/file")
        self.assert_refused("one line", "--ref", "a\nb", *greet)
        self.assert_refused("at most 200", "--ref", "a" * 201, *greet)
        self.assert_refused("--detach", "--detach", "--download", "x", *greet)
        self.assert_refused("MAST_TOKEN", *greet, MAST_TOKEN="")
        self.assert_refused("cannot read the token file", *greet,
                            MAST_TOKEN="", MAST_TOKEN_FILE="/no/such/file")
        self.assert_refused("MAST_URL", *greet, MAST_URL="")

    def test_a_token_that_may_not(self):
        _, viewer = tokens.issue("viewer", "pipeline")
        self.assert_refused("viewer", "webtest", "greet", "-n", "bob",
                            MAST_TOKEN=viewer)
        tokens.revoke_all("viewer")
        self.assert_refused("revoked", "webtest", "greet", "-n", "bob",
                            MAST_TOKEN=viewer)

    def test_the_token_is_not_sent_in_clear(self):
        for url in ("http://mast.example.com", "mast.example.com",
                    "ftp://localhost", "https://", "https://a:b@host"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                remote.Server(url, "token")

    def test_netrc_does_not_replace_the_token(self):
        path = os.path.join(self.tmp, "netrc")
        with open(path, "w") as fout:
            fout.write("machine 127.0.0.1 login a password b\n")
        os.chmod(path, 0o600)
        status, _, err = self.run_remote("webtest", "greet", "-n", "bob",
                                         NETRC=path)
        self.assertEqual(status, 0, err)


class TestTrouble(RemoteCase):

    def fail_once(self, method, part, after=False):
        """The first request `method` to a path with `part` loses its
        connection: before it is sent, or `after` it was answered."""
        real = requests.Session.request
        seen = []

        def request(session, verb, url, **kwargs):
            if verb == method and part in url:
                seen.append(url)
                if len(seen) == 1:
                    if after:
                        real(session, verb, url, **kwargs)
                    raise requests.ConnectionError("gone")
            return real(session, verb, url, **kwargs)
        patcher = mock.patch.object(requests.Session, "request", request)
        patcher.start()
        self.addCleanup(patcher.stop)
        return seen

    def test_a_question_is_asked_again(self):
        self.fail_once("GET", "/events")
        status, out, err = self.run_remote("webtest", "greet", "-n", "bob")
        self.assertEqual((status, out), (0, "about to greet\nHELLO BOB\n"))
        self.assertIn("Trying again", err)

    def test_a_server_that_is_not_there_fails_at_once(self):
        seen = self.fail_once("GET", "/commands/")
        status, _, err = self.run_remote("webtest", "greet", "-n", "bob")
        self.assertEqual((status, len(seen)), (2, 1))
        self.assertIn("No answer from", err)

    def test_a_job_is_never_sent_twice(self):
        seen = self.fail_once("POST", "/api/v1/jobs", after=True)
        status, _, err = self.run_remote("webtest", "greet", "-n", "bob")
        self.assertEqual((status, len(seen), len(self.jobs())), (1, 1, 1))
        self.assertIn("not known whether the job was queued", err)
        with contextlib.redirect_stdout(io.StringIO()):
            remote._follow(remote.Server(self.url, self.env["MAST_TOKEN"]),
                           self.jobs()[0].id)

    def test_ctrl_c_cancels_the_job(self):
        job_id = queue.submit("webtest.greet", {"name": "bob"})
        server = remote.Server(self.url, self.env["MAST_TOKEN"])
        with mock.patch.object(remote.time, "sleep",
                               side_effect=KeyboardInterrupt), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            job = remote._follow(server, job_id)
            self.assertEqual(remote._show_end(server, job), 130)
        self.assertIn("Asked to cancel", err.getvalue())
        self.assertEqual(queue.get(job_id).status, "cancelled")

    def test_a_file_name_that_leaves_the_folder(self):
        server = remote.Server(self.url, self.env["MAST_TOKEN"])
        for name in ("../x", "/etc/x", "..", "a\\b", ""):
            with self.subTest(name=name), \
                    self.assertRaises(remote.RemoteError):
                remote._download(server, {"id": "1", "files": [
                    {"name": name}]}, self.tmp)


class TestNoHome(unittest.TestCase):

    def test_it_needs_no_home(self):
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("MAST_")}
        outside = os.path.abspath(os.sep)
        done = subprocess.run(
            [sys.executable, "-c",
             "import sys; sys.executable = sys.argv[1]; "
             "import mast.main; sys.exit(mast.main.main(sys.argv[2:]))",
             os.path.join(outside, "python3"), "remote", "run", "linux",
             "deploy"],
            cwd=outside, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn("MAST_URL", done.stderr)

    def test_as_is_refused(self):
        code, _, err = run_mast("--as", "ci", "remote", "run")
        self.assertEqual(code, 2)
        self.assertIn("MAST_TOKEN", err)


if __name__ == "__main__":
    unittest.main()
