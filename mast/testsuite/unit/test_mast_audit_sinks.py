# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The copy of the audit trail at syslog and at webhooks
(`mast.audit.sinks`, A4 of docs/design/mast-4.1.md)."""
import configparser
import contextlib
import hashlib
import hmac
import http.server
import io
import json
import os
import socket
import socketserver
import stat
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from mast import audit
from mast.audit import sinks
from mast.audit.cli import cli as audit_cli
from mast.jobs import db
from mast.testsuite.unit.test_mast_jobs import SqliteCase


def conf(text):
    parser = configparser.ConfigParser(strict=False)
    parser.read_string(text)
    return parser


class Webhook(object):
    """A receiver of the webhook on 127.0.0.1, which answers `status`."""

    def __init__(self, status=200):
        self.bodies, self.signatures, self.status = [], [], status
        self.location, self.gets = None, 0
        receiver = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                receiver.bodies.append(body)
                receiver.signatures.append(self.headers["X-MAST-Signature"])
                self.send_response(receiver.status)
                if receiver.location:
                    self.send_header("Location", receiver.location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                receiver.gets += 1
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                      Handler)
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:{}/hook".format(
            self.server.server_address[1])

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def events(self):
        return [event for body in self.bodies
                for event in json.loads(body)["events"]]


class TcpSyslog(object):
    def __init__(self):
        self.data = b""
        receiver = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                while True:
                    chunk = self.request.recv(65536)
                    if not chunk:
                        return
                    receiver.data += chunk
        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0),
                                                      Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        self.port = self.server.server_address[1]

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def messages(self):
        """The messages, framed by their length (RFC 6587)."""
        found, data = [], self.data
        while data:
            size, _, rest = data.partition(b" ")
            found.append(rest[:int(size)])
            data = rest[int(size):]
        return found


class SinkCase(SqliteCase):
    def setUp(self):
        super().setUp()
        db.engine()
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(self.home, "etc", "local"))
        patch = mock.patch("mast.config.MAST_HOME", self.home)
        patch.start()
        self.addCleanup(patch.stop)
        for name in ("a", "b", "c"):
            with audit.acting("alice", source="web"):
                audit.record("core.user.add", "user:" + name)

    def use(self, text):
        patch = mock.patch.object(sinks, "_conf", lambda: conf(text))
        patch.start()
        self.addCleanup(patch.stop)


class TestDestinations(SinkCase):
    def test_none_by_default(self):
        self.use("[syslog]\nenabled = false\n")
        self.assertEqual(sinks.destinations(), [])
        self.assertEqual(sinks.deliver(), {})
        self.assertEqual(sinks.status(), [])

    def test_syslog_and_webhooks(self):
        self.use("[syslog]\nenabled = true\nhost = h\nport = 6514\n"
                 "protocol = tls\n[webhook.siem]\nurl = https://s/x\n"
                 "[webhook.off]\nurl = https://o\nenabled = false\n")
        found = sinks.destinations()
        self.assertEqual([(d.name, d.kind, d.where) for d in found], [
            ("syslog", "syslog", "tls://h:6514"),
            ("webhook.siem", "webhook", "https://s/x")])


class TestWebhook(SinkCase):
    def setUp(self):
        super().setUp()
        self.hook = Webhook()
        self.addCleanup(self.hook.stop)
        self.use("[delivery]\nbatch = 2\n[webhook.siem]\nurl = {}\n".format(
            self.hook.url))

    def test_the_events_in_order_signed_with_a_secret_of_their_own(self):
        self.assertEqual(sinks.deliver(), {"webhook.siem": 3})
        # Two posts: the batch is 2
        self.assertEqual(len(self.hook.bodies), 2)
        self.assertEqual([e["object"] for e in self.hook.events()],
                         ["user:a", "user:b", "user:c"])
        path = sinks.secret_path("siem")
        if os.name == "posix":
            # No POSIX modes on Windows: the file has the access list of its folder
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        key = open(path, "rb").read().strip()
        for body, signature in zip(self.hook.bodies, self.hook.signatures):
            self.assertEqual(signature, "sha256=" + hmac.new(
                key, body, hashlib.sha256).hexdigest())
        # The copy has the hashes: it is the witness of the chain
        prev = audit.GENESIS
        for event in self.hook.events():
            self.assertEqual(audit.digest(prev, event), event["hash"])
            prev = event["hash"]
        # Only what is new, the next time
        audit.record("core.user.add", "user:d")
        self.assertEqual(sinks.deliver(), {"webhook.siem": 1})
        self.assertEqual(self.hook.events()[-1]["object"], "user:d")
        state, = sinks.status()
        self.assertEqual((state.behind, state.failures), (0, 0))

    def test_a_secret_of_ones_own(self):
        path = sinks.secret_path("siem")
        with open(path, "w") as out:
            out.write("our-own-secret\n")
        sinks.deliver()
        self.assertEqual(self.hook.signatures[0], "sha256=" + hmac.new(
            b"our-own-secret", self.hook.bodies[0],
            hashlib.sha256).hexdigest())

    def test_a_receiver_that_fails_is_tried_again_later(self):
        self.hook.status = 503
        now = datetime.now(timezone.utc)
        self.assertEqual(sinks.deliver(now=now), {"webhook.siem": 0})
        state, = sinks.status()
        self.assertEqual((state.failures, state.behind), (1, 3))
        self.assertIn("503", state.last_error)
        self.assertGreater(state.next_try_at, now)
        # Not before its time
        sinks.deliver(now=now)
        self.assertEqual(len(self.hook.bodies), 1)
        # Twice as long after the next failure
        sinks.deliver(now=now + timedelta(seconds=31))
        state, = sinks.status()
        self.assertEqual(state.failures, 2)
        self.assertGreaterEqual(state.next_try_at - now,
                                timedelta(seconds=60))
        # It comes back: nothing was lost
        self.hook.status = 200
        sinks.deliver(now=state.next_try_at + timedelta(seconds=1))
        state, = sinks.status()
        self.assertEqual((state.failures, state.behind, state.last_error),
                         (0, 0, None))
        self.assertEqual([e["object"] for e in self.hook.events()
                          if e["object"].startswith("user:")][-3:],
                         ["user:a", "user:b", "user:c"])

    def test_a_redirect_is_a_failure(self):
        self.hook.status, self.hook.location = 302, self.hook.url + "/moved"
        self.assertEqual(sinks.deliver(), {"webhook.siem": 0})
        state, = sinks.status()
        self.assertEqual((state.failures, state.behind, state.last_id),
                         (1, 3, 0))
        self.assertIn("redirect", state.last_error)
        self.assertEqual(self.hook.gets, 0)

    def test_it_holds_the_destination_until_it_is_done(self):
        # Another worker tries to take it each time this one stores its
        # progress: it must not get it before the end, or it would send
        # from an older cursor (a review found 1, 2, 3, 2, 3)
        release, advance = sinks._release, getattr(sinks, "_advance", None)
        taken = []

        def other_worker():
            taken.append(sinks._claim("webhook.siem",
                                      datetime.now(timezone.utc)))
            if taken[-1] is not None:
                release("webhook.siem")

        def releasing(name, **values):
            release(name, **values)
            other_worker()

        def advancing(name, **values):
            advance(name, **values)
            other_worker()
        patches = [mock.patch.object(sinks, "_release", releasing)]
        if advance is not None:
            patches.append(mock.patch.object(sinks, "_advance", advancing))
        for patch in patches:
            patch.start()
        try:
            self.assertEqual(sinks.deliver(), {"webhook.siem": 3})
        finally:
            for patch in patches:
                patch.stop()
        # Held after the first batch; free after the end
        self.assertIsNone(taken[0])
        self.assertIsNotNone(taken[-1])
        self.assertEqual([e["id"] for e in self.hook.events()],
                         sorted({e["id"] for e in self.hook.events()}))

    def test_plain_http_only_to_this_host(self):
        self.use("[webhook.far]\nurl = http://example.com/x\n")
        sinks.deliver()
        state, = sinks.status()
        self.assertIn("https://", state.last_error)

    def test_held_by_another_worker(self):
        from sqlalchemy import update
        from mast.audit.models import AuditSink
        sinks.deliver()
        audit.record("core.user.add", "user:d")
        with db.session() as session:
            session.execute(update(AuditSink).values(
                locked_until=datetime.now(timezone.utc) +
                timedelta(minutes=1)))
        self.assertEqual(sinks.deliver(), {"webhook.siem": 0})


class TestSyslog(SinkCase):
    def test_udp(self):
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(receiver.close)
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(5)
        self.use("[syslog]\nenabled = true\nhost = 127.0.0.1\nport = {}\n"
                 .format(receiver.getsockname()[1]))
        self.assertEqual(sinks.deliver(), {"syslog": 3})
        message = receiver.recv(65536).decode("utf-8")
        self.assertTrue(message.startswith("<110>1 "), message)
        self.assertIn(" mast ", message)
        self.assertIn(" core.user.add - {", message)
        event = json.loads(message[message.index("{"):])
        self.assertEqual(event["object"], "user:a")

    def test_tcp_frames_each_message_with_its_length(self):
        server = TcpSyslog()
        self.addCleanup(server.stop)
        self.use("[syslog]\nenabled = true\nhost = 127.0.0.1\nport = {}\n"
                 "protocol = tcp\nfacility = 4\n".format(server.port))
        self.assertEqual(sinks.deliver(), {"syslog": 3})
        for _ in range(100):
            if len(server.messages()) == 3:
                break
            threading.Event().wait(0.05)
        messages = server.messages()
        self.assertEqual(len(messages), 3)
        # auth (4), info
        self.assertTrue(messages[0].startswith(b"<38>1 "))

    def test_a_denial_is_a_notice(self):
        message = sinks.syslog_message(
            {"at": "2026-12-06T10:00:00+00:00", "action": "core.login",
             "outcome": "failed"}, hostname="h")
        self.assertTrue(message.startswith(
            b"<109>1 2026-12-06T10:00:00Z h mast "))

    def test_a_server_that_is_down(self):
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        closed.close()
        self.use("[syslog]\nenabled = true\nhost = 127.0.0.1\nport = {}\n"
                 "protocol = tcp\n".format(port))
        self.assertEqual(sinks.deliver(), {"syslog": 0})
        state, = sinks.status()
        self.assertEqual((state.failures, state.behind), (1, 3))


class TestTheCommandLine(SinkCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = audit_cli.run(list(argv)) or 0
            except SystemExit as exc:
                code = exc.code or 0
        return code, out.getvalue(), err.getvalue()

    def test_destinations_and_webhooks(self):
        self.use("[webhook.siem]\nurl = https://siem.example.com/x\n")
        code, out, err = self.run_cli("destinations")
        self.assertEqual(code, 0, err)
        self.assertIn("webhook.siem", out)
        code, out, err = self.run_cli("webhooks")
        self.assertEqual(code, 0, err)
        key = open(sinks.secret_path("siem")).read().strip()
        self.assertIn(key, out)

    def test_a_viewer_may_not_see_the_secrets(self):
        from mast.auth import users
        from mast.testsuite.unit.test_mast_auth import as_role
        from mast.testsuite.unit.test_mast_identity import act_as
        from mast.testsuite.unit.web_helpers import PASSWORD, fast_hashes
        fast_hashes(self)
        self.use("[webhook.siem]\nurl = https://siem.example.com/x\n")
        users.add("audrey", PASSWORD, ["auditor"])
        act_as(self, "audrey")
        code, out, err = self.run_cli("webhooks")
        self.assertEqual(code, 1)
        self.assertIn("may not run core.audit-webhooks", err)
        self.assertFalse(os.path.exists(sinks.secret_path("siem")))


if __name__ == "__main__":
    unittest.main()


from mast.testsuite.unit.web_helpers import WebCase  # noqa: E402


class TestTheWeb(WebCase):
    def test_a_destination_that_fails_shows(self):
        db.engine()
        hook = Webhook(status=500)
        self.addCleanup(hook.stop)
        home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(home, "etc", "local"))
        for patch in (mock.patch("mast.config.MAST_HOME", home),
                      mock.patch.object(sinks, "_conf", lambda: conf(
                          "[webhook.siem]\nurl = {}\n".format(hook.url)))):
            patch.start()
            self.addCleanup(patch.stop)
        sinks.deliver()
        self.login("admin")
        page = self.client.get("/admin/audit").get_data(as_text=True)
        self.assertIn("data-audit-destinations", page)
        self.assertIn("The webhook answered 500", page)
        overview = self.client.get("/overview").get_data(as_text=True)
        self.assertIn("data-audit-behind", overview)
        self.login("viewer")
        overview = self.client.get("/overview").get_data(as_text=True)
        self.assertNotIn("data-audit-behind", overview)
