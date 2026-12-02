# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
The deadline of a whole request (`mast.trust.post(..., deadline=)`): a
server that sends its answer a little at a time keeps each read within
the timeout, and was waited for without end (a review saw 211 seconds
with a timeout of 8).
"""
import http.server
import threading
import time
import unittest

from mast import trust

POLICY = trust.Policy(mode="none")


class Drip(http.server.BaseHTTPRequestHandler):
    """Answers 20 bytes, one each `pause` seconds."""
    pause = 0.1

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Content-Length", "20")
        self.end_headers()
        for _ in range(20):
            self.wfile.write(b"x")
            self.wfile.flush()
            time.sleep(self.pause)

    def log_message(self, *args):
        pass


class TestDeadline(unittest.TestCase):

    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Drip)
        self.server.daemon_threads = True
        thread = threading.Thread(target=self.server.serve_forever,
                                  daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = "http://127.0.0.1:{}/".format(self.server.server_port)

    def test_a_drip_ends_at_the_deadline(self):
        started = time.monotonic()
        with self.assertRaises(trust.DeadlineExceeded) as caught:
            trust.post(POLICY, self.url, b"<x/>", timeout=1, deadline=0.5)
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertIn("more than 0.5 seconds in all", str(caught.exception))

    def test_within_the_deadline_it_is_read_whole(self):
        self.assertEqual(trust.post(POLICY, self.url, b"<x/>", timeout=1,
                                    deadline=10), b"x" * 20)

    def test_without_a_deadline_as_before(self):
        self.assertEqual(trust.post(POLICY, self.url, b"<x/>", timeout=1),
                         b"x" * 20)


if __name__ == "__main__":
    unittest.main()
