# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Tests for the signals of `mast web`: it stops on SIGTERM, also when the
signal comes while the main thread writes to the log.
"""
import signal
import threading
import unittest

from cherrypy.process import wspbus

from mast.web import server


class TestSignals(unittest.TestCase):

    def setUp(self):
        self.bus = wspbus.Bus()
        self.exited = threading.Event()
        self.bus.subscribe("exit", self.exited.set)
        self.handler = server._SignalHandler(self.bus)
        self.addCleanup(self.handler.finish)
        self.addCleanup(self.handler.unsubscribe)

    def test_sigterm_during_a_write_to_the_log_stops_the_server(self):
        self.handler.subscribe()
        self.bus.state = wspbus.states.STARTED
        logged = []

        def log(message, level):
            # As stderr does when a handler interrupts a write to it
            if threading.current_thread() is threading.main_thread():
                raise RuntimeError("reentrant call")
            logged.append(message)
        self.bus.subscribe("log", log)
        self.addCleanup(self.bus.unsubscribe, "log", log)
        signal.raise_signal(signal.SIGTERM)
        self.assertTrue(self.exited.wait(10), "the server did not stop")
        self.handler.finish()
        self.assertIn("Caught signal SIGTERM.", logged)
        self.assertEqual(logged[-1], "Bus EXITED")

    def test_another_thread_sets_no_handlers(self):
        before = signal.getsignal(signal.SIGTERM)
        thread = threading.Thread(target=self.handler.subscribe)
        thread.start()
        thread.join()
        self.assertIs(signal.getsignal(signal.SIGTERM), before)
        self.assertIsNone(self.handler._thread)


if __name__ == "__main__":
    unittest.main()
