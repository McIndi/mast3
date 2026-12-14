# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.server`

Serve the web UI with CherryPy, on the host and port of `server.conf`.

Before it starts, it checks two things, and refuses to start with a
message that says how to fix them:

* With `secure = true`, the certificate and the key must be there
(`CertificateNotFound`).
* With `secure = false`, the host must be `127.0.0.1` or `::1`, so
that passwords and session cookies never cross a network without TLS
(`InsecureServer`).
"""
import getpass
import os
import queue
import sys
import threading

import cherrypy
from cheroot.ssl.builtin import BuiltinSSLAdapter
from cheroot.wsgi import WSGIServer
from cherrypy.process.plugins import SignalHandler

from mast.config import MAST_HOME
from mast.logging import make_logger

__all__ = [
    "main", "stop_server", "check_certificate", "check_transport",
    "StartupError", "CertificateNotFound", "InsecureServer", "LOOPBACK",
]

LOOPBACK = ("127.0.0.1", "::1")


class StartupError(Exception):
    """The web UI cannot start. The message says how to fix it."""


class CertificateNotFound(StartupError):
    """
    _class_: `mast.web.server.CertificateNotFound`

    The web UI uses TLS (`secure = true`), but a file of its certificate
    is not there or cannot be read. The message says how to fix it.
    """


class InsecureServer(StartupError):
    """
    _class_: `mast.web.server.InsecureServer`

    The web UI would listen without TLS (`secure = false`) on an
    address that other hosts can reach.
    """


class _SignalHandler(SignalHandler):
    """
    The signals of CherryPy, handled in a thread.

    The handler of CherryPy writes to the log, then acts. Python runs a
    handler in the main thread, between two steps of what that thread
    does: when that is a write to the log, the second write raises an
    error, the signal is lost and the server does not stop. This
    handler only puts the signal in a queue (`SimpleQueue.put` may
    interrupt itself), and a thread does the rest.
    """

    def __init__(self, bus):
        super().__init__(bus)
        self._caught = queue.SimpleQueue()
        self._thread = None

    def subscribe(self):
        # Only the main thread can set handlers. In mastd the web server
        # is another thread, and mastd has its own handlers.
        if threading.current_thread() is not threading.main_thread():
            return
        self._thread = threading.Thread(
            target=self._run, name="mast-web-signals", daemon=True)
        self._thread.start()
        super().subscribe()

    def _handle_signal(self, signum=None, frame=None):
        self._caught.put(signum)

    def _run(self):
        while (signum := self._caught.get()) is not None:
            try:
                super()._handle_signal(signum)
            except Exception:
                make_logger("gui.main").exception(
                    "An error occurred while handling a signal")

    def finish(self):
        """Wait until the thread has handled the signals: it must not
        write to the log while Python exits."""
        if self._thread is not None:
            self._caught.put(None)
            self._thread.join(10)


def _in_home(path):
    return path if os.path.isabs(path) else os.path.join(MAST_HOME, path)


def _only_loopback(host):
    """Whether every address of `host` (an address or a name) is a
    loopback address of this host."""
    import ipaddress
    import socket
    try:
        found = {info[4][0] for info in socket.getaddrinfo(
            str(host), None, proto=socket.IPPROTO_TCP)}
        return bool(found) and all(
            ipaddress.ip_address(a.split("%")[0]).is_loopback for a in found)
    except (OSError, ValueError, UnicodeError):
        return False


def check_transport(secure, host):
    """
    _function_: `mast.web.server.check_transport(secure, host)`

    Raise `InsecureServer` if `secure` is False and `host` is not a
    loopback address (`127.0.0.1`, any of `127.0.0.0/8`, `::1`), or a
    name, such as `localhost`, that is only loopback addresses here.
    """
    if secure or host in LOOPBACK or _only_loopback(host):
        return
    raise InsecureServer(
        "The web UI does not use TLS (secure = false in server.conf), "
        "but it would listen on {}, where other hosts can reach it. "
        "Passwords and session cookies would cross the network in plain "
        "text. Set secure = true (with key and cert) in the [server] "
        "section of etc/local/server.conf, or set host = 127.0.0.1 to "
        "use the web UI only from this host.".format(host))


def check_certificate(server):
    """
    _function_: `mast.web.server.check_certificate(server)`

    If the web UI uses TLS, raise `CertificateNotFound` when the
    `cert`, the `key` or the `cacert` (if set) of the `[server]` stanza
    `server` is not there or cannot be read. A fresh install has no
    certificate.
    """
    if not server.get("secure"):
        return
    files = [("cert", server.get("cert")), ("key", server.get("key"))]
    if server.get("cacert"):
        files.append(("cacert", server.get("cacert")))
    problems = []
    for name, path in files:
        if not path:
            problems.append("{} is not set".format(name))
            continue
        full = _in_home(path)
        if not os.path.isfile(full):
            problems.append("{} = {} is not there".format(name, path))
        elif not os.access(full, os.R_OK):
            problems.append("{} = {} cannot be read".format(name, path))
    if not problems:
        return
    if sys.platform == "win32":
        command = "mast-python.bat contrib\\gen-cert.py"
    else:
        command = "./mast-python contrib/gen-cert.py"
    raise CertificateNotFound(
        "The web GUI uses TLS (secure = true in server.conf), but {}.\n"
        "Set key and cert in the [server] section of "
        "etc/local/server.conf to the files of your private key and "
        "certificate, or make a self-signed certificate with this "
        "command in {}:\n\n    {}\n\nThen start the web GUI again.".format(
            "; ".join(problems), MAST_HOME, command))


def check_packages():
    """
    _function_: `mast.web.server.check_packages()`

    Raise `StartupError` if this MAST has other packages than its
    deployment (`mast.jobs.deployment`).
    """
    from mast.jobs import deployment
    try:
        deployment.check()
    except deployment.PackageSetMismatch as exc:
        raise StartupError(str(exc))



# The Server header of every answer. cheroot would say the address that
# the server listens on
SERVER_NAME = "MAST"


def _name_server(adapter):
    """
    _function_: `mast.web.server._name_server(adapter)`

    Make the HTTP server of the cherrypy server `adapter` now, before
    the engine starts it, with the name `SERVER_NAME`.
    """
    if not adapter.httpserver:
        adapter.httpserver, _ = adapter.httpserver_from_self()
    adapter.httpserver.server_name = SERVER_NAME
    return adapter.httpserver

def main():
    """
    _function_: `mast.web.server.main()`

    Serve the web UI on the configured host and port, and block until
    a SIGTERM or equivalent (Ctrl + C) is received. Raises a
    `StartupError` if it cannot start.

    Logs to: `gui.main.log`
    """
    from mast.web.app import create_app, settings
    logger = make_logger("gui.main")
    logger.debug("Running as user {}".format(getpass.getuser()))
    logger.debug("Running in directory {}".format(os.getcwd()))
    values = settings()
    server = values["server"]
    check_transport(values["secure"], values["host"])
    check_certificate(dict(server, secure=values["secure"]))
    check_packages()
    app = create_app()

    cherrypy.tree.graft(app, "/")
    cherrypy.config.update({
        "engine.autoreload.on": False,
        "log.screen": True,
        "server.socket_port": values["port"],
        "server.socket_host": values["host"],
        "server.max_request_body_size": int(
            server.get("max_file_upload_size") or 536870912),
    })
    if values["secure"]:
        logger.debug("Configuring TLS")
        cherrypy.server.ssl_module = "builtin"
        cacert = server.get("cacert")
        WSGIServer.ssl_adapter = BuiltinSSLAdapter(
            _in_home(server["cert"]), _in_home(server["key"]),
            _in_home(cacert) if cacert else None)
    _name_server(cherrypy.server)
    engine = cherrypy.engine
    signals = engine.signal_handler = _SignalHandler(engine)
    try:
        signals.subscribe()
        if hasattr(engine, "console_control_handler"):
            engine.console_control_handler.subscribe()
        print("MAST Web listening on {}://{}:{}".format(
            "https" if values["secure"] else "http",
            values["host"], values["port"]))
        cherrypy.engine.start()
        cherrypy.engine.block()
    except KeyboardInterrupt:
        cherrypy.engine.exit()
    except Exception:
        logger.exception(
            "Sorry, an unhandled exception occurred while starting CherryPy")
    finally:
        signals.finish()


def web_parser():
    """The options of `mast web`."""
    import argparse
    return argparse.ArgumentParser(
        prog="mast web",
        description="Serve the web UI, its API and the documentation on "
                    "the host and port of etc/local/server.conf, until it "
                    "gets SIGTERM or Ctrl + C.")


def program(argv):
    """
    _function_: `mast.web.server.program(argv)`

    `mast web`: start the web server, as `main` does. It takes no
    arguments but `--help`. Return the exit status.
    """
    web_parser().parse_args(argv)
    logger = make_logger("mast.web")
    logger.info("Attempting to start web gui.")
    try:
        main()
    except StartupError as e:
        logger.error(str(e))
        print("mast web: {}".format(e), file=sys.stderr)
        return 1
    logger.info("web gui stopped")
    return 0


def stop_server():
    """
    _function_: `mast.web.server.stop_server()`

    Stop the web server. `main` then returns.
    """
    cherrypy.engine.exit()
