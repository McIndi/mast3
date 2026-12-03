# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.terminal.shell`

The shell of one target of a terminal session. A plugin gives one for
each of its kinds of target (`mast.plugins.Kind.terminal`, as
`module:attribute` of a `Shell` class); an extension of a kind has the
shell of the kind that it extends, unless it gives its own.

A `Shell` logs in (`connect`), which sets `channel` (an interactive
paramiko channel) and `client` (what `close` closes). `Shell` does the
rest: `run` sends a line and reads the answer until `finished` says
that it is complete, or until the channel is quiet for `quiet_seconds`
(a program that asks for something the shell does not know). Nothing
that is sent or read is logged, so a password typed at a prompt is in
no log.

    :::python
    class MyShell(Shell):
        command = "my.terminal"        # the job of a session
        targets_param = "targets"      # its parameter with the targets
        options = (ShellOption("domain", "Domain", "default"),)

        def connect(self, timeout):
            self.client = ...          # log in
            self.channel = self.client.invoke_shell()
            return self.read(timeout)  # the banner and the first prompt

        def finished(self, output):
            return output.rstrip().endswith("#") or super().finished(output)
"""
import re
import time
from dataclasses import dataclass

__all__ = ["Shell", "ShellOption", "Login", "is_password_prompt",
           "shell_of", "shells"]

_PASSWORD_PROMPT = re.compile(
    r"(password|passphrase)[^\n]*:\s*$|enter password\s*$", re.I)


def is_password_prompt(output):
    """True if the last line of `output` asks for a password."""
    lines = [line for line in (output or "").splitlines() if line.strip()]
    return bool(lines) and bool(_PASSWORD_PROMPT.search(lines[-1].strip()))


@dataclass(frozen=True)
class ShellOption(object):
    """
    _class_: `mast.terminal.shell.ShellOption(name, label, default="",
    help="")`

    A field of the Terminal page that the shell of a kind takes when it
    logs in (the domain of a DataPower appliance). The page shows it
    with the kind's title; its value is in `Shell.options`.
    """
    name: str
    label: str
    default: str = ""
    help: str = ""


class Login(object):
    """
    _class_: `mast.terminal.shell.Login(username, password=None,
    identity=None)`

    How a shell logs in: a user name, and a password or an SSH key
    (`mast.cli.results.SSHIdentity`). Its `repr` shows no secret.
    """
    __slots__ = ("username", "password", "identity")

    def __init__(self, username, password=None, identity=None):
        self.username = username
        self.password = password
        self.identity = identity

    def __repr__(self):
        return "Login({!r}, ...)".format(self.username)


class Shell(object):
    """
    _class_: `mast.terminal.shell.Shell(target, login, options)`

    The shell of one target (`mast.registry.Target`), logged in with
    `login` (a `Login`), with the values of its `options` (a dict).

    * `command`: The id of the command whose job records a session of
    this shell (`datapower.terminal`). Who may run it may open a
    terminal on the targets of this shell, and the Terminal page is for
    the users who may run one of them.
    * `targets_param`: The parameter of that command with the targets.
    * `options`: The `ShellOption`s that it takes.
    * `quiet_seconds`: After this many seconds without output, an
    answer is complete even without a prompt; None waits for a prompt
    (or the timeout).
    * `warnings`: What the pane says before the banner (a host key that
    is not checked).
    """
    command = None
    targets_param = "targets"
    options = ()
    quiet_seconds = None
    # How long the reads sleep when nothing came
    poll_seconds = 0.05

    def __init__(self, target, login, options=None):
        self.target = target
        self.name = target.name
        self.login = login
        self.options = {option.name: (options or {}).get(option.name)
                        or option.default for option in self.options}
        self.warnings = []
        self.client = None
        self.channel = None

    # What a shell gives
    def connect(self, timeout):
        """Log in, and set `channel` and `client`. Returns the banner
        and the first prompt. Raises if the login fails."""
        raise NotImplementedError

    def finished(self, output):
        """True if `output` ends where the shell waits for a line: a
        prompt. A password prompt always is."""
        return is_password_prompt(output)

    # What Shell does
    def connected(self):
        channel = self.channel
        transport = channel.get_transport() if channel is not None else None
        return bool(transport and transport.is_active()
                    and not channel.closed)

    def _pending(self):
        """What came since the last answer (the end of a line that was
        quiet for a while)."""
        found = ""
        while self.channel is not None and self.channel.recv_ready():
            found += self.channel.recv(4096).decode("utf-8", "replace")
        return found

    def read(self, timeout, output=""):
        """Read until `finished`, `quiet_seconds` without output, or the
        end of the channel. Raises `TimeoutError` after `timeout`
        seconds."""
        channel = self.channel
        deadline = time.monotonic() + timeout
        last = time.monotonic()
        while True:
            if channel.recv_ready():
                output += channel.recv(4096).decode("utf-8", "replace")
                last = time.monotonic()
                continue
            if output and self.finished(output):
                # A last look: the prompt may not be the end
                time.sleep(self.poll_seconds)
                if not channel.recv_ready():
                    return output
                continue
            if channel.closed or not self.connected():
                return output
            now = time.monotonic()
            if self.quiet_seconds is not None and output \
                    and now - last >= self.quiet_seconds:
                return output
            if now > deadline:
                raise TimeoutError(
                    "no prompt after {} seconds".format(timeout))
            time.sleep(self.poll_seconds)

    def run(self, line, timeout):
        """Send `line` and return the answer. Raises `TimeoutError`
        after `timeout` seconds."""
        if self.channel is None or not self.connected():
            raise ConnectionError("not connected")
        before = self._pending()
        self.channel.sendall(line + "\n")
        return self.read(timeout, before)

    def interrupt(self):
        """Send Ctrl-C."""
        if self.channel is not None:
            self.channel.send("\x03")

    def close(self):
        for thing in (self.channel, self.client):
            if thing is not None:
                try:
                    thing.close()
                except Exception:
                    pass


def shell_of(kind):
    """
    _function_: `mast.terminal.shell.shell_of(kind)`

    The `Shell` class of the kind of target `kind`: its own, or that of
    the nearest kind that it extends. None if it has none.
    """
    from mast import plugins, roots
    known = plugins.kinds()
    for name in plugins.lineage(kind):
        found = getattr(known[name], "terminal", None)
        if found:
            return roots.load(found)
    return None


def shells():
    """
    _function_: `mast.terminal.shell.shells()`

    `{kind: Shell class}` for each kind that can be used and has a
    shell. A shell that cannot be loaded is left out (and logged).
    """
    from mast import plugins
    from mast.logging import make_logger
    found = {}
    for kind in plugins.kinds():
        try:
            shell = shell_of(kind)
        except Exception:
            make_logger("gui").exception(
                "The terminal shell of the kind {} did not load".format(kind))
            continue
        if shell is not None:
            found[kind] = shell
    return found
