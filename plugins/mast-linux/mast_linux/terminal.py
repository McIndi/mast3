# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.terminal`

The shell of a Linux host on the Terminal page of the web UI
(`mast.terminal`), and the command `linux.terminal` whose job records a
session (`mast_linux.commands.terminal`). Who may run it may open a terminal on the hosts: it can change
anything, so its effect is `change`.

The shell logs in with `mast_linux.host.connect` (the pinned host key
of the registry; a password or an SSH key), opens an interactive shell
without colours (`TERM=dumb`), and sets a prompt that it knows
(`user@host:dir$ `), so that it knows where an answer ends. A program
that asks for something else is answered after two quiet seconds.
"""
import re

from mast.cli import Option, Params
from mast.terminal.shell import Shell

__all__ = ["LinuxShell", "Terminal", "PROMPT"]

# What the shell sets: no colours, a prompt that ends with $ or #, no
# continuation prompt to wait for. The leading space keeps it out of the
# history of most shells
SETUP = (" export TERM=dumb PS1='\\u@\\h:\\w\\$ ' PS2='> '; "
         "unset PROMPT_COMMAND")
# The prompt that SETUP gives: user@host:dir$ (or #, for root)
PROMPT = re.compile(r"^[^\s@]+@[^\s:]+:.*[$#] $")


class LinuxShell(Shell):
    """
    _class_: `mast_linux.terminal.LinuxShell`

    An interactive shell (bash, or the login shell of the user) on a
    Linux host over SSH.
    """
    command = "linux.terminal"
    targets_param = "targets"
    quiet_seconds = 2.0

    def connect(self, timeout):
        from mast_linux import host
        connected = host.connect(
            self.target, self.login.username, password=self.login.password,
            identity=self.login.identity, warn=self.warnings.append,
            timeout=timeout)
        self.client = connected.client
        self.channel = self.client.invoke_shell(term="dumb", width=200,
                                                height=50)
        # The banner (the message of the day) and the first prompt,
        # whatever it is
        banner = self.read(timeout)
        # Then the prompt that it knows: what SETUP echoes is not shown,
        # only the new prompt
        self.channel.sendall(SETUP + "\n")
        lines = self.read(timeout).replace("\r", "").splitlines()
        return banner.rstrip() + "\n" + (lines[-1] if lines else "")

    def finished(self, output):
        lines = output.replace("\r", "").splitlines()
        last = lines[-1] if lines else ""
        return bool(PROMPT.match(last)) or super().finished(output)


class Terminal(Params):
    targets: list[str] = Option(
        default_factory=list, short="a", widget="appliances", target=True,
        help="The hosts of the session.")
    credential: str | None = Option(
        None, widget="stored_credential",
        help="The stored credential of the session, if it has one.")

