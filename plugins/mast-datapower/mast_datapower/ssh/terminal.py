# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_datapower.ssh.terminal`

The command `datapower.terminal`: the job that records a session of the
Terminal page (`mast.terminal.sessions`) on appliances, and of `mast
datapower ssh` with a stored credential. The web server makes the job
and does it itself; it is not offered in the command dialog, and no
worker runs it. Who may run it may open a terminal on the appliances.
"""
from mast.cli import Cli, Option, Params
from mast_datapower.plugin_utils.params import APPLIANCES, STORED_CREDENTIAL

__all__ = ["cli", "Terminal", "terminal"]

from mast_datapower.provider import cli as _provider  # noqa: E402

cli = _provider.section("terminal")


class Terminal(Params):
    appliances: list[str] = Option(
        default_factory=list, short="a", widget=APPLIANCES, target=True,
        help="The appliances of the session.")
    credential: str | None = Option(
        None, widget=STORED_CREDENTIAL,
        help="The stored credential of the session, if it has one.")


@cli.command("terminal", effect="change", access="privileged", group="terminal", exclusive=False,
             passive=True,
             internal=True)
def terminal(params: Terminal):
    """A session of the Terminal page of the web UI: its lines and the
answers of the appliances. The web server records it; it cannot be run
as a command."""
    raise RuntimeError("ssh.terminal is the record of a session of the "
                       "Terminal page; only the web server runs it.")
