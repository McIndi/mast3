# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_datapower.ssh.shell`

The shell of a DataPower appliance on the Terminal page of the web UI
(`mast.terminal`): its CLI over SSH, logged in to a domain.
"""
import re

from mast.terminal.shell import Shell, ShellOption, is_password_prompt

__all__ = ["DataPowerShell", "finished"]


def finished(output):
    """True if `output` ends with a prompt of the DataPower CLI (the
    tests of `DataPower.ssh_finished_command`)."""
    lines = output.replace("\r", "").splitlines()
    last = lines[-1].strip() if lines else ""
    lower = output.strip().lower()
    return (last.endswith("#") or "Goodbye" in output
            or "nter new password" in output
            or bool(re.match(r".*?\[y/n\]", last))
            or lower.endswith("login:") or lower.endswith("password:")
            or lower.endswith("domain (? for all):")
            or is_password_prompt(output))


class DataPowerShell(Shell):
    """
    _class_: `mast_datapower.ssh.shell.DataPowerShell`

    The DataPower CLI of one appliance over SSH, with the checks of
    `mast_datapower.datapower.DataPower.ssh_connect` (the pinned host
    key of the registry): a user name and a password, typed at the
    `login:` prompt of the CLI when it asks, and the domain.
    """
    command = "datapower.terminal"
    targets_param = "appliances"
    options = (ShellOption("domain", "Domain", "default",
                           help="The domain that the CLI logs in to."),)

    def connect(self, timeout):
        from mast_datapower.datapower import DataPower
        if self.login.identity is not None:
            raise ValueError("The DataPower CLI takes a password, not an "
                             "SSH key.")
        dp = DataPower(self.name, "{}:{}".format(self.login.username,
                                                 self.login.password))
        # A host key that is not checked is said in the pane, not on the
        # standard output of the web server
        dp._warn_host_key = self.warnings.append
        try:
            banner = dp.ssh_connect(domain=self.options["domain"],
                                    timeout=timeout)
        finally:
            self.client = getattr(dp, "_ssh", None)
            self.channel = getattr(dp, "_ssh_conn", None)
        return banner

    def finished(self, output):
        return finished(output)
