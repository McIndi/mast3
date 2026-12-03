# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.testsuite.conformance.terminal`

The shells of the conformance kinds on the Terminal page
(`mast.terminal`). A device has a partition to log in to, as an option;
a host has none. They are not real: the tests of the Terminal page put a
fake shell in their place, and keep these for what the page reads (the
command, the targets parameter, the options).
"""
from mast.terminal.shell import Shell, ShellOption

__all__ = ["DeviceShell", "HostShell"]


class DeviceShell(Shell):
    """
    _class_: `mast.testsuite.conformance.terminal.DeviceShell`

    The shell of a conformance device.
    """
    command = "conformance.terminal"
    targets_param = "targets"
    options = (ShellOption("partition", "Partition", "main",
                           help="The partition that the shell logs in "
                                "to."),)

    def connect(self, timeout):
        raise ConnectionRefusedError(
            "{} is a conformance device: it has no SSH".format(self.name))


class HostShell(DeviceShell):
    """
    _class_: `mast.testsuite.conformance.terminal.HostShell`

    The shell of a conformance host: another shell than a device's, so a
    session cannot have both.
    """
    options = ()
