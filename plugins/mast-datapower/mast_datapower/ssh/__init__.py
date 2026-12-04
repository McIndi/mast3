# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2024, McIndi Solutions, All rights reserved.
"""
mast ssh: the DataPower CLI over SSH, on several appliances at once:
`mast datapower ssh` on the command line (`interactive`), and the shell of
the Terminal page of the web UI (`shell`; the page is `mast.terminal`), whose
sessions are jobs of the command `datapower.terminal` (`terminal`).
"""
from mast_datapower.plugin import __version__  # noqa: F401

# The job of a session of the Terminal page (ssh.terminal)
from .terminal import cli  # noqa: E402,F401
