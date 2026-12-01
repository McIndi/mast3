# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2024, McIndi Solutions, All rights reserved.
"""
_module_: `mast.daemon`

This module implements a daemon on Linux platforms or a
Service on Windows platforms. It checks for any modules
which have a registered [entry point](https://packaging.python.org/en/latest/specifications/entry-points/)
called `mastd_plugin` which should be a subclass of `threading.Thread`.

When mastd starts (`mast daemon start`), it will search for and find `mastd_plugin`s and
attempt to start them. After one minute and each minute after that,
each thread will be checked. If it is alive, it will be left alone, but
if it is dead, it will be restarted. This process will continue until
`mastd` is stopped.
"""
import os
from mast import __version__

# This environment variable needs to be set for other imports to work
os.environ["MAST_VERSION"] = __version__

from .mast_daemon import *


def program(argv):
    """`mast daemon`: see `mast._daemon.program`."""
    from mast._daemon.program import program as _program
    return _program(argv)
