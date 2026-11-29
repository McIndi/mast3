# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.linux.plugin`

The manifest of the Linux plugin (`mast.plugins.Manifest`). It imports
nothing else of the plugin.
"""
from mast import __version__
from mast.plugins import (
    TEST_CREDENTIALS, Attribute, Endpoint, Group, Kind, Manifest)

__all__ = ["manifest", "LINUX", "GROUPS"]

LINUX = Kind(
    "linux", "Linux host",
    capabilities=(TEST_CREDENTIALS,),
    # A host can take a password, a key, or both (see the credential
    # types of a target, mast.registry)
    credential_types=("password", "ssh-key"),
    credential_test="linux.check-credentials",
    attributes=(
        Attribute("ssh_port", "port", default=22, help="The port of SSH."),
        Attribute("connect_timeout", "int", default=15,
                  help="The seconds to wait for SSH to connect and log "
                       "in."),
        Attribute("command_timeout", "int", default=30,
                  help="The seconds to wait for one operation on the "
                       "host."),
    ),
    endpoints=(Endpoint("ssh", "ssh", "ssh_port", "SSH"),))

# Every command of the plugin only reads
GROUPS = (
    Group("linux-reader",
          "Run the Linux commands (they all only read), on every host.",
          ({"path": "mast/linux/*", "allow": ["r", "x"],
            "scope": {"all": True}},)),
)

manifest = Manifest(
    provider="linux",
    title="Linux",
    version=__version__,
    api=1,
    core="=={}".format(__version__),
    commands="mast.linux.commands:cli",
    kinds=(LINUX,),
    groups=GROUPS)
