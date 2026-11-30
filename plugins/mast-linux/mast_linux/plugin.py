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
_module_: `mast_linux.plugin`

The manifest of the Linux plugin (`mast.plugins.Manifest`). It imports
nothing else of the plugin.
"""
from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("mcindi-mast-linux")
except PackageNotFoundError:
    __version__ = "0.0.0"

# The versions of core that it works with (mcindi-mast): the range of
# its distribution's dependency
CORE = ">=4.0.0.dev0,<5"
from mast.plugins import (
    COLLECT_CRYPTO, TEST_CREDENTIALS, Attribute, Collector, Endpoint, Group,
    Kind, Manifest)

__all__ = ["manifest", "LINUX", "GROUPS"]

LINUX = Kind(
    "linux", "Linux host",
    capabilities=(TEST_CREDENTIALS, COLLECT_CRYPTO),
    # The scope of an asset of the crypto inventory: its certificate
    # source
    scope="source",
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
        Attribute("cert_sources", "text", default="",
                  help="The certificate sources of the crypto inventory, "
                       "one absolute path per line: a directory, whose "
                       "files are read, or a file."),
        Attribute("cert_roots", "text", default="",
                  help="The roots that a certificate source must be "
                       "under, one per line. The default is /etc/ssl, "
                       "/etc/pki, /etc/letsencrypt, /etc/nginx, "
                       "/etc/httpd, /etc/apache2 and "
                       "/usr/local/share/ca-certificates."),
        Attribute("tls_endpoints", "text", default="",
                  help="The TLS endpoints of the crypto inventory, one "
                       "per line: host:port, or a port of the host's "
                       "address, then the SNI name if the server needs "
                       "one (web1.example.com:443 shop.example.com). "
                       "MAST connects to each, as a client."),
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
    core=CORE,
    commands="mast_linux.commands:cli",
    kinds=(LINUX,),
    groups=GROUPS,
    rule_packs=("mast_linux.rules",),
    tests="mast_linux.tests",
    collectors=(Collector("linux.files", ("linux",), "linux.collect-crypto",
                          ports="mast_linux.crypto:ports"),))
