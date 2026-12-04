# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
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
    SEE_ALL,
    COLLECT_CRYPTO, COLLECT_STATUS, TEST_CREDENTIALS, Attribute, Collector,
    Endpoint, Group, Kind, Manifest, Metric, Monitor)

__all__ = ["manifest", "LINUX", "GROUPS", "MONITOR"]

LINUX = Kind(
    "linux", "Linux host",
    capabilities=(TEST_CREDENTIALS, COLLECT_CRYPTO, COLLECT_STATUS),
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
    endpoints=(Endpoint("ssh", "ssh", "ssh_port", "SSH"),),
    terminal="mast_linux.terminal:LinuxShell")

# Every command of the plugin only reads, but the terminal (a change: it
# needs w)
GROUPS = (
    Group("linux-reader",
          "Run the Linux commands that only read, on every host.",
          ({"path": "mast/linux/*", "allow": ["r", "x"],
            "scope": {"all": True}},) + SEE_ALL),
    Group("linux-operator",
          "Open a terminal on every host (the Terminal page): a shell "
          "that can change anything.",
          ({"path": "mast/linux/terminal", "allow": ["r", "w", "x"],
            "scope": {"all": True}},) + SEE_ALL),
)

# The status of a host, for the status monitoring of core
# (mast_linux.monitor reads it)
MONITOR = Monitor(
    kinds=("linux",),
    read="mast_linux.monitor:read",
    metrics=(
        Metric("load_per_cpu", "Load per CPU", rollup="avg",
               warn=1.0, critical=2.0),
        Metric("load_1m", "Load, 1 minute", rollup="max"),
        Metric("load_5m", "Load, 5 minutes", rollup="avg"),
        Metric("load_15m", "Load, 15 minutes", rollup="avg"),
        Metric("mem_used_pct", "Memory used", unit="%", rollup="avg",
               warn=85, critical=95),
        Metric("swap_used_pct", "Swap used", unit="%", rollup="max",
               warn=50, critical=80),
        Metric("root_free_pct", "Free on /", unit="%", rollup="min",
               warn=15, critical=5, lower_is_worse=True),
    ),
    facts=("os", "kernel", "uptime_seconds", "cpus"))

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
                          ports="mast_linux.crypto:ports"),),
    monitors=(MONITOR,))
