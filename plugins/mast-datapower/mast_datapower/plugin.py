# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_datapower.plugin`

The manifest of the DataPower plugin: the entry point `mast_plugin`
names it. It imports nothing else of the plugin.

The plugin is the distribution `mcindi-mast-datapower`: it has its own
version, and works with the versions of core in `CORE`.
"""
from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("mcindi-mast-datapower")
except PackageNotFoundError:
    __version__ = "0.0.0"

# The versions of core that it works with (mcindi-mast): the range of
# its distribution's dependency
CORE = ">=4.0.0.dev0,<5"
from mast.plugins import (
    SEE_ALL,
    COLLECT_CRYPTO, COLLECT_STATUS, TEST_CREDENTIALS, Attribute, Collector,
    Endpoint, Group, Kind, Manifest, Metric, Migrations, Monitor)
from mast_datapower.views import ACTIONS, VIEWS

__all__ = ["manifest", "DATAPOWER", "GROUPS", "MONITOR", "READ_COMMANDS"]

# A port that is not set is the standard port of DataPower. Another
# setting that is not set takes the default of [global] in
# appliances.conf
DATAPOWER = Kind(
    "datapower", "IBM DataPower appliance",
    capabilities=(COLLECT_CRYPTO, TEST_CREDENTIALS, COLLECT_STATUS),
    # SOMA and SSH both log in with a password
    credential_types=("password",),
    credential_test="datapower.check-credentials",
    # The Test button of the target bar: SOMA and SSH
    connectivity_test="datapower.test-connectivity",
    # The scope of an asset of the crypto inventory
    scope="domain",
    attributes=(
        Attribute("soma_port", "port", default=5550,
                  help="The port of the XML management interface (SOMA)."),
        Attribute("web_port", "port", default=9090,
                  help="The port of the WebGUI."),
        Attribute("ssh_port", "port", default=22, help="The port of SSH."),
        Attribute("soma_scheme", choices=("https", "http"),
                  help="The scheme of SOMA. A stored credential is sent "
                       "only over https."),
        Attribute("soma_uri", help="The URI of SOMA."),
        Attribute("soma_spec_file",
                  help="The SOMA spec file, relative to MAST_HOME."),
        Attribute("retry_interval", "int",
                  help="The seconds between retries of a request."),
    ),
    terminal="mast_datapower.ssh.shell:DataPowerShell",
    endpoints=(
        Endpoint("soma", "tls", "soma_port", "XML management interface"),
        Endpoint("ssh", "ssh", "ssh_port", "SSH"),
    ))

# The commands whose effect is read (a test keeps this list and the
# effects of the commands the same)
READ_COMMANDS = (
    "cert-audit", "cert-file-audit", "check-connectivity",
    "check-credentials", "collect-crypto", "collect-index", "collect-status",
    "copy-directory", "display-ethernet-interface", "display-routing-table",
    "export", "fetch-logs", "get-config", "get-encrypted-filesystem",
    "get-error-reports", "get-file", "get-filestore", "get-network",
    "get-status", "get-temporary-filesystem", "list-checkpoints",
    "list-domains",
    "list-groups", "list-host-aliases", "list-objects", "list-probes",
    "list-rbm-fallback", "list-secondary-addresses", "list-static-hosts",
    "list-static-routes", "list-users", "normal-backup", "object-audit",
    "tcp-connection-test", "test-connectivity", "xor",
)

# The groups of users of the plugin: MAST makes them without members
GROUPS = (
    Group("datapower-reader",
          "Run the DataPower commands that only read, on every appliance. "
          "Some of them read secrets: get-file, normal-backup and export "
          "download files and configuration.",
          tuple({"path": "mast/datapower/" + name, "allow": ["r", "x"],
                 "scope": {"all": True}} for name in READ_COMMANDS)
          + SEE_ALL),
    Group("datapower-operator",
          "Run every DataPower command, also those that change the "
          "appliances, on every appliance.",
          ({"path": "mast/datapower/*", "allow": ["r", "w", "x"],
            "scope": {"all": True}},) + SEE_ALL),
)

# The status of an appliance, for the status monitoring of core
# (mast_datapower.status.monitor reads it). A fleet is polled with mast
# monitoring set or Admin -> Monitoring
MONITOR = Monitor(
    kinds=("datapower",),
    read="mast_datapower.status.monitor:read",
    metrics=(
        Metric("cpu_1m", "CPU, 1 minute", unit="%", rollup="avg",
               warn=80, critical=95),
        Metric("mem_used_pct", "Memory used", unit="%", rollup="avg",
               warn=80, critical=95),
        Metric("load_pct", "System load", unit="%", rollup="avg",
               warn=80, critical=95),
        Metric("fs_used_temporary_pct", "Temporary space used", unit="%",
               rollup="max", warn=80, critical=95),
        Metric("fs_free_temporary_mb", "Free temporary space", unit=" MB",
               rollup="min", lower_is_worse=True),
        Metric("domains_down", "Domains down", rollup="max", warn=1),
        Metric("objects_down", "Objects down", rollup="max", warn=1),
    ),
    facts=("firmware", "delivery", "model", "serial", "uptime_seconds",
           "appliance_time"),
    # The domains and the objects down: its views (mast_datapower.views)
    )

manifest = Manifest(
    provider="datapower",
    title="IBM DataPower",
    version=__version__,
    api=1,
    core=CORE,
    commands="mast_datapower.commands:cli",
    kinds=(DATAPOWER,),
    groups=GROUPS,
    migrations=Migrations(
        "mast_datapower:migrations",
        tables=("crypto_cert_cache", "datapower_index_snapshots"),
        # Its 0002 makes crypto_cert_cache, which core's 0006 drops: core
        # is upgraded first, and both look whether the table is there.
        # Its 0003 moves the status history into core's monitor_* tables
        # (core's 0008) and drops its own. Its 0004 makes the appliance
        # index (mast_datapower.index)
        head="0004", core="0008"),
    rule_packs=("mast_datapower.crypto.rules.datapower",),
    choices="mast_datapower.plugin_utils.choices",
    completions="mast_datapower.complete:SOURCES",
    views=VIEWS,
    actions=ACTIONS,
    pages=("mast_datapower.views:page",),
    # The SOMA specs, its configuration and the scripts of contrib
    home="mast_datapower",
    tests="mast_datapower.tests",
    collectors=(Collector(
        "datapower.config", ("datapower",), "datapower.collect-crypto",
        params="mast_datapower.crypto.inventory:child_params",
        ports="mast_datapower.crypto.ports:ports",
        support="mast_datapower.crypto.pqc:support"),),
    monitors=(MONITOR,))
