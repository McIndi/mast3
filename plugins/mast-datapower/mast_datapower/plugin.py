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
    COLLECT_CRYPTO, TEST_CREDENTIALS, Attribute, Collector, Endpoint, Group,
    Kind, Manifest, Migrations)

__all__ = ["manifest", "DATAPOWER", "GROUPS", "READ_COMMANDS"]

# A port that is not set is the standard port of DataPower. Another
# setting that is not set takes the default of [global] in
# appliances.conf
DATAPOWER = Kind(
    "datapower", "IBM DataPower appliance",
    capabilities=(COLLECT_CRYPTO, TEST_CREDENTIALS),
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
        Attribute("poll", "bool", default=False,
                  help="Collect the status of the appliance for the "
                       "Appliances page."),
    ),
    endpoints=(
        Endpoint("soma", "tls", "soma_port", "XML management interface"),
        Endpoint("ssh", "ssh", "ssh_port", "SSH"),
    ))

# The commands whose effect is read (a test keeps this list and the
# effects of the commands the same)
READ_COMMANDS = (
    "cert-audit", "cert-file-audit", "check-connectivity",
    "check-credentials", "collect-crypto", "collect-status",
    "copy-directory", "display-ethernet-interface", "display-routing-table",
    "export", "fetch-logs", "get-config", "get-encrypted-filesystem",
    "get-error-reports", "get-file", "get-filestore", "get-status",
    "get-temporary-filesystem", "list-checkpoints", "list-domains",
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
                 "scope": {"all": True}} for name in READ_COMMANDS)),
    Group("datapower-operator",
          "Run every DataPower command, also those that change the "
          "appliances, on every appliance.",
          ({"path": "mast/datapower/*", "allow": ["r", "w", "x"],
            "scope": {"all": True}},)),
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
        tables=("status_latest", "status_samples", "status_rollups",
                "crypto_cert_cache"),
        # Its 0002 makes crypto_cert_cache, which core's 0006 drops: core
        # is upgraded first, and both look whether the table is there
        head="0002", core="0001"),
    retention="mast_datapower.status.retention:prune",
    rule_packs=("mast_datapower.crypto.rules.datapower",),
    choices="mast_datapower.plugin_utils.choices",
    status="mast_datapower.status.summary:summary",
    # The SOMA specs, its configuration and the scripts of contrib
    home="mast_datapower",
    tests="mast_datapower.tests",
    collectors=(Collector(
        "datapower.config", ("datapower",), "datapower.collect-crypto",
        params="mast_datapower.crypto.inventory:child_params",
        ports="mast_datapower.crypto.ports:ports",
        support="mast_datapower.crypto.pqc:support"),),
    pages=("mast_datapower.status.page:page",
           "mast_datapower.ssh.page:page"))
