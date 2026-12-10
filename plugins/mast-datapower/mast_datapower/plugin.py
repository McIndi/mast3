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
    Endpoint, Group, Kind, Manifest, Metric, Migrations, Monitor, Action,
    Task, View)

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
    # What the wizard Add a target schedules: the appliance index, and a
    # backup of every domain; and what restores a backup
    tasks=(Task("index", "datapower.collect-index"),
           Task("backup", "datapower.normal-backup",
                "Back up every domain", (("Domain", ("all-domains",)),)),
           # The Restore of a backup on the page of an appliance
           Task("restore", "datapower.restore-normal-backup")),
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

# The views of the plugin in the web UI: their functions are in
# mast_datapower.views, loaded only when a page shows one
_HERE = "mast_datapower.views:"
_KINDS = ("datapower",)
_STATUS = "r:mast/core/read-status"
_CRYPTO = "r:mast/core/crypto-inventory"
_COLLECT = Action("datapower.collect-index", "Collect the index")
_DOMAIN = {"Domain": "{domain}"}

VIEWS = (
    View("summary", "Summary", _KINDS, _HERE + "summary", _STATUS,
         # The common tasks of an appliance
         actions=(Action("datapower.save", "Save the configuration"),
                  Action("datapower.normal-backup", "Back up"),
                  Action("datapower.set-checkpoint", "Set a checkpoint"),
                  Action("datapower.list-checkpoints", "Checkpoints"),
                  Action("datapower.get-status", "Read a status provider"),
                  Action("datapower.list-objects", "List objects"),
                  Action("datapower.object-audit", "Audit the objects"),
                  Action("datapower.cert-audit", "Audit the certificates"),
                  Action("datapower.fetch-logs", "Fetch the logs"),
                  Action("datapower.generate-error-report",
                         "Generate an error report"),
                  Action("datapower.quiesce-appliance", "Quiesce"),
                  Action("datapower.unquiesce-appliance", "Unquiesce"),
                  Action("datapower.reboot-appliance", "Reboot"),
                  Action("datapower.enable-statistics", "Enable statistics",
                         values={"save_config": True}, row=True,
                         when={"statistics": ("disabled",)}),
                  Action("datapower.disable-statistics",
                         "Disable statistics", row=True,
                         when={"statistics": ("enabled",)})),
         help="The last status poll of each appliance in short: its "
              "health, firmware, domains and the objects that are down. "
              "With Statistics disabled, an appliance does not measure its "
              "CPU, so its CPU chart stays empty: Enable statistics turns "
              "it on and saves the configuration."),
    View("domains", "Domains", _KINDS, _HERE + "domains", _STATUS,
         actions=(
             Action("datapower.add-domain", "Add a domain"),
             Action("datapower.save", "Save", values=_DOMAIN, row=True),
             Action("datapower.restart-domain", "Restart", values=_DOMAIN,
                    row=True),
             Action("datapower.quiesce-domain", "Quiesce", values=_DOMAIN,
                    row=True, when={"op_state": ("up",)}),
             Action("datapower.unquiesce-domain", "Unquiesce",
                    values=_DOMAIN, row=True),
             Action("datapower.disable-domain", "Disable", values=_DOMAIN,
                    row=True, when={"admin_state": ("enabled",)}),
             Action("datapower.enable-domain", "Enable", values=_DOMAIN,
                    row=True, when={"admin_state": ("disabled",)}),
             Action("datapower.normal-backup", "Back up", values=_DOMAIN,
                    row=True),
             Action("datapower.set-checkpoint", "Set a checkpoint",
                    values=_DOMAIN, row=True),
             Action("datapower.list-checkpoints", "Checkpoints",
                    values=_DOMAIN, row=True)),
         help="The application domains of each appliance, from its last "
              "status poll: whether each is up and enabled, and how many "
              "of its objects are down."),
    View("services", "Services", _KINDS, _HERE + "services", _STATUS,
         actions=(
             Action("datapower.quiesce-service", "Quiesce",
                    values={"Domain": "{domain}", "type": "{class}",
                            "name": "{service}"}, row=True,
                    when={"state": ("up",)}),
             Action("datapower.unquiesce-service", "Unquiesce",
                    values={"Domain": "{domain}", "type": "{class}",
                            "name": "{service}"}, row=True),
             Action("datapower.export", "Export",
                    values={"Domain": "{domain}", "object_class": "{class}",
                            "object_name": "{service}"}, row=True),
             Action("datapower.flush-document-cache",
                    "Flush the document cache",
                    values={"Domain": "{domain}"}, row=True)),
         help="The services of each domain (ServicesStatusPlus), from the "
              "status polls: each domain is read every 15 minutes."),
    View("findings", "Findings", _KINDS, _HERE + "findings",
         "datapower.collect-index",
         actions=(_COLLECT,
                  Action("datapower.enable-statistics", "Enable statistics",
                         values={"save_config": True}, row=True,
                         when={"rule": ("datapower.statistics-off",)}),
                  Action("datapower.set-checkpoint", "Set a checkpoint",
                         values={"Domain": "{object}"}, row=True,
                         when={"rule": ("datapower.no-checkpoint",)})),
         help="What the appliance index and the last status poll say "
              "could be better: a privileged user other than admin, a "
              "group that allows everything, an application domain "
              "without a checkpoint, Statistics disabled."),
    View("users", "Users", _KINDS, _HERE + "users",
         "datapower.list-users",
         actions=(_COLLECT,
                  Action("datapower.add-user", "Add a user"),
                  Action("datapower.change-password", "Change the password",
                         values={"User": "{user}"}, row=True),
                  Action("datapower.force-change-password",
                         "Force a new password", values={"User": "{user}"},
                         row=True),
                  Action("datapower.del-user", "Remove",
                         values={"User": "{user}"}, row=True)),
         help="The users of each appliance, from its last index: their "
              "access level, group and state. Collect the index to read "
              "them again."),
    View("groups", "Groups", _KINDS, _HERE + "groups",
         "datapower.list-groups",
         actions=(_COLLECT,
                  Action("datapower.add-group", "Add a group"),
                  Action("datapower.del-group", "Remove",
                         values={"UserGroup": "{group}"}, row=True)),
         help="The user groups of each appliance, from its last index, "
              "with their access policies (domain/resource?Access=...)."),
    View("checkpoints", "Checkpoints", _KINDS, _HERE + "checkpoints",
         "datapower.list-checkpoints",
         actions=(_COLLECT,
                  Action("datapower.set-checkpoint", "Set a checkpoint"),
                  Action("datapower.rollback-checkpoint", "Roll back",
                         values={"Domain": "{domain}",
                                 "checkpoint_name": "{checkpoint}"},
                         row=True),
                  Action("datapower.remove-checkpoint", "Remove",
                         values={"Domain": "{domain}",
                                 "checkpoint_name": "{checkpoint}"},
                         row=True)),
         help="The checkpoints of each domain, from the last index: what a "
              "domain can be rolled back to."),
    View("changes", "Changes", _KINDS, _HERE + "changes",
         "datapower.collect-index",
         actions=(_COLLECT,),
         help="What changed between the two newest indexes of each "
              "appliance: users, groups, domains and checkpoints that were "
              "added, removed or changed."),
    View("crypto-profiles", "Crypto profiles", _KINDS,
         _HERE + "crypto_profiles", _CRYPTO,
         actions=(Action("core.crypto-inventory", "Run the crypto inventory"),),
         help="The TLS profiles of each appliance (SSL server and client "
              "profiles, crypto profiles), from its newest crypto "
              "inventory: their protocols, how many ciphers, and their "
              "key-exchange groups. The Crypto page has their findings."),
    View("objects", "Objects down", _KINDS, _HERE + "objects", _STATUS,
         actions=(Action("datapower.list-objects", "List the objects",
                         values={"Domain": "{domain}",
                                 "ObjectClass": "{class}"}, row=True),
                  Action("datapower.restart-domain", "Restart the domain",
                         values=_DOMAIN, row=True)),
         help="The objects that were down at the last status poll of each "
              "appliance, with their domain, class and event code."),
)

# Next to the network of core's pages (the status polls)
ACTIONS = (
    Action("datapower.add-secondary-address", "Add an address",
           near="network.addresses"),
    Action("datapower.add-static-route", "Add a route",
           near="network.routes"),
    Action("datapower.add-host-alias", "Add a host alias",
           near="network.addresses"),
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
