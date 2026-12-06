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
    Endpoint, Group, Kind, Manifest, Metric, Migrations, Monitor)
from mast_linux.views import ACTIONS, VIEWS

__all__ = ["manifest", "LINUX", "GROUPS", "MONITOR"]

# The default of file_deny (mast_linux.privileged.DEFAULT_DENY)
FILE_DENY = "\n".join((
    "/root",
    "/home/*/.ssh/id_*",
    "/etc/ssl/private",
    "/etc/pki/tls/private",
    "/etc/letsencrypt/archive",
    "/etc/letsencrypt/keys",
))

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
        # The root helper (mast_linux.privileged) and what it may touch
        Attribute("file_deny", "text", default=FILE_DENY,
                  help="The paths that the file commands never read or "
                       "write, one shell pattern per line (* matches any "
                       "text, / too); a directory covers what is under "
                       "it. The root helper also has its own list (the "
                       "sudoers files, /etc/shadow, the host keys of SSH) "
                       "and the deny lines of /etc/mast-helper.conf."),
        Attribute("backup_paths", "text", default="/etc",
                  help="What mast linux backup saves: absolute paths, one "
                       "per line, read through the root helper. A path of "
                       "file_deny is left out."),
        Attribute("confirm_seconds", "int", default=60,
                  help="A change to the network or the firewall is undone "
                       "after this many seconds unless MAST can log in "
                       "again and confirm it."),
        # The rules of the host index (mast_linux.index)
        Attribute("admin_groups", "text", default="",
                  help="The groups whose members may be in a sudo or "
                       "wheel group, one per line. Empty: the rule "
                       "linux.unexpected-admin is off."),
        Attribute("pinned_packages", "text", default="",
                  help="Packages that every host of a fleet must run at "
                       "the same version, one per line."),
    ),
    endpoints=(Endpoint("ssh", "ssh", "ssh_port", "SSH"),),
    terminal="mast_linux.terminal:LinuxShell")

# A path of the plugin's commands, on every host
def _all(path, allow):
    return {"path": "mast/linux/" + path, "allow": list(allow),
            "scope": {"all": True}}


# The reads that can show the content of any file of a host (L3 of
# docs/design/mast-4.x-linux.md): not for linux-reader
FILE_READS = ("get-file", "get-directory", "fetch-logs", "backup",
              "get-diag-info")

FILE_CHANGES = ("set-file", "copy-file", "del-file", "create-dir", "restore",
                "predeploy", "deploy", "postdeploy")
ACCOUNT_CHANGES = ("add-user", "del-user", "lock-user", "unlock-user",
                   "change-password", "force-change-password", "set-shell",
                   "add-authorized-key", "del-authorized-key", "add-group",
                   "del-group", "add-group-member", "del-group-member",
                   "set-user-groups")
PACKAGE_CHANGES = ("install-package", "remove-package", "update-package",
                   "apply-updates", "start-service", "stop-service",
                   "restart-service", "enable-service", "disable-service")
NETWORK_CHANGES = ("add-address", "del-address", "add-route", "del-route",
                   "add-hosts-entry", "del-hosts-entry", "flush-dns-cache",
                   "allow-port", "del-firewall-rule", "enable-firewall",
                   "disable-firewall")

GROUPS = (
    Group("linux-reader",
          "Run the Linux commands that only read, on every host, but those "
          "that show the content of files (get-file, get-directory, "
          "fetch-logs, backup, get-diag-info).",
          (_all("*", "rx"),) + tuple(
              {"path": "mast/linux/" + name, "deny": ["x"], "scope": None}
              for name in FILE_READS) + SEE_ALL),
    Group("linux-files",
          "Read and change the files of every host (but those of the deny "
          "list), back them up and restore them, and deploy.",
          tuple(_all(name, "rx") for name in FILE_READS) +
          tuple(_all(name, "rwx") for name in FILE_CHANGES) + SEE_ALL),
    Group("linux-accounts",
          "Change the users, groups and SSH keys of every host.",
          tuple(_all(name, "rwx") for name in ACCOUNT_CHANGES) + SEE_ALL),
    Group("linux-packages",
          "Install, remove and update the packages of every host, and "
          "start, stop and enable its services.",
          tuple(_all(name, "rwx") for name in PACKAGE_CHANGES) + SEE_ALL),
    Group("linux-network",
          "Change the addresses, routes, /etc/hosts and firewall of every "
          "host.",
          tuple(_all(name, "rwx") for name in NETWORK_CHANGES) + SEE_ALL),
    Group("linux-operator",
          "Run every Linux command on every host, the changes too, and "
          "open a terminal on it (the Terminal page): a shell that can "
          "change anything.",
          (_all("*", "rwx"),) + SEE_ALL),
)

# The status of a host, for the status monitoring of core
# (mast_linux.monitor reads it)
MONITOR = Monitor(
    kinds=("linux",),
    read="mast_linux.monitor:read",
    # The index of the host on its Targets page
    # The index of the host: its views (mast_linux.views), not a panel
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
    # The host index (mast_linux.index, mast_linux.models.TABLES). It
    # needs only targets.id of core
    migrations=Migrations(
        "mast_linux:migrations",
        tables=("linux_index_snapshots", "linux_index_users",
                "linux_index_groups", "linux_index_packages",
                "linux_index_services"),
        head="0001", core="0001"),
    retention="mast_linux.index:prune",
    rule_packs=("mast_linux.rules",),
    pages=("mast_linux.index_page:page",),
    completions="mast_linux.complete:SOURCES",
    views=VIEWS,
    actions=ACTIONS,
    tests="mast_linux.tests",
    collectors=(Collector("linux.files", ("linux",), "linux.collect-crypto",
                          ports="mast_linux.crypto:ports"),),
    monitors=(MONITOR,))
