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
import re
from functools import partial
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
    Endpoint, Group, Kind, Manifest, Metric, Migrations, Monitor, Action,
    Task, View)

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


def _absolute_paths(value, comments=None):
    """Check each path using the attribute's comment syntax."""
    for number, line in enumerate(value.splitlines(), 1):
        if comments == "inline":
            line = line.partition("#")[0]
        path = line.strip()
        if not path or (comments == "line" and path.startswith("#")):
            continue
        if (not path.startswith("/") or "\\" in path
                or re.match(r"^/+[A-Za-z]:", path)):
            raise ValueError(
                "line {} ({!r}) must be an absolute POSIX path starting "
                "with /. Git Bash rewrites /... arguments for Windows "
                "programs. Set MSYS_NO_PATHCONV=1.".format(number, path))


_certificate_paths = partial(_absolute_paths, comments="line")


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
    # What the wizard Add a target runs: the root helper once, then the
    # host index and the backups
    tasks=(Task("setup", "linux.install-helper"),
           Task("index", "linux.collect-index"),
           Task("backup", "linux.backup"),
           Task("restore", "linux.restore")),
    attributes=(
        Attribute("ssh_port", "port", default=22, help="The port of SSH."),
        Attribute("connect_timeout", "int", default=15,
                  help="The seconds to wait for SSH to connect and log "
                       "in."),
        Attribute("command_timeout", "int", default=30,
                  help="The seconds to wait for one operation on the "
                       "host."),
        Attribute("cert_sources", "text", default="",
                  validate=_certificate_paths,
                  help="The certificate sources of the crypto inventory, "
                       "one absolute path per line: a directory, whose "
                       "files are read, or a file."),
        Attribute("cert_roots", "text", default="",
                  validate=_certificate_paths,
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
                  validate=partial(_absolute_paths, comments="inline"),
                  help="The paths that the file commands never read or "
                       "write, one shell pattern per line (* matches any "
                       "text, / too); a directory covers what is under "
                       "it. The root helper also has its own list (the "
                       "sudoers files, /etc/shadow, the host keys of SSH) "
                       "and the deny lines of /etc/mast-helper.conf."),
        Attribute("backup_paths", "text", default="/etc",
                  validate=_absolute_paths,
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
              "get-diag-info", "check-paths")

# The other reads: what linux-reader may run. Each is allowed by name, so
# that the file reads are only left out of linux-reader, not denied: a
# deny would take them from a user of linux-reader who is also in
# linux-files or linux-operator (a test checks that the two lists are
# every command of the plugin that reads)
READ_COMMANDS = ("check-connectivity", "check-credentials", "check-index",
                 "collect-crypto", "collect-index", "compare-hosts",
                 "find-group", "find-package", "find-port", "find-service",
                 "find-user", "get-firewall", "get-interfaces", "get-network",
                 "get-status", "index-changes", "list-authorized-keys",
                 "list-files", "list-groups", "list-hosts-entries",
                 "list-packages", "list-services", "list-updates",
                 "list-users", "tcp-connection-test")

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
          (_all("*", "r"),) + tuple(_all(name, "x")
                                    for name in READ_COMMANDS) + SEE_ALL),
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

# The views of the plugin in the web UI: their functions are in
# mast_linux.views, loaded only when a page shows one
_HERE = "mast_linux.views:"
_KINDS = ("linux",)

VIEWS = (
    View("summary", "Summary", _KINDS, _HERE + "summary",
         "linux.check-index",
         actions=(Action("linux.collect-index", "Collect the index again"),
                  Action("linux.install-helper", "Install the helper")),
         help="The newest index snapshot of each host in short. The index "
              "is what MAST read of the host the last time it collected "
              "it (linux.collect-index, by hand or on a schedule): the "
              "other views and searches read it, not the host."),
    View("findings", "Findings", _KINDS, _HERE + "findings",
         "linux.check-index",
         actions=(Action("linux.collect-index", "Collect the index again"),),
         help="What the rules of the index find in the newest snapshot "
              "of each host: users with uid 0, empty or expired "
              "passwords, failed services, ports open to anyone."),
    View("users", "Users", _KINDS, _HERE + "users", "linux.find-user",
         actions=(
             Action("linux.add-user", "Add a user"),
             Action("linux.add-authorized-key", "Add a key",
                    values={"user": "{user}"}, row=True),
             Action("linux.lock-user", "Lock", values={"user": "{user}"},
                    row=True, when={"password": ("set", "empty")}),
             Action("linux.unlock-user", "Unlock",
                    values={"user": "{user}"}, row=True,
                    when={"password": ("locked",)}),
             Action("linux.del-user", "Remove", values={"user": "{user}"},
                    row=True)),
         help="The users of each host, from its index: whether they can "
              "become root, the state of the password (never the hash) "
              "and how many SSH keys they have."),
    View("groups", "Groups", _KINDS, _HERE + "groups", "linux.find-group",
         actions=(
             Action("linux.add-group", "Add a group"),
             Action("linux.add-group-member", "Add a member",
                    values={"group": "{group}"}, row=True),
             Action("linux.del-group", "Remove",
                    values={"group": "{group}"}, row=True)),
         help="The groups of each host and their members, those whose "
              "primary group it is too."),
    View("packages", "Packages", _KINDS, _HERE + "packages",
         "linux.find-package",
         actions=(
             Action("linux.install-package", "Install a package"),
             Action("linux.apply-updates", "Apply the updates"),
             Action("linux.update-package", "Update",
                    values={"package": ["{package}"]}, row=True),
             Action("linux.remove-package", "Remove",
                    values={"package": ["{package}"]}, row=True)),
         help="The packages of each host, from its index.",
         search="Every package is listed. To narrow it, a name or glob, "
                "with a version test if you like: openssl<3.0.13, lib*.",
         complete="linux.package"),
    View("services", "Services", _KINDS, _HERE + "services",
         "linux.find-service",
         actions=(
             Action("linux.start-service", "Start",
                    values={"service": "{service}"}, row=True,
                    when={"state": ("stopped", "failed", "inactive")}),
             Action("linux.stop-service", "Stop",
                    values={"service": "{service}"}, row=True,
                    when={"state": ("running", "active")}),
             Action("linux.restart-service", "Restart",
                    values={"service": "{service}"}, row=True),
             Action("linux.enable-service", "At boot",
                    values={"service": "{service}"}, row=True)),
         help="The services of each host: whether each starts at boot, "
              "and its state."),
    View("ports", "Ports", _KINDS, _HERE + "ports", "linux.find-port",
         actions=(
             Action("linux.allow-port", "Allow a port"),
             Action("linux.allow-port", "Allow",
                    values={"port": "{port}", "protocol": "{protocol}"},
                    row=True)),
         help="Each port that a host listens on or that its firewall lets "
              "in, and what the firewall does with it."),
    View("firewall", "Firewall", _KINDS, _HERE + "firewall",
         "linux.find-port",
         actions=(
             Action("linux.allow-port", "Allow a port"),
             Action("linux.enable-firewall", "Turn it on"),
             Action("linux.disable-firewall", "Turn it off"),
             Action("linux.del-firewall-rule", "Remove",
                    values={"port": "{port}", "protocol": "{proto}",
                            "source": "{rule_source}", "zone": "{rule_zone}"},
                    row=True)),
         help="The firewall of each host (firewalld, ufw, nftables or "
              "iptables) and its rules. With nftables MAST keeps its own "
              "table, inet mast."),
    View("changes", "Changes", _KINDS, _HERE + "changes",
         "linux.index-changes",
         help="What changed on each host between its two newest "
              "snapshots: users, groups, packages, services and firewall "
              "rules.",
         search="Every change since the snapshot before the newest. To "
                "go further back, a date: 2026-11-30."),
)

# Next to the network of core's pages (the status polls)
ACTIONS = (
    Action("linux.add-address", "Add an address", near="network.addresses"),
    Action("linux.add-route", "Add a route", near="network.routes"),
    Action("linux.allow-port", "Allow a port", near="network.listening"),
)


manifest = Manifest(
    provider="linux",
    title="Linux",
    version=__version__,
    api=1,
    core=CORE,
    commands="mast_linux.commands:cli",
    # Its configuration: linux.conf
    home="mast_linux",
    kinds=(LINUX,),
    groups=GROUPS,
    # The host index (mast_linux.index, mast_linux.models.TABLES). It
    # needs only targets.id of core
    migrations=Migrations(
        "mast_linux:migrations",
        tables=("linux_index_snapshots", "linux_index_users",
                "linux_index_groups", "linux_index_packages",
                "linux_index_services"),
        head="0002", core="0001"),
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
