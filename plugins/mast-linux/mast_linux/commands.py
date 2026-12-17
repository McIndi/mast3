# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.commands`

The commands of `mast linux` (see `mast_linux`).
"""
from mast import registry
from mast.cli import Cli, Option, Params, Table, say
from mast.cli.results import current_identity
from mast_linux import host as hosts
from mast_linux import privileged, status
from mast_linux.terminal import Terminal

__all__ = ["cli", "LinuxParams", "get_status", "get_network",
           "check_credentials", "collect_crypto", "terminal"]

cli = Cli(
    description="Linux hosts over SSH: their status, index and crypto "
                "inventory, and changes through the root helper of MAST.",
    provider="linux", targets=("linux",), prog="mast linux")


class LinuxParams(Params):
    """
    _class_: `mast_linux.commands.LinuxParams`

    The hosts of a command, and how it logs in to them.
    """
    targets: list[str] = Option(
        default_factory=list, short="a", widget="appliances", target=True,
        help="The registered Linux hosts and fleets (see mast targets "
             "list).")
    credentials: list[str] = Option(
        default_factory=list, short="c", widget="credentials", secret=True,
        help="username:password: one for all the hosts, or one for every "
             "host, in their order.")
    credential: str | None = Option(
        None, widget="stored_credential",
        help="The name of a stored credential, with a password or an SSH "
             "key, in place of --credentials. It is sent only to a host "
             "whose host key is pinned.")


class _Rows(Table):
    """A table with one row for each host; a host whose `problem` is not
    empty is a failure."""

    def __init__(self, header, rows):
        super().__init__(header, rows)

    def outcomes(self):
        problem = list(self.header).index("problem")
        return [not row[problem] for row in self.rows]


def _logins(params):
    """`(target, username, password, identity)` for each host."""
    found = registry.resolve(list(params.targets))
    identity = current_identity()
    if not found:
        raise ValueError("Give the Linux hosts (--targets).")
    if identity is not None:
        return [(t, identity.username, None, identity) for t in found]
    given = list(params.credentials)
    if len(given) not in (1, len(found)):
        raise ValueError("Give one username:password for all the hosts, or "
                         "one for each host.")
    logins = []
    for n, target in enumerate(found):
        username, sep, password = given[0 if len(given) == 1 else n] \
            .partition(":")
        if not sep:
            raise ValueError("A credential is username:password.")
        logins.append((target, username, password, None))
    return logins


def _problem(exc):
    text = str(exc).splitlines()[0] if str(exc) else ""
    return "{}: {}".format(type(exc).__name__, text[:200]).rstrip(": ")


def _status_of(host):
    release = status.os_release(host.run("os-release"))
    kernel = host.run("kernel").strip()
    up = status.uptime(host.run("uptime"))
    load = status.loadavg(host.run("loadavg"))
    total, available = status.meminfo(host.run("meminfo"))
    memory = ""
    if total and available is not None:
        memory = "{:.0f}% of {:.1f} GiB used".format(
            100.0 * (total - available) / total, total / 1048576.0)
    return [release.get("PRETTY_NAME") or release.get("NAME") or "",
            kernel, status.describe_uptime(up),
            " ".join("{:.2f}".format(v) for v in load) if load else "",
            memory]


@cli.command("get-status", effect="read", access="read", exclusive=False)
def get_status(params: LinuxParams):
    """The status of each host: its OS (/etc/os-release), its kernel,
    how long it has run, its load averages and its memory. A host that
    cannot be read is a failure (exit status 1)."""
    rows = []
    for target, username, password, identity in _logins(params):
        say("Reading the status of {}".format(target.name))
        try:
            with hosts.connect(target, username, password, identity,
                               warn=say) as host:
                rows.append([target.name] + _status_of(host) + [""])
        except Exception as exc:
            rows.append([target.name, "", "", "", "", "", _problem(exc)])
    return _Rows(("target", "os", "kernel", "uptime", "load", "memory",
                  "problem"), rows)


@cli.command("get-network", effect="read", access="read", exclusive=False)
def get_network(params: LinuxParams):
    """The network of each host now: its IP addresses, its main routing
    tables (ip addr and ip route) and the ports where it listens
    (/proc/net). It needs no privilege on the host and changes nothing.
    The page of a host shows the same, from its status polls. A host that
    cannot be read is a failure (exit status 1)."""
    from mast.status.network import NetworkResult
    from mast_linux import network
    found, problems = {}, {}
    for target, username, password, identity in _logins(params):
        say("Reading the network of {}".format(target.name))
        try:
            with hosts.connect(target, username, password, identity,
                               warn=say) as host:
                found[target.name] = network.read(host)
        except Exception as exc:
            problems[target.name] = _problem(exc)
    return NetworkResult(found, problems)


@cli.command("check-credentials", effect="read", access="read", exclusive=False)
def check_credentials(params: LinuxParams):
    """Whether the credential logs in to each host over SSH, and
    whether the root helper of MAST is installed for its user (read with
    no sudo), and whether its user can change the host: it is root, it is in a group
    whose members can become root (wheel, sudo, admin, docker, lxd,
    incus-admin, disk), or it can write /etc/passwd, /etc/shadow or
    /etc/sudoers. It runs nothing that changes the host, and no sudo
    (sudo by a user that is not in sudoers reports an incident), so a
    sudo rule for the user alone is not seen. mast credentials test runs
    this for a stored credential."""
    rows = []
    for target, username, password, identity in _logins(params):
        say("Checking the credential on {}".format(target.name))
        try:
            with hosts.connect(target, username, password, identity,
                               warn=say) as host:
                release = status.os_release(host.run("os-release"))
                can_change, why = status.privileges(host.run("privileges"))
                helper = privileged.state(host)
            if can_change:
                say("{}: {} can change the host: {}".format(
                    target.name, username, why))
            rows.append([target.name, "yes",
                         {True: "yes", False: "no"}.get(can_change,
                                                        "unknown"),
                         _helper_cell(helper, username),
                         release.get("PRETTY_NAME") or "", ""])
        except Exception as exc:
            rows.append([target.name, "no", "unknown", "", "",
                         _problem(exc)])
    return _Rows(("target", "works", "can change", "helper", "firmware",
                  "problem"), rows)


def _helper_cell(found, username):
    """What check-credentials says of the root helper of a host:
    "installed (N)", "update available (N < VERSION)", "outdated (N,
    needs MIN_VERSION)" (refused until install-helper updates it), "newer
    (N > VERSION)", "not installed" or "not for USER"."""
    version = found["version"]
    if version is None and not found.get("raw"):
        return "not installed"
    if username not in found["users"]:
        return "not for {}".format(username)
    status = privileged.helper_status(version)
    if status == "outdated":
        return "outdated ({}, needs {})".format(
            found.get("raw") or version, privileged.MIN_VERSION)
    if status == "update available":
        return "update available ({} < {})".format(version,
                                                   privileged.VERSION)
    if status == "newer":
        return "newer ({} > {})".format(version, privileged.VERSION)
    return "installed ({})".format(version)


@cli.command("collect-crypto", effect="read", access="read", group="inventory",
             exclusive=False, passive=True)
def collect_crypto(params: LinuxParams):
    """Read the crypto inventory of each host and keep it as a snapshot:
the certificates, CA bundles and key files of its certificate sources
(cert_sources), under its permitted roots (cert_roots). Only
certificates leave the host: a key file is known by its owner, group,
mode and size. mast crypto inventory runs this for each Linux host."""
    from mast.crypto import writer
    from mast.jobs.runner import current_job
    from mast_linux import crypto
    from datetime import datetime, timezone
    job_id = current_job()
    rows = []
    for target, username, password, identity in _logins(params):
        say("Reading the crypto inventory of {}".format(target.name))
        started = datetime.now(timezone.utc)
        collected, error = None, None
        try:
            with hosts.connect(target, username, password, identity,
                               warn=say) as host:
                collected = crypto.collect(host, target, started_at=started)
        except Exception as exc:
            error = _problem(exc)
        snapshot = writer.write(
            target.id, collected, job_id=job_id, error=error, kind="linux",
            collector=crypto.COLLECTOR, at=datetime.now(timezone.utc))
        findings = ""
        if error is None:
            from mast.crypto.posture import evaluate
            try:
                findings = str(evaluate(snapshot))
            except Exception as exc:
                say("Could not run the posture rules: {}".format(
                    _problem(exc)))
        collected = collected or {}
        rows.append([target.name, str(snapshot),
                     str(len(collected.get("assets", []))),
                     str(len(collected.get("problems", []))), findings,
                     error or ""])
    return _Rows(("target", "snapshot", "assets", "problems", "findings",
                  "problem"), rows)


@cli.command("terminal", effect="change", access="privileged", exclusive=False, passive=True,
             internal=True)
def terminal(params: Terminal):
    """A session of the Terminal page of the web UI on Linux hosts: its
lines and the answers of the hosts. The web server records it; it
cannot be run as a command."""
    raise RuntimeError("linux.terminal is the record of a session of the "
                       "Terminal page; only the web server runs it.")


# The commands of the other modules, in the order of the help
from mast_linux import files  # noqa: E402,F401
from mast_linux import accounts  # noqa: E402,F401
from mast_linux import services  # noqa: E402,F401
from mast_linux import backups  # noqa: E402,F401
from mast_linux import netconf  # noqa: E402,F401
from mast_linux import index  # noqa: E402,F401
