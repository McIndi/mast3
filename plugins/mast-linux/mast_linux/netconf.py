# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.netconf`

The network, firewall, logs and diagnostics of Linux hosts (LX9 to LX11
of docs/design/mast-4.x-linux.md).

An address or a route is changed live with `ip`, and kept where the
network stack of the host keeps it (NetworkManager, netplan,
systemd-networkd or ifupdown), in files of MAST's own. The firewall is
firewalld, ufw or nftables (a table of MAST's own, `inet mast`).

Two rules keep MAST in (L4): the helper refuses a change that removes
the address or the route of MAST's SSH session, or a rule that lets
MAST in; and every change is undone after `confirm_seconds` unless MAST
logs in again and confirms it, which the command does at once. A change
that cuts the host off undoes itself.
"""
import ipaddress
import os
from datetime import datetime, timezone

from mast.cli import Option, say
from mast_linux import inventory, privileged
from mast_linux.actions import OUT_DIR, for_each_host
from mast_linux.commands import LinuxParams, cli
from mast_linux.host import HostError

__all__ = ["add_address", "del_address", "add_route", "del_route",
           "get_interfaces", "list_hosts_entries", "add_hosts_entry",
           "del_hosts_entry", "flush_dns_cache", "tcp_connection_test",
           "check_connectivity", "get_firewall", "allow_port",
           "del_firewall_rule", "enable_firewall", "disable_firewall",
           "fetch_logs", "get_diag_info"]

network = cli.section("network")
firewall = cli.section("firewall")
logs = cli.section("logs")


def _seconds(target):
    try:
        return max(15, int(target.attr("confirm_seconds", 60)))
    except (TypeError, ValueError):
        return privileged.CONFIRM_SECONDS


def _confirmed(host, target, login, operation, *args):
    """Run a change that waits to be confirmed, and confirm it over a new
    connection. Returns the lines of the helper, and "confirmed"."""
    seconds = _seconds(target)
    privileged.state(host)
    try:
        # No longer than the helper waits: a change that cuts this
        # connection may never answer
        out = privileged.call(host, target, operation, *args, seconds,
                              timeout=seconds + 15)
    except HostError as exc:
        # -1: the connection closed before the helper ended
        if getattr(exc, "status", -1) != -1:
            raise
        raise privileged.HelperError(
            "{}: the connection was lost during the change: the helper "
            "undoes it {} seconds after it was made".format(
                target.name, seconds)) from None
    username, password, identity = login
    result = privileged.confirm(target, username, password, identity, out,
                                warn=say)
    notes = [line for line in out.splitlines()
             if line.strip() and not line.startswith("token ")]
    return notes, result


def _cidr(value):
    try:
        return str(ipaddress.ip_interface(value))
    except ValueError:
        raise ValueError("{} is not an address with a prefix "
                         "(10.0.0.5/24)".format(value)) from None


def _address(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError("{} is not an address".format(value)) from None


# Addresses and routes
# ====================

class Address(LinuxParams):
    interface: str = Option(short="i", help="The interface (eth0).")
    address: str = Option(short="A", help="The address and its prefix "
                                          "(10.0.0.5/24).")


@network.command("add-address", effect="change", access="change", group="network")
def add_address(params: Address):
    """Add an IP address to an interface of each host, now and at every
boot (in the configuration of its network stack). It is undone unless
MAST can log in again after it."""
    cidr = _cidr(params.address)

    def act(host, target, login):
        notes, result = _confirmed(host, target, login, "addr-add",
                                   params.interface, cidr)
        return [params.interface, cidr, result, "\n".join(notes)]
    return for_each_host(params, "Adding {} on".format(cidr), act,
                         ("interface", "address", "confirmed", "kept by"),
                         change=True)


@network.command("del-address", effect="change", access="change", group="network")
def del_address(params: Address):
    """Remove an IP address from an interface of each host. The address
that MAST connects to is refused. If the configuration of the host has
it in a file that MAST did not write, the result says that it comes
back at the next boot."""
    cidr = _cidr(params.address)

    def act(host, target, login):
        notes, result = _confirmed(host, target, login, "addr-del",
                                   params.interface, cidr)
        return [params.interface, cidr, result, "\n".join(notes)]
    return for_each_host(params, "Removing {} on".format(cidr), act,
                         ("interface", "address", "confirmed", "kept by"),
                         change=True)


class Route(LinuxParams):
    destination: str = Option(short="D", help="The network (10.20.0.0/16), "
                                              "or default.")
    gateway: str = Option("", short="G", help="The gateway (10.0.0.1).")
    interface: str = Option("", short="i", help="The interface (eth0).")
    metric: str = Option("", help="Its metric.")


def _route_args(params, add):
    destination = params.destination.strip()
    if destination != "default":
        try:
            destination = str(ipaddress.ip_network(destination,
                                                   strict=False))
        except ValueError:
            raise ValueError("{} is not a network".format(
                destination)) from None
    gateway = _address(params.gateway) if params.gateway else "-"
    if params.metric and not params.metric.isdigit():
        raise ValueError("The metric is a number.")
    if add and gateway == "-" and not params.interface:
        raise ValueError("Give a gateway or an interface.")
    return (destination, gateway, params.interface or "-",
            params.metric or "-")


@network.command("add-route", effect="change", access="change", group="network")
def add_route(params: Route):
    """Add a static route to each host, now and at every boot. It is
undone unless MAST can log in again after it."""
    args = _route_args(params, True)

    def act(host, target, login):
        notes, result = _confirmed(host, target, login, "route-add", *args)
        return [args[0], args[1], result, "\n".join(notes)]
    return for_each_host(params, "Adding a route to {} on".format(args[0]),
                         act, ("destination", "gateway", "confirmed",
                               "kept by"), change=True)


@network.command("del-route", effect="change", access="change", group="network")
def del_route(params: Route):
    """Remove a route from each host. A route that MAST reaches the host
through is refused."""
    args = _route_args(params, False)

    def act(host, target, login):
        notes, result = _confirmed(host, target, login, "route-del", *args)
        return [args[0], args[1], result, "\n".join(notes)]
    return for_each_host(params, "Removing a route to {} on".format(
        args[0]), act, ("destination", "gateway", "confirmed", "kept by"),
        change=True)


@network.command("get-interfaces", effect="read", access="read", exclusive=False,
                 group="network")
def get_interfaces(params: LinuxParams):
    """The interfaces of each host: their state, MTU and MAC address,
with no privilege."""
    def read(host, target, login):
        rows = []
        for line in host.run("interfaces").splitlines():
            parts = line.split()
            if len(parts) < 3 or not parts[0].endswith(":"):
                continue
            name = parts[1].rstrip(":").split("@")[0]
            state = parts[parts.index("state") + 1] if "state" in parts \
                else ""
            mtu = parts[parts.index("mtu") + 1] if "mtu" in parts else ""
            mac = ""
            if "link/ether" in parts:
                mac = parts[parts.index("link/ether") + 1]
            rows.append([name, state, mtu, mac])
        return rows
    return for_each_host(params, "Reading the interfaces of", read,
                         ("interface", "state", "mtu", "mac"))


# /etc/hosts and DNS
# ==================

@network.command("list-hosts-entries", effect="read", access="read", exclusive=False,
                 group="network")
def list_hosts_entries(params: LinuxParams):
    """The lines of /etc/hosts of each host: an address and its names."""
    def read(host, target, login):
        rows = []
        for line in host.run("hosts").splitlines():
            parts = line.split("#", 1)[0].split()
            if len(parts) >= 2:
                rows.append([parts[0], " ".join(parts[1:])])
        return rows
    return for_each_host(params, "Reading /etc/hosts of", read,
                         ("address", "names"))


class HostsEntry(LinuxParams):
    address: str = Option(short="A", help="The IP address.")
    name: list[str] = Option(default_factory=list, short="n",
                             help="A name of the address (repeat it).")


@network.command("add-hosts-entry", effect="change", access="change", group="network")
def add_hosts_entry(params: HostsEntry):
    """Add a line to /etc/hosts of each host: an address and its
names."""
    address = _address(params.address)
    names = [n for item in params.name for n in item.split(",") if n]
    if not names:
        raise ValueError("Give a name (--name).")

    def act(host, target, login):
        privileged.call(host, target, "hosts-add", address, *names)
        return [address, " ".join(names)]
    return for_each_host(params, "Adding {} to /etc/hosts of".format(
        address), act, ("address", "names"), change=True)


@network.command("del-hosts-entry", effect="change", access="change", group="network")
def del_hosts_entry(params: HostsEntry):
    """Remove names of an address from /etc/hosts of each host, or every
line of the address if no name is given."""
    address = _address(params.address)
    names = [n for item in params.name for n in item.split(",") if n] or \
        ["-"]

    def act(host, target, login):
        for name in names:
            privileged.call(host, target, "hosts-del", address, name)
        return [address, "all" if names == ["-"] else " ".join(names)]
    return for_each_host(params, "Removing {} from /etc/hosts of".format(
        address), act, ("address", "removed"), change=True)


@network.command("flush-dns-cache", effect="change", access="change", group="network")
def flush_dns_cache(params: LinuxParams):
    """Empty the DNS cache of each host (systemd-resolved or nscd)."""
    def act(host, target, login):
        return [privileged.call(host, target, "flush-dns").strip()]
    return for_each_host(params, "Flushing the DNS cache of", act,
                         ("cache",), change=True)


# Tests from the host
# ===================

class TCPTest(LinuxParams):
    remote_host: str = Option(short="r", help="The host to connect to.")
    remote_port: int = Option(short="P", help="The TCP port.")
    timeout: int = Option(5, short="t", help="The seconds to wait.")


@network.command("tcp-connection-test", effect="read", access="read", exclusive=False,
                 group="network")
def tcp_connection_test(params: TCPTest):
    """Whether each host can open a TCP connection to remote_host on
remote_port (with nc, or the /dev/tcp of bash), with no privilege."""
    remote = _host_name(params.remote_host)
    if not 0 < params.remote_port < 65536:
        raise ValueError("The port is from 1 to 65535.")

    def act(host, target, login):
        status, out = host.run_test("tcp", remote, params.remote_port,
                                    params.timeout)
        return [remote, params.remote_port,
                "yes" if status == 0 else "no", out.strip()[:200]]
    return for_each_host(params, "Testing a connection from", act,
                         ("remote", "port", "connected", "detail"))


class Ping(LinuxParams):
    remote_host: str = Option(short="r", help="The host to ping.")
    count: int = Option(3, help="How many pings.")


@network.command("check-connectivity", effect="read", access="read", exclusive=False,
                 group="network")
def check_connectivity(params: Ping):
    """Whether each host can ping remote_host, and how long the answers
took."""
    remote = _host_name(params.remote_host)
    count = max(1, min(params.count, 20))

    def act(host, target, login):
        status, out = host.run_test("ping", remote, count, 0)
        summary = [line for line in out.splitlines()
                   if "packets" in line or "min/avg" in line]
        return [remote, "yes" if status == 0 else "no",
                "\n".join(summary)]
    return for_each_host(params, "Pinging from", act,
                         ("remote", "answered", "summary"))


def _host_name(value):
    value = value.strip()
    if not value or not all(c.isalnum() or c in ".-:_" for c in value) or \
            value.startswith("-"):
        raise ValueError("{!r} is not a host name or an address".format(
            value))
    return value


# The firewall
# ============

@firewall.command("get-firewall", effect="read", access="read", exclusive=False,
                  group="firewall")
def get_firewall(params: LinuxParams):
    """The firewall of each host: its backend (firewalld, ufw, nftables,
iptables), whether it is on, the policy of incoming traffic, and each
rule. Needs the root helper."""
    def read(host, target, login):
        found = inventory.read_firewall(host, target)
        rows = [[found["backend"], "yes" if found["active"] else "no",
                 found["policy"], r["action"], r["proto"], r["port"],
                 r["source"], r["place"]] for r in found["rules"]]
        return rows or [[found["backend"], "yes" if found["active"] else
                         "no", found["policy"], "", "", "", "", ""]]
    return for_each_host(params, "Reading the firewall of", read,
                         ("backend", "on", "policy", "rule", "proto", "port",
                          "source", "zone"))


class PortRule(LinuxParams):
    port: str = Option(short="P", help="The port, or a range (8000-8100).")
    protocol: str = Option("tcp", help="tcp or udp.")
    source: str = Option("", short="s",
                         help="Only from this address or network. The "
                              "default is from anywhere.")
    zone: str = Option("", help="The zone of firewalld. The default is "
                                "its default zone.")


def _rule_args(params):
    protocol = params.protocol.lower()
    if protocol not in ("tcp", "udp"):
        raise ValueError("The protocol is tcp or udp.")
    port = params.port.strip()
    bounds = port.split("-")
    if len(bounds) > 2 or not all(b.isdigit() and 0 < int(b) < 65536
                                  for b in bounds):
        raise ValueError("{} is not a port or a range".format(port))
    source = "-"
    if params.source:
        try:
            source = str(ipaddress.ip_network(params.source, strict=False))
        except ValueError:
            raise ValueError("{} is not an address or a network".format(
                params.source)) from None
    return protocol, port, source, params.zone or "-"


@firewall.command("allow-port", effect="change", access="change", group="firewall")
def allow_port(params: PortRule):
    """Let a port in through the firewall of each host, from anywhere or
from a source, and keep it at boot. On nftables the firewall of MAST
must be on (enable-firewall). It is undone unless MAST can log in again
after it."""
    args = _rule_args(params)

    def act(host, target, login):
        _, result = _confirmed(host, target, login, "fw-rule", "add", *args)
        return [args[0], args[1], "any" if args[2] == "-" else args[2],
                result]
    return for_each_host(params, "Allowing {}/{} on".format(args[1],
                                                            args[0]),
                         act, ("proto", "port", "source", "confirmed"),
                         change=True, refresh=("firewall",))


@firewall.command("del-firewall-rule", effect="change", access="change", group="firewall")
def del_firewall_rule(params: PortRule):
    """Remove a rule that allow-port made (the same port, protocol,
source and zone) from the firewall of each host. The rule that lets
MAST in over SSH is refused."""
    args = _rule_args(params)

    def act(host, target, login):
        _, result = _confirmed(host, target, login, "fw-rule", "del", *args)
        return [args[0], args[1], "any" if args[2] == "-" else args[2],
                result]
    return for_each_host(params, "Removing the rule of {}/{} on".format(
        args[1], args[0]), act, ("proto", "port", "source", "confirmed"),
        change=True, refresh=("firewall",))


@firewall.command("enable-firewall", effect="change", access="change", group="firewall")
def enable_firewall(params: LinuxParams):
    """Turn on the firewall of each host, letting SSH in from MAST first:
firewalld or ufw if the host has one, else a table of MAST's own in
nftables (incoming traffic dropped but established connections, the
loopback, ICMP and SSH from MAST). A host whose incoming traffic
another nftables table filters is refused. It is undone unless MAST
can log in again after it."""
    def act(host, target, login):
        notes, result = _confirmed(host, target, login, "fw-enable")
        return ["\n".join(notes), result]
    return for_each_host(params, "Turning on the firewall of", act,
                         ("firewall", "confirmed"), change=True,
                         refresh=("firewall",))


@firewall.command("disable-firewall", effect="change", access="change", group="firewall")
def disable_firewall(params: LinuxParams):
    """Turn off the firewall of each host (firewalld, ufw, or the table
of MAST in nftables)."""
    def act(host, target, login):
        notes, result = _confirmed(host, target, login, "fw-disable")
        return ["\n".join(notes), result]
    return for_each_host(params, "Turning off the firewall of", act,
                         ("firewall", "confirmed"), change=True,
                         refresh=("firewall",))


# Logs and diagnostics
# ====================

class Logs(LinuxParams):
    unit: str = Option("", short="u", help="Only the lines of this "
                                           "service.")
    since: str = Option("", help="From when, as journalctl takes it "
                                 "(-2h, 2026-12-01 10:00). The default is "
                                 "the last day.")
    lines: int = Option(500, short="n", help="At most this many lines.")
    out_dir: str = Option(OUT_DIR, short="o", widget="out_dir",
                          help="Where to write the logs.")


@logs.command("fetch-logs", effect="read", access="sensitive", exclusive=False, group="logs")
def fetch_logs(params: Logs):
    """Copy the logs of each host to out_dir (HOST-TIME.log): the
journal, or /var/log/messages where there is no journal, for one
service or all, since a time."""
    os.makedirs(params.out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines = max(1, min(params.lines, 100000))

    def act(host, target, login):
        out = privileged.call(host, target, "logs", params.unit or "-",
                              params.since or "-", lines, binary=True,
                              timeout=300)
        name = os.path.join(params.out_dir, "{}-{}.log".format(target.name,
                                                               stamp))
        with open(name, "wb") as handle:
            handle.write(out)
        return [name, out.count(b"\n")]
    return for_each_host(params, "Reading the logs of", act,
                         ("written to", "lines"))


class Diag(LinuxParams):
    out_dir: str = Option(OUT_DIR, short="o", widget="out_dir",
                          help="Where to write the archives.")


@logs.command("get-diag-info", effect="read", access="sensitive", exclusive=False, group="logs")
def get_diag_info(params: Diag):
    """Write one archive for a support case of each host to out_dir
(HOST-TIME-diag.tar.gz): its OS, uptime, disks, memory, addresses,
routes, listening ports, processes, services, packages, firewall, the
last day of its journal and the kernel's messages."""
    os.makedirs(params.out_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    def act(host, target, login):
        data = privileged.call(host, target, "diag", binary=True,
                               timeout=600)
        name = os.path.join(params.out_dir, "{}-{}-diag.tar.gz".format(
            target.name, stamp))
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return [name, len(data)]
    return for_each_host(params, "Gathering the diagnostics of", act,
                         ("written to", "bytes"))
