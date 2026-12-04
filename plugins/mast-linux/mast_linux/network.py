# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.network`

The network of a Linux host, from the output of the fixed operation
`network` (`mast_linux.host.OPERATIONS`), in the shape of core
(`mast.status.network`): its addresses and its main routing tables
(`ip -o addr show`, `ip -4 route show`, `ip -6 route show`), and the
ports where it listens (`/proc/net/tcp`, `tcp6`, `udp` and `udp6`).
Reading `/proc` needs no tool and no privilege, so it does not say which
program listens: `service` is None. A UDP socket listens when it is
bound and not connected.

Each function reads text and never runs anything.
"""
import ipaddress

from mast.status import network as core

__all__ = ["parse", "addresses", "routes", "listening", "read"]

# The machines whose /proc/net prints addresses in big-endian order
BIG_ENDIAN = ("s390", "s390x", "ppc", "ppc64", "sparc", "sparc64", "mips",
              "mips64", "m68k", "parisc", "parisc64")

# The types of route that are not on a link or through a gateway
_ROUTE_TYPES = ("unicast", "unreachable", "blackhole", "prohibit", "throw",
                "local", "broadcast", "multicast", "anycast", "nat")

# TCP_LISTEN, and a bound UDP socket (TCP_CLOSE, which /proc names 07)
_TCP_LISTEN = "0A"
_UDP_BOUND = "07"


def _sections(text):
    """`{name: [lines]}` of the output of `network`."""
    found, current = {}, None
    for line in (text or "").split("\n"):
        line = line.rstrip("\r")
        if line.startswith("#") and " " not in line.strip():
            current = line[1:].strip()
            found.setdefault(current, [])
        elif current is not None and line.strip():
            found[current].append(line)
    return found


def addresses(lines):
    """
    _function_: `mast_linux.network.addresses(lines)`

    The addresses in the lines of `ip -o addr show`.
    """
    found = []
    for line in lines:
        parts = line.replace("\\", " ").split()
        if len(parts) < 4 or parts[2] not in ("inet", "inet6"):
            continue
        address, _, prefix = parts[3].partition("/")
        found.append({
            # eth0@if12 is the eth0 of a pair; a label (eth0:1) is the
            # last word before the flags, the interface is the second
            "interface": parts[1].split("@")[0],
            "family": "ipv4" if parts[2] == "inet" else "ipv6",
            "address": address, "prefix": prefix or None})
    return found


def routes(lines, family):
    """
    _function_: `mast_linux.network.routes(lines, family)`

    The routes in the lines of `ip -4 route show` (`family` "ipv4") or
    `ip -6 route show` ("ipv6"). A route over several next hops gives a
    route for each one; a route with no next hop (`unreachable`, ...) has
    its type as its interface.
    """
    found = []
    last = None
    for line in lines:
        words = line.split()
        if not words:
            continue
        if words[0] == "nexthop" and last is not None:
            hop = _options(words[1:])
            found.append(dict(last, gateway=hop.get("via"),
                              interface=hop.get("dev") or ""))
            continue
        kind = None
        if words[0] in _ROUTE_TYPES:
            kind, words = words[0], words[1:]
        if not words:
            continue
        options = _options(words[1:])
        last = {"family": family, "destination": words[0],
                "gateway": options.get("via"),
                "interface": options.get("dev")
                or (kind if kind not in (None, "unicast") else ""),
                "metric": options.get("metric")}
        if "via" in options or "dev" in options or kind not in (
                None, "unicast"):
            found.append(last)
    return found


def _options(words):
    found = {}
    for key, value in zip(words, words[1:]):
        if key in ("via", "dev", "metric") and key not in found:
            found[key] = value
    return found


def _ip(text, family, big_endian):
    """An address of /proc/net, in the byte order of its machine."""
    if family == "ipv4":
        raw = bytes.fromhex(text)
        return str(ipaddress.IPv4Address(raw if big_endian else raw[::-1]))
    words = [bytes.fromhex(text[n:n + 8]) for n in range(0, 32, 8)]
    raw = b"".join(w if big_endian else w[::-1] for w in words)
    return str(ipaddress.IPv6Address(raw).compressed)


def listening(sections, big_endian=False):
    """
    _function_: `mast_linux.network.listening(sections, big_endian=False)`

    The listening sockets in `{"tcp": lines, "tcp6": ..., "udp": ...,
    "udp6": ...}`, the lines of the files of `/proc/net`.
    """
    found = []
    for name in ("tcp", "tcp6", "udp", "udp6"):
        protocol = name[:3]
        family = "ipv6" if name.endswith("6") else "ipv4"
        for line in sections.get(name) or []:
            fields = line.split()
            if len(fields) < 4 or ":" not in fields[1] \
                    or fields[0] == "sl":
                continue
            local, _, port = fields[1].partition(":")
            remote = fields[2].partition(":")[0]
            state = fields[3].upper()
            if protocol == "tcp" and state != _TCP_LISTEN:
                continue
            if protocol == "udp" and (state != _UDP_BOUND
                                      or remote.strip("0")):
                continue
            try:
                found.append({"protocol": protocol,
                              "address": _ip(local, family, big_endian),
                              "port": int(port, 16)})
            except ValueError:
                continue
    return found


def parse(text, now=None):
    """
    _function_: `mast_linux.network.parse(text, now=None)`

    The network of the host (`mast.status.network.made`) from the output
    of the operation `network`. Without `ip` on the host it has only the
    listening ports, and says why in `error`.
    """
    sections = _sections(text)
    machine = (sections.get("arch") or [""])[0].strip()
    found = core.made(
        addresses(sections.get("addr") or []),
        routes(sections.get("route4") or [], "ipv4")
        + routes(sections.get("route6") or [], "ipv6"),
        listening(sections, machine in BIG_ENDIAN), now=now)
    if "no-ip" in sections:
        found["error"] = ("ip is not installed: no addresses or routes "
                          "(install iproute2)")
    return found


def read(host, now=None):
    """
    _function_: `mast_linux.network.read(host, now=None)`

    Run the operation `network` on `host` (a `mast_linux.host.Host`) and
    return its network.
    """
    return parse(host.run("network"), now=now)
