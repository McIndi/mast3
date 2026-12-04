# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.status.network`

The network of a target: its IP addresses, its routing table and the
ports where it listens, in one shape for every kind. A monitor
(`mast.plugins.Monitor`) that reads them puts them in the detail of its
reading under `"network"` (`made`), and core shows them on the page of
the target with no code of the plugin. A plugin's command that reads
them now returns `NetworkResult`.

The network changes seldom, so a monitor reads it again only when it is
`due` (every `EVERY_MINUTES`), and otherwise keeps the one of its last
poll (`kept`). When reading it fails, the status is still kept: the
network then has an `error`, and is read again when it is due.

The shape (`made`):

* `read_at`: when it was read (ISO 8601, UTC).
* `addresses`: `{"interface", "family" ("ipv4" or "ipv6"), "address",
  "prefix"}`.
* `routes`: `{"family", "destination" (with its prefix, `0.0.0.0/0`),
  "gateway" (None for a route on the link), "interface", "metric"}`.
* `listening`: `{"protocol" ("tcp" or "udp"), "address", "port",
  "service"}`. `service` is what the target says listens there, or None.
* `error`: why it could not be read, or None.
* `truncated`: True when a list had more than `MAX_ROWS` entries.
"""
from datetime import datetime, timedelta, timezone

from mast.cli.results import Result, Table

__all__ = ["EVERY_MINUTES", "MAX_ROWS", "made", "failed", "due", "kept",
           "read", "NetworkResult"]

# How often a monitor reads the network again
EVERY_MINUTES = 15

# The most entries of each list that are kept
MAX_ROWS = 500

_ANY = {"ipv4": "0.0.0.0", "ipv6": "::"}


def _family(address):
    return "ipv6" if ":" in (address or "") else "ipv4"


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _text(value):
    value = "" if value is None else str(value).strip()
    return value or None


def _destination(destination, prefix, family):
    destination = _text(destination) or _ANY[family]
    if "/" in destination:
        return destination
    if destination == "default":
        return _ANY[family] + "/0"
    if prefix is None:
        prefix = 32 if family == "ipv4" else 128
    return "{}/{}".format(destination, prefix)


def _gateway(gateway):
    gateway = _text(gateway)
    return None if gateway in (None, "0.0.0.0", "::") else gateway


def _now():
    return datetime.now(timezone.utc)


def made(addresses=(), routes=(), listening=(), now=None):
    """
    _function_: `mast.status.network.made(addresses=(), routes=(),
    listening=(), now=None)`

    The network of a target in the shape of this module, from dicts with
    the keys of the shape (missing keys are None): each value cleaned,
    duplicates dropped, sorted, and at most `MAX_ROWS` of each.
    """
    now = now or _now()
    found_addresses = set()
    for item in addresses:
        address = _text(item.get("address"))
        if address is None:
            continue
        found_addresses.add((
            _text(item.get("interface")) or "",
            _text(item.get("family")) or _family(address), address,
            _int(item.get("prefix"))))
    found_routes = set()
    for item in routes:
        family = _text(item.get("family")) or _family(
            item.get("destination") or item.get("gateway"))
        found_routes.add((
            family,
            _destination(item.get("destination"), _int(item.get("prefix")),
                         family),
            _gateway(item.get("gateway")),
            _text(item.get("interface")) or "", _int(item.get("metric"))))
    found_listening = set()
    for item in listening:
        port = _int(item.get("port"))
        if port is None:
            continue
        found_listening.add((
            (_text(item.get("protocol")) or "tcp").lower(),
            _text(item.get("address")) or "0.0.0.0", port,
            _text(item.get("service"))))
    truncated = any(len(found) > MAX_ROWS for found in (
        found_addresses, found_routes, found_listening))

    def first(found, key):
        return sorted(found, key=key)[:MAX_ROWS]

    return {
        "read_at": now.isoformat(),
        "addresses": [
            {"interface": i, "family": f, "address": a, "prefix": p}
            for i, f, a, p in first(found_addresses,
                                    lambda r: (r[0], r[1], r[2],
                                               r[3] if r[3] is not None
                                               else -1))],
        "routes": [
            {"family": f, "destination": d, "gateway": g, "interface": i,
             "metric": m}
            for f, d, g, i, m in first(
                found_routes,
                lambda r: (r[0], r[1].endswith("/0") is False, r[1],
                           r[4] if r[4] is not None else -1, r[2] or "",
                           r[3]))],
        "listening": [
            {"protocol": p, "address": a, "port": n, "service": s}
            for p, a, n, s in first(found_listening,
                                    lambda r: (r[0], r[2], r[1],
                                               r[3] or ""))],
        "error": None,
        "truncated": truncated,
    }


def failed(error, now=None):
    """
    _function_: `mast.status.network.failed(error, now=None)`

    The network of a target that could not be read: no entries, and
    `error`, the first line of the exception or text, as its `error`.
    """
    text = str(error).splitlines()[0] if str(error) else ""
    if isinstance(error, BaseException):
        text = "{}: {}".format(type(error).__name__, text).rstrip(": ")
    found = made(now=now)
    found["error"] = text[:300] or "failed"
    return found


def kept(previous):
    """
    _function_: `mast.status.network.kept(previous)`

    The network in `previous`, the detail of the last poll, or None.
    """
    found = (previous or {}).get("network")
    return found if isinstance(found, dict) else None


def due(previous, now=None, minutes=EVERY_MINUTES):
    """
    _function_: `mast.status.network.due(previous, now=None,
    minutes=EVERY_MINUTES)`

    True when the network must be read again: `previous` (the detail of
    the last poll) has none, or it was read `minutes` or more ago.
    """
    found = kept(previous)
    if not found or not found.get("read_at"):
        return True
    try:
        last = datetime.fromisoformat(found["read_at"])
    except (TypeError, ValueError):
        return True
    return (now or _now()) - last >= timedelta(minutes=minutes)


def read(previous, reader, now=None, minutes=EVERY_MINUTES):
    """
    _function_: `mast.status.network.read(previous, reader, now=None,
    minutes=EVERY_MINUTES)`

    The network for the detail of a poll: `reader()` (which returns what
    `made` returns) when it is `due`, otherwise the one that `previous`
    kept. When `reader` raises, even when the poll ran out of time, the
    network is `failed` and the status of the poll is kept all the same,
    so a monitor reads the network after its values. A failed network is
    read again when it is due, not at each poll.
    """
    if not due(previous, now, minutes):
        return kept(previous)
    try:
        return reader()
    except Exception as exc:
        return failed(exc, now)


class NetworkResult(Result):
    """
    _class_: `mast.status.network.NetworkResult(networks, problems=None)`

    What a command that reads the network of targets returns: three
    tables (addresses, routes, listening ports) with a column `target`.
    `networks` is `{target name: network}` (the shape of this module);
    `problems` is `{target name: why it could not be read}`, the targets
    that failed. A network that was read in part (its `error` set, as for
    a Linux host without `ip`) gives its rows, is a problem too, and
    fails.
    """

    def __init__(self, networks, problems=None, history=""):
        self.networks = dict(networks)
        self.problems = dict(problems or {})
        self.history = history

    def tables(self):
        addresses, routes, listening = [], [], []
        for name, network in self.networks.items():
            for a in network.get("addresses") or []:
                addresses.append([
                    name, a["interface"], a["family"],
                    a["address"] if a["prefix"] is None
                    else "{}/{}".format(a["address"], a["prefix"])])
            for r in network.get("routes") or []:
                routes.append([
                    name, r["family"], r["destination"], r["gateway"] or "",
                    r["interface"],
                    "" if r["metric"] is None else str(r["metric"])])
            for p in network.get("listening") or []:
                listening.append([name, p["protocol"], p["address"],
                                  str(p["port"]), p["service"] or ""])
        tables = [
            ("IP addresses", Table(
                ("target", "interface", "family", "address"), addresses)),
            ("Routes", Table(("target", "family", "destination", "gateway",
                              "interface", "metric"), routes)),
            ("Listening ports", Table(
                ("target", "protocol", "address", "port", "service"),
                listening))]
        problems = self.all_problems()
        if problems:
            tables.append(("Problems", Table(
                ("target", "problem"), sorted(problems.items()))))
        return tables

    def all_problems(self):
        """`problems`, and the error of each network read in part."""
        found = {name: network["error"]
                 for name, network in self.networks.items()
                 if network.get("error")}
        found.update(self.problems)
        return found

    def outcomes(self):
        return [not network.get("error")
                for network in self.networks.values()] + \
            [False] * len(self.problems)

    def text(self):
        return "\n\n".join("{}\n\n{}".format(title, table.text())
                           for title, table in self.tables())

    def html(self):
        return "\n".join("<h3>{}</h3>\n{}".format(title, table.html())
                         for title, table in self.tables())

    def data(self):
        items = []
        for title, table in self.tables():
            items.append({"kind": "text", "text": title})
            items.append(table.data())
        return {"kind": "items", "items": items}
