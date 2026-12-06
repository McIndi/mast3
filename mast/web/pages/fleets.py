# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.pages.fleets`

The Fleets page of the web UI: one fleet at a time, chosen at the top,
as a whole. Its facts and how it is polled; the health of its members;
each metric over the members (lowest, average, highest, and the member
that is worst); its members as on the Targets page; their network (the
listening ports and the routes, each with the members that have it, so
that a member that differs shows; and the addresses of each); their
crypto posture and the certificates that expire first; and Run a
command, filled in with the fleet.

A user sees the fleets that a rule on `mast/core/list-fleets` covers
(`mast.permissions.visible_fleets`), and of a fleet only the members
that they may see on the Targets page (`mast.web.pages.targets.rows`);
its status and network only for the members whose status they may
read.

* `GET /fleets`: the first fleet that the user may see.
* `GET /fleets/<name>`: the page of the fleet.
"""
import ipaddress
from datetime import datetime, timezone

import flask

from mast.web.page import Page

__all__ = ["page", "fleets_of", "metric_summary", "network_summary",
           "history"]

blueprint = flask.Blueprint("fleets_page", __name__)


def _may(who, action):
    from mast.jobs import auth
    return who is not None and auth.may(who, action)


def fleets_of(who):
    """
    _function_: `mast.web.pages.fleets.fleets_of(who)`

    The fleets that `who` may see, by name: those that a rule on
    `mast/core/list-fleets` covers (`mast.permissions.visible_fleets`),
    if they may list the fleets at all.
    """
    from mast import registry
    from mast.web.pages.targets import visible_fleet_names
    if not _may(who, "core.list-fleets"):
        return {}
    names = visible_fleet_names(who)
    return {f.name: f for f in registry.fleet_list()
            if names is None or f.name in names}


def metric_summary(statuses):
    """
    _function_: `mast.web.pages.fleets.metric_summary(statuses)`

    Each metric of the members' `statuses` (of `mast.status.store
    .statuses`), in the order of their monitor: `title`, `unit`, `count`
    (the members that gave it), `min`, `avg`, `max`, `worst` (the member
    whose value is worst against its own thresholds: those of the fleet
    that polls it, which may differ between members; then by
    `lower_is_worse`) and `health` of that value (`ok`, `warn` or
    `critical`). `warn` and `critical` are the thresholds when every
    member has the same, else None with `mixed` True.
    """
    order, found = [], {}
    for status in statuses:
        for metric in status["metrics"]:
            item = found.get(metric["name"])
            if item is None:
                item = found[metric["name"]] = {
                    "name": metric["name"], "title": metric["title"],
                    "unit": metric.get("unit") or "",
                    "lower_is_worse": metric.get("lower_is_worse", False),
                    "values": []}
                order.append(metric["name"])
            if metric["value"] is not None:
                item["values"].append((
                    float(metric["value"]), status["target"],
                    metric.get("warn"), metric.get("critical")))
    rank = {"ok": 0, "warn": 1, "critical": 2}
    summary = []
    for name in order:
        item = found[name]
        values = item.pop("values")
        if not values:
            continue
        lower = item["lower_is_worse"]
        judged = [(_health(v, w, c, lower), v, target)
                  for v, target, w, c in values]
        health, value, target = max(judged, key=lambda j: (
            rank[j[0]], -j[1] if lower else j[1]))
        limits = {(w, c) for _, _, w, c in values}
        warn, critical = next(iter(limits)) if len(limits) == 1 \
            else (None, None)
        numbers = [v for v, _, _, _ in values]
        summary.append(dict(
            item, count=len(values), min=min(numbers), max=max(numbers),
            avg=sum(numbers) / len(numbers), worst=target, health=health,
            warn=warn, critical=critical, mixed=len(limits) > 1))
    return summary


def _health(value, warn, critical, lower):
    def past(limit):
        return limit is not None and (value <= limit if lower
                                      else value >= limit)
    if past(critical):
        return "critical"
    return "warn" if past(warn) else "ok"


def _loopback(address):
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def network_summary(networks, members):
    """
    _function_: `mast.web.pages.fleets.network_summary(networks,
    members)`

    The network of the members of a fleet: `networks` is `{member:
    network}` (`mast.status.network`), `members` the names of the
    members that the user may read. Returns `listening` (each
    `(protocol, port)` with its services and the members where it
    listens), `routes` (each route with the members that have it),
    `addresses` (each address of each member, without loopback), `read`
    (the members whose network is known), `missing` (those whose network
    is not), `errors` (`{member: why}`) and `total`.
    """
    ports, routes, addresses, errors = {}, {}, [], {}
    for name in sorted(networks):
        network = networks[name]
        if network.get("error"):
            errors[name] = network["error"]
        for item in network.get("listening") or []:
            port = ports.setdefault((item["protocol"], item["port"]), {
                "protocol": item["protocol"], "port": item["port"],
                "services": set(), "addresses": set(), "members": set()})
            port["members"].add(name)
            port["addresses"].add(item["address"])
            if item.get("service"):
                port["services"].add(item["service"])
        for item in network.get("routes") or []:
            key = (item["family"], item["destination"],
                   item["gateway"] or "", item["interface"])
            route = routes.setdefault(key, dict(
                family=item["family"], destination=item["destination"],
                gateway=item["gateway"], interface=item["interface"],
                members=set()))
            route["members"].add(name)
        for item in network.get("addresses") or []:
            if _loopback(item["address"]):
                continue
            addresses.append(dict(item, member=name))
    known = sorted(networks)

    def listed(found):
        return [dict(item, members=sorted(item["members"]),
                     everywhere=set(item["members"]) >= set(known),
                     **({"services": sorted(item["services"]),
                         "addresses": sorted(item["addresses"])}
                        if "services" in item else {}))
                for item in found]
    return {
        "listening": listed(sorted(ports.values(), key=lambda p: (
            p["protocol"], p["port"]))),
        "routes": listed(sorted(routes.values(), key=lambda r: (
            r["family"], not r["destination"].endswith("/0"),
            r["destination"], r["gateway"] or "", r["interface"]))),
        "addresses": addresses, "read": known,
        "missing": sorted(set(members) - set(known)), "errors": errors,
        "total": len(members)}


def _crypto_summary(rows, now):
    """The worst score, the open findings by severity and the
    certificates that expire first, of the members (rows of the Targets
    page)."""
    from mast.web.pages.overview import _expiring
    scored = [row for row in rows if row.get("crypto")]
    counts = {}
    for row in scored:
        for severity, count in (row["crypto"].get("counts") or {}).items():
            counts[severity] = counts.get(severity, 0) + count
    worst = min(scored, key=lambda row: row["crypto"]["score"]) \
        if scored else None
    from mast.crypto.rules import SEVERITIES
    # Worst first
    counts = [(s, counts[s]) for s in SEVERITIES if counts.get(s)] + [
        (s, n) for s, n in sorted(counts.items())
        if s not in SEVERITIES and n]
    return {"scored": len(scored), "counts": counts,
            "worst": None if worst is None else {
                "target": worst["name"], "crypto": worst["crypto"]},
            "expiring": _expiring(rows, now)}


# The ranges of the charts of a fleet, in hours
HISTORY_HOURS = (1, 6, 24, 24 * 7, 24 * 30)


def history(who, name, hours):
    """
    _function_: `mast.web.pages.fleets.history(who, name, hours)`

    The charts of the fleet `name` for the last `hours`, for `who`:
    `{"period", "metrics", "series"}`, where `series` is a list of
    `{"target", "points"}` (`mast.status.store.history`) for each member
    that they may see and whose status they may read, by name, and
    `metrics` are those of the members' monitors in their order (with
    `warn` and `critical` when every member has the same, else None and
    `mixed`). None for a fleet that they may not see.
    """
    from mast import registry
    from mast.status import readable_targets, store
    from mast.web.pages.targets import rows
    every_row = rows(who)
    if name not in fleets_of(who):
        return None
    members = {row["name"] for row in every_row if name in row["fleets"]}
    limits = {s["target"]: {m["name"]: (m.get("warn"), m.get("critical"))
                            for m in s["metrics"]}
              for s in store.statuses(readable_targets(who), fleet=name)
              if s["target"] in members}
    period, metrics, series = None, [], []
    for target_name in sorted(limits):
        target = registry.by_name(target_name)
        if target is None or store.monitor_for(target) is None:
            continue
        found = store.history(target, hours)
        period = period or found["period"]
        for metric in found["metrics"]:
            if all(m["name"] != metric["name"] for m in metrics):
                metrics.append(dict(metric))
        series.append({"target": target_name, "points": found["points"]})
    for metric in metrics:
        pairs = {limits[t].get(metric["name"]) for t in limits
                 if metric["name"] in limits[t]}
        warn, critical = next(iter(pairs)) if len(pairs) == 1 \
            else (None, None)
        metric.update(warn=warn, critical=critical, mixed=len(pairs) > 1)
    return {"period": period or "sample", "metrics": metrics,
            "series": series}


def _adding(who):
    """What the Add a fleet drawer of the page needs: whether the user
    may add a fleet, and the kinds that a fleet can be of."""
    from mast import plugins
    may_add = _may(who, "core.add-fleet")
    return {"may_add": may_add,
            "kinds": sorted(plugins.kinds()) if may_add else []}


@blueprint.get("/fleets")
def fleets_page():
    """
    _function_: `mast.web.pages.fleets.fleets_page()`

    The first fleet that the user may see, or a page that says that
    there is none.

    Exposed at: `/fleets` via GET
    """
    from urllib.parse import quote
    from mast.web.auth import principal
    who = principal()
    found = fleets_of(who)
    wanted = flask.request.args.get("fleet")
    if wanted in found or (found and not wanted):
        return flask.redirect("/fleets/" + quote(
            wanted or sorted(found)[0], safe=""))
    return flask.render_template("fleets.html", fleet=None,
                                 fleets=sorted(found), **_adding(who))


@blueprint.get("/fleets/<name>")
def fleet_page(name):
    """
    _function_: `mast.web.pages.fleets.fleet_page(name)`

    The page of the fleet `name`; 404 for a fleet that the user may not
    see.

    Exposed at: `/fleets/<name>` via GET
    """
    from mast.status import network as networks
    from mast.status import monitoring, readable_targets, store
    from mast.web.auth import principal
    from mast.web.pages.targets import HEALTH_ORDER, STALE_HOURS, rows
    who = principal()
    found = fleets_of(who)
    fleet = found.get(name)
    if fleet is None:
        flask.abort(404, description="There is no fleet {} that you may "
                                     "see.".format(name))
    members = [row for row in rows(who) if name in row["fleets"]]
    statuses = []
    if _may(who, "core.list-status"):
        names = {row["name"] for row in members}
        statuses = [s for s in store.statuses(readable_targets(who),
                                              fleet=name)
                    if s["target"] in names]
    read = {s["target"] for s in statuses}
    member_networks = {
        s["target"]: s["detail"]["network"] for s in statuses
        if isinstance(s.get("detail"), dict)
        and isinstance(s["detail"].get("network"), dict)}
    setting = next(iter(monitoring.list_settings({name})), None) \
        if _may(who, "core.list-monitoring") else None
    may_manage = False
    if setting is not None:
        try:
            monitoring._check_may_manage(who, fleet)
            may_manage = True
        except Exception:
            may_manage = False
    now = datetime.now(timezone.utc)
    counts = {h: sum(1 for row in members if row["health"] == h)
              for h in HEALTH_ORDER}
    return flask.render_template(
        "fleets.html", fleet=fleet, fleets=sorted(found), rows=members,
        counts=counts, healths=HEALTH_ORDER, stale_hours=STALE_HOURS,
        setting=setting, may_manage=may_manage,
        metrics=metric_summary(statuses),
        network=network_summary(member_networks, sorted(read)),
        network_minutes=networks.EVERY_MINUTES,
        crypto=_crypto_summary(members, now),
        may_status=_may(who, "core.list-status"),
        may_history=_may(who, "core.status-history"),
        history_hours=HISTORY_HOURS, **_adding(who))


page = Page(name="fleets", title="Fleets", order=6,
            requires=("core.list-fleets", "core.list-targets",
                      "core.list-status"),
            blueprint=blueprint)
