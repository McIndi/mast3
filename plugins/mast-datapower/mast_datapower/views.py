# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_datapower.views`

The views of the DataPower plugin in the web UI (`mast.plugins.View`):
the domains, the services and the objects that are down of each
appliance, and a summary, from the detail of its last status poll (`mast.status`), with
the commands that act on them next to them. Core shows each one on the
page of an appliance, of a fleet and on the DataPower appliances page
(`mast.web.views`). Summary, Domains, Services and Objects down are
shown to a user who may read the status of the appliance. The views of
the index (`mast_datapower.index`) show accounts and access policies,
so each needs the command that reads the same from the appliance, as
the Linux plugin does: Users needs datapower.list-users, Groups
datapower.list-groups, Checkpoints datapower.list-checkpoints, and
Findings and Changes datapower.collect-index. A viewer of core alone
does not see them; the role mast-viewer for the plugin has them. Nothing logs in
to an appliance.

`VIEWS` and `ACTIONS` (`Manifest.views` and `Manifest.actions`) are
declared in the manifest, `mast_datapower.plugin`, which names these
functions as strings.
"""
from mast.plugins import Table

__all__ = ["VIEWS", "ACTIONS"]


def _details(targets):
    """`[(name, status)]` of the appliances with a status poll, by name,
    and a note of those without one."""
    from mast.status import store
    wanted = {t.name for t in targets}
    found = [(row["target"], row) for row in store.statuses(kind="datapower")
             if row["target"] in wanted]
    polled = {name for name, row in found if row["collected_at"]}
    missing = sorted(wanted - polled)
    notes = ("No status poll yet of {}: poll its fleet (Admin → "
             "Monitoring).".format(", ".join(missing)),) if missing else ()
    return found, notes


def summary(targets, query):
    found, notes = _details(targets)
    rows = []
    for name, status in found:
        detail = status["detail"] or {}
        domains = detail.get("domains") or []
        down = [d["name"] for d in domains if d.get("op_state") != "up"
                and d.get("admin_state") == "enabled"]
        rows.append({
            "target": name, "health": status["health"],
            "polled": (status["collected_at"] or "")[:16].replace("T", " "),
            "domains": len(domains), "domains_down": " ".join(down),
            "objects_down": len(detail.get("objects_down") or []),
            "statistics": detail.get("statistics") or "",
            "firmware": (status["facts"] or {}).get("firmware", ""),
            "error": status["error"] or ""})
    return Table((("target", "Target"), ("health", "Health"),
                  ("polled", "Polled (UTC)"), ("firmware", "Firmware"),
                  ("domains", "Domains"), ("domains_down", "Domains down"),
                  ("objects_down", "Objects down"),
                  ("statistics", "Statistics"), ("error", "Error")),
                 rows, notes)


def domains(targets, query):
    found, notes = _details(targets)
    rows = [{"target": name, "domain": d.get("name") or "",
             "op_state": d.get("op_state") or "",
             "admin_state": d.get("admin_state") or "",
             "objects_down": sum(1 for o in (status["detail"] or {}).get(
                 "objects_down") or [] if o.get("domain") == d.get("name"))}
            for name, status in found
            for d in (status["detail"] or {}).get("domains") or []]
    return Table((("target", "Target"), ("domain", "Domain"),
                  ("op_state", "State"), ("admin_state", "Admin state"),
                  ("objects_down", "Objects down")), rows, notes)


def objects(targets, query):
    found, notes = _details(targets)
    rows = [{"target": name, "domain": o.get("domain") or "",
             "class": o.get("class") or "", "object": o.get("name") or "",
             "event_code": o.get("event_code") or ""}
            for name, status in found
            for o in (status["detail"] or {}).get("objects_down") or []]
    return Table((("target", "Target"), ("domain", "Domain"),
                  ("class", "Class"), ("object", "Object"),
                  ("event_code", "Event code")), rows, notes)


# The fields of a service (ServicesStatusPlus) that have columns of
# their own; the others go to More
_SERVICE_COLUMNS = ("domain", "ServiceClass", "ServiceName",
                    "GatewayStatus", "LocalIP", "LocalPort", "FshClass",
                    "FshName", "FshStatus", "BackendUrl")


def services(targets, query):
    """A row for each service and front-side handler of each domain."""
    found, notes = _details(targets)
    rows = []
    for name, status in found:
        for item in (status["detail"] or {}).get("services") or []:
            more = "; ".join("{}: {}".format(k, v) for k, v in item.items()
                             if k not in _SERVICE_COLUMNS)
            handler = " ".join(item.get(k, "") for k in ("FshClass",
                                                          "FshName")).strip()
            listens = ":".join(item.get(k, "") for k in ("LocalIP",
                                                         "LocalPort"))
            rows.append({"target": name, "domain": item.get("domain", ""),
                         "class": item.get("ServiceClass", ""),
                         "service": item.get("ServiceName", ""),
                         "state": item.get("GatewayStatus", ""),
                         "listens": listens.strip(":"),
                         "handler": handler,
                         "handler_state": item.get("FshStatus", ""),
                         "backend": item.get("BackendUrl", ""),
                         "more": more})
    if found and not rows:
        notes += ("No services at the last polls.",)
    return Table((("target", "Target"), ("domain", "Domain"),
                  ("class", "Class"), ("service", "Service"),
                  ("state", "State"), ("listens", "Listens on"),
                  ("handler", "Front side"),
                  ("handler_state", "Front side state"),
                  ("backend", "Back end"), ("more", "More")), rows, notes)


# The appliance index (mast_datapower.index)
# ==========================================

def _index(targets):
    """`(last, before, notes)`: the newest index snapshot of each target
    (`[(name, snapshot)]`) and the one before it, by target id."""
    from mast_datapower import index
    by_id = {t.id: t.name for t in targets}
    last, before = index.newest(list(by_id))
    found = sorted(((by_id[i], snap) for i, snap in last.items()),
                   key=lambda item: item[0])
    missing = sorted(set(by_id.values()) - {name for name, _ in found})
    notes = ("No index yet of {}: run Collect the index (datapower "
             "collect-index).".format(", ".join(missing)),) if missing \
        else ()
    notes += tuple("{}: {}".format(name, snap.problem) for name, snap
                   in found if snap.problem)
    return found, before, notes


def users(targets, query):
    found, _, notes = _index(targets)
    rows = [{"target": name, "user": u.get("name") or "",
             "access_level": u.get("access_level") or "",
             "group": u.get("group") or "", "state": u.get("state") or "",
             "summary": u.get("summary") or "",
             "collected": snap.collected_at.isoformat()[:16].replace(
                 "T", " ")}
            for name, snap in found for u in snap.data.get("users") or []]
    return Table((("target", "Target"), ("user", "User"),
                  ("access_level", "Access level"), ("group", "Group"),
                  ("state", "State"), ("summary", "Summary"),
                  ("collected", "Read (UTC)")), rows, notes)


def groups(targets, query):
    found, _, notes = _index(targets)
    rows = [{"target": name, "group": g.get("name") or "",
             "state": g.get("state") or "",
             "policies": "\n".join(g.get("policies") or ()),
             "summary": g.get("summary") or ""}
            for name, snap in found for g in snap.data.get("groups") or []]
    return Table((("target", "Target"), ("group", "Group"),
                  ("state", "State"), ("policies", "Access policies"),
                  ("summary", "Summary")), rows, notes)


def checkpoints(targets, query):
    found, _, notes = _index(targets)
    rows = [{"target": name, "domain": c.get("domain") or "",
             "checkpoint": c.get("name") or "", "at": c.get("at") or ""}
            for name, snap in found
            for c in snap.data.get("checkpoints") or []]
    if found and not rows:
        notes += ("No checkpoints at the last index.",)
    return Table((("target", "Target"), ("domain", "Domain"),
                  ("checkpoint", "Checkpoint"), ("at", "Made")), rows, notes)


def changes(targets, query):
    """What changed between the two newest index snapshots of each
    appliance."""
    from mast_datapower import index
    found, before, notes = _index(targets)
    by_name = {t.name: t.id for t in targets}
    rows = []
    for name, snap in found:
        old = before.get(by_name[name])
        if old is None:
            continue
        for what, item, change, was, now in index.differences(old.data,
                                                               snap.data):
            rows.append({"target": name, "what": what, "name": item,
                         "change": change, "before": was, "after": now,
                         "between": "{} → {}".format(
                             old.collected_at.isoformat()[:16].replace(
                                 "T", " "),
                             snap.collected_at.isoformat()[:16].replace(
                                 "T", " "))})
    if found and not rows:
        notes += ("No changes between the two newest indexes (an "
                  "appliance needs two).",)
    return Table((("target", "Target"), ("what", "What"), ("name", "Name"),
                  ("change", "Change"), ("before", "Before"),
                  ("after", "After"), ("between", "Between (UTC)")),
                 rows, notes)


def findings(targets, query):
    """The findings of the index and of the last status poll."""
    from mast.status import store
    from mast_datapower import index
    found, _, notes = _index(targets)
    details = {row["target"]: row["detail"] or {}
               for row in store.statuses(kind="datapower")}
    rows = [dict(item, target=name)
            for name, snap in found
            for item in index.findings(snap.data, details.get(name))]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows.sort(key=lambda r: (order.get(r["severity"], 9), r["target"]))
    if found and not rows:
        notes += ("No findings.",)
    return Table((("target", "Target"), ("severity", "Severity"),
                  ("title", "Finding"), ("object", "Object"),
                  ("message", "Detail"), ("rule", "Rule")), rows, notes)


def crypto_profiles(targets, query):
    """The TLS profiles (SSL server and client profiles, crypto profiles)
    of the newest crypto inventory of each appliance."""
    from sqlalchemy import func, select
    from mast.crypto.models import CryptoAsset, CryptoSnapshot, CryptoTLS
    from mast.jobs import db
    by_id = {t.id: t.name for t in targets}
    rows = []
    with db.session(write=False) as session:
        newest = dict(session.execute(
            select(CryptoSnapshot.target_id, func.max(CryptoSnapshot.id))
            .where(CryptoSnapshot.target_id.in_(list(by_id) or [0]),
                   CryptoSnapshot.ok.is_(True))
            .group_by(CryptoSnapshot.target_id)).all())
        for target_id, snapshot_id in newest.items():
            for asset, tls in session.execute(
                    select(CryptoAsset, CryptoTLS)
                    .join(CryptoTLS, CryptoTLS.asset_id == CryptoAsset.id,
                          isouter=True)
                    .where(CryptoAsset.snapshot_id == snapshot_id,
                           CryptoAsset.role.in_(("tls-server",
                                                 "tls-client")))):
                rows.append({
                    "target": by_id[target_id], "domain": asset.scope,
                    "profile": asset.name,
                    "class": asset.native_class or "",
                    "side": "server" if asset.role == "tls-server"
                    else "client", "state": asset.state,
                    "protocols": " ".join((tls.protocols or ()) if tls
                                          else ()),
                    "ciphers": str(len(tls.ciphers)) if tls and
                    tls.ciphers is not None else "",
                    "groups": " ".join((tls.groups or ()) if tls else ())})
    rows.sort(key=lambda r: (r["target"], r["domain"], r["profile"]))
    missing = sorted(set(by_id.values()) - {r["target"] for r in rows})
    notes = ("No TLS profile in the crypto inventory of {} (run the "
             "crypto inventory).".format(", ".join(missing)),) if missing \
        else ()
    return Table((("target", "Target"), ("domain", "Domain"),
                  ("profile", "Profile"), ("class", "Class"),
                  ("side", "Side"), ("state", "State"),
                  ("protocols", "Protocols"), ("ciphers", "Ciphers"),
                  ("groups", "Key-exchange groups")), rows, notes)


# The declarations are in the manifest, which imports nothing else of
# the plugin; they are here too for the tests
from mast_datapower.plugin import ACTIONS, VIEWS  # noqa: E402,F401


_PAGE = []


def __getattr__(name):
    """`page`: the DataPower appliances page, the views of every appliance. It is
    made when the web UI asks for it (`Manifest.pages`), so that the
    command line does not import Flask."""
    if name != "page":
        raise AttributeError(name)
    if not _PAGE:
        from mast.web.views import plugin_page
        _PAGE.append(plugin_page(
            "datapower", "DataPower appliances", 21, "provider:datapower",
            help="The views of every appliance that you may see: what the "
                 "status polls read (domains, services, objects down), the "
                 "appliance index (users, groups, checkpoints, changes, "
                 "findings) and the TLS profiles of the crypto inventory. "
                 "Nothing logs in to an appliance here."))
    return _PAGE[0]
