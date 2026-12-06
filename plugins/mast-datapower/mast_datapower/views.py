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
(`mast.web.views`), to a user who may read the status of the appliance.
Nothing logs in to an appliance.

`VIEWS` and `ACTIONS` are the `Manifest.views` and `Manifest.actions`
of the plugin.
"""
from mast.plugins import Action, Table, View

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


_HERE = "mast_datapower.views:"
_KINDS = ("datapower",)
_STATUS = "r:mast/core/read-status"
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
            "datapower", "DataPower appliances", 21, "core.list-status",
            help="What the status polls read of each appliance: its "
                 "domains, services and the objects that are down. Nothing logs in "
                 "to an appliance here; Admin → Monitoring sets how often "
                 "the polls run."))
    return _PAGE[0]
