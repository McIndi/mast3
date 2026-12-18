# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_datapower.status.collector`

How MAST reads the status of an appliance (`poll`), for the status
monitoring of core (`mast_datapower.status.monitor`, see `mast.status`),
and `mast datapower collect-status`, which polls appliances now with
core's `mast status collect`.

The requests to one appliance are one after the other, with a short
pause between them, because DataPower answers a quick series of
requests with "Authentication failure".

Each poll asks the providers `FirmwareVersion3` (or `FirmwareVersion`
on older firmware), `DateTimeStatus`, `CPUUsage`, `MemoryStatus`,
`SystemUsage`, `FilesystemStatus` and `ObjectStatus` of `default`. The
`Domain` objects of `default` give the state of each domain.
`ObjectStatus` covers one domain only, so the other domains that are up
are asked every `object_status_minutes`, and their objects that are
down are kept in between.

An object is down when it is enabled but not up. The objects that an
admin disabled are not counted. A value that the appliance does not
give is None. DataPower answers `CPUUsage` only while `Statistics` is
enabled in the `default` domain (it is disabled out of the box); the
state of `Statistics` is kept in `detail`, so that the Status page can
say why the CPU is unknown.

Every `mast.status.network.EVERY_MINUTES` a poll also reads the network
(`read_network`: `IPAddressStatus`, `RoutingStatus3` or `RoutingStatus2`
on older firmware, and the listening ports of `TCPTable`) into
`detail["network"]`, which core shows on the page of the appliance.
"""
import re
import time
import urllib.error
from datetime import datetime, timedelta, timezone

from pydantic import field_validator, model_validator

from mast.cli import Option
from mast_datapower.plugin_utils.params import ApplianceParams, timeout_option

__all__ = ["cli", "Collect", "collect", "poll", "parse_uptime",
           "read_network"]

from mast_datapower.provider import cli as _provider  # noqa: E402

cli = _provider.section("status")

_STATUS = "{http://www.datapower.com/schemas/management}status"
_UPTIME = re.compile(r"^\s*(?:(\d+)\s+days?\s*)?(\d+):(\d{2}):(\d{2})\s*$")

# The values of a poll, with its detail
VALUES = (
    "firmware", "delivery", "model", "serial", "uptime_seconds",
    "appliance_time", "cpu_10s", "cpu_1m", "mem_used_pct", "load_pct",
    "fs_free_encrypted_mb", "fs_free_temporary_mb", "fs_total_temporary_mb",
    "fs_free_internal_mb", "domains_total", "domains_down", "objects_down")


def _now():
    return datetime.now(timezone.utc)


class Collect(ApplianceParams):
    timeout: int = timeout_option(15)
    workers: int = Option(
        8, short="w",
        help="How many appliances to poll at the same time.")

    @model_validator(mode="before")
    @classmethod
    def _polled_appliances(cls, data):
        """With no appliances, every appliance that a fleet polls (mast
        monitoring)."""
        if isinstance(data, dict) and not data.get("appliances"):
            from mast import registry
            from mast.status import store
            owners = store.owners()
            polled = [a.name for a in registry.list_targets("datapower")
                      if a.name in owners]
            if not polled:
                raise ValueError(
                    "no appliance is polled: give the appliances, or poll "
                    "a fleet with mast monitoring set")
            data = dict(data, appliances=polled)
        return data

    @field_validator("workers")
    @classmethod
    def _at_least_one(cls, value):
        if value < 1:
            raise ValueError("must be 1 or more")
        return value


def parse_uptime(text):
    """
    _function_: `mast_datapower.status.collector.parse_uptime(text)`

    The seconds in an uptime of DataPower, such as `5 days 15:51:12`,
    or None.
    """
    found = _UPTIME.match(text or "")
    if not found:
        return None
    days, hours, minutes, seconds = (int(x or 0) for x in found.groups())
    return ((days * 24 + hours) * 60 + minutes) * 60 + seconds


def _text(entry, tag):
    if entry is None:
        return None
    found = entry.find(tag)
    if found is None or found.text is None:
        return None
    return found.text.strip()


def _number(entry, tag, kind=float):
    try:
        return kind(_text(entry, tag))
    except (TypeError, ValueError):
        return None


class _Poller(object):
    """The requests of one poll of one appliance."""

    def __init__(self, appliance, delay):
        self.appliance = appliance
        self.delay = delay
        self.first = True

    def entries(self, provider, domain="default"):
        """The entries of a status provider, as XML elements."""
        if not self.first and self.delay:
            time.sleep(self.delay)
        self.first = False
        response = self.appliance.get_status(provider, domain=domain)
        node = response.xml.find(".//" + _STATUS)
        return [] if node is None else list(node)

    def entry(self, provider):
        found = self.entries(provider)
        return found[0] if found else None

    def firmware(self):
        try:
            entry = self.entry("FirmwareVersion3")
        except urllib.error.HTTPError:
            # It answered, with an error: older firmware may refuse the
            # provider, so ask for the older one
            entry = None
        except OSError:
            # The appliance did not answer (refused, reset, timed out,
            # TLS): asking it again would wait as long again
            raise
        except Exception:
            entry = None
        if entry is None or _text(entry, "Version") is None:
            # Older firmware has no FirmwareVersion3
            entry = self.entry("FirmwareVersion")
        model = _text(entry, "ModelType")
        if model in (None, "", "n/a"):
            model = _text(entry, "MachineType") or model
        return {"firmware": _text(entry, "Version"),
                "delivery": _text(entry, "DeliveryType"),
                "model": model, "serial": _text(entry, "Serial")}


def _network(poller, now):
    """The network of the appliance (`mast.status.network.made`)."""
    from mast.status import network
    addresses = [{"interface": _text(e, "Name"),
                  "family": _text(e, "IPVersion"),
                  "address": _text(e, "IP"),
                  "prefix": _text(e, "PrefixLength")}
                 for e in poller.entries("IPAddressStatus")]
    try:
        found = poller.entries("RoutingStatus3")
    except urllib.error.HTTPError:
        # Older firmware has no RoutingStatus3
        found = None
    if found is None:
        routes = [{"destination": _text(e, "Destination"),
                   "gateway": _text(e, "Gateway"),
                   "interface": _text(e, "VlanName")
                   or _text(e, "MacInterface"),
                   "metric": _text(e, "Metric")}
                  for e in poller.entries("RoutingStatus2")]
    else:
        routes = [{"family": _text(e, "IPType"),
                   "destination": _text(e, "Destination"),
                   "prefix": _text(e, "PrefixLength"),
                   "gateway": _text(e, "Gateway"),
                   "interface": _text(e, "MacInterface"),
                   "metric": _text(e, "Metric")}
                  for e in found]
    listening = []
    for e in poller.entries("TCPTable"):
        if _text(e, "state") != "listen":
            continue
        service = "/".join(part for part in (
            _text(e, "serviceDomain"), _text(e, "serviceName")) if part)
        listening.append({"protocol": "tcp", "address": _text(e, "localIP"),
                          "port": _text(e, "localPort"),
                          "service": service or None})
    return network.made(addresses, routes, listening, now=now)


def read_network(appliance, delay=0.1, now=None):
    """
    _function_: `mast_datapower.status.collector.read_network(appliance,
    delay=0.1, now=None)`

    The network of one appliance (a `DataPower`) now, in the shape of
    `mast.status.network`: its IP addresses, its routes, and its
    listening TCP ports with the domain and the name of the service of
    each (`default/xml-mgmt`). Raises what the appliance raises.
    """
    return _network(_Poller(appliance, delay), now or _now())


def _objects_down(entries, domain):
    return [{"class": _text(e, "Class"), "name": _text(e, "Name"),
             "domain": domain, "event_code": _text(e, "EventCode")}
            for e in entries
            if _text(e, "AdminState") == "enabled"
            and _text(e, "OpState") not in (None, "up")]


# The most services of one appliance that a poll keeps, and the most
# fields of each
MAX_SERVICES = 500
_SERVICE_FIELDS = 24


def _services(poller, domain):
    """The services of a domain (`ServicesStatusPlus`): each field of each
    entry, as text, with its domain. None if the appliance refused the
    provider (older firmware)."""
    try:
        entries = poller.entries("ServicesStatusPlus", domain=domain)
    except urllib.error.HTTPError:
        # It answered, with an error (an HTTPError is an OSError too)
        return None
    except OSError:
        # It did not answer: asking more would wait as long again
        raise
    except Exception:
        return None
    found = []
    for entry in entries:
        fields = {"domain": domain}
        # Most fields of an entry are empty: keep those that are not
        for child in entry:
            if len(fields) > _SERVICE_FIELDS:
                break
            tag = child.tag.rsplit("}", 1)[-1]
            if child.text and child.text.strip():
                fields[tag] = child.text.strip()[:200]
        found.append(fields)
    return found


def poll(appliance, previous=None, now=None, delay=0.1,
         object_status_minutes=15, network_minutes=None):
    """
    _function_: `mast_datapower.status.collector.poll(appliance,
    previous=None, now=None, delay=0.1, object_status_minutes=15,
    network_minutes=None)`

    Ask one appliance (a `DataPower`) for its status. Return the values
    of `VALUES` and `detail`. Raises what the appliance raises.

    `previous` is the `detail` of the last poll: the objects of a domain
    that is not asked this time are taken from it, and so is the network
    until it is due again (every `network_minutes`, by default
    `mast.status.network.EVERY_MINUTES`).
    """
    from mast.status import network
    now = now or _now()
    poller = _Poller(appliance, delay)
    values = poller.firmware()

    clock = poller.entry("DateTimeStatus")
    values["uptime_seconds"] = parse_uptime(
        _text(clock, "uptime2") or _text(clock, "uptime"))
    if _text(clock, "time"):
        values["appliance_time"] = " ".join(
            part for part in (_text(clock, "time"), _text(clock, "timezone"))
            if part)
    else:
        values["appliance_time"] = None

    cpu = poller.entry("CPUUsage")
    values["cpu_10s"] = _number(cpu, "tenSeconds")
    values["cpu_1m"] = _number(cpu, "oneMinute")
    values["mem_used_pct"] = _number(poller.entry("MemoryStatus"), "Usage")
    values["load_pct"] = _number(poller.entry("SystemUsage"), "Load")
    disk = poller.entry("FilesystemStatus")
    values["fs_free_encrypted_mb"] = _number(disk, "FreeEncrypted", int)
    values["fs_free_temporary_mb"] = _number(disk, "FreeTemporary", int)
    values["fs_total_temporary_mb"] = _number(disk, "TotalTemporary", int)
    values["fs_free_internal_mb"] = _number(disk, "FreeInternal", int)

    objects = poller.entries("ObjectStatus")
    domains = [{"name": _text(e, "Name"), "op_state": _text(e, "OpState"),
                "admin_state": _text(e, "AdminState")}
               for e in objects if _text(e, "Class") == "Domain"]
    down = _objects_down(objects, "default")
    previous = previous or {}
    checked = dict(previous.get("objects_checked_at") or {})
    checked["default"] = now.isoformat()
    kept = previous.get("objects_down") or []
    every = timedelta(minutes=object_status_minutes)
    # The services of each domain that is up, on the same schedule as its
    # objects (every object_status_minutes); a domain not asked keeps
    # those of the last poll
    services_at = dict(previous.get("services_checked_at") or {})
    kept_services = previous.get("services") or []
    services = []
    for domain in domains:
        name = domain["name"]
        if domain["op_state"] != "up":
            continue
        last = services_at.get(name)
        if last and now - datetime.fromisoformat(last) < every:
            services += [x for x in kept_services if x.get("domain") == name]
            continue
        found = _services(poller, name)
        if found is None:
            services += [x for x in kept_services if x.get("domain") == name]
        else:
            services += found
        services_at[name] = now.isoformat()
    for domain in domains:
        name = domain["name"]
        if name == "default" or domain["op_state"] != "up":
            continue
        last = checked.get(name)
        if last and now - datetime.fromisoformat(last) < every:
            down += [o for o in kept if o.get("domain") == name]
            continue
        down += _objects_down(poller.entries("ObjectStatus", domain=name),
                              name)
        checked[name] = now.isoformat()
    statistics = [_text(e, "AdminState") for e in objects
                  if _text(e, "Class") == "Statistics"]
    names = {d["name"] for d in domains}
    values["domains_total"] = len(domains)
    values["domains_down"] = sum(
        1 for d in domains
        if d["admin_state"] == "enabled" and d["op_state"] != "up")
    values["objects_down"] = len(down)
    values["detail"] = {
        "network": network.read(
            previous, lambda: _network(poller, now), now=now,
            minutes=network_minutes or network.EVERY_MINUTES),
        "domains": sorted(domains, key=lambda d: d["name"] or ""),
        "objects_down": down,
        # The admin state of Statistics in default: without it, no CPU
        "statistics": statistics[0] if statistics else None,
        "objects_checked_at": {k: v for k, v in checked.items()
                               if k in names or k == "default"},
        "services": services[:MAX_SERVICES],
        "services_checked_at": {k: v for k, v in services_at.items()
                                if k in names},
    }
    return values


@cli.command("collect-status", effect="read", access="read", group="status", exclusive=False,
             passive=True)
def collect(params: Collect):
    """Ask the appliances for their status now, and keep it for mast
status and the Status page, as mast status collect does. With no
appliances, every appliance that a fleet polls (mast monitoring). An
appliance that does not answer is recorded as such; the others are still
polled."""
    from mast.jobs import secrets
    from mast.status import commands
    # Credentials may be given xor encoded (mast datapower xor), as to
    # every DataPower command; core's collect takes user:password
    credentials = [
        c if ":" in c else (secrets._xor_decoded(c) or c)
        for c in params.credentials or []]
    from mast_datapower.status import monitor
    # --no-check-hostname, as for every DataPower command (never with a
    # stored credential: the validator refuses it)
    token = monitor.CHECK_HOSTNAME.set(not params.no_check_hostname)
    try:
        return commands.collect(commands.Collect(
            targets=params.appliances, credentials=credentials,
            credential=params.credential, timeout=params.timeout,
            workers=params.workers))
    finally:
        monitor.CHECK_HOSTNAME.reset(token)
