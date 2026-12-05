# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.views`

The views of the Linux plugin in the web UI (`mast.plugins.View`): the
users, groups, packages, services, ports, firewall, findings and changes
of the newest index snapshot of each host, with the commands that change
them next to them. Core shows each one on the page of a host, of a fleet
and on the Linux index page (`mast.web.views`); it gives each function
only the hosts whose rows the user may see. Nothing logs in to a host.

`VIEWS` and `ACTIONS` are the `Manifest.views` and `Manifest.actions` of
the plugin.
"""
import contextlib

from mast.plugins import Action, Table, View

__all__ = ["VIEWS", "ACTIONS"]

_NO_INDEX = ("No index yet of {}: run linux.collect-index on it, or "
             "schedule it.")


@contextlib.contextmanager
def _snapshots(targets):
    """`([(target, snapshot)], notes)`: the newest snapshot of each host
    that has one, by name, and a note of those without one. The rows are
    read inside the `with`, while the session is open."""
    from mast.jobs import db
    from mast_linux.index import newest
    with db.session(write=False) as session:
        found = newest(session, [t.id for t in targets])
        pairs = [(t, found[t.id]) for t in sorted(targets,
                                                  key=lambda t: t.name)
                 if t.id in found]
        missing = sorted(t.name for t in targets if t.id not in found)
        notes = (_NO_INDEX.format(", ".join(missing)),) if missing else ()
        yield pairs, notes


def _age(snapshot):
    from mast_linux.index import _age
    return _age(snapshot)


def summary(targets, query):
    """One row for each host: its newest snapshot in short."""
    from mast_linux.index import findings as rules_of
    with _snapshots(targets) as (pairs, notes):
        rows = []
        for t, s in pairs:
            wall = s.firewall
            rows.append({
                "target": t.name, "age": _age(s),
                "partial": s.problem or ("yes" if s.partial else ""),
                "users": len(s.users),
                "admins": " ".join(sorted(u.name for u in s.users
                                          if u.admin)),
                "packages": len(s.packages),
                "failed": " ".join(sorted(v.name for v in s.services
                                          if v.state == "failed")),
                "firewall": "not read" if wall is None else "{} {}".format(
                    wall.get("backend", "none"),
                    "on" if wall.get("active") else "off"),
                "findings": len(list(rules_of(t, s)))})
        return Table((("target", "Target"), ("age", "Snapshot age"),
                      ("partial", "Partial"), ("users", "Users"),
                      ("admins", "Can become root"),
                      ("packages", "Packages"),
                      ("failed", "Failed services"),
                      ("firewall", "Firewall"), ("findings", "Findings")),
                     rows, notes)


def users(targets, query):
    with _snapshots(targets) as (pairs, notes):
        rows = [{"target": t.name, "user": u.name, "uid": u.uid,
                 "groups": " ".join(u.groups), "admin": "yes" if u.admin else "",
                 "password": u.password,
                 "keys": "" if u.keys is None else len(u.keys),
                 "age": _age(s)}
                for t, s in pairs for u in sorted(s.users, key=lambda u: u.name)]
        return Table((("target", "Target"), ("user", "User"), ("uid", "UID"),
                      ("groups", "Groups"), ("admin", "Can become root"),
                      ("password", "Password"), ("keys", "SSH keys"),
                      ("age", "Snapshot age")), rows, notes)


def groups(targets, query):
    with _snapshots(targets) as (pairs, notes):
        rows = []
        for t, s in pairs:
            primary = {}
            for u in s.users:
                primary.setdefault(u.gid, []).append(u.name)
            for g in sorted(s.groups, key=lambda g: g.name):
                members = sorted(set(g.members) | set(primary.get(g.gid, [])))
                rows.append({"target": t.name, "group": g.name, "gid": g.gid,
                             "members": " ".join(members), "age": _age(s)})
        return Table((("target", "Target"), ("group", "Group"), ("gid", "GID"),
                      ("members", "Members"), ("age", "Snapshot age")),
                     rows, notes)


def packages(targets, query):
    from mast_linux.index import _matches, package_query
    name, test = package_query(query) if query else (None, lambda v: True)
    with _snapshots(targets) as (pairs, notes):
        rows = [{"target": t.name, "package": p.name, "version": p.version,
                 "arch": p.arch, "source": p.source, "age": _age(s)}
                for t, s in pairs
                for p in sorted(s.packages, key=lambda p: p.name)
                if _matches(name, p.name) and test(p.version)]
        return Table((("target", "Target"), ("package", "Package"),
                      ("version", "Version"), ("arch", "Arch"),
                      ("source", "Source"), ("age", "Snapshot age")),
                     rows, notes)


def services(targets, query):
    with _snapshots(targets) as (pairs, notes):
        rows = [{"target": t.name, "service": v.name, "boot": v.enabled,
                 "state": v.state, "age": _age(s)}
                for t, s in pairs
                for v in sorted(s.services, key=lambda v: v.name)]
        if pairs and not rows:
            notes += ("No services in the index: a host without an init "
                      "system (a container) has none.",)
        return Table((("target", "Target"), ("service", "Service"),
                      ("boot", "At boot"), ("state", "State"),
                      ("age", "Snapshot age")), rows, notes)


def ports(targets, query):
    """Each port that a host listens on, or that its firewall lets in,
    with what the firewall does with it."""
    from mast_linux.index import _let_in
    with _snapshots(targets) as (pairs, notes):
        rows = []
        for t, s in pairs:
            where = {}
            for item in s.listening or []:
                where.setdefault((item["protocol"], item["port"]),
                                 set()).add(item["address"])
            for rule in (s.firewall or {}).get("rules", []):
                port = str(rule.get("port", ""))
                if rule.get("action") == "allow" and port.isdigit():
                    where.setdefault((rule.get("proto") or "tcp", int(port)),
                                     set())
            for (protocol, port), addresses in sorted(where.items()):
                _, how = _let_in(s.firewall, protocol, port)
                rows.append({"target": t.name, "protocol": protocol,
                             "port": port,
                             "listens": " ".join(sorted(addresses)) or "no",
                             "firewall": how, "age": _age(s)})
        return Table((("target", "Target"), ("protocol", "Protocol"),
                      ("port", "Port"), ("listens", "Listens on"),
                      ("firewall", "Firewall"), ("age", "Snapshot age")),
                     rows, notes)


def firewall(targets, query):
    with _snapshots(targets) as (pairs, notes):
        rows = []
        for t, s in pairs:
            wall = s.firewall
            if not wall:
                notes += ("The firewall of {} was not read (it needs the root "
                          "helper).".format(t.name),)
                continue
            state = "on" if wall.get("active") else "off"
            rules = wall.get("rules", [])
            if not rules:
                rows.append({"target": t.name, "backend": wall.get("backend"),
                             "state": state, "policy": wall.get("policy", ""),
                             "action": "", "proto": "", "port": "",
                             "source": "", "zone": "", "age": _age(s)})
            for rule in rules:
                source = rule.get("source") or ""
                place = rule.get("place") or ""
                rows.append({"target": t.name, "backend": wall.get("backend"),
                             "state": state, "policy": wall.get("policy", ""),
                             "action": rule.get("action", ""),
                             "proto": rule.get("proto", ""),
                             "port": rule.get("port", ""),
                             "source": source, "zone": place, "age": _age(s),
                             # For Remove, as linux.del-firewall-rule
                             # takes them: no source for "any", and the
                             # zone only of firewalld (else it is a chain)
                             "rule_source": "" if source in ("any", "")
                             else source,
                             "rule_zone": place
                             if wall.get("backend") == "firewalld" else ""})
        return Table((("target", "Target"), ("backend", "Backend"),
                      ("state", "On"), ("policy", "Policy"),
                      ("action", "Rule"), ("proto", "Protocol"),
                      ("port", "Port"), ("source", "Source"),
                      ("zone", "Zone or chain"), ("age", "Snapshot age")),
                     rows, notes)


def findings(targets, query):
    from mast_linux.index import findings as rules_of
    with _snapshots(targets) as (pairs, notes):
        rows = [{"target": t.name, "severity": severity, "rule": rule,
                 "finding": message, "age": _age(s)}
                for t, s in pairs for rule, severity, message in rules_of(t, s)]
        return Table((("target", "Target"), ("severity", "Severity"),
                      ("rule", "Rule"), ("finding", "Finding"),
                      ("age", "Snapshot age")), rows, notes)


def changes(targets, query):
    """What changed between the two newest snapshots of each host, or
    since the date of the search."""
    from sqlalchemy import select
    from mast.jobs import db
    from mast_linux.index import _since, differences
    from mast_linux.models import IndexSnapshot
    since = _since(query) if query else None
    rows = []
    with db.session(write=False) as session:
        for target in sorted(targets, key=lambda t: t.name):
            ordered = select(IndexSnapshot).where(
                IndexSnapshot.target_id == target.id).order_by(
                IndexSnapshot.id.desc())
            snapshots = list(session.scalars(ordered.limit(2)))
            if not snapshots:
                continue
            new = snapshots[0]
            if since is not None:
                old = session.scalars(ordered.where(
                    IndexSnapshot.collected_at <= since).limit(1)).first()
            else:
                old = snapshots[1] if len(snapshots) > 1 else None
            if old is None or old.id == new.id:
                continue
            span = "{:%Y-%m-%d %H:%M} to {:%Y-%m-%d %H:%M}".format(
                old.collected_at, new.collected_at)
            for record, name, change, before, after in differences(old, new):
                rows.append({"target": target.name, "record": record,
                             "name": name, "change": change,
                             "before": before, "after": after,
                             "between": span})
    return Table((("target", "Target"), ("record", "Record"),
                  ("name", "Name"), ("change", "Change"),
                  ("before", "Before"), ("after", "After"),
                  ("between", "Between")), rows)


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
