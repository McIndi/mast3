# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.index`

The host index (LX2 of docs/design/mast-4.x-linux.md): the users,
groups, packages, services, firewall and listening ports of each Linux
host, kept as snapshots in the plugin's own tables (`mast_linux.models`).

`collect` reads a host and writes a snapshot. `refresh` reads only the
parts that a change touched and copies the rest from the snapshot
before, so the index does not lie between two scheduled collections.
The searches, `index-changes`, `compare-hosts` and `check-index` read the
newest snapshot of each host and never log in to a host.

The rules of `check-index` (`RULES`) run on the index, not on the crypto
inventory, so they are not a rule pack of `mast.crypto.rules`.
"""
import fnmatch
import ipaddress
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select

from mast.cli import Option, Params, say
from mast_linux import inventory, privileged
from mast_linux.actions import Rows, for_each_host
from mast_linux.commands import LinuxParams, cli

__all__ = ["collect", "refresh", "prune", "newest", "compare_versions",
           "package_query", "findings", "differences", "RULES", "RULE",
           "collect_index", "find_user", "find_group", "find_package",
           "find_service", "find_port", "index_changes", "compare_hosts",
           "check_index"]

index = cli.section("index")

# The rule of [retention] in jobs.conf, and its default (days)
RULE = "linux_index_days"
DEFAULT_DAYS = 90

# Each part of the index, and its reader (users is read on its own, it
# also gives the keys)
PARTS = inventory.PARTS


# Collecting
# ==========

def _now():
    return datetime.now(timezone.utc)


def _login_user(user):
    """Whether a user can log in, so its authorized keys are read."""
    shell = user.get("shell") or ""
    if shell.endswith(("/nologin", "/false", "/sync", "/shutdown",
                       "/halt")):
        return False
    return user["uid"] == 0 or user["uid"] >= 1000


def _read_users(host, target):
    users, problem = inventory.read_users(host, target)
    if problem is not None:
        return users, problem
    for user in users:
        if not _login_user(user):
            user["keys"] = None
            continue
        try:
            user["keys"] = [k["fingerprint"] for k in
                            inventory.read_keys(host, target, user["name"])]
        except privileged.HelperError:
            user["keys"] = None
    return users, None


def _read(host, target, part):
    """`(data, problem)` of one part of the index of a host."""
    if part == "users":
        return _read_users(host, target)
    if part == "groups":
        return inventory.read_groups(host, target), None
    if part == "packages":
        return inventory.read_packages(host, target), None
    if part == "services":
        return inventory.read_services(host, target), None
    if part == "firewall":
        from mast_linux import network
        listening = [{"protocol": item["protocol"],
                      "address": item["address"], "port": item["port"]}
                     for item in network.read(host).get("listening", [])]
        try:
            found = inventory.read_firewall(host, target)
            found.pop("native", None)
        except privileged.HelperError as exc:
            return {"firewall": None, "listening": listening}, str(exc)
        return {"firewall": found, "listening": listening}, None
    raise ValueError("no part of the index is named {}".format(part))


def collect(host, target, parts=PARTS, job_id=None):
    """
    _function_: `mast_linux.index.collect(host, target, parts=PARTS,
    job_id=None)`

    Read `parts` of the index of `target` from `host` (a
    `mast_linux.host.Host`) and write a snapshot; the other parts are
    copied from the newest snapshot of the host. A part that cannot be
    read (no root helper) is kept from that snapshot too, and the new
    one is partial, with the problem. Returns the id of the snapshot.
    """
    for part in parts:
        if part not in PARTS:
            raise ValueError("no part of the index is named {}".format(part))
    found, problems = {}, []
    for part in parts:
        try:
            data, problem = _read(host, target, part)
        except privileged.HelperError as exc:
            data, problem = None, str(exc)
        if part == "users" and data is not None:
            # Users without their passwords are still users
            found[part] = data
        elif problem is None or part == "firewall":
            found[part] = data
        if problem is not None:
            problems.append("{}: {}".format(part, problem))
    try:
        found["helper_version"] = privileged.state(host)["version"]
    except Exception:
        found["helper_version"] = None
    return _write(target, found, parts, problems, job_id)


def refresh(host, target, parts):
    """
    _function_: `mast_linux.index.refresh(host, target, parts)`

    Collect again the parts `parts` of the index of `target`, after a
    change on `host`. Nothing is read when the host has no snapshot: the
    next `collect-index` makes the first.
    """
    from mast.jobs import db
    from mast_linux.models import IndexSnapshot
    with db.session(write=False) as session:
        known = session.scalar(select(func.count()).select_from(
            IndexSnapshot).where(IndexSnapshot.target_id == target.id))
    if not known:
        return None
    return collect(host, target, tuple(parts))


def _copy(rows, model, **values):
    out = []
    for row in rows:
        item = {c.name: getattr(row, c.name) for c in model.__table__.columns
                if c.name not in ("id", "snapshot_id")}
        item.update(values)
        out.append(model(**item))
    return out


def _write(target, found, parts, problems, job_id):
    from mast.jobs import db
    from mast_linux.models import (
        IndexGroup, IndexPackage, IndexService, IndexSnapshot, IndexUser)
    with db.session() as session:
        before = session.scalars(
            select(IndexSnapshot).where(IndexSnapshot.target_id == target.id)
            .order_by(IndexSnapshot.id.desc()).limit(1)).first()
        snapshot = IndexSnapshot(
            target_id=target.id, collected_at=_now(), job_id=job_id,
            parts=",".join(p for p in parts if p in found),
            partial=bool(problems),
            problem="\n".join(problems) or None,
            helper_version=found.get("helper_version"))
        if "users" in found:
            snapshot.users = [IndexUser(
                name=u["name"], uid=u["uid"], gid=u["gid"],
                home=u["home"][:500], shell=u["shell"][:200],
                groups=u["groups"], admin=bool(u["admin"]),
                password=u["password"], changed_days=u["changed_days"],
                max_days=u["max_days"], expires_days=u["expires_days"],
                keys=u.get("keys")) for u in found["users"]]
        elif before is not None:
            snapshot.users = _copy(before.users, IndexUser)
        if "groups" in found:
            snapshot.groups = [IndexGroup(name=g["name"], gid=g["gid"],
                                          members=g["members"])
                               for g in found["groups"]]
        elif before is not None:
            snapshot.groups = _copy(before.groups, IndexGroup)
        if "packages" in found:
            snapshot.packages = [IndexPackage(
                name=p["name"][:200], version=p["version"][:200],
                arch=p["arch"][:50], source=p["source"][:200],
                installed=p["installed"]) for p in found["packages"]]
        elif before is not None:
            snapshot.packages = _copy(before.packages, IndexPackage)
        if "services" in found:
            snapshot.services = [IndexService(
                name=s["name"][:200], enabled=s["enabled"][:20],
                state=s["state"][:20]) for s in found["services"]]
        elif before is not None:
            snapshot.services = _copy(before.services, IndexService)
        wall = found.get("firewall")
        if wall is not None:
            snapshot.listening = wall["listening"]
            snapshot.firewall = wall["firewall"]
        if before is not None:
            if wall is None:
                snapshot.listening = before.listening
            if wall is None or wall["firewall"] is None:
                snapshot.firewall = before.firewall
        session.add(snapshot)
        session.flush()
        return snapshot.id


# Retention
# =========

def _days():
    from mast.config import get_config
    try:
        config = get_config("jobs.conf")
        if config.has_option("retention", RULE):
            days = float(config.get("retention", RULE, raw=True))
        else:
            days = DEFAULT_DAYS
    except (ValueError, OSError):
        days = DEFAULT_DAYS
    return None if days <= 0 else days


def prune(now, dry_run, cutoff, batch):
    """
    _function_: `mast_linux.index.prune(now, dry_run, cutoff, batch)`

    The retention of the plugin (`Manifest.retention`): delete the
    snapshots older than `[retention] linux_index_days` of jobs.conf
    (default 90, 0 keeps them for ever), but the newest of each host.
    Returns `{RULE: count}`.
    """
    from mast.jobs import db
    from mast_linux.models import IndexSnapshot
    try:
        before = cutoff(RULE)
    except KeyError:
        # Core does not know the rule: the plugin reads it itself
        days = _days()
        before = None if days is None else now - timedelta(days=days)
    if before is None:
        return {}
    newest_ids = select(func.max(IndexSnapshot.id)).group_by(
        IndexSnapshot.target_id)
    where = (IndexSnapshot.collected_at < before) & \
        IndexSnapshot.id.not_in(newest_ids)
    counted = 0
    while True:
        with db.session() as session:
            ids = list(session.scalars(select(IndexSnapshot.id).where(where)
                                       .limit(batch)))
            if not ids:
                break
            if not dry_run:
                session.execute(delete(IndexSnapshot).where(
                    IndexSnapshot.id.in_(ids)))
            counted += len(ids)
        if dry_run or len(ids) < batch:
            break
    if dry_run:
        with db.session(write=False) as session:
            counted = session.scalar(select(func.count()).select_from(
                IndexSnapshot).where(where))
    return {RULE: counted}


# Reading the index
# =================

class IndexParams(Params):
    """
    _class_: `mast_linux.index.IndexParams`

    The hosts of a search of the index. It logs in to no host.
    """
    targets: list[str] = Option(
        default_factory=list, short="a", widget="appliances", target=True,
        help="The registered Linux hosts and fleets to search. The default "
             "is every Linux host that you may see.")


def _may_run(principal, command, target):
    """Whether `principal` may run `command` on `target`."""
    from mast.jobs import auth
    if getattr(principal, "system", False):
        return True
    return auth.may(principal, command, targets=[target.name])


def _hosts(params, command, names=None):
    """The Linux targets of a search: those given (`names`, else
    `params.targets`), or all, that the user may see and may run
    `command` on. The job checks the command only on the targets that it
    was given: an empty list, or a baseline, must be checked here."""
    from mast import permissions, registry
    from mast.status import current_principal
    names = list(params.targets) if names is None else list(names)
    found = registry.resolve(names) if names else registry.list_targets()
    principal = current_principal()
    visible = permissions.visible_target_ids(principal)
    return [t for t in found if registry.is_a(t, "linux") and
            (visible is None or t.id in visible) and
            _may_run(principal, command, t)]


def newest(session, target_ids):
    """`{target_id: IndexSnapshot}`: the newest snapshot of each of
    `target_ids` that has one."""
    from mast_linux.models import IndexSnapshot
    if not target_ids:
        return {}
    ids = select(func.max(IndexSnapshot.id)).where(
        IndexSnapshot.target_id.in_(list(target_ids))).group_by(
        IndexSnapshot.target_id)
    return {s.target_id: s for s in session.scalars(
        select(IndexSnapshot).where(IndexSnapshot.id.in_(ids)))}


def _age(snapshot, now=None):
    seconds = ((now or _now()) - snapshot.collected_at).total_seconds()
    if seconds < 3600:
        return "{:.0f} min".format(max(seconds, 0) / 60)
    if seconds < 172800:
        return "{:.0f} h".format(seconds / 3600)
    return "{:.0f} days".format(seconds / 86400)


def _search(params, command, fn, header):
    """Run `fn(target, snapshot)` on the newest snapshot of each host of
    a search by `command`; it returns rows (the cells after the target's
    name and before the age of the snapshot)."""
    from mast.jobs import db
    targets = _hosts(params, command)
    rows = []
    missing = []
    with db.session(write=False) as session:
        found = newest(session, [t.id for t in targets])
        for target in sorted(targets, key=lambda t: t.name):
            snapshot = found.get(target.id)
            if snapshot is None:
                missing.append(target.name)
                continue
            age = _age(snapshot)
            for row in fn(target, snapshot):
                rows.append([target.name] + [str(c) if c is not None else ""
                                             for c in row] + [age])
    if missing:
        say("No index yet (mast linux collect-index): {}".format(
            ", ".join(missing)))
    return Rows(["target"] + list(header) + ["snapshot age"], rows)


def _matches(pattern, name):
    return pattern is None or fnmatch.fnmatchcase(name, pattern)


# Versions
# ========

def _epoch(version):
    head, sep, rest = version.partition(":")
    if sep and head.isdigit():
        return int(head), rest
    return 0, version


def compare_versions(a, b):
    """
    _function_: `mast_linux.index.compare_versions(a, b)`

    -1, 0 or 1 as the package version `a` is older than, the same as or
    newer than `b`, in the manner of dpkg and rpm: an epoch (`1:`) first,
    then runs of digits compared as numbers and runs of letters as text,
    a number newer than letters, and `~` older than anything, even the
    end. 3.0.13-r0 is newer than 3.0.13.
    """
    ea, a = _epoch(a)
    eb, b = _epoch(b)
    if ea != eb:
        return -1 if ea < eb else 1
    ta = re.findall(r"~|\d+|[A-Za-z]+", a)
    tb = re.findall(r"~|\d+|[A-Za-z]+", b)
    for n in range(max(len(ta), len(tb))):
        x = ta[n] if n < len(ta) else None
        y = tb[n] if n < len(tb) else None
        if x == y:
            continue
        if x == "~":
            return -1
        if y == "~":
            return 1
        if x is None:
            return -1
        if y is None:
            return 1
        if x.isdigit() and y.isdigit():
            if int(x) != int(y):
                return -1 if int(x) < int(y) else 1
            continue
        if x.isdigit():
            return 1
        if y.isdigit():
            return -1
        return -1 if x < y else 1
    return 0


_QUERY = re.compile(r"^\s*([^<>=!\s]+)\s*(<=|>=|==|!=|<|>|=)?\s*(\S*)\s*$")
_TESTS = {"<": lambda c: c < 0, "<=": lambda c: c <= 0,
          ">": lambda c: c > 0, ">=": lambda c: c >= 0,
          "=": lambda c: c == 0, "==": lambda c: c == 0,
          "!=": lambda c: c != 0}


def package_query(text):
    """
    _function_: `mast_linux.index.package_query(text)`

    `(name pattern, test)` of a package query: `openssl`, `openssl*`,
    `openssl<3.0.13`, `openssl>=3.0` or `openssl=3.0.13-r0`. `test`
    takes a version and says whether it matches.
    """
    found = _QUERY.match(text or "")
    if not found or (found.group(2) and not found.group(3)):
        raise ValueError("{!r} is not a package query (openssl<3.0.13)"
                         .format(text))
    name, operator, version = found.groups()
    if not operator:
        return name, lambda installed: True
    test = _TESTS[operator]
    return name, lambda installed: test(compare_versions(installed, version))


# The searches
# ============

class FindUser(IndexParams):
    name: str | None = Option(None, complete="linux.user", short="n",
                              help="The name of the user (a glob: dev*).")
    admin: bool = Option(False, help="Only the users who can become root.")
    password: str | None = Option(
        None, help="Only the users whose password is set, empty, locked or "
                   "unknown.")


@index.command("find-user", effect="read", access="read", exclusive=False, group="index")
def find_user(params: FindUser):
    """The hosts that have a user, from the index: its uid, its groups,
whether it can become root, the state of its password and its
authorized keys. It logs in to no host."""
    def rows(target, snapshot):
        for u in sorted(snapshot.users, key=lambda u: u.name):
            if not _matches(params.name, u.name):
                continue
            if params.admin and not u.admin:
                continue
            if params.password and u.password != params.password:
                continue
            yield [u.name, u.uid, " ".join(u.groups),
                   "yes" if u.admin else "no", u.password,
                   "" if u.keys is None else len(u.keys)]
    return _search(params, "linux.find-user", rows, ("user", "uid", "groups", "admin",
                                  "password", "keys"))


class FindGroup(IndexParams):
    name: str | None = Option(None, complete="linux.group", short="n",
                              help="The name of the group (a glob).")
    member: str | None = Option(None, complete="linux.user", short="m",
                                help="Only the groups that have this user.")


@index.command("find-group", effect="read", access="read", exclusive=False, group="index")
def find_group(params: FindGroup):
    """The hosts that have a group, and its members, from the index. It
logs in to no host."""
    def rows(target, snapshot):
        primary = {}
        for u in snapshot.users:
            primary.setdefault(u.gid, []).append(u.name)
        for g in sorted(snapshot.groups, key=lambda g: g.name):
            members = sorted(set(g.members) | set(primary.get(g.gid, [])))
            if not _matches(params.name, g.name):
                continue
            if params.member and params.member not in members:
                continue
            yield [g.name, g.gid, " ".join(members)]
    return _search(params, "linux.find-group", rows, ("group", "gid", "members"))


class FindPackage(IndexParams):
    query: str = Option(complete="linux.package", short="q", help="The package and, if you like, a "
                                        "version test: openssl<3.0.13.")


@index.command("find-package", effect="read", access="read", exclusive=False,
               group="index")
def find_package(params: FindPackage):
    """The hosts that run a package, from the index, with a version test
if one is given (openssl<3.0.13 finds the hosts to update). It logs in to
no host."""
    name, test = package_query(params.query)

    def rows(target, snapshot):
        for p in sorted(snapshot.packages, key=lambda p: p.name):
            if _matches(name, p.name) and test(p.version):
                yield [p.name, p.version, p.arch, p.source]
    return _search(params, "linux.find-package", rows, ("package", "version", "arch", "source"))


class FindService(IndexParams):
    name: str | None = Option(None, complete="linux.service", short="n",
                              help="The name of the service (a glob).")
    state: str | None = Option(None, help="Only the services in this state "
                                          "(running, stopped, failed).")


@index.command("find-service", effect="read", access="read", exclusive=False,
               group="index")
def find_service(params: FindService):
    """The hosts that have a service, from the index: whether it starts
at boot and its state (--state failed finds the services to restart).
It logs in to no host."""
    def rows(target, snapshot):
        for s in sorted(snapshot.services, key=lambda s: s.name):
            if not _matches(params.name, s.name):
                continue
            if params.state and s.state != params.state:
                continue
            yield [s.name, s.enabled, s.state]
    return _search(params, "linux.find-service", rows, ("service", "at boot", "state"))


def _public(address):
    """Whether a listening address is reached from other hosts."""
    try:
        return not ipaddress.ip_address(address.split("%")[0]).is_loopback
    except ValueError:
        return address not in ("localhost",)


def _let_in(firewall, protocol, port):
    """What the firewall of a snapshot does with incoming traffic to a
    port: `(lets in from anywhere, how)`."""
    if not firewall:
        return None, "not read"
    if not firewall.get("active"):
        return True, "no firewall"
    # A rule for some sources does not block the others: the rules after
    # it and the policy may still let anyone in
    limited = []
    for rule in firewall.get("rules", []):
        if rule.get("action") != "allow":
            continue
        if rule.get("proto") not in (protocol, "any", ""):
            continue
        if _port_in(rule.get("port", ""), port):
            source = rule.get("source") or "any"
            if source in ("any", "0.0.0.0/0", "::/0"):
                return True, "allowed from {}".format(source)
            limited.append(source)
    if firewall.get("policy") == "accept":
        return True, "policy accept"
    if limited:
        return False, "allowed from {}".format(", ".join(limited))
    return False, "blocked"


def _port_in(spec, port):
    spec = str(spec)
    if spec in ("", "any"):
        return True
    for part in spec.replace(",", " ").split():
        low, sep, high = part.partition("-")
        if not sep:
            low, sep, high = part.partition(":")
        try:
            if sep and int(low) <= port <= int(high):
                return True
            if not sep and int(part) == port:
                return True
        except ValueError:
            continue
    return False


class FindPort(IndexParams):
    port: int = Option(complete="linux.port", short="p", help="The port.")
    protocol: str = Option("tcp", help="tcp or udp.")


@index.command("find-port", effect="read", access="read", exclusive=False, group="index")
def find_port(params: FindPort):
    """The hosts that listen on a port or let it in through their
firewall, from the index: where each listens, and what its firewall
does with the port. It logs in to no host."""
    def rows(target, snapshot):
        where = sorted({item["address"] for item in snapshot.listening or []
                        if item["port"] == params.port and
                        item["protocol"] == params.protocol})
        anyone, how = _let_in(snapshot.firewall, params.protocol,
                              params.port)
        if not where and not (snapshot.firewall and how.startswith(
                "allowed")):
            return
        yield [params.protocol, params.port, " ".join(where) or "no", how]
    return _search(params, "linux.find-port", rows, ("protocol", "port", "listens on",
                                  "firewall"))


# Changes and comparisons
# =======================

def _records(snapshot):
    """`{(record, name): description}` of a snapshot, to compare two."""
    found = {}
    for u in snapshot.users:
        found[("user", u.name)] = "uid {} {}{}".format(
            u.uid, u.password, " admin" if u.admin else "")
    for g in snapshot.groups:
        found[("group", g.name)] = " ".join(sorted(g.members))
    for p in snapshot.packages:
        found[("package", p.name)] = p.version
    for s in snapshot.services:
        found[("service", s.name)] = "{} {}".format(
            "at boot" if s.enabled == "yes" else s.enabled or "-", s.state)
    if snapshot.firewall:
        wall = snapshot.firewall
        found[("firewall", wall.get("backend", ""))] = "{} {}".format(
            "on" if wall.get("active") else "off", wall.get("policy", ""))
        for rule in wall.get("rules", []):
            key = "{} {}/{} from {}".format(
                rule.get("action"), rule.get("port"), rule.get("proto"),
                rule.get("source"))
            found[("firewall rule", key)] = rule.get("place") or ""
    return found


def differences(old, new):
    """
    _function_: `mast_linux.index.differences(old, new)`

    The differences between two snapshots: `[record, name, change, old,
    new]` rows, where change is added, removed or changed.
    """
    a, b = _records(old), _records(new)
    rows = []
    for key in sorted(set(a) | set(b)):
        if key not in a:
            rows.append([key[0], key[1], "added", "", b[key]])
        elif key not in b:
            rows.append([key[0], key[1], "removed", a[key], ""])
        elif a[key] != b[key]:
            rows.append([key[0], key[1], "changed", a[key], b[key]])
    return rows


class IndexChanges(IndexParams):
    since: str | None = Option(
        None, short="s",
        help="A date or time (2026-11-30, or 2026-11-30T12:00): compare "
             "with the snapshot of then. The default is the snapshot "
             "before the newest.")


def _since(text):
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError("{!r} is not a date (2026-11-30)".format(
            text)) from None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


@index.command("index-changes", effect="read", access="read", exclusive=False,
               group="index")
def index_changes(params: IndexChanges):
    """What changed on each host between two snapshots of the index:
users, groups, packages, services and firewall rules, added, removed or
changed. It logs in to no host."""
    from mast.jobs import db
    from mast_linux.models import IndexSnapshot
    since = _since(params.since) if params.since else None
    rows = []
    with db.session(write=False) as session:
        for target in sorted(_hosts(params, "linux.index-changes"),
                             key=lambda t: t.name):
            query = select(IndexSnapshot).where(
                IndexSnapshot.target_id == target.id).order_by(
                IndexSnapshot.id.desc())
            snapshots = list(session.scalars(query.limit(2)))
            if not snapshots:
                continue
            new = snapshots[0]
            if since is not None:
                old = session.scalars(query.where(
                    IndexSnapshot.collected_at <= since).limit(1)).first()
            else:
                old = snapshots[1] if len(snapshots) > 1 else None
            if old is None or old.id == new.id:
                continue
            span = "{:%Y-%m-%d %H:%M} to {:%Y-%m-%d %H:%M}".format(
                old.collected_at, new.collected_at)
            for row in differences(old, new):
                rows.append([target.name] + row + [span])
    return Rows(("target", "record", "name", "change", "before", "after",
                 "between"), rows)


class CompareHosts(IndexParams):
    baseline: str = Option(short="b", help="The host to compare with.")


@index.command("compare-hosts", effect="read", access="read", exclusive=False,
               group="index")
def compare_hosts(params: CompareHosts):
    """The differences between each host and one host taken as the
baseline, from their newest snapshots: users, groups, packages, services
and firewall rules that one has and the other has not, or has at
another version or state. It logs in to no host."""
    from mast.jobs import db
    # The baseline is read too: the user must be allowed on it as on the
    # others
    found = _hosts(params, "linux.compare-hosts", [params.baseline])
    if len(found) != 1:
        raise ValueError("Give one Linux host that you may compare as the "
                         "baseline.")
    base = found[0]
    others = [t for t in _hosts(params, "linux.compare-hosts")
              if t.id != base.id]
    rows = []
    with db.session(write=False) as session:
        snapshots = newest(session, [base.id] + [t.id for t in others])
        if base.id not in snapshots:
            raise ValueError("{} has no index yet (mast linux "
                             "collect-index)".format(base.name))
        for target in sorted(others, key=lambda t: t.name):
            if target.id not in snapshots:
                say("{} has no index yet".format(target.name))
                continue
            for record, name, change, old, new in differences(
                    snapshots[base.id], snapshots[target.id]):
                change = {"added": "only here",
                          "removed": "only on the baseline"}.get(
                    change, "differs")
                rows.append([target.name, record, name, change, old, new])
    return Rows(("target", "record", "name", "difference", base.name,
                 "this host"), rows)


# The rules of the index
# ======================

RULES = {
    "linux.uid-zero": ("high", "A user other than root with uid 0"),
    "linux.empty-password": ("high", "A user with an empty password"),
    "linux.expired-password": ("medium",
                               "A user who can log in with an expired "
                               "password"),
    "linux.failed-service": ("medium", "A service enabled at boot that "
                                       "failed"),
    "linux.unexpected-admin": ("medium",
                               "A user who can become root, not in an "
                               "admin_groups group"),
    "linux.pinned-drift": ("medium",
                           "Hosts of one fleet with different versions of "
                           "a pinned package"),
    "linux.no-firewall": ("medium", "No firewall, or one that accepts "
                                    "incoming traffic"),
    "linux.open-port": ("low", "A port open to anyone"),
    "linux.helper-outdated": ("high", "A root helper that MAST no longer "
                                      "uses: run install-helper"),
    "linux.helper-update": ("low", "A root helper older than the one "
                                   "that MAST ships"),
}


def _lines(value):
    return [line.strip() for line in str(value or "").splitlines()
            if line.strip()]


def findings(target, snapshot, fleet=()):
    """
    _function_: `mast_linux.index.findings(target, snapshot, fleet=())`

    The findings of the rules of the index (`RULES`) on the newest
    snapshot of `target`: `(rule, severity, message)` tuples. `fleet` is
    `(target, snapshot)` of the other hosts of its fleets, for
    `linux.pinned-drift`. The SSH port of the host is not a finding of
    `linux.open-port`: MAST reaches the host through it.
    """
    out = []

    def add(rule, message):
        out.append((rule, RULES[rule][0], message))
    version = getattr(snapshot, "helper_version", None)
    if version is not None:
        status = privileged.helper_status(version)
        if status == "outdated":
            add("linux.helper-outdated", "the root helper is version {}, "
                "and MAST needs {} or later: run mast linux install-helper "
                "-a {}".format(version, privileged.MIN_VERSION, target.name))
        elif status == "update available":
            add("linux.helper-update", "the root helper is version {}; "
                "version {} is available (mast linux install-helper)".format(
                    version, privileged.VERSION))
    allowed = set(_lines(target.attr("admin_groups", "")))
    for u in snapshot.users:
        if u.uid == 0 and u.name != "root":
            add("linux.uid-zero", "{} has uid 0".format(u.name))
        if u.password == "empty":
            add("linux.empty-password",
                "{} has an empty password".format(u.name))
        if u.password == "set" and u.max_days and \
                u.changed_days is not None:
            today = int(_now().timestamp() // 86400)
            if u.changed_days + u.max_days < today and \
                    _login_user({"uid": u.uid, "shell": u.shell}):
                add("linux.expired-password",
                    "the password of {} expired {} days ago".format(
                        u.name, today - u.changed_days - u.max_days))
        if allowed and u.admin and u.uid != 0 and \
                not allowed.intersection(u.groups):
            add("linux.unexpected-admin",
                "{} can become root ({}) and is in no group of "
                "admin_groups".format(u.name, ", ".join(
                    g for g in u.groups if g in inventory.ADMIN_GROUPS)))
    for s in snapshot.services:
        if s.state == "failed" and s.enabled == "yes":
            add("linux.failed-service", "{} failed".format(s.name))
    pinned = _lines(target.attr("pinned_packages", ""))
    if pinned and fleet:
        mine = {p.name: p.version for p in snapshot.packages}
        for name in pinned:
            others = {}
            for other, theirs in fleet:
                version = next((p.version for p in theirs.packages
                                if p.name == name), None)
                if version is not None and version != mine.get(name):
                    others.setdefault(version, []).append(other.name)
            if name in mine and others:
                add("linux.pinned-drift", "{} is {} here, {}".format(
                    name, mine[name], "; ".join(
                        "{} on {}".format(v, ", ".join(sorted(h)))
                        for v, h in sorted(others.items()))))
    wall = snapshot.firewall
    if wall is not None:
        if not wall.get("active"):
            add("linux.no-firewall", "no firewall is on ({})".format(
                wall.get("backend", "none")))
        elif wall.get("policy") == "accept":
            add("linux.no-firewall", "the {} policy of incoming traffic is "
                "accept".format(wall.get("backend")))
        ssh = int(target.attr("ssh_port", 22) or 22)
        seen = set()
        for item in snapshot.listening or []:
            key = (item["protocol"], item["port"])
            if key in seen or item["port"] == ssh or \
                    not _public(item["address"]):
                continue
            anyone, how = _let_in(wall, item["protocol"], item["port"])
            if anyone:
                seen.add(key)
                add("linux.open-port", "{}/{} listens on {} ({})".format(
                    item["port"], item["protocol"], item["address"], how))
    return out


@index.command("check-index", effect="read", access="read", exclusive=False, group="index")
def check_index(params: IndexParams):
    """The findings of the rules of the index on the newest snapshot of
each host: users with uid 0 or an empty or expired password, failed
services, unexpected admins, pinned packages that differ in a fleet, no
firewall, and ports open to anyone. It logs in to no host."""
    from mast.jobs import db
    targets = _hosts(params, "linux.check-index")
    # The peers of a fleet, for linux.pinned-drift: only the hosts that
    # the user may check too, so that no other host's packages show
    fleets = {}
    for t in _hosts(params, "linux.check-index", names=()):
        for name in t.fleets:
            fleets.setdefault(name, []).append(t)
    rows = []
    with db.session(write=False) as session:
        ids = {t.id for t in targets}
        for members in fleets.values():
            if ids.intersection(m.id for m in members):
                ids.update(m.id for m in members)
        snapshots = newest(session, ids)
        by_id = {t.id: t for members in fleets.values() for t in members}
        by_id.update({t.id: t for t in targets})
        for target in sorted(targets, key=lambda t: t.name):
            snapshot = snapshots.get(target.id)
            if snapshot is None:
                continue
            peers = {m.id for name in target.fleets
                     for m in fleets.get(name, []) if m.id != target.id}
            fleet = [(by_id[i], snapshots[i]) for i in sorted(peers)
                     if i in snapshots]
            for rule, severity, message in findings(target, snapshot,
                                                    fleet):
                rows.append([target.name, severity, rule, message,
                             _age(snapshot)])
    return Rows(("target", "severity", "rule", "finding", "snapshot age"),
                rows)


# Collecting
# ==========

@index.command("collect-index", effect="read", access="read", exclusive=False,
               passive=True, group="inventory")
def collect_index(params: LinuxParams):
    """Read the index of each host and keep it as a snapshot: its users
(with the state of each password, never a hash), groups, packages,
services, firewall and listening ports. Run it on a schedule (mast
schedules), as the crypto inventory. Without the root helper the
snapshot is partial: no passwords, packages, services or firewall."""
    from mast.jobs.runner import current_job
    job_id = current_job()

    def read(host, target, login):
        snapshot = collect(host, target, job_id=job_id)
        from mast.jobs import db
        from mast_linux.models import IndexSnapshot
        with db.session(write=False) as session:
            s = session.get(IndexSnapshot, snapshot)
            return [snapshot, len(s.users), len(s.packages),
                    len(s.services), s.problem or ""]
    return for_each_host(params, "Reading the index of", read,
                         ("snapshot", "users", "packages", "services",
                          "partial"))
