# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_datapower.index`

The appliance index: the users, the user groups, the domains and the
checkpoints of each appliance, kept as snapshots in the plugin's own
table (`datapower_index_snapshots`), as the Linux plugin keeps its host
index. `mast datapower collect-index` reads the appliances (read only)
and writes a snapshot of each; the views of the IBM DataPower tab
(Users, Groups, Checkpoints, Changes, Findings) read the newest
snapshots and never log in to an appliance.

The findings (`RULES`) run on the index and on the last status poll:

* `datapower.privileged-user`: a user other than admin with the access
level privileged.
* `datapower.group-full-access`: a user group with a policy that allows
everything (`*/*/*?Access=r+w+a+d+x`).
* `datapower.no-checkpoint`: an enabled application domain without a
checkpoint, so a bad change has nothing to roll back to.
* `datapower.statistics-off`: Statistics is disabled, so the CPU is not
measured.
"""
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, ForeignKey, Index, Integer, String, \
    Text, select
from sqlalchemy.orm import Mapped, mapped_column

from mast.cli import Table, say
from mast.jobs.models import Base, UTCDateTime
from mast_datapower.plugin_utils.params import ApplianceParams
from mast_datapower.system.system import cli as _datapower

__all__ = ["IndexSnapshot", "read", "save", "newest", "findings",
           "differences", "collect_index", "RULES", "PARTS"]

PARTS = ("users", "groups", "domains", "checkpoints")
MGMT = "http://www.datapower.com/schemas/management"

# The rules of the findings: (id, severity, title)
RULES = {
    "datapower.privileged-user": ("medium", "Privileged user"),
    "datapower.group-full-access": ("high", "Group with full access"),
    "datapower.no-checkpoint": ("low", "Domain without a checkpoint"),
    "datapower.statistics-off": ("low", "Statistics disabled"),
}
FULL_ACCESS = "*/*/*?access=r+w+a+d+x"


class IndexSnapshot(Base):
    """One collection of the index of one appliance."""
    __tablename__ = "datapower_index_snapshots"
    __table_args__ = (Index("ix_datapower_index_snapshots_target_collected",
                            "target_id", "collected_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"))
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime)
    job_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # Something could not be read: the other parts are kept
    partial: Mapped[bool] = mapped_column(Boolean)
    problem: Mapped[str | None] = mapped_column(Text, nullable=True)
    # {users: [...], groups: [...], domains: [...], checkpoints: [...]}
    data: Mapped[dict] = mapped_column(JSON)


def _now():
    return datetime.now(timezone.utc)


def _text(element, tag):
    found = element.find(tag)
    return (found.text or "").strip() if found is not None and \
        found.text else ""


def _objects(appliance, cls):
    """The objects of the class `cls` in the default domain. A response
    with no configuration (a dp:result error, a SOAP fault) raises
    ValueError: read as a configuration, it would have no objects, and
    the accounts would look removed."""
    response = appliance.get_config(cls, persisted=False)
    root = response.xml.find(".//{%s}config" % MGMT)
    if root is None:
        said = " ".join("".join(response.xml.itertext()).split())[:200]
        raise ValueError("the appliance did not return the configuration"
                         + (": " + said if said else ""))
    return [e for e in root.iter() if isinstance(e.tag, str)
            and e.tag.split("}")[-1] == cls and e.get("name")]


def read(appliance):
    """
    _function_: `mast_datapower.index.read(appliance)`

    Read the index of one appliance (a logged-in
    `mast_datapower.datapower.DataPower`): `(data, problems)`.
    """
    data = {part: [] for part in PARTS}
    # What could not be read: a part, or checkpoints/DOMAIN. Changes
    # compares only what both snapshots read
    data["unread"] = []
    problems = []
    try:
        for user in _objects(appliance, "User"):
            data["users"].append({
                "name": user.get("name"),
                "access_level": _text(user, "AccessLevel"),
                "group": _text(user, "GroupName"),
                "state": _text(user, "mAdminState") or "enabled",
                "summary": _text(user, "UserSummary")})
    except Exception as exc:
        data["users"] = []
        data["unread"].append("users")
        problems.append("users: {}".format(exc))
    try:
        for group in _objects(appliance, "UserGroup"):
            data["groups"].append({
                "name": group.get("name"),
                "state": _text(group, "mAdminState") or "enabled",
                "summary": _text(group, "UserSummary"),
                "policies": [(e.text or "").strip() for e in group.iter()
                             if isinstance(e.tag, str) and
                             e.tag.split("}")[-1] == "AccessPolicies"
                             and e.text]})
    except Exception as exc:
        data["groups"] = []
        data["unread"].append("groups")
        problems.append("groups: {}".format(exc))
    try:
        data["domains"] = sorted(appliance.domains)
    except Exception as exc:
        data["unread"] += ["domains", "checkpoints"]
        problems.append("domains: {}".format(exc))
    for domain in data["domains"]:
        try:
            found = appliance.get_existing_checkpoints(domain)
        except Exception as exc:
            data["unread"].append("checkpoints/" + domain)
            problems.append("checkpoints of {}: {}".format(domain, exc))
            continue
        for name, when in sorted(found.items()):
            data["checkpoints"].append({
                "domain": domain, "name": name,
                "at": "{} {}".format("-".join(when["date"]),
                                     ":".join(when["time"]))})
    return data, problems


def save(target_id, data, problems, job_id=None, at=None):
    """
    _function_: `mast_datapower.index.save(target_id, data, problems,
    job_id=None, at=None)`

    Keep a snapshot of the index of the target `target_id`; its id.
    """
    from mast.jobs import db
    with db.session() as session:
        row = IndexSnapshot(
            target_id=target_id, collected_at=at or _now(), job_id=job_id,
            partial=bool(problems),
            problem="; ".join(problems)[:2000] if problems else None,
            data=data)
        session.add(row)
        session.flush()
        return row.id


def newest(target_ids):
    """
    _function_: `mast_datapower.index.newest(target_ids)`

    The newest snapshot of each target, `{target_id: IndexSnapshot}`,
    and the one before it, `{target_id: IndexSnapshot}` (for Changes).
    """
    from mast.jobs import db
    last, before = {}, {}
    with db.session(write=False) as session:
        for target_id in target_ids:
            rows = session.scalars(
                select(IndexSnapshot)
                .where(IndexSnapshot.target_id == target_id)
                .order_by(IndexSnapshot.collected_at.desc(),
                          IndexSnapshot.id.desc()).limit(2)).all()
            for row in rows:
                session.expunge(row)
            if rows:
                last[target_id] = rows[0]
            if len(rows) > 1:
                before[target_id] = rows[1]
    return last, before


# Findings and changes
# ====================

def findings(data, status_detail=None):
    """
    _function_: `mast_datapower.index.findings(data, status_detail=None)`

    The findings of one appliance from its index `data` and the detail
    of its last status poll: `[{rule, severity, title, object,
    message}]`.
    """
    found = []

    def add(rule, obj, message):
        severity, title = RULES[rule]
        found.append({"rule": rule, "severity": severity, "title": title,
                      "object": obj, "message": message})
    for user in data.get("users") or ():
        if user.get("access_level") == "privileged" and \
                user.get("name") != "admin" and \
                user.get("state") != "disabled":
            add("datapower.privileged-user", user["name"],
                "The user {} has the access level privileged: it may do "
                "anything on the appliance. Give it group-defined access "
                "with only what it needs.".format(user["name"]))
    for group in data.get("groups") or ():
        if group.get("state") == "disabled":
            continue
        if any(p.replace(" ", "").lower() == FULL_ACCESS
               for p in group.get("policies") or ()):
            add("datapower.group-full-access", group["name"],
                "The group {} allows every action on every resource of "
                "every domain (*/*/*?Access=r+w+a+d+x).".format(
                    group["name"]))
    with_checkpoint = {c["domain"] for c in data.get("checkpoints") or ()}
    enabled = {d["name"] for d in (status_detail or {}).get("domains") or ()
               if d.get("admin_state") != "disabled"} or set(
        data.get("domains") or ())
    for domain in sorted(enabled):
        if domain != "default" and domain in (data.get("domains") or ()) \
                and domain not in with_checkpoint:
            add("datapower.no-checkpoint", domain,
                "The domain {} has no checkpoint: a change that goes wrong "
                "has nothing to roll back to.".format(domain))
    if (status_detail or {}).get("statistics") == "disabled":
        add("datapower.statistics-off", "Statistics",
            "Statistics is disabled, so the appliance does not measure "
            "its CPU. Enable statistics turns it on.")
    return found


def _records(data):
    """`{(part, key): text}`: what Changes compares."""
    found = {}
    for user in data.get("users") or ():
        found[("user", user["name"])] = "{} {} {}".format(
            user.get("access_level"), user.get("group") or "-",
            user.get("state"))
    for group in data.get("groups") or ():
        found[("group", group["name"])] = "{} {}".format(
            group.get("state"), " ".join(group.get("policies") or ()))
    for domain in data.get("domains") or ():
        found[("domain", domain)] = ""
    for item in data.get("checkpoints") or ():
        found[("checkpoint", item["domain"] + "/" + item["name"])] = \
            item.get("at") or ""
    return found


def _was_read(key, unread):
    """Whether both snapshots read the part of `key`: a part that one
    of them could not read would show as removed, then added again."""
    part = {"user": "users", "group": "groups", "domain": "domains",
            "checkpoint": "checkpoints"}[key[0]]
    if part in unread:
        return False
    if part == "checkpoints":
        return "checkpoints/" + key[1].split("/", 1)[0] not in unread
    return True


def differences(old, new):
    """
    _function_: `mast_datapower.index.differences(old, new)`

    What changed between two index datas: `[(what, name, change,
    before, after)]`, where change is added, removed or changed. A part
    that either of them could not read (`unread`) is left out.
    """
    before, after = _records(old or {}), _records(new or {})
    unread = set((old or {}).get("unread") or ()) | set(
        (new or {}).get("unread") or ())
    rows = []
    for key in sorted(set(before) | set(after)):
        if not _was_read(key, unread):
            continue
        if key not in before:
            rows.append((key[0], key[1], "added", "", after[key]))
        elif key not in after:
            rows.append((key[0], key[1], "removed", before[key], ""))
        elif before[key] != after[key]:
            rows.append((key[0], key[1], "changed", before[key], after[key]))
    return rows


# The command
# ===========

class CollectIndex(ApplianceParams):
    pass


@_datapower.command("collect-index", effect="read", access="read", group="auditing",
                    exclusive=False, passive=True)
def collect_index(params: CollectIndex):
    """Read the index of each appliance and keep it as a snapshot: its
users and their access levels, its user groups and their access
policies, its domains and their checkpoints. Only reads. The Users,
Groups, Checkpoints, Changes and Findings views of the IBM DataPower
tab show the newest snapshots; run this every day (a schedule) to keep
them current."""
    from mast.jobs.runner import current_job
    env = params.environment()
    rows, oks = [], []
    for appliance in env.each():
        record = getattr(appliance, "_record", None)
        say("Reading the index of {}".format(appliance.hostname))
        try:
            data, problems = read(appliance)
            error = None
        except Exception as exc:
            data, problems = None, []
            error = str(exc).splitlines()[0][:300] if str(exc) else \
                type(exc).__name__
        snapshot = save(record.id, data, problems, job_id=current_job()) \
            if record is not None and data is not None else None
        rows.append([appliance.hostname, str(snapshot or ""),
                     str(len((data or {}).get("users") or ())),
                     str(len((data or {}).get("groups") or ())),
                     str(len((data or {}).get("checkpoints") or ())),
                     "; ".join(problems) or error or ""])
        oks.append(error is None)
    return _Collected(rows, oks)


class _Collected(Table):
    HEADER = ("Appliance", "Snapshot", "Users", "Groups", "Checkpoints",
              "Problem")

    def __init__(self, rows, oks):
        super().__init__(self.HEADER, rows)
        self._oks = oks

    def outcomes(self):
        return list(self._oks)
