# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""DataPower revision 0003 (step 15e of docs/design/mast-4.0.md): the
status of the appliances moves into the status monitoring of core (core
revision 0008).

* The history is copied: `status_latest`, `status_samples` and
`status_rollups` into `monitor_latest`, `monitor_samples` and
`monitor_rollups`, whose metrics have the names of the old columns (and
`fs_used_temporary_pct`, from the free and total temporary space).
* The appliances whose attribute `poll` is on go into the fleet
`datapower-polled` (another name if a fleet of another kind has it), and
the attribute is removed from every appliance.
* The schedule `status-poll` becomes the polling of that fleet: its
interval, credential, user and state make the settings of the fleet
(`monitor_settings`) and its schedule `monitor-datapower-polled`. The
schedule `status-poll` is removed.
* DataPower's tables of the status are dropped.

The downgrade makes the tables again, copies the status of the
appliances back from core's tables (and removes it there), turns `poll`
on for the members of the fleet, and makes `status-poll` again from the
settings of the fleet. The fleet and its settings stay: core's own
downgrade removes the settings.
"""
import re
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

_time = sa.DateTime(timezone=True)
FLEET = "datapower-polled"
OLD_SCHEDULE = "status-poll"
OLD_COMMAND = "datapower.collect-status"
COMMAND = "core.collect-status"
INTERVALS = (1, 2, 3, 4, 5, 6, 10, 12, 15, 20, 30, 60)
BATCH = 2000
# The metrics of a sample, which are the columns of status_samples
SAMPLED = ("cpu_1m", "mem_used_pct", "load_pct", "fs_free_temporary_mb",
           "objects_down")
FACTS = ("firmware", "delivery", "model", "serial", "uptime_seconds",
         "appliance_time")
# metric: {column of monitor_rollups: column of status_rollups}
ROLLED = {"cpu_1m": {"avg": "cpu_avg", "max": "cpu_max"},
          "mem_used_pct": {"avg": "mem_avg", "max": "mem_max"},
          "load_pct": {"avg": "load_avg"},
          "objects_down": {"max": "objects_down_max"}}


def _tables():
    m = sa.MetaData()
    t = {}
    t["targets"] = sa.Table(
        "targets", m, sa.Column("id", sa.Integer), sa.Column("name", sa.String),
        sa.Column("kind", sa.String), sa.Column("attributes", sa.JSON),
        sa.Column("revision", sa.Integer))
    t["fleets"] = sa.Table(
        "fleets", m, sa.Column("id", sa.Integer), sa.Column("name", sa.String),
        sa.Column("kind", sa.String), sa.Column("description", sa.Text),
        sa.Column("production", sa.Boolean))
    t["members"] = sa.Table(
        "fleet_members", m, sa.Column("fleet_id", sa.Integer),
        sa.Column("target_id", sa.Integer), sa.Column("position", sa.Integer))
    t["schedules"] = sa.Table(
        "schedules", m, sa.Column("id", sa.Integer), sa.Column("name", sa.String),
        sa.Column("command", sa.String), sa.Column("params", sa.JSON),
        sa.Column("cron", sa.String), sa.Column("enabled", sa.Boolean),
        sa.Column("description", sa.Text), sa.Column("created_by", sa.String),
        sa.Column("updated_by", sa.String), sa.Column("run_as", sa.String),
        sa.Column("created_at", _time), sa.Column("updated_at", _time),
        sa.Column("last_fired_at", _time), sa.Column("last_job_id", sa.String),
        sa.Column("last_skip_reason", sa.Text))
    t["settings"] = sa.Table(
        "monitor_settings", m, sa.Column("fleet_id", sa.Integer),
        sa.Column("enabled", sa.Boolean), sa.Column("every_minutes", sa.Integer),
        sa.Column("credential", sa.String), sa.Column("thresholds", sa.JSON),
        sa.Column("owner", sa.String), sa.Column("updated_by", sa.String),
        sa.Column("updated_at", _time))
    t["users"] = sa.Table(
        "users", m, sa.Column("id", sa.Integer), sa.Column("name", sa.String))
    t["groups"] = sa.Table(
        "user_groups", m, sa.Column("id", sa.Integer),
        sa.Column("name", sa.String), sa.Column("description", sa.Text))
    t["sets"] = sa.Table(
        "permission_sets", m, sa.Column("id", sa.Integer),
        sa.Column("name", sa.String), sa.Column("description", sa.Text),
        sa.Column("rules", sa.JSON), sa.Column("updated_by", sa.String),
        sa.Column("updated_at", _time))
    t["group_sets"] = sa.Table(
        "group_permission_sets", m, sa.Column("group_id", sa.Integer),
        sa.Column("set_id", sa.Integer))
    t["group_members"] = sa.Table(
        "group_members", m, sa.Column("group_id", sa.Integer),
        sa.Column("user_id", sa.Integer))
    t["latest"] = sa.Table(
        "monitor_latest", m, sa.Column("target_id", sa.Integer),
        sa.Column("collected_at", _time), sa.Column("ok", sa.Boolean),
        sa.Column("last_ok_at", _time), sa.Column("error", sa.Text),
        sa.Column("credential", sa.String), sa.Column("fleet", sa.String),
        sa.Column("values", sa.JSON), sa.Column("facts", sa.JSON),
        sa.Column("detail", sa.JSON))
    t["samples"] = sa.Table(
        "monitor_samples", m, sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("target_id", sa.Integer), sa.Column("collected_at", _time),
        sa.Column("ok", sa.Boolean), sa.Column("values", sa.JSON))
    t["rollups"] = sa.Table(
        "monitor_rollups", m, sa.Column("target_id", sa.Integer),
        sa.Column("period", sa.String), sa.Column("start", _time),
        sa.Column("metric", sa.String), sa.Column("samples", sa.Integer),
        sa.Column("avg", sa.Float), sa.Column("min", sa.Float),
        sa.Column("max", sa.Float), sa.Column("last", sa.Float))
    return m, t


def _old_tables(metadata):
    # Only for the foreign keys: targets is core's
    sa.Table("targets", metadata, sa.Column("id", sa.Integer, primary_key=True))
    latest = sa.Table(
        "status_latest", metadata,
        sa.Column("appliance_id", sa.Integer(), nullable=False),
        sa.Column("collected_at", _time, nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column("last_ok_at", _time, nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("credential", sa.String(length=64), nullable=True),
        sa.Column("firmware", sa.String(length=64), nullable=True),
        sa.Column("delivery", sa.String(length=16), nullable=True),
        sa.Column("model", sa.String(length=64), nullable=True),
        sa.Column("serial", sa.String(length=64), nullable=True),
        sa.Column("uptime_seconds", sa.Integer(), nullable=True),
        sa.Column("appliance_time", sa.String(length=64), nullable=True),
        sa.Column("cpu_10s", sa.Float(), nullable=True),
        sa.Column("cpu_1m", sa.Float(), nullable=True),
        sa.Column("mem_used_pct", sa.Float(), nullable=True),
        sa.Column("load_pct", sa.Float(), nullable=True),
        sa.Column("fs_free_encrypted_mb", sa.Integer(), nullable=True),
        sa.Column("fs_free_temporary_mb", sa.Integer(), nullable=True),
        sa.Column("fs_total_temporary_mb", sa.Integer(), nullable=True),
        sa.Column("fs_free_internal_mb", sa.Integer(), nullable=True),
        sa.Column("domains_total", sa.Integer(), nullable=True),
        sa.Column("domains_down", sa.Integer(), nullable=True),
        sa.Column("objects_down", sa.Integer(), nullable=True),
        sa.Column("detail", sa.JSON(), nullable=True),
        sa.ForeignKeyConstraint(
            ["appliance_id"], ["targets.id"],
            name="fk_status_latest_appliance_id_targets", ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("appliance_id", name="pk_status_latest"))
    rollups = sa.Table(
        "status_rollups", metadata,
        sa.Column("appliance_id", sa.Integer(), nullable=False),
        sa.Column("period", sa.String(length=8), nullable=False),
        sa.Column("start", _time, nullable=False),
        sa.Column("samples", sa.Integer(), nullable=False),
        sa.Column("ok_ratio", sa.Float(), nullable=False),
        sa.Column("cpu_avg", sa.Float(), nullable=True),
        sa.Column("cpu_max", sa.Float(), nullable=True),
        sa.Column("mem_avg", sa.Float(), nullable=True),
        sa.Column("mem_max", sa.Float(), nullable=True),
        sa.Column("load_avg", sa.Float(), nullable=True),
        sa.Column("objects_down_max", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(
            ["appliance_id"], ["targets.id"],
            name="fk_status_rollups_appliance_id_targets",
            ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("appliance_id", "period", "start",
                                name="pk_status_rollups"))
    samples = sa.Table(
        "status_samples", metadata,
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("appliance_id", sa.Integer(), nullable=False),
        sa.Column("collected_at", _time, nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column("cpu_1m", sa.Float(), nullable=True),
        sa.Column("mem_used_pct", sa.Float(), nullable=True),
        sa.Column("load_pct", sa.Float(), nullable=True),
        sa.Column("fs_free_temporary_mb", sa.Integer(), nullable=True),
        sa.Column("objects_down", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(
            ["appliance_id"], ["targets.id"],
            name="fk_status_samples_appliance_id_targets",
            ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name="pk_status_samples"),
        sa.Index("ix_status_samples_appliance_at", "appliance_id",
                 "collected_at"))
    return latest, samples, rollups


def _now():
    return datetime.now(timezone.utc)


def _every(cron):
    """The minutes between the polls of a cron expression of
    `status-poll`; 5 if it is not one that the page made."""
    text = " ".join((cron or "").split())
    if text == "* * * * *":
        return 1
    if text == "0 * * * *":
        return 60
    found = re.fullmatch(r"\*/(\d+) \* \* \* \*", text)
    if found and int(found.group(1)) in INTERVALS:
        return int(found.group(1))
    return 5


def _cron(every):
    return "* * * * *" if every == 1 else "0 * * * *" if every == 60 \
        else "*/{} * * * *".format(every)


def _used_pct(free, total):
    if not total or free is None:
        return None
    return 100.0 - 100.0 * free / total


def _batches(bind, query):
    """The rows of `query`, `BATCH` at a time."""
    result = bind.execute(query)
    while True:
        rows = result.fetchmany(BATCH)
        if not rows:
            return
        yield rows


def _fleet_name(bind, fleets, members, polled):
    """The fleet of the polled appliances: `datapower-polled`, or the
    first free `datapower-polled-N` if a fleet has the name that is not
    of DataPower, or has appliances that were not polled (it would poll
    them). `polled` is the ids of the polled appliances. Returns
    `(name, id or None)`."""
    taken = {row.name: row for row in bind.execute(
        sa.select(fleets.c.name, fleets.c.id, fleets.c.kind))}
    polled = set(polled)

    def fits(row):
        if row.kind != "datapower":
            return False
        inside = {r.target_id for r in bind.execute(
            sa.select(members.c.target_id).where(
                members.c.fleet_id == row.id))}
        return inside <= polled

    name, number = FLEET, 1
    while name in taken and not fits(taken[name]):
        number += 1
        name = "{}-{}".format(FLEET, number)
    return name, taken[name].id if name in taken else None


def _polled(bind, t):
    """Remove `poll` from every appliance; return the ids of those where
    it was on, in the order of their names."""
    targets = t["targets"]
    polled = []
    for row in bind.execute(sa.select(
            targets.c.id, targets.c.name, targets.c.attributes,
            targets.c.revision).where(targets.c.kind == "datapower")
            .order_by(targets.c.name)):
        attributes = dict(row.attributes or {})
        if "poll" not in attributes:
            continue
        if attributes.pop("poll"):
            polled.append(row.id)
        bind.execute(targets.update().where(targets.c.id == row.id).values(
            attributes=attributes, revision=(row.revision or 0) + 1))
    return polled


def _make_fleet(bind, t, polled):
    """Put the polled appliances in the fleet; return its name and id."""
    fleets, members = t["fleets"], t["members"]
    name, fleet_id = _fleet_name(bind, fleets, members, polled)
    if fleet_id is None:
        bind.execute(fleets.insert().values(
            name=name, kind="datapower", production=False,
            description="The appliances whose status was polled before "
                        "MAST 4.0.0-rc3 (their attribute poll)"))
        fleet_id = bind.execute(sa.select(fleets.c.id).where(
            fleets.c.name == name)).scalar_one()
    there = {row.target_id: row.position for row in bind.execute(
        sa.select(members.c.target_id, members.c.position).where(
            members.c.fleet_id == fleet_id))}
    position = max(there.values(), default=-1) + 1
    for target_id in polled:
        if target_id not in there:
            bind.execute(members.insert().values(
                fleet_id=fleet_id, target_id=target_id, position=position))
            position += 1
    return name, fleet_id


# The parameters of status-poll that the polls of the fleet keep
_KEPT = ("timeout", "workers")
# The set and the group that let the owner of status-poll who is not an
# admin poll the fleet: they could run datapower.collect-status on those
# appliances, which a DataPower set grants, and core.collect-status needs
# a rule of its own
POLLER = "datapower-polled-poll"


def _grant_poller(bind, t, owner, fleet_id):
    users, groups, sets = t["users"], t["groups"], t["sets"]
    members, group_sets = t["group_members"], t["group_sets"]
    user = bind.execute(sa.select(users.c.id).where(
        users.c.name == owner)).first()
    if user is None:
        return
    admin = bind.execute(sa.select(groups.c.id).where(
        groups.c.name == "admin")).first()
    if admin is not None and bind.execute(sa.select(members.c.user_id).where(
            members.c.group_id == admin.id,
            members.c.user_id == user.id)).first() is not None:
        return
    if bind.execute(sa.select(groups.c.id).where(
            groups.c.name == POLLER)).first() is not None or \
            bind.execute(sa.select(sets.c.id).where(
                sets.c.name == POLLER)).first() is not None:
        return
    bind.execute(sets.insert().values(
        name=POLLER, updated_by=owner, updated_at=_now(),
        description="Poll the status of the appliances that MAST "
                    "4.0.0-rc2 polled (the upgrade made it for the owner "
                    "of their polling)",
        rules=[{"path": "mast/core/collect-status", "allow": ["x"],
                "deny": [], "scope": {"fleets": [fleet_id]}}]))
    bind.execute(groups.insert().values(
        name=POLLER, description="The owner of the polling of the "
                                 "appliances that MAST 4.0.0-rc2 polled"))
    set_id = bind.execute(sa.select(sets.c.id).where(
        sets.c.name == POLLER)).scalar_one()
    group_id = bind.execute(sa.select(groups.c.id).where(
        groups.c.name == POLLER)).scalar_one()
    bind.execute(group_sets.insert().values(group_id=group_id, set_id=set_id))
    bind.execute(members.insert().values(group_id=group_id, user_id=user.id))


def _drop_poller(bind, t):
    groups, sets = t["groups"], t["sets"]
    for row in bind.execute(sa.select(groups.c.id).where(
            groups.c.name == POLLER)):
        bind.execute(t["group_members"].delete().where(
            t["group_members"].c.group_id == row.id))
        bind.execute(t["group_sets"].delete().where(
            t["group_sets"].c.group_id == row.id))
        bind.execute(groups.delete().where(groups.c.id == row.id))
    bind.execute(sets.delete().where(sets.c.name == POLLER))


def _move_schedule(bind, t, fleet, fleet_id):
    """Make the polling of the fleet from `status-poll`, and remove it.
    The settings of the fleet may be there already (kept by a downgrade
    of this revision): status-poll, which was used since, says how it is
    polled, and its thresholds and owner stay."""
    schedules, settings = t["schedules"], t["settings"]
    old = bind.execute(sa.select(schedules).where(
        schedules.c.name == OLD_SCHEDULE)).first()
    if old is None:
        return
    credential = (old.params or {}).get("credential")
    # No appliance was polled: the schedule only goes
    if fleet is not None and credential:
        every = _every(old.cron)
        owner = old.run_as or old.created_by
        now = _now()
        name = "monitor-" + fleet
        kept = bind.execute(sa.select(settings).where(
            settings.c.fleet_id == fleet_id)).first()
        if kept is None:
            bind.execute(settings.insert().values(
                fleet_id=fleet_id, enabled=bool(old.enabled),
                every_minutes=every, credential=credential, thresholds={},
                owner=owner, updated_by=owner, updated_at=now))
        else:
            owner = kept.owner
            bind.execute(settings.update().where(
                settings.c.fleet_id == fleet_id).values(
                enabled=bool(old.enabled), every_minutes=every,
                credential=credential, updated_at=now))
        params = {"targets": [fleet], "fleet": fleet,
                  "credential": credential}
        # The time of a poll and its workers, if they were set
        params.update({k: v for k, v in (old.params or {}).items()
                       if k in _KEPT})
        _grant_poller(bind, t, owner, fleet_id)
        there = bind.execute(sa.select(schedules).where(
            schedules.c.name == name)).first()
        if there is None:
            bind.execute(schedules.insert().values(
                name=name, command=COMMAND, params=params,
                cron=_cron(every), enabled=bool(old.enabled),
                description="The polls of the fleet {} (mast monitoring)"
                            .format(fleet),
                created_by=old.created_by, updated_by=old.updated_by,
                run_as=owner, created_at=old.created_at, updated_at=now))
        elif there.command == COMMAND:
            bind.execute(schedules.update().where(
                schedules.c.id == there.id).values(
                params=params, cron=_cron(every), enabled=bool(old.enabled),
                updated_at=now))
    bind.execute(schedules.delete().where(schedules.c.id == old.id))


def _copy_up(bind, t, old, fleet_of):
    latest, samples, rollups = old
    for rows in _batches(bind, sa.select(latest)):
        bind.execute(t["latest"].insert(), [{
            "target_id": r.appliance_id, "collected_at": r.collected_at,
            "ok": r.ok, "last_ok_at": r.last_ok_at, "error": r.error,
            "credential": r.credential, "fleet": fleet_of.get(r.appliance_id),
            "values": {
                "cpu_1m": r.cpu_1m, "mem_used_pct": r.mem_used_pct,
                "load_pct": r.load_pct,
                "fs_free_temporary_mb": r.fs_free_temporary_mb,
                "fs_used_temporary_pct": _used_pct(
                    r.fs_free_temporary_mb, r.fs_total_temporary_mb),
                "domains_down": r.domains_down,
                "objects_down": r.objects_down},
            "facts": {k: getattr(r, k) for k in FACTS},
            "detail": r.detail or {}} for r in rows])
    for rows in _batches(bind, sa.select(samples).order_by(samples.c.id)):
        bind.execute(t["samples"].insert(), [{
            "target_id": r.appliance_id, "collected_at": r.collected_at,
            "ok": r.ok, "values": {k: getattr(r, k) for k in SAMPLED}}
            for r in rows])
    for rows in _batches(bind, sa.select(rollups)):
        found = []
        for r in rows:
            key = {"target_id": r.appliance_id, "period": r.period,
                   "start": r.start, "samples": r.samples}
            found.append(dict(key, metric="", avg=r.ok_ratio,
                              min=r.ok_ratio, max=r.ok_ratio,
                              last=r.ok_ratio))
            for metric, columns in ROLLED.items():
                values = {k: getattr(r, v) for k, v in columns.items()}
                if any(v is not None for v in values.values()):
                    found.append(dict(key, metric=metric, **dict(
                        {"avg": None, "min": None, "max": None,
                         "last": None}, **values)))
        bind.execute(t["rollups"].insert(), found)


def upgrade():
    bind = op.get_bind()
    names = set(sa.inspect(bind).get_table_names())
    _, t = _tables()
    polled = _polled(bind, t)
    fleet, fleet_id = (None, None)
    if polled:
        fleet, fleet_id = _make_fleet(bind, t, polled)
    if "schedules" in names:
        _move_schedule(bind, t, fleet, fleet_id)
    if "status_latest" not in names:
        return
    old = _old_tables(sa.MetaData())
    _copy_up(bind, t, old, {target_id: fleet for target_id in polled})
    op.drop_index("ix_status_samples_appliance_at",
                  table_name="status_samples")
    op.drop_table("status_samples")
    op.drop_table("status_rollups")
    op.drop_table("status_latest")


def _datapower_ids(bind, t):
    targets = t["targets"]
    return [row.id for row in bind.execute(sa.select(targets.c.id).where(
        targets.c.kind == "datapower"))]


def _copy_down(bind, t, old, ids):
    latest, samples, rollups = old
    if not ids:
        return
    for rows in _batches(bind, sa.select(t["latest"]).where(
            t["latest"].c.target_id.in_(ids))):
        bind.execute(latest.insert(), [dict(
            {"appliance_id": r.target_id, "collected_at": r.collected_at,
             "ok": r.ok, "last_ok_at": r.last_ok_at, "error": r.error,
             "credential": r.credential, "detail": r.detail,
             "fs_total_temporary_mb": None},
            **{k: (r.facts or {}).get(k) for k in FACTS},
            **{k: (r.values or {}).get(k) for k in SAMPLED
               + ("domains_down",)}) for r in rows])
    for rows in _batches(bind, sa.select(t["samples"]).where(
            t["samples"].c.target_id.in_(ids)).order_by(t["samples"].c.id)):
        bind.execute(samples.insert(), [dict(
            {"appliance_id": r.target_id, "collected_at": r.collected_at,
             "ok": r.ok},
            **{k: (r.values or {}).get(k) for k in SAMPLED}) for r in rows])
    found = {}
    for rows in _batches(bind, sa.select(t["rollups"]).where(
            t["rollups"].c.target_id.in_(ids))):
        for r in rows:
            row = found.setdefault((r.target_id, r.period, r.start), {
                "appliance_id": r.target_id, "period": r.period,
                "start": r.start, "samples": r.samples, "ok_ratio": 1.0})
            if r.metric == "":
                row["ok_ratio"] = r.avg if r.avg is not None else 1.0
                row["samples"] = r.samples
            for column, old_column in ROLLED.get(r.metric, {}).items():
                value = getattr(r, column)
                row[old_column] = int(value) \
                    if old_column == "objects_down_max" and value is not None \
                    else value
    columns = ("cpu_avg", "cpu_max", "mem_avg", "mem_max", "load_avg",
               "objects_down_max")
    rows = [dict({c: None for c in columns}, **row) for row in found.values()]
    for start in range(0, len(rows), BATCH):
        bind.execute(rollups.insert(), rows[start:start + BATCH])
    for table in ("rollups", "samples", "latest"):
        bind.execute(t[table].delete().where(t[table].c.target_id.in_(ids)))


def _made_fleet(bind, t):
    """The fleet that the upgrade made: datapower-polled, or
    datapower-polled-N when a fleet of another kind had the name. One
    that is polled comes first."""
    fleets, settings = t["fleets"], t["settings"]
    found = [row for row in bind.execute(sa.select(
        fleets.c.id, fleets.c.name).where(fleets.c.kind == "datapower"))
        if row.name == FLEET or re.fullmatch(
            re.escape(FLEET) + r"-\d+", row.name)]
    polled = {row.fleet_id for row in bind.execute(
        sa.select(settings.c.fleet_id))}
    found.sort(key=lambda row: (row.id not in polled, row.id))
    return found[0] if found else None


def downgrade():
    bind = op.get_bind()
    _, t = _tables()
    metadata = sa.MetaData()
    old = _old_tables(metadata)
    metadata.create_all(bind, tables=list(old))
    _copy_down(bind, t, old, _datapower_ids(bind, t))
    _drop_poller(bind, t)
    fleets, members, targets = t["fleets"], t["members"], t["targets"]
    schedules, settings = t["schedules"], t["settings"]
    fleet = _made_fleet(bind, t)
    if fleet is None:
        return
    member_ids = {row.target_id for row in bind.execute(
        sa.select(members.c.target_id).where(
            members.c.fleet_id == fleet.id))}
    for row in bind.execute(sa.select(
            targets.c.id, targets.c.attributes, targets.c.revision).where(
            targets.c.id.in_(member_ids))) if member_ids else ():
        bind.execute(targets.update().where(targets.c.id == row.id).values(
            attributes=dict(row.attributes or {}, poll=True),
            revision=(row.revision or 0) + 1))
    setting = bind.execute(sa.select(settings).where(
        settings.c.fleet_id == fleet.id)).first()
    name = "monitor-" + fleet.name
    new = bind.execute(sa.select(schedules).where(
        schedules.c.name == name)).first()
    if setting is None or new is None or bind.execute(sa.select(
            schedules.c.id).where(schedules.c.name == OLD_SCHEDULE)).first():
        return
    now = _now()
    bind.execute(schedules.insert().values(
        name=OLD_SCHEDULE, command=OLD_COMMAND,
        params=dict({k: v for k, v in (new.params or {}).items()
                     if k in _KEPT}, credential=setting.credential),
        cron=_cron(setting.every_minutes), enabled=bool(setting.enabled),
        description="The status of the appliances, for the Appliances page",
        created_by=new.created_by, updated_by=new.updated_by,
        run_as=new.run_as, created_at=new.created_at, updated_at=now))
    bind.execute(schedules.delete().where(schedules.c.id == new.id))
