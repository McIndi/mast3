# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Core revision 0010 (A1 of docs/design/mast-4.1.md): the audit trail
of all MAST, chained.

`audit_events` gets `source`, `address`, `outcome`, `prev_hash` and
`hash`, and an index on `action`. The actions of the credential store
get the prefix `core.` (`core.credential.create`). The events that are
there are chained in the order of their ids, and `audit_head` (one row)
gets the hash of the newest one. The events from before have the source
`system` and the outcome `ok`.

The downgrade drops the new columns and `audit_head`, and takes the
prefix off again."""
import hashlib
import json
from datetime import timezone

import sqlalchemy as sa
from alembic import op

from mast.jobs.models import UTCDateTime

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None

GENESIS = "0" * 64

_events = sa.table(
    "audit_events", sa.column("id", sa.Integer),
    sa.column("at", UTCDateTime), sa.column("principal", sa.String),
    sa.column("source", sa.String), sa.column("address", sa.String),
    sa.column("action", sa.String), sa.column("object", sa.String),
    sa.column("outcome", sa.String), sa.column("detail", sa.JSON),
    sa.column("prev_hash", sa.String), sa.column("hash", sa.String))


def _digest(prev_hash, row):
    # As mast.audit.digest when this was written
    at = row.at
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    detail = row.detail
    if isinstance(detail, str):
        detail = json.loads(detail)
    text = json.dumps({
        "at": at.astimezone(timezone.utc).isoformat(),
        "principal": row.principal, "source": "system", "address": None,
        "action": row.action, "object": row.object, "outcome": "ok",
        "detail": detail}, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True)
    return hashlib.sha256((prev_hash + text).encode("ascii")).hexdigest()


def upgrade():
    with op.batch_alter_table("audit_events") as batch:
        batch.add_column(sa.Column("source", sa.String(length=16),
                                   nullable=True))
        batch.add_column(sa.Column("address", sa.String(length=255),
                                   nullable=True))
        batch.add_column(sa.Column("outcome", sa.String(length=8),
                                   nullable=True))
        batch.add_column(sa.Column("prev_hash", sa.String(length=64),
                                   nullable=True))
        batch.add_column(sa.Column("hash", sa.String(length=64),
                                   nullable=True))
    connection = op.get_bind()
    connection.execute(
        _events.update().where(_events.c.action.like("credential.%"))
        .values(action="core." + _events.c.action))
    prev, last = GENESIS, None
    rows = connection.execute(sa.select(
        _events.c.id, _events.c.at, _events.c.principal, _events.c.action,
        _events.c.object, _events.c.detail).order_by(_events.c.id)).all()
    for row in rows:
        digest = _digest(prev, row)
        connection.execute(
            _events.update().where(_events.c.id == row.id).values(
                source="system", outcome="ok", prev_hash=prev, hash=digest))
        prev, last = digest, row.id
    with op.batch_alter_table("audit_events") as batch:
        for name in ("source", "outcome", "prev_hash", "hash"):
            batch.alter_column(name, nullable=False)
    op.create_index(op.f("ix_audit_events_action"), "audit_events",
                    ["action"], unique=False)
    head = op.create_table(
        "audit_head",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("hash", sa.String(length=64), nullable=False),
        sa.Column("event_id", sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_head")))
    op.bulk_insert(head, [{"id": 1, "hash": prev, "event_id": last}])


def downgrade():
    op.drop_table("audit_head")
    op.drop_index(op.f("ix_audit_events_action"), table_name="audit_events")
    connection = op.get_bind()
    connection.execute(
        _events.update().where(_events.c.action.like("core.credential.%"))
        .values(action=sa.func.substr(_events.c.action, 6)))
    with op.batch_alter_table("audit_events") as batch:
        for name in ("hash", "prev_hash", "outcome", "address", "source"):
            batch.drop_column(name)
