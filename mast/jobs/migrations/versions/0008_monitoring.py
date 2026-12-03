# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Core revision 0008 (step 15 of docs/design/mast-4.0.md): the tables of
status monitoring (`mast.status.models`), and `r` on
`mast/core/read-status` for every target in the permission set `viewer`,
with the commands that read the status, so that a viewer reads the
status of every target, as it read that of every appliance before."""
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

from mast.jobs.models import UTCDateTime

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

_RULES = [{"path": "mast/core/" + name, "allow": ["r", "x"]}
          for name in ("list-status", "show-status", "status-history",
                       "export-status", "list-monitoring")] + [
    {"path": "mast/core/read-status", "allow": ["r"],
     "scope": {"all": True}}]

_sets = sa.table("permission_sets", sa.column("id", sa.Integer),
                 sa.column("name", sa.String), sa.column("rules", sa.JSON),
                 sa.column("updated_at", UTCDateTime))



def upgrade():
    op.create_table(
        "monitor_latest",
        sa.Column("target_id", sa.Integer(), nullable=False),
        sa.Column("collected_at", UTCDateTime(), nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column("last_ok_at", UTCDateTime(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("credential", sa.String(length=64), nullable=True),
        sa.Column("fleet", sa.String(length=64), nullable=True),
        sa.Column("values", sa.JSON(), nullable=True),
        sa.Column("facts", sa.JSON(), nullable=True),
        sa.Column("detail", sa.JSON(), nullable=True),
        sa.ForeignKeyConstraint(
            ["target_id"], ["targets.id"], ondelete="CASCADE",
            name=op.f("fk_monitor_latest_target_id_targets")),
        sa.PrimaryKeyConstraint("target_id", name=op.f("pk_monitor_latest")))
    op.create_table(
        "monitor_samples",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("target_id", sa.Integer(), nullable=False),
        sa.Column("collected_at", UTCDateTime(), nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column("values", sa.JSON(), nullable=True),
        sa.ForeignKeyConstraint(
            ["target_id"], ["targets.id"], ondelete="CASCADE",
            name=op.f("fk_monitor_samples_target_id_targets")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_monitor_samples")))
    op.create_index("ix_monitor_samples_target_at", "monitor_samples",
                    ["target_id", "collected_at"])
    op.create_table(
        "monitor_rollups",
        sa.Column("target_id", sa.Integer(), nullable=False),
        sa.Column("period", sa.String(length=8), nullable=False),
        sa.Column("start", UTCDateTime(), nullable=False),
        sa.Column("metric", sa.String(length=64), nullable=False),
        sa.Column("samples", sa.Integer(), nullable=False),
        sa.Column("avg", sa.Float(), nullable=True),
        sa.Column("min", sa.Float(), nullable=True),
        sa.Column("max", sa.Float(), nullable=True),
        sa.Column("last", sa.Float(), nullable=True),
        sa.ForeignKeyConstraint(
            ["target_id"], ["targets.id"], ondelete="CASCADE",
            name=op.f("fk_monitor_rollups_target_id_targets")),
        sa.PrimaryKeyConstraint("target_id", "period", "start", "metric",
                                name=op.f("pk_monitor_rollups")))
    op.create_table(
        "monitor_settings",
        sa.Column("fleet_id", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("every_minutes", sa.Integer(), nullable=False),
        sa.Column("credential", sa.String(length=64), nullable=True),
        sa.Column("thresholds", sa.JSON(), nullable=True),
        sa.Column("owner", sa.String(length=200), nullable=False),
        sa.Column("updated_by", sa.String(length=200), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["fleet_id"], ["fleets.id"], ondelete="CASCADE",
            name=op.f("fk_monitor_settings_fleet_id_fleets")),
        sa.PrimaryKeyConstraint("fleet_id", name=op.f("pk_monitor_settings")))
    connection = op.get_bind()
    found = connection.execute(sa.select(_sets.c.id, _sets.c.rules).where(
        _sets.c.name == "viewer")).first()
    if found is not None:
        rules = list(found.rules or [])
        paths = {r.get("path") for r in rules}
        added = [dict(r) for r in _RULES if r["path"] not in paths]
        if added:
            connection.execute(_sets.update().where(
                _sets.c.id == found.id).values(
                    rules=rules + added,
                    updated_at=datetime.now(timezone.utc)))


def downgrade():
    connection = op.get_bind()
    found = connection.execute(sa.select(_sets.c.id, _sets.c.rules).where(
        _sets.c.name == "viewer")).first()
    if found is not None:
        connection.execute(_sets.update().where(
            _sets.c.id == found.id).values(rules=[
                r for r in (found.rules or []) if r not in _RULES]))
    op.drop_table("monitor_settings")
    op.drop_table("monitor_rollups")
    op.drop_index("ix_monitor_samples_target_at", "monitor_samples")
    op.drop_table("monitor_samples")
    op.drop_table("monitor_latest")
