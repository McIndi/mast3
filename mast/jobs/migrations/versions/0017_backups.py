# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Core revision 0017: the backups that MAST keeps (`backups`): each
file that a backup command wrote, of which target, by which job, and
what its restore command needs (`mast.backups`)."""
import sqlalchemy as sa
from alembic import op

from mast.jobs.models import UTCDateTime

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "backups",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("target_id", sa.Integer(),
                  sa.ForeignKey("targets.id", ondelete="CASCADE"),
                  nullable=False),
        sa.Column("target", sa.String(length=255), nullable=False),
        sa.Column("command", sa.String(length=200), nullable=False),
        sa.Column("job_id", sa.String(length=64), nullable=True),
        sa.Column("path", sa.Text(), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column("taken_at", UTCDateTime(), nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column("values", sa.JSON(), nullable=False))
    op.create_index("ix_backups_target_id", "backups", ["target_id"])
    op.create_index("ix_backups_taken_at", "backups", ["taken_at"])


def downgrade():
    op.drop_index("ix_backups_taken_at", table_name="backups")
    op.drop_index("ix_backups_target_id", table_name="backups")
    op.drop_table("backups")
