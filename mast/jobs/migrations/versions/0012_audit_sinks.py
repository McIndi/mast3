# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Core revision 0012 (A4 of docs/design/mast-4.1.md): `audit_sinks`,
the cursor of each destination of the audit trail (syslog, webhooks):
the last event that it got, and its failures."""
import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None

_time = sa.DateTime(timezone=True)


def upgrade():
    op.create_table(
        "audit_sinks",
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("last_id", sa.Integer(), nullable=False),
        sa.Column("sent_at", _time, nullable=True),
        sa.Column("failures", sa.Integer(), nullable=False),
        sa.Column("last_error", sa.String(length=500), nullable=True),
        sa.Column("next_try_at", _time, nullable=True),
        sa.Column("locked_until", _time, nullable=True),
        sa.PrimaryKeyConstraint("name", name=op.f("pk_audit_sinks")))


def downgrade():
    op.drop_table("audit_sinks")
