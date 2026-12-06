# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""DataPower revision 0004: the appliance index (`mast_datapower.index`),
one snapshot of the users, user groups, domains and checkpoints of an
appliance per collection. It refers to the targets of core
(targets.id) and starts empty."""
import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

TABLE = "datapower_index_snapshots"


def upgrade():
    op.create_table(
        TABLE,
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("target_id", sa.Integer(), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("job_id", sa.String(length=32), nullable=True),
        sa.Column("partial", sa.Boolean(), nullable=False),
        sa.Column("problem", sa.Text(), nullable=True),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(
            ["target_id"], ["targets.id"],
            name=op.f("fk_{}_target_id_targets".format(TABLE)),
            ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_" + TABLE)))
    op.create_index("ix_datapower_index_snapshots_target_collected", TABLE,
                    ["target_id", "collected_at"], unique=False)


def downgrade():
    op.drop_index("ix_datapower_index_snapshots_target_collected",
                  table_name=TABLE)
    op.drop_table(TABLE)
