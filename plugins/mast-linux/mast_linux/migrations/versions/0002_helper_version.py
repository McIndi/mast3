# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The version of the root helper of a host, as each snapshot of its
index read it (no sudo), for the rules linux.helper-outdated and
linux.helper-update."""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("linux_index_snapshots") as batch:
        batch.add_column(sa.Column("helper_version", sa.Integer(),
                                   nullable=True))


def downgrade():
    with op.batch_alter_table("linux_index_snapshots") as batch:
        batch.drop_column("helper_version")
