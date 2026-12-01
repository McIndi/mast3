# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""A migration that changes a table of core, which is refused."""
import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("test_rogue", sa.Column("id", sa.Integer,
                                            primary_key=True))
    op.add_column("users", sa.Column("rogue", sa.String(16), nullable=True))


def downgrade():
    op.drop_table("test_rogue")
