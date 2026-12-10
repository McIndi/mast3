# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Core revision 0016: the description that a plugin last gave its
group (`plugin_groups.description`), so that a newer version of the
plugin brings the group's description up to date, as it does the
description of its set, unless an admin changed it
(`plugin_groups.kept_by_admin`)."""
import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("plugin_groups", sa.Column("description", sa.Text(),
                                             nullable=True))
    op.add_column("plugin_groups", sa.Column(
        "kept_by_admin", sa.Boolean(), nullable=False,
        server_default=sa.false()))


def downgrade():
    op.drop_column("plugin_groups", "kept_by_admin")
    op.drop_column("plugin_groups", "description")
