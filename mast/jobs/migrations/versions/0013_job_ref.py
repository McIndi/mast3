# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Core revision 0013: `jobs.ref`, what a job was submitted for: the
commit or the release that a pipeline deploys (`mast remote run
--ref`)."""
import sqlalchemy as sa
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("jobs", sa.Column("ref", sa.String(length=200),
                                    nullable=True))


def downgrade():
    op.drop_column("jobs", "ref")
