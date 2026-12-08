# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Core revision 0015: an admin lets a local user move to single sign-on
(`mast sso link`): the name at the identity provider whose next login
takes the account (`users.sso_link_name`), and until when
(`sso_link_until`)."""
import sqlalchemy as sa
from alembic import op

from mast.jobs.models import UTCDateTime

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("users", sa.Column("sso_link_name", sa.String(length=255),
                                     nullable=True))
    op.add_column("users", sa.Column("sso_link_until", UTCDateTime(),
                                     nullable=True))


def downgrade():
    op.drop_column("users", "sso_link_until")
    op.drop_column("users", "sso_link_name")
