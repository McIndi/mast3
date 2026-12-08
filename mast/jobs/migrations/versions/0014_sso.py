# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Core revision 0014: single sign-on (docs/design/mast-sso.md). Who a
user is at the identity provider (`users.sso_issuer`, `sso_subject`) and
the groups that it last gave them (`sso_groups`), and the table
`sso_group_maps`: which group of the provider gives which group of MAST.

The downgrade disables the users of single sign-on: an older MAST would
not stop their tokens and schedules when they leave."""
import sqlalchemy as sa
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("users", sa.Column("sso_issuer", sa.String(length=255),
                                     nullable=True))
    op.add_column("users", sa.Column("sso_subject", sa.String(length=255),
                                     nullable=True))
    op.add_column("users", sa.Column("sso_groups", sa.JSON(),
                                     nullable=True))
    op.create_index("ix_users_sso", "users", ["sso_issuer", "sso_subject"],
                    unique=True)
    op.create_table(
        "sso_group_maps",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("provider_group", sa.String(length=255), nullable=False),
        sa.Column("group_id", sa.Integer(),
                  sa.ForeignKey("user_groups.id", ondelete="CASCADE"),
                  nullable=False),
        sa.UniqueConstraint("provider_group", "group_id",
                            name="uq_sso_group_maps"))
    op.create_index("ix_sso_group_maps_group_id", "sso_group_maps",
                    ["group_id"])


def downgrade():
    users = sa.table("users", sa.column("sso_issuer", sa.String),
                     sa.column("disabled", sa.Boolean))
    op.get_bind().execute(users.update().where(
        users.c.sso_issuer.is_not(None)).values(disabled=True))
    op.drop_table("sso_group_maps")
    op.drop_index("ix_users_sso", table_name="users")
    for name in ("sso_groups", "sso_subject", "sso_issuer"):
        op.drop_column("users", name)
