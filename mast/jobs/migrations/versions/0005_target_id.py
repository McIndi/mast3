# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
"""The crypto inventory is of targets of any kind (step 8c of
docs/design/mast-4.0.md): `appliance_id` of `crypto_snapshots` and
`crypto_probe_results` is `target_id`, with its index and foreign key.
The downgrade names them back."""
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

# table: (the column of time of its index)
_TABLES = {"crypto_snapshots": "collected_at",
           "crypto_probe_results": "probed_at"}


def _rename(old, new):
    for table, at in _TABLES.items():
        op.drop_index("ix_{}_{}_at".format(table, old.split("_")[0]),
                      table_name=table)
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint(
                op.f("fk_{}_{}_targets".format(table, old)),
                type_="foreignkey")
            batch.alter_column(old, new_column_name=new)
        # In a batch of its own: SQLite loses a key made in the batch that
        # renames its column
        with op.batch_alter_table(table) as batch:
            batch.create_foreign_key(
                op.f("fk_{}_{}_targets".format(table, new)), "targets",
                [new], ["id"], ondelete="CASCADE")
        op.create_index("ix_{}_{}_at".format(table, new.split("_")[0]),
                        table, [new, at], unique=False)


def upgrade():
    _rename("appliance_id", "target_id")


def downgrade():
    _rename("target_id", "appliance_id")
