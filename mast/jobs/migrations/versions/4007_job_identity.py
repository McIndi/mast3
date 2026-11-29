# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The identity of a job and of a schedule (MAST 4.0 step 6c).

A job records the user that it runs as, the permission path and the
effect of its command and the version of its provider, so that it can
be checked again before and while it runs, and read, without the plugin.
A schedule records who changed it last and the user that its jobs run
as: for an existing schedule, its maker. A downgrade pauses the
schedules that run as another user than their maker.

The seeded sets that no admin changed become those of this version:
admin may read every job and schedule work as any user, and viewer may
read the jobs of the crypto inventory and probe."""
import sqlalchemy as sa
from alembic import op

revision = "4007"
down_revision = "4006"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("jobs") as batch:
        batch.add_column(sa.Column("run_as", sa.String(200), nullable=True))
        batch.add_column(sa.Column("permission_path", sa.String(255),
                                   nullable=True))
        batch.add_column(sa.Column("effect", sa.String(16), nullable=True))
        batch.add_column(sa.Column("provider_version", sa.String(64),
                                   nullable=True))
    with op.batch_alter_table("schedules") as batch:
        batch.add_column(sa.Column("updated_by", sa.String(200),
                                   nullable=True))
        batch.add_column(sa.Column("run_as", sa.String(200), nullable=True))
    schedules = sa.table("schedules", sa.column("created_by", sa.String),
                         sa.column("updated_by", sa.String),
                         sa.column("run_as", sa.String))
    op.execute(schedules.update().values(
        updated_by=schedules.c.created_by, run_as=schedules.c.created_by))
    from mast.permissions import SEED
    sets = sa.table("permission_sets", sa.column("name", sa.String),
                    sa.column("description", sa.Text),
                    sa.column("rules", sa.JSON),
                    sa.column("updated_by", sa.String))
    for name, (description, rules) in SEED.items():
        op.execute(sets.update().where(sets.c.name == name)
                   .where(sets.c.updated_by == "mast")
                   .values(rules=rules, description=description))


def downgrade():
    # Before 4007 a schedule runs as its maker: one that ran as another
    # user is paused rather than given the rights of its maker
    schedules = sa.table("schedules", sa.column("created_by", sa.String),
                         sa.column("run_as", sa.String),
                         sa.column("enabled", sa.Boolean),
                         sa.column("last_skip_reason", sa.Text))
    op.execute(schedules.update()
               .where(schedules.c.run_as.is_not(None))
               .where(schedules.c.run_as != schedules.c.created_by)
               .values(enabled=False, last_skip_reason=(
                   "Paused by the downgrade from 4007: it ran as another "
                   "user than its maker.")))
    with op.batch_alter_table("schedules") as batch:
        batch.drop_column("run_as")
        batch.drop_column("updated_by")
    with op.batch_alter_table("jobs") as batch:
        batch.drop_column("provider_version")
        batch.drop_column("effect")
        batch.drop_column("permission_path")
        batch.drop_column("run_as")
