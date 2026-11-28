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
"""The tables of the DataPower plugin at the start of MAST 4.0 (a fresh
baseline, step 7 of docs/design/mast-4.0.md): the latest status of each
appliance, its samples and their rollups. They refer to the targets of
core (targets.id)."""
import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

_time = sa.DateTime(timezone=True)


def upgrade():
    op.create_table('status_latest',
    sa.Column('appliance_id', sa.Integer(), nullable=False),
    sa.Column('collected_at', _time, nullable=False),
    sa.Column('ok', sa.Boolean(), nullable=False),
    sa.Column('last_ok_at', _time, nullable=True),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('credential', sa.String(length=64), nullable=True),
    sa.Column('firmware', sa.String(length=64), nullable=True),
    sa.Column('delivery', sa.String(length=16), nullable=True),
    sa.Column('model', sa.String(length=64), nullable=True),
    sa.Column('serial', sa.String(length=64), nullable=True),
    sa.Column('uptime_seconds', sa.Integer(), nullable=True),
    sa.Column('appliance_time', sa.String(length=64), nullable=True),
    sa.Column('cpu_10s', sa.Float(), nullable=True),
    sa.Column('cpu_1m', sa.Float(), nullable=True),
    sa.Column('mem_used_pct', sa.Float(), nullable=True),
    sa.Column('load_pct', sa.Float(), nullable=True),
    sa.Column('fs_free_encrypted_mb', sa.Integer(), nullable=True),
    sa.Column('fs_free_temporary_mb', sa.Integer(), nullable=True),
    sa.Column('fs_total_temporary_mb', sa.Integer(), nullable=True),
    sa.Column('fs_free_internal_mb', sa.Integer(), nullable=True),
    sa.Column('domains_total', sa.Integer(), nullable=True),
    sa.Column('domains_down', sa.Integer(), nullable=True),
    sa.Column('objects_down', sa.Integer(), nullable=True),
    sa.Column('detail', sa.JSON(), nullable=True),
    sa.ForeignKeyConstraint(['appliance_id'], ['targets.id'], name=op.f('fk_status_latest_appliance_id_targets'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('appliance_id', name=op.f('pk_status_latest'))
    )
    op.create_table('status_rollups',
    sa.Column('appliance_id', sa.Integer(), nullable=False),
    sa.Column('period', sa.String(length=8), nullable=False),
    sa.Column('start', _time, nullable=False),
    sa.Column('samples', sa.Integer(), nullable=False),
    sa.Column('ok_ratio', sa.Float(), nullable=False),
    sa.Column('cpu_avg', sa.Float(), nullable=True),
    sa.Column('cpu_max', sa.Float(), nullable=True),
    sa.Column('mem_avg', sa.Float(), nullable=True),
    sa.Column('mem_max', sa.Float(), nullable=True),
    sa.Column('load_avg', sa.Float(), nullable=True),
    sa.Column('objects_down_max', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['appliance_id'], ['targets.id'], name=op.f('fk_status_rollups_appliance_id_targets'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('appliance_id', 'period', 'start', name=op.f('pk_status_rollups'))
    )
    op.create_table('status_samples',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('appliance_id', sa.Integer(), nullable=False),
    sa.Column('collected_at', _time, nullable=False),
    sa.Column('ok', sa.Boolean(), nullable=False),
    sa.Column('cpu_1m', sa.Float(), nullable=True),
    sa.Column('mem_used_pct', sa.Float(), nullable=True),
    sa.Column('load_pct', sa.Float(), nullable=True),
    sa.Column('fs_free_temporary_mb', sa.Integer(), nullable=True),
    sa.Column('objects_down', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['appliance_id'], ['targets.id'], name=op.f('fk_status_samples_appliance_id_targets'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_status_samples'))
    )
    op.create_index('ix_status_samples_appliance_at', 'status_samples', ['appliance_id', 'collected_at'], unique=False)


def downgrade():
    op.drop_index('ix_status_samples_appliance_at', table_name='status_samples')
    op.drop_table('status_samples')
    op.drop_table('status_rollups')
    op.drop_table('status_latest')
