# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The tables of the host index of the Linux plugin: its snapshots, and
the users, groups, packages and services of each. They refer to the
targets of core (targets.id)."""
import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def _snapshot_table(name, *columns):
    op.create_table(
        name,
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('snapshot_id', sa.Integer(), nullable=False),
        *columns,
        sa.ForeignKeyConstraint(
            ['snapshot_id'], ['linux_index_snapshots.id'],
            name=op.f('fk_{}_snapshot_id_linux_index_snapshots'.format(name)),
            ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_{}'.format(name))))
    for column in ('snapshot_id', 'name'):
        op.create_index(op.f('ix_{}_{}'.format(name, column)), name,
                        [column], unique=False)


def upgrade():
    op.create_table(
        'linux_index_snapshots',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('target_id', sa.Integer(), nullable=False),
        sa.Column('collected_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('job_id', sa.String(length=32), nullable=True),
        sa.Column('parts', sa.String(length=200), nullable=False),
        sa.Column('partial', sa.Boolean(), nullable=False),
        sa.Column('problem', sa.Text(), nullable=True),
        sa.Column('firewall', sa.JSON(), nullable=True),
        sa.Column('listening', sa.JSON(), nullable=True),
        sa.ForeignKeyConstraint(
            ['target_id'], ['targets.id'],
            name=op.f('fk_linux_index_snapshots_target_id_targets'),
            ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id', name=op.f('pk_linux_index_snapshots')))
    op.create_index('ix_linux_index_snapshots_target_collected',
                    'linux_index_snapshots', ['target_id', 'collected_at'],
                    unique=False)
    _snapshot_table(
        'linux_index_users',
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('uid', sa.Integer(), nullable=False),
        sa.Column('gid', sa.Integer(), nullable=False),
        sa.Column('home', sa.String(length=500), nullable=False),
        sa.Column('shell', sa.String(length=200), nullable=False),
        sa.Column('groups', sa.JSON(), nullable=False),
        sa.Column('admin', sa.Boolean(), nullable=False),
        sa.Column('password', sa.String(length=20), nullable=False),
        sa.Column('changed_days', sa.Integer(), nullable=True),
        sa.Column('max_days', sa.Integer(), nullable=True),
        sa.Column('expires_days', sa.Integer(), nullable=True),
        sa.Column('keys', sa.JSON(), nullable=True))
    _snapshot_table(
        'linux_index_groups',
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('gid', sa.Integer(), nullable=False),
        sa.Column('members', sa.JSON(), nullable=False))
    _snapshot_table(
        'linux_index_packages',
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('version', sa.String(length=200), nullable=False),
        sa.Column('arch', sa.String(length=50), nullable=False),
        sa.Column('source', sa.String(length=200), nullable=False),
        sa.Column('installed', sa.Integer(), nullable=True))
    _snapshot_table(
        'linux_index_services',
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('enabled', sa.String(length=20), nullable=False),
        sa.Column('state', sa.String(length=20), nullable=False))


def downgrade():
    for name in ('linux_index_services', 'linux_index_packages',
                 'linux_index_groups', 'linux_index_users'):
        op.drop_table(name)
    op.drop_table('linux_index_snapshots')
