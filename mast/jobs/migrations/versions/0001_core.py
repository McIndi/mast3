# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The tables of core at the start of MAST 4.0 (a fresh baseline, step 7
of docs/design/mast-4.0.md): the job queue, the users and their tokens,
the targets and fleets, the permission sets and groups, the stored
credentials, the crypto inventory (core's from step 8) and the record of
the tables of the plugins. It seeds the permission sets and groups viewer,
operator and admin (SEED, below).

The tables are those of a database of a development build of 4.0 at
revision 4007 of the old scripts, which mast.jobs.schemas takes over as
this revision."""
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

_time = sa.DateTime(timezone=True)


def upgrade():
    op.create_table('audit_events',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('at', _time, nullable=False),
    sa.Column('principal', sa.String(length=200), nullable=False),
    sa.Column('action', sa.String(length=64), nullable=False),
    sa.Column('object', sa.String(length=255), nullable=False),
    sa.Column('detail', sa.JSON(), nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_audit_events'))
    )
    op.create_index(op.f('ix_audit_events_at'), 'audit_events', ['at'], unique=False)
    op.create_table('credentials',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('username', sa.String(length=255), nullable=False),
    sa.Column('type', sa.String(length=16), nullable=False),
    sa.Column('token', sa.Text(), nullable=False),
    sa.Column('purpose', sa.String(length=8), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('created_by', sa.String(length=200), nullable=False),
    sa.Column('created_at', _time, nullable=False),
    sa.Column('updated_by', sa.String(length=200), nullable=False),
    sa.Column('updated_at', _time, nullable=False),
    sa.Column('last_used_at', _time, nullable=True),
    sa.Column('last_tested_at', _time, nullable=True),
    sa.Column('last_test_ok', sa.Boolean(), nullable=True),
    sa.Column('can_write', sa.Boolean(), nullable=True),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_credentials')),
    sa.UniqueConstraint('name', name=op.f('uq_credentials_name'))
    )
    op.create_table('crypto_cert_cache',
    sa.Column('sha256', sa.String(length=64), nullable=False),
    sa.Column('parsed', sa.JSON(), nullable=False),
    sa.PrimaryKeyConstraint('sha256', name=op.f('pk_crypto_cert_cache'))
    )
    op.create_table('crypto_exceptions',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('rule_id', sa.String(length=64), nullable=False),
    sa.Column('appliance', sa.String(length=255), nullable=True),
    sa.Column('domain', sa.String(length=128), nullable=True),
    sa.Column('object_pattern', sa.String(length=255), nullable=False),
    sa.Column('reason', sa.Text(), nullable=False),
    sa.Column('expires_at', _time, nullable=False),
    sa.Column('created_by', sa.String(length=200), nullable=False),
    sa.Column('created_at', _time, nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_crypto_exceptions'))
    )
    op.create_table('fleets',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=255), nullable=False),
    sa.Column('kind', sa.String(length=64), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('production', sa.Boolean(), nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_fleets')),
    sa.UniqueConstraint('name', name=op.f('uq_fleets_name'))
    )
    op.create_table('mast_schema_tables',
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('owner', sa.String(length=64), nullable=False),
    sa.PrimaryKeyConstraint('name', name=op.f('pk_mast_schema_tables'))
    )
    op.create_table('permission_sets',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('rules', sa.JSON(), nullable=False),
    sa.Column('updated_by', sa.String(length=200), nullable=False),
    sa.Column('updated_at', _time, nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_permission_sets')),
    sa.UniqueConstraint('name', name=op.f('uq_permission_sets_name'))
    )
    op.create_table('plugin_groups',
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('provider', sa.String(length=64), nullable=False),
    sa.Column('made_at', _time, nullable=False),
    sa.PrimaryKeyConstraint('name', name=op.f('pk_plugin_groups'))
    )
    op.create_table('schedules',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('command', sa.String(length=200), nullable=False),
    sa.Column('params', sa.JSON(), nullable=False),
    sa.Column('cron', sa.String(length=100), nullable=False),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.Column('created_by', sa.String(length=200), nullable=False),
    sa.Column('updated_by', sa.String(length=200), nullable=True),
    sa.Column('run_as', sa.String(length=200), nullable=True),
    sa.Column('created_at', _time, nullable=False),
    sa.Column('updated_at', _time, nullable=False),
    sa.Column('last_fired_at', _time, nullable=True),
    sa.Column('last_job_id', sa.String(length=32), nullable=True),
    sa.Column('last_skip_reason', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_schedules')),
    sa.UniqueConstraint('name', name=op.f('uq_schedules_name'))
    )
    op.create_table('targets',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=255), nullable=False),
    sa.Column('kind', sa.String(length=64), nullable=False),
    sa.Column('address', sa.String(length=255), nullable=False),
    sa.Column('attributes', sa.JSON(), nullable=False),
    sa.Column('credential_types', sa.JSON(), nullable=True),
    sa.Column('schema_version', sa.Integer(), nullable=False),
    sa.Column('revision', sa.Integer(), nullable=False),
    sa.Column('notes', sa.Text(), nullable=False),
    sa.Column('created_at', _time, nullable=False),
    sa.Column('updated_at', _time, nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_targets')),
    sa.UniqueConstraint('name', name=op.f('uq_targets_name'))
    )
    op.create_table('user_groups',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('description', sa.Text(), nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_user_groups')),
    sa.UniqueConstraint('name', name=op.f('uq_user_groups_name'))
    )
    op.create_table('users',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=64), nullable=False),
    sa.Column('password_hash', sa.String(length=255), nullable=False),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('disabled', sa.Boolean(), nullable=False),
    sa.Column('must_change', sa.Boolean(), nullable=False),
    sa.Column('session_epoch', sa.Integer(), nullable=False),
    sa.Column('failed_logins', sa.Integer(), nullable=False),
    sa.Column('locked_until', _time, nullable=True),
    sa.Column('created_at', _time, nullable=False),
    sa.Column('last_login_at', _time, nullable=True),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_users')),
    sa.UniqueConstraint('name', name=op.f('uq_users_name'))
    )
    op.create_table('workers',
    sa.Column('id', sa.String(length=200), nullable=False),
    sa.Column('hostname', sa.String(length=255), nullable=False),
    sa.Column('pid', sa.Integer(), nullable=False),
    sa.Column('concurrency', sa.Integer(), nullable=False),
    sa.Column('started_at', _time, nullable=False),
    sa.Column('last_seen_at', _time, nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_workers'))
    )
    op.create_table('api_tokens',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=200), nullable=False),
    sa.Column('secret_hash', sa.String(length=64), nullable=False),
    sa.Column('created_at', _time, nullable=False),
    sa.Column('created_by', sa.String(length=200), nullable=False),
    sa.Column('last_used_at', _time, nullable=True),
    sa.Column('expires_at', _time, nullable=True),
    sa.Column('revoked_at', _time, nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_api_tokens_user_id_users'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_api_tokens'))
    )
    op.create_index(op.f('ix_api_tokens_user_id'), 'api_tokens', ['user_id'], unique=False)
    op.create_table('credential_bindings',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('credential_id', sa.Integer(), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=True),
    sa.Column('fleet_id', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['credential_id'], ['credentials.id'], name=op.f('fk_credential_bindings_credential_id_credentials'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['fleet_id'], ['fleets.id'], name=op.f('fk_credential_bindings_fleet_id_fleets'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['target_id'], ['targets.id'], name=op.f('fk_credential_bindings_target_id_targets'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_credential_bindings'))
    )
    op.create_index(op.f('ix_credential_bindings_credential_id'), 'credential_bindings', ['credential_id'], unique=False)
    op.create_index(op.f('ix_credential_bindings_fleet_id'), 'credential_bindings', ['fleet_id'], unique=False)
    op.create_index(op.f('ix_credential_bindings_target_id'), 'credential_bindings', ['target_id'], unique=False)
    op.create_table('credential_uses',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('credential_id', sa.Integer(), nullable=False),
    sa.Column('job_id', sa.String(length=32), nullable=False),
    sa.Column('appliance', sa.String(length=255), nullable=False),
    sa.Column('principal', sa.String(length=200), nullable=False),
    sa.Column('purpose', sa.String(length=8), nullable=False),
    sa.Column('used_at', _time, nullable=False),
    sa.ForeignKeyConstraint(['credential_id'], ['credentials.id'], name=op.f('fk_credential_uses_credential_id_credentials'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_credential_uses'))
    )
    op.create_index(op.f('ix_credential_uses_credential_id'), 'credential_uses', ['credential_id'], unique=False)
    op.create_index(op.f('ix_credential_uses_job_id'), 'credential_uses', ['job_id'], unique=False)
    op.create_table('crypto_snapshots',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('appliance_id', sa.Integer(), nullable=False),
    sa.Column('job_id', sa.String(length=32), nullable=True),
    sa.Column('collected_at', _time, nullable=False),
    sa.Column('firmware', sa.String(length=64), nullable=True),
    sa.Column('spec_file', sa.String(length=255), nullable=True),
    sa.Column('method', sa.String(length=16), nullable=True),
    sa.Column('ok', sa.Boolean(), nullable=False),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('problems', sa.JSON(), nullable=True),
    sa.ForeignKeyConstraint(['appliance_id'], ['targets.id'], name=op.f('fk_crypto_snapshots_appliance_id_targets'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_crypto_snapshots'))
    )
    op.create_index('ix_crypto_snapshots_appliance_at', 'crypto_snapshots', ['appliance_id', 'collected_at'], unique=False)
    op.create_table('fleet_members',
    sa.Column('fleet_id', sa.Integer(), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=False),
    sa.Column('position', sa.Integer(), nullable=False),
    sa.ForeignKeyConstraint(['fleet_id'], ['fleets.id'], name=op.f('fk_fleet_members_fleet_id_fleets'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['target_id'], ['targets.id'], name=op.f('fk_fleet_members_target_id_targets'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('fleet_id', 'target_id', name=op.f('pk_fleet_members'))
    )
    op.create_index(op.f('ix_fleet_members_target_id'), 'fleet_members', ['target_id'], unique=False)
    op.create_table('group_members',
    sa.Column('group_id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.ForeignKeyConstraint(['group_id'], ['user_groups.id'], name=op.f('fk_group_members_group_id_user_groups'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], name=op.f('fk_group_members_user_id_users'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('group_id', 'user_id', name=op.f('pk_group_members'))
    )
    op.create_index(op.f('ix_group_members_user_id'), 'group_members', ['user_id'], unique=False)
    op.create_table('group_permission_sets',
    sa.Column('group_id', sa.Integer(), nullable=False),
    sa.Column('set_id', sa.Integer(), nullable=False),
    sa.ForeignKeyConstraint(['group_id'], ['user_groups.id'], name=op.f('fk_group_permission_sets_group_id_user_groups'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['set_id'], ['permission_sets.id'], name=op.f('fk_group_permission_sets_set_id_permission_sets'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('group_id', 'set_id', name=op.f('pk_group_permission_sets'))
    )
    op.create_index(op.f('ix_group_permission_sets_set_id'), 'group_permission_sets', ['set_id'], unique=False)
    op.create_table('jobs',
    sa.Column('id', sa.String(length=32), nullable=False),
    sa.Column('command', sa.String(length=200), nullable=False),
    sa.Column('params', sa.JSON(), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('exclusive', sa.Boolean(), nullable=False),
    sa.Column('submitted_by', sa.String(length=200), nullable=False),
    sa.Column('run_as', sa.String(length=200), nullable=True),
    sa.Column('permission_path', sa.String(length=255), nullable=True),
    sa.Column('effect', sa.String(length=16), nullable=True),
    sa.Column('provider_version', sa.String(length=64), nullable=True),
    sa.Column('parent_id', sa.String(length=32), nullable=True),
    sa.Column('created_at', _time, nullable=False),
    sa.Column('started_at', _time, nullable=True),
    sa.Column('finished_at', _time, nullable=True),
    sa.Column('worker_id', sa.String(length=200), nullable=True),
    sa.Column('lease_expires_at', _time, nullable=True),
    sa.Column('cancel_requested', sa.Boolean(), nullable=False),
    sa.Column('reserved_for', sa.String(length=200), nullable=True),
    sa.Column('attached_until', _time, nullable=True),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('passive', sa.Boolean(), nullable=False),
    sa.Column('schedule_id', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['parent_id'], ['jobs.id'], name=op.f('fk_jobs_parent_id_jobs')),
    sa.ForeignKeyConstraint(['schedule_id'], ['schedules.id'], name=op.f('fk_jobs_schedule_id_schedules'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_jobs'))
    )
    op.create_index(op.f('ix_jobs_parent_id'), 'jobs', ['parent_id'], unique=False)
    op.create_index(op.f('ix_jobs_schedule_id'), 'jobs', ['schedule_id'], unique=False)
    op.create_index('ix_jobs_status_created_at', 'jobs', ['status', 'created_at'], unique=False)
    op.create_table('target_extensions',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=False),
    sa.Column('kind', sa.String(length=64), nullable=False),
    sa.Column('entry', sa.String(length=255), nullable=False),
    sa.Column('attributes', sa.JSON(), nullable=False),
    sa.Column('schema_version', sa.Integer(), nullable=False),
    sa.ForeignKeyConstraint(['target_id'], ['targets.id'], name=op.f('fk_target_extensions_target_id_targets'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_target_extensions')),
    sa.UniqueConstraint('target_id', 'kind', 'entry', name=op.f('uq_target_extensions_target_id'))
    )
    op.create_index(op.f('ix_target_extensions_target_id'), 'target_extensions', ['target_id'], unique=False)
    op.create_table('target_trust',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=False),
    sa.Column('scope', sa.String(length=320), nullable=False),
    sa.Column('endpoint', sa.String(length=64), nullable=False),
    sa.Column('mode', sa.String(length=8), nullable=False),
    sa.Column('ca_bundle', sa.Text(), nullable=True),
    sa.Column('pin', sa.Text(), nullable=True),
    sa.Column('pinned_at', _time, nullable=True),
    sa.Column('pinned_by', sa.String(length=200), nullable=True),
    sa.Column('mismatch', sa.String(length=100), nullable=True),
    sa.Column('mismatch_at', _time, nullable=True),
    sa.Column('review', sa.Text(), nullable=True),
    sa.ForeignKeyConstraint(['target_id'], ['targets.id'], name=op.f('fk_target_trust_target_id_targets'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_target_trust')),
    sa.UniqueConstraint('target_id', 'scope', 'endpoint', name=op.f('uq_target_trust_target_id'))
    )
    op.create_index(op.f('ix_target_trust_target_id'), 'target_trust', ['target_id'], unique=False)
    op.create_table('crypto_files',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('snapshot_id', sa.Integer(), nullable=False),
    sa.Column('domain', sa.String(length=128), nullable=False),
    sa.Column('location', sa.String(length=16), nullable=False),
    sa.Column('name', sa.String(length=512), nullable=False),
    sa.Column('size', sa.Integer(), nullable=True),
    sa.Column('modified', sa.String(length=32), nullable=True),
    sa.Column('users', sa.JSON(), nullable=True),
    sa.ForeignKeyConstraint(['snapshot_id'], ['crypto_snapshots.id'], name=op.f('fk_crypto_files_snapshot_id_crypto_snapshots'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_crypto_files'))
    )
    op.create_index('ix_crypto_files_snapshot', 'crypto_files', ['snapshot_id'], unique=False)
    op.create_table('crypto_objects',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('snapshot_id', sa.Integer(), nullable=False),
    sa.Column('domain', sa.String(length=128), nullable=False),
    sa.Column('class', sa.String(length=128), nullable=False),
    sa.Column('name', sa.String(length=255), nullable=False),
    sa.Column('admin_state', sa.String(length=16), nullable=True),
    sa.Column('running', sa.Boolean(), nullable=False),
    sa.Column('saved', sa.Boolean(), nullable=False),
    sa.Column('attrs', sa.JSON(), nullable=True),
    sa.Column('has_plaintext_password', sa.Boolean(), nullable=False),
    sa.Column('op_state', sa.String(length=16), nullable=True),
    sa.Column('status_error', sa.Text(), nullable=True),
    sa.Column('listen', sa.String(length=300), nullable=True),
    sa.ForeignKeyConstraint(['snapshot_id'], ['crypto_snapshots.id'], name=op.f('fk_crypto_objects_snapshot_id_crypto_snapshots'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_crypto_objects'))
    )
    op.create_index('ix_crypto_objects_snapshot_class', 'crypto_objects', ['snapshot_id', 'class'], unique=False)
    op.create_table('crypto_probe_results',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('snapshot_id', sa.Integer(), nullable=True),
    sa.Column('appliance_id', sa.Integer(), nullable=True),
    sa.Column('job_id', sa.String(length=32), nullable=True),
    sa.Column('host', sa.String(length=255), nullable=False),
    sa.Column('port', sa.Integer(), nullable=False),
    sa.Column('probed_at', _time, nullable=False),
    sa.Column('result', sa.JSON(), nullable=False),
    sa.ForeignKeyConstraint(['appliance_id'], ['targets.id'], name=op.f('fk_crypto_probe_results_appliance_id_targets'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['snapshot_id'], ['crypto_snapshots.id'], name=op.f('fk_crypto_probe_results_snapshot_id_crypto_snapshots'), ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_crypto_probe_results'))
    )
    op.create_index('ix_crypto_probe_results_appliance_at', 'crypto_probe_results', ['appliance_id', 'probed_at'], unique=False)
    op.create_table('job_events',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('job_id', sa.String(length=32), nullable=False),
    sa.Column('created_at', _time, nullable=False),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('message', sa.Text(), nullable=False),
    sa.ForeignKeyConstraint(['job_id'], ['jobs.id'], name=op.f('fk_job_events_job_id_jobs'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_job_events'))
    )
    op.create_index('ix_job_events_job_id_id', 'job_events', ['job_id', 'id'], unique=False)
    op.create_table('job_results',
    sa.Column('job_id', sa.String(length=32), nullable=False),
    sa.Column('text', sa.Text(), nullable=False),
    sa.Column('html', sa.Text(), nullable=False),
    sa.Column('history', sa.Text(), nullable=False),
    sa.Column('data', sa.JSON(), nullable=True),
    sa.ForeignKeyConstraint(['job_id'], ['jobs.id'], name=op.f('fk_job_results_job_id_jobs'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('job_id', name=op.f('pk_job_results'))
    )
    op.create_table('job_targets',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('job_id', sa.String(length=32), nullable=False),
    sa.Column('appliance', sa.String(length=255), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=True),
    sa.Column('revision', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['job_id'], ['jobs.id'], name=op.f('fk_job_targets_job_id_jobs'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_job_targets'))
    )
    op.create_index(op.f('ix_job_targets_appliance'), 'job_targets', ['appliance'], unique=False)
    op.create_index(op.f('ix_job_targets_job_id'), 'job_targets', ['job_id'], unique=False)
    op.create_table('crypto_certs',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('snapshot_id', sa.Integer(), nullable=False),
    sa.Column('object_id', sa.Integer(), nullable=False),
    sa.Column('sha256', sa.String(length=64), nullable=False),
    sa.Column('subject', sa.Text(), nullable=True),
    sa.Column('issuer', sa.Text(), nullable=True),
    sa.Column('serial', sa.String(length=128), nullable=True),
    sa.Column('sig_alg', sa.String(length=64), nullable=True),
    sa.Column('key_alg', sa.String(length=64), nullable=True),
    sa.Column('key_bits', sa.Integer(), nullable=True),
    sa.Column('curve', sa.String(length=64), nullable=True),
    sa.Column('not_before', _time, nullable=True),
    sa.Column('not_after', _time, nullable=True),
    sa.Column('sans', sa.JSON(), nullable=True),
    sa.Column('self_signed', sa.Boolean(), nullable=True),
    sa.ForeignKeyConstraint(['object_id'], ['crypto_objects.id'], name=op.f('fk_crypto_certs_object_id_crypto_objects'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['snapshot_id'], ['crypto_snapshots.id'], name=op.f('fk_crypto_certs_snapshot_id_crypto_snapshots'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_crypto_certs'))
    )
    op.create_index('ix_crypto_certs_sha256', 'crypto_certs', ['sha256'], unique=False)
    op.create_index('ix_crypto_certs_snapshot', 'crypto_certs', ['snapshot_id'], unique=False)
    op.create_table('crypto_edges',
    sa.Column('snapshot_id', sa.Integer(), nullable=False),
    sa.Column('from_object_id', sa.Integer(), nullable=False),
    sa.Column('to_object_id', sa.Integer(), nullable=False),
    sa.Column('via', sa.String(length=128), nullable=False),
    sa.ForeignKeyConstraint(['from_object_id'], ['crypto_objects.id'], name=op.f('fk_crypto_edges_from_object_id_crypto_objects'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['snapshot_id'], ['crypto_snapshots.id'], name=op.f('fk_crypto_edges_snapshot_id_crypto_snapshots'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['to_object_id'], ['crypto_objects.id'], name=op.f('fk_crypto_edges_to_object_id_crypto_objects'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('snapshot_id', 'from_object_id', 'to_object_id', 'via', name=op.f('pk_crypto_edges'))
    )
    op.create_table('crypto_findings',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('snapshot_id', sa.Integer(), nullable=False),
    sa.Column('rule_id', sa.String(length=64), nullable=False),
    sa.Column('severity', sa.String(length=16), nullable=False),
    sa.Column('object_id', sa.Integer(), nullable=True),
    sa.Column('subject', sa.String(length=800), nullable=False),
    sa.Column('message', sa.Text(), nullable=False),
    sa.Column('remediation', sa.Text(), nullable=False),
    sa.Column('exception_id', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['exception_id'], ['crypto_exceptions.id'], name=op.f('fk_crypto_findings_exception_id_crypto_exceptions'), ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['object_id'], ['crypto_objects.id'], name=op.f('fk_crypto_findings_object_id_crypto_objects'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['snapshot_id'], ['crypto_snapshots.id'], name=op.f('fk_crypto_findings_snapshot_id_crypto_snapshots'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_crypto_findings'))
    )
    op.create_index('ix_crypto_findings_snapshot', 'crypto_findings', ['snapshot_id'], unique=False)
    _seed()


# The permission sets and groups of a new 4.0 home as this revision made
# them. They are written out here, not read from mast.permissions: a
# migration must not change when the code does.
def _rules(*items):
    return [dict(item) for item in items]


SEED = {
    "viewer": ("Read the non-secret operational views of core: the jobs, "
               "the workers, the schedules, the targets and fleets, the "
               "plugins and the crypto posture.", _rules(*(
                   {"path": "mast/core/" + name, "allow": ["r", "x"]}
                   for name in ("list-jobs", "show-job", "follow-job",
                                "list-workers", "list-schedules",
                                "show-target", "list-plugins",
                                "list-kinds", "crypto-posture",
                                "crypto-rules", "crypto-exceptions",
                                "crypto-export", "list-status",
                                "show-status", "status-history",
                                "export-status", "list-monitoring")),
                   {"path": "mast/core/read-status", "allow": ["r"],
                    "scope": {"all": True}},
                   # Which targets and fleets the lists show (P1)
                   {"path": "mast/core/list-targets", "allow": ["x"],
                    "scope": {"all": True}},
                   {"path": "mast/core/list-fleets", "allow": ["x"],
                    "scope": {"all": True}},
                   {"path": "mast/core/crypto-inventory", "allow": ["r"],
                    "scope": {"all": True}},
                   {"path": "mast/core/crypto-probe", "allow": ["r"],
                    "scope": {"all": True}},
                   {"path": "mast/targets/*", "allow": ["r"]},
                   {"path": "mast/fleets/*", "allow": ["r"]})),
    "operator": ("Cancel the jobs that one submitted, and take the crypto "
                 "inventory and probe the TLS of every target. Running the "
                 "commands of a plugin needs a set that names them.", _rules(
                     {"path": "mast/core/cancel-own-job", "allow": ["x"]},
                     {"path": "mast/core/crypto-inventory", "allow": ["x"],
                      "scope": {"all": True}},
                     {"path": "mast/core/crypto-probe", "allow": ["x"],
                      "scope": {"all": True}})),
    "admin": ("Manage the identities, the permissions, the targets, the "
              "fleets, the credentials, the schedules and the jobs of "
              "core, read every job, and schedule work that runs as any "
              "user.", _rules(
                  {"path": "mast/core/*", "allow": ["r", "w", "x"],
                   "scope": {"all": True}},
                  {"path": "mast/credentials/*", "allow": ["r", "w", "x"],
                   "scope": {"all": True}},
                  {"path": "mast/targets/*", "allow": ["r", "w", "x"],
                   "scope": {"all": True}},
                  {"path": "mast/fleets/*", "allow": ["r", "w", "x"],
                   "scope": {"all": True}},
                  {"path": "mast/users/*", "allow": ["x"]})),
}


def _seed():
    now = datetime.now(timezone.utc)
    sets = sa.table("permission_sets", sa.column("id", sa.Integer),
                    sa.column("name", sa.String),
                    sa.column("description", sa.Text),
                    sa.column("rules", sa.JSON),
                    sa.column("updated_by", sa.String),
                    sa.column("updated_at", _time))
    groups = sa.table("user_groups", sa.column("id", sa.Integer),
                      sa.column("name", sa.String),
                      sa.column("description", sa.Text))
    names = list(SEED)
    op.bulk_insert(sets, [
        {"id": n + 1, "name": name, "description": SEED[name][0],
         "rules": SEED[name][1], "updated_by": "mast", "updated_at": now}
        for n, name in enumerate(names)])
    op.bulk_insert(groups, [
        {"id": n + 1, "name": name, "description": SEED[name][0]}
        for n, name in enumerate(names)])
    op.bulk_insert(
        sa.table("group_permission_sets", sa.column("group_id", sa.Integer),
                 sa.column("set_id", sa.Integer)),
        [{"group_id": n + 1, "set_id": n + 1} for n in range(len(names))])
    if op.get_bind().dialect.name == "postgresql":
        for table in ("permission_sets", "user_groups"):
            op.execute(
                "SELECT setval(pg_get_serial_sequence('{0}', 'id'), "
                "COALESCE((SELECT MAX(id) FROM {0}), 0) + 1, false)".format(
                    table))


def downgrade():
    op.drop_index('ix_crypto_findings_snapshot', table_name='crypto_findings')
    op.drop_table('crypto_findings')
    op.drop_table('crypto_edges')
    op.drop_index('ix_crypto_certs_snapshot', table_name='crypto_certs')
    op.drop_index('ix_crypto_certs_sha256', table_name='crypto_certs')
    op.drop_table('crypto_certs')
    op.drop_index(op.f('ix_job_targets_job_id'), table_name='job_targets')
    op.drop_index(op.f('ix_job_targets_appliance'), table_name='job_targets')
    op.drop_table('job_targets')
    op.drop_table('job_results')
    op.drop_index('ix_job_events_job_id_id', table_name='job_events')
    op.drop_table('job_events')
    op.drop_index('ix_crypto_probe_results_appliance_at', table_name='crypto_probe_results')
    op.drop_table('crypto_probe_results')
    op.drop_index('ix_crypto_objects_snapshot_class', table_name='crypto_objects')
    op.drop_table('crypto_objects')
    op.drop_index('ix_crypto_files_snapshot', table_name='crypto_files')
    op.drop_table('crypto_files')
    op.drop_index(op.f('ix_target_trust_target_id'), table_name='target_trust')
    op.drop_table('target_trust')
    op.drop_index(op.f('ix_target_extensions_target_id'), table_name='target_extensions')
    op.drop_table('target_extensions')
    op.drop_index('ix_jobs_status_created_at', table_name='jobs')
    op.drop_index(op.f('ix_jobs_schedule_id'), table_name='jobs')
    op.drop_index(op.f('ix_jobs_parent_id'), table_name='jobs')
    op.drop_table('jobs')
    op.drop_index(op.f('ix_group_permission_sets_set_id'), table_name='group_permission_sets')
    op.drop_table('group_permission_sets')
    op.drop_index(op.f('ix_group_members_user_id'), table_name='group_members')
    op.drop_table('group_members')
    op.drop_index(op.f('ix_fleet_members_target_id'), table_name='fleet_members')
    op.drop_table('fleet_members')
    op.drop_index('ix_crypto_snapshots_appliance_at', table_name='crypto_snapshots')
    op.drop_table('crypto_snapshots')
    op.drop_index(op.f('ix_credential_uses_job_id'), table_name='credential_uses')
    op.drop_index(op.f('ix_credential_uses_credential_id'), table_name='credential_uses')
    op.drop_table('credential_uses')
    op.drop_index(op.f('ix_credential_bindings_target_id'), table_name='credential_bindings')
    op.drop_index(op.f('ix_credential_bindings_fleet_id'), table_name='credential_bindings')
    op.drop_index(op.f('ix_credential_bindings_credential_id'), table_name='credential_bindings')
    op.drop_table('credential_bindings')
    op.drop_index(op.f('ix_api_tokens_user_id'), table_name='api_tokens')
    op.drop_table('api_tokens')
    op.drop_table('workers')
    op.drop_table('users')
    op.drop_table('user_groups')
    op.drop_table('targets')
    op.drop_table('schedules')
    op.drop_table('plugin_groups')
    op.drop_table('permission_sets')
    op.drop_table('mast_schema_tables')
    op.drop_table('fleets')
    op.drop_table('crypto_exceptions')
    op.drop_table('crypto_cert_cache')
    op.drop_table('credentials')
    op.drop_index(op.f('ix_audit_events_at'), table_name='audit_events')
    op.drop_table('audit_events')
