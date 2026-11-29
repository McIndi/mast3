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
"""The normalized records of the crypto inventory (step 8a of
docs/design/mast-4.0.md, docs/design/mast-4.0-crypto.md): the assets of
a snapshot and their details and relations, which mast.crypto.writer
keeps, and the new facts of a snapshot. The tables of the DataPower
records stay until step 8c."""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

_time = sa.DateTime(timezone=True)


def _snapshot(table):
    return sa.ForeignKeyConstraint(
        ["snapshot_id"], ["crypto_snapshots.id"],
        name=op.f("fk_{}_snapshot_id_crypto_snapshots".format(table)),
        ondelete="CASCADE")


def _asset(table, column="asset_id", ondelete="CASCADE"):
    return sa.ForeignKeyConstraint(
        [column], ["crypto_assets.id"],
        name=op.f("fk_{}_{}_crypto_assets".format(table, column)),
        ondelete=ondelete)


def upgrade():
    with op.batch_alter_table("crypto_snapshots") as batch:
        batch.add_column(sa.Column("kind", sa.String(64), nullable=True))
        batch.add_column(sa.Column("collector", sa.String(128), nullable=True))
        batch.add_column(sa.Column("collector_version", sa.String(64),
                                   nullable=True))
        batch.add_column(sa.Column("completeness", sa.String(16),
                                   nullable=True))
        batch.add_column(sa.Column("started_at", _time, nullable=True))
        batch.add_column(sa.Column("facts", sa.JSON(), nullable=True))
    op.create_table(
        "crypto_assets",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("scope", sa.String(128), nullable=False),
        sa.Column("name", sa.String(512), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("state_reason", sa.Text(), nullable=True),
        sa.Column("facts_missing", sa.JSON(), nullable=True),
        sa.Column("native_class", sa.String(128), nullable=True),
        sa.Column("native", sa.JSON(), nullable=True),
        _snapshot("crypto_assets"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_crypto_assets")))
    op.create_index("ix_crypto_assets_snapshot_role", "crypto_assets",
                    ["snapshot_id", "role"], unique=False)
    op.create_table(
        "crypto_certificates",
        sa.Column("asset_id", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("subject", sa.Text(), nullable=True),
        sa.Column("issuer", sa.Text(), nullable=True),
        sa.Column("serial", sa.String(128), nullable=True),
        sa.Column("sig_alg", sa.String(64), nullable=True),
        sa.Column("key_alg", sa.String(64), nullable=True),
        sa.Column("key_bits", sa.Integer(), nullable=True),
        sa.Column("curve", sa.String(64), nullable=True),
        sa.Column("not_before", _time, nullable=True),
        sa.Column("not_after", _time, nullable=True),
        sa.Column("sans", sa.JSON(), nullable=True),
        sa.Column("self_signed", sa.Boolean(), nullable=True),
        _asset("crypto_certificates"), _snapshot("crypto_certificates"),
        sa.PrimaryKeyConstraint("asset_id",
                                name=op.f("pk_crypto_certificates")))
    op.create_index("ix_crypto_certificates_snapshot", "crypto_certificates",
                    ["snapshot_id"], unique=False)
    op.create_index("ix_crypto_certificates_sha256", "crypto_certificates",
                    ["sha256"], unique=False)
    op.create_table(
        "crypto_keys",
        sa.Column("asset_id", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("algorithm", sa.String(64), nullable=True),
        sa.Column("bits", sa.Integer(), nullable=True),
        sa.Column("curve", sa.String(64), nullable=True),
        sa.Column("location", sa.String(16), nullable=False),
        sa.Column("certificate_id", sa.Integer(), nullable=True),
        sa.Column("path", sa.String(1024), nullable=True),
        sa.Column("owner", sa.String(128), nullable=True),
        sa.Column("group_name", sa.String(128), nullable=True),
        sa.Column("mode", sa.String(4), nullable=True),
        sa.Column("size", sa.Integer(), nullable=True),
        _asset("crypto_keys"),
        _asset("crypto_keys", "certificate_id", "SET NULL"),
        _snapshot("crypto_keys"),
        sa.PrimaryKeyConstraint("asset_id", name=op.f("pk_crypto_keys")))
    op.create_index("ix_crypto_keys_snapshot", "crypto_keys",
                    ["snapshot_id"], unique=False)
    op.create_table(
        "crypto_tls",
        sa.Column("asset_id", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("protocols", sa.JSON(), nullable=True),
        sa.Column("ciphers", sa.JSON(), nullable=True),
        sa.Column("groups", sa.JSON(), nullable=True),
        sa.Column("signature_algorithms", sa.JSON(), nullable=True),
        sa.Column("peer_authenticated", sa.Boolean(), nullable=True),
        sa.Column("source", sa.String(16), nullable=False),
        _asset("crypto_tls"), _snapshot("crypto_tls"),
        sa.PrimaryKeyConstraint("asset_id", name=op.f("pk_crypto_tls")))
    op.create_index("ix_crypto_tls_snapshot", "crypto_tls",
                    ["snapshot_id"], unique=False)
    op.create_table(
        "crypto_endpoints",
        sa.Column("asset_id", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("address", sa.String(255), nullable=True),
        sa.Column("port", sa.Integer(), nullable=True),
        sa.Column("tls_id", sa.Integer(), nullable=True),
        _asset("crypto_endpoints"),
        _asset("crypto_endpoints", "tls_id", "SET NULL"),
        _snapshot("crypto_endpoints"),
        sa.PrimaryKeyConstraint("asset_id", name=op.f("pk_crypto_endpoints")))
    op.create_index("ix_crypto_endpoints_snapshot", "crypto_endpoints",
                    ["snapshot_id"], unique=False)
    op.create_table(
        "crypto_relations",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("target_id", sa.Integer(), nullable=False),
        sa.Column("type", sa.String(16), nullable=False),
        sa.Column("via", sa.String(128), nullable=True),
        _asset("crypto_relations", "source_id"),
        _asset("crypto_relations", "target_id"),
        _snapshot("crypto_relations"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_crypto_relations")))
    op.create_index("ix_crypto_relations_snapshot", "crypto_relations",
                    ["snapshot_id"], unique=False)


def downgrade():
    for table in ("crypto_relations", "crypto_endpoints", "crypto_tls",
                  "crypto_keys", "crypto_certificates", "crypto_assets"):
        op.drop_table(table)
    with op.batch_alter_table("crypto_snapshots") as batch:
        for column in ("facts", "started_at", "completeness",
                       "collector_version", "collector", "kind"):
            batch.drop_column(column)
