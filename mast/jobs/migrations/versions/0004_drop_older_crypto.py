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
"""The older tables of the DataPower crypto inventory go (step 8c of
docs/design/mast-4.0.md and mast-4.0-crypto.md): its snapshots are kept
only as the normalized records of core (0002), each object with its
configuration as its native record.

* The snapshots that have no normalized records (kept before 0002) are
deleted, with their findings: they are not converted. The exceptions
stay: they are patterns, which match the findings of the new snapshots.
* `crypto_findings.object_id` goes; a finding points to its asset.
* `crypto_objects`, `crypto_certs`, `crypto_files` and `crypto_edges`
are dropped.

The upgrade cannot be undone: the downgrade makes the tables and the
column again, empty, and the deleted snapshots do not come back. This is
accepted for the jump from 3.x to 4.0 only."""
import sqlalchemy as sa
from alembic import op

# As 0001 has it
_time = sa.DateTime(timezone=True)

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

_OLD = "SELECT id FROM crypto_snapshots WHERE kind IS NULL"


def upgrade():
    # Children first: SQLite enforces no foreign key unless asked to
    for statement in (
            "DELETE FROM crypto_findings WHERE snapshot_id IN ({})",
            "UPDATE crypto_probe_results SET snapshot_id = NULL "
            "WHERE snapshot_id IN ({})",
            "DELETE FROM crypto_edges WHERE snapshot_id IN ({})",
            "DELETE FROM crypto_certs WHERE snapshot_id IN ({})",
            "DELETE FROM crypto_files WHERE snapshot_id IN ({})",
            "DELETE FROM crypto_objects WHERE snapshot_id IN ({})"):
        op.execute(sa.text(statement.format(_OLD)))
    op.execute(sa.text("DELETE FROM crypto_snapshots WHERE kind IS NULL"))
    with op.batch_alter_table("crypto_findings") as batch:
        batch.drop_constraint(
            op.f("fk_crypto_findings_object_id_crypto_objects"),
            type_="foreignkey")
        batch.drop_column("object_id")
    op.drop_table("crypto_edges")
    op.drop_index("ix_crypto_certs_sha256", table_name="crypto_certs")
    op.drop_index("ix_crypto_certs_snapshot", table_name="crypto_certs")
    op.drop_table("crypto_certs")
    op.drop_index("ix_crypto_files_snapshot", table_name="crypto_files")
    op.drop_table("crypto_files")
    op.drop_index("ix_crypto_objects_snapshot_class",
                  table_name="crypto_objects")
    op.drop_table("crypto_objects")


def _snapshot(table):
    return sa.ForeignKeyConstraint(
        ["snapshot_id"], ["crypto_snapshots.id"],
        name=op.f("fk_{}_snapshot_id_crypto_snapshots".format(table)),
        ondelete="CASCADE")


def _object(table, column):
    return sa.ForeignKeyConstraint(
        [column], ["crypto_objects.id"],
        name=op.f("fk_{}_{}_crypto_objects".format(table, column)),
        ondelete="CASCADE")


def downgrade():
    # As 0001 made them, empty
    op.create_table(
        "crypto_objects",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("domain", sa.String(length=128), nullable=False),
        sa.Column("class", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("admin_state", sa.String(length=16), nullable=True),
        sa.Column("running", sa.Boolean(), nullable=False),
        sa.Column("saved", sa.Boolean(), nullable=False),
        sa.Column("attrs", sa.JSON(), nullable=True),
        sa.Column("has_plaintext_password", sa.Boolean(), nullable=False),
        sa.Column("op_state", sa.String(length=16), nullable=True),
        sa.Column("status_error", sa.Text(), nullable=True),
        sa.Column("listen", sa.String(length=300), nullable=True),
        _snapshot("crypto_objects"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_crypto_objects")))
    op.create_index("ix_crypto_objects_snapshot_class", "crypto_objects",
                    ["snapshot_id", "class"], unique=False)
    op.create_table(
        "crypto_files",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("domain", sa.String(length=128), nullable=False),
        sa.Column("location", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=512), nullable=False),
        sa.Column("size", sa.Integer(), nullable=True),
        sa.Column("modified", sa.String(length=32), nullable=True),
        sa.Column("users", sa.JSON(), nullable=True),
        _snapshot("crypto_files"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_crypto_files")))
    op.create_index("ix_crypto_files_snapshot", "crypto_files",
                    ["snapshot_id"], unique=False)
    op.create_table(
        "crypto_certs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("object_id", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("subject", sa.Text(), nullable=True),
        sa.Column("issuer", sa.Text(), nullable=True),
        sa.Column("serial", sa.String(length=128), nullable=True),
        sa.Column("sig_alg", sa.String(length=64), nullable=True),
        sa.Column("key_alg", sa.String(length=64), nullable=True),
        sa.Column("key_bits", sa.Integer(), nullable=True),
        sa.Column("curve", sa.String(length=64), nullable=True),
        sa.Column("not_before", _time, nullable=True),
        sa.Column("not_after", _time, nullable=True),
        sa.Column("sans", sa.JSON(), nullable=True),
        sa.Column("self_signed", sa.Boolean(), nullable=True),
        _object("crypto_certs", "object_id"),
        _snapshot("crypto_certs"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_crypto_certs")))
    op.create_index("ix_crypto_certs_sha256", "crypto_certs", ["sha256"],
                    unique=False)
    op.create_index("ix_crypto_certs_snapshot", "crypto_certs",
                    ["snapshot_id"], unique=False)
    op.create_table(
        "crypto_edges",
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("from_object_id", sa.Integer(), nullable=False),
        sa.Column("to_object_id", sa.Integer(), nullable=False),
        sa.Column("via", sa.String(length=128), nullable=False),
        _object("crypto_edges", "from_object_id"),
        _snapshot("crypto_edges"),
        _object("crypto_edges", "to_object_id"),
        sa.PrimaryKeyConstraint("snapshot_id", "from_object_id",
                                "to_object_id", "via",
                                name=op.f("pk_crypto_edges")))
    with op.batch_alter_table("crypto_findings") as batch:
        batch.add_column(sa.Column("object_id", sa.Integer(), nullable=True))
        batch.create_foreign_key(
            op.f("fk_crypto_findings_object_id_crypto_objects"),
            "crypto_objects", ["object_id"], ["id"], ondelete="CASCADE")
