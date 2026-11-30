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
"""DataPower revision 0002 (step 9 of docs/design/mast-4.0.md): the cache
of the certificates that the collector read (`crypto_cert_cache`, by
SHA-256), which was a table of core until core revision 0006. It starts
empty."""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

TABLE = "crypto_cert_cache"


def _exists():
    return TABLE in sa.inspect(op.get_bind()).get_table_names()


def upgrade():
    if not _exists():
        op.create_table(
            TABLE,
            sa.Column("sha256", sa.String(length=64), nullable=False),
            sa.Column("parsed", sa.JSON(), nullable=False),
            sa.PrimaryKeyConstraint("sha256", name=op.f("pk_" + TABLE)))


def downgrade():
    if _exists():
        op.drop_table(TABLE)
