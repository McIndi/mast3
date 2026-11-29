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
"""The rules on the normalized records (step 8b of docs/design/mast-4.0.md):
a finding points to its asset, and the ids of the rules are qualified by
their provider (cert-expired is core.cert-expired), in the findings and
the exceptions. The downgrade gives them their ids back."""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

# As mast.crypto.rules.ALIASES has them when this was written
_IDS = {
    "cert-expired": "core.cert-expired",
    "cert-expiring": "core.cert-expiring",
    "tls-old-protocol": "core.tls-old-protocol",
    "tls13-off": "core.tls13-off",
    "weak-rsa-key": "core.weak-rsa-key",
    "weak-signature": "core.weak-signature",
    "self-signed-production": "core.self-signed-production",
    "disabled-in-use": "core.disabled-in-use",
    "pqc-no-hybrid": "core.pqc-no-hybrid",
    "pqc-tls13-off": "core.pqc-tls13-off",
    "pqc-only": "core.pqc-only",
    "pqc-pure-mlkem": "core.pqc-pure-mlkem",
    "pqc-classical-certificate": "core.pqc-classical-certificate",
    "cnsa-key-exchange": "core.cnsa-key-exchange",
    "cnsa-signature": "core.cnsa-signature",
    "mast-tls-none": "core.mast-tls-none",
    "mast-collect-can-write": "core.mast-collect-can-write",
    "mast-collect-untested": "core.mast-collect-untested",
    "mast-credential-unused": "core.mast-credential-unused",
    "plaintext-password": "datapower.plaintext-password",
    "plaintext-password-unused": "datapower.plaintext-password-unused",
    "unused-file": "datapower.unused-file",
    "not-saved": "datapower.not-saved",
    "pqc-profile-down": "datapower.pqc-profile-down",
    "pqc-preview-names": "datapower.pqc-preview-names",
    "pqc-firmware": "datapower.pqc-firmware",
    "pqc-probe-mismatch": "datapower.pqc-probe-mismatch",
    "pqc-legacy-profile": "datapower.pqc-legacy-profile",
}


def _rename(pairs):
    pairs = list(pairs)
    for table in ("crypto_findings", "crypto_exceptions"):
        for old, new in pairs:
            op.execute(sa.text(
                "UPDATE {} SET rule_id = :new WHERE rule_id = :old".format(
                    table)).bindparams(old=old, new=new))


def upgrade():
    with op.batch_alter_table("crypto_findings") as batch:
        batch.add_column(sa.Column("asset_id", sa.Integer(), nullable=True))
        batch.create_foreign_key(
            op.f("fk_crypto_findings_asset_id_crypto_assets"),
            "crypto_assets", ["asset_id"], ["id"], ondelete="CASCADE")
    _rename(_IDS.items())


def downgrade():
    _rename((new, old) for old, new in _IDS.items())
    with op.batch_alter_table("crypto_findings") as batch:
        batch.drop_constraint(
            op.f("fk_crypto_findings_asset_id_crypto_assets"),
            type_="foreignkey")
        batch.drop_column("asset_id")
