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
"""
_module_: `mast_datapower.crypto.models`

What the DataPower collector keeps for itself, in the job database:

* `crypto_cert_cache`: the parsed certificates by SHA-256, so that one
that has not changed is not parsed (or exported) again.

The snapshots, findings, exceptions and probes of the crypto inventory
are core's (`mast.crypto.models`).
"""
from sqlalchemy import JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from mast.jobs.models import Base

__all__ = ["CryptoCertCache", "DETAILS", "EXPORT"]

# How the certificates were read: do-view-certificate-details, or
# CryptoExport to a temporary file (older firmware)
DETAILS = "details"
EXPORT = "export"


class CryptoCertCache(Base):
    __tablename__ = "crypto_cert_cache"

    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    parsed: Mapped[dict] = mapped_column(JSON)


