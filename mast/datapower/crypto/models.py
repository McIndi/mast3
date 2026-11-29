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
_module_: `mast.datapower.crypto.models`

The tables of the crypto inventory, in the job database (migration
0009). `mast crypto inventory` writes one snapshot of each appliance at
each run; nothing is changed afterwards.

* `crypto_snapshots`: one run on one appliance. What it read is in the
normalized records of core (`mast.crypto.models`), each object with its
configuration as its native record; the older tables of DataPower
(`crypto_objects`, `crypto_certs`, `crypto_files`, `crypto_edges`) were
dropped by core migration 0004.
* `crypto_cert_cache`: the parsed certificates by SHA-256, so that one
that has not changed is not parsed (or exported) again.

The posture rules (migration 0010, `mast.datapower.crypto.posture`):

* `crypto_findings`: what the rules found in a snapshot, computed when
the snapshot is kept. A finding that an exception covered when the
rules ran points to it.
* `crypto_exceptions`: an accepted finding, with its reason and an
expiry date. An exception that has expired no longer applies.

The TLS probe (migration 0011, `mast.datapower.crypto.probe`):

* `crypto_probe_results`: what one port answered: the protocol, cipher
and group, the certificate chain, and which offers it accepts.

No password, key or file content is stored. A certificate is public.
"""
from datetime import datetime

from sqlalchemy import (
    JSON, Boolean, ForeignKey, Index, Integer, String, Text)
from sqlalchemy.orm import Mapped, mapped_column

from mast.jobs.models import Base, UTCDateTime

__all__ = ["CryptoSnapshot", "CryptoCertCache", "CryptoFinding",
           "CryptoException", "CryptoProbeResult", "DETAILS", "EXPORT"]

# How the certificates were read: do-view-certificate-details, or
# CryptoExport to a temporary file (older firmware)
DETAILS = "details"
EXPORT = "export"


def _snapshot():
    return ForeignKey("crypto_snapshots.id", ondelete="CASCADE")


class CryptoSnapshot(Base):
    __tablename__ = "crypto_snapshots"
    __table_args__ = (
        Index("ix_crypto_snapshots_appliance_at", "appliance_id",
              "collected_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    appliance_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"))
    job_id: Mapped[str | None] = mapped_column(String(32))
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime)
    firmware: Mapped[str | None] = mapped_column(String(64))
    spec_file: Mapped[str | None] = mapped_column(String(255))
    method: Mapped[str | None] = mapped_column(String(16))
    ok: Mapped[bool] = mapped_column(Boolean)
    error: Mapped[str | None] = mapped_column(Text)
    # What could not be read: [{scope, object, reason}]
    problems: Mapped[list | None] = mapped_column(JSON)
    # From core migration 0002 (mast.crypto.writer): the kind of the
    # target, the collector (provider.name) and the version of its
    # plugin, complete, partial or failed, when the collection started,
    # and the facts of the target (DataPower's firmware). None in a
    # snapshot that was kept before.
    kind: Mapped[str | None] = mapped_column(String(64))
    collector: Mapped[str | None] = mapped_column(String(128))
    collector_version: Mapped[str | None] = mapped_column(String(64))
    completeness: Mapped[str | None] = mapped_column(String(16))
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    facts: Mapped[dict | None] = mapped_column(JSON)


class CryptoCertCache(Base):
    __tablename__ = "crypto_cert_cache"

    sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    parsed: Mapped[dict] = mapped_column(JSON)


class CryptoException(Base):
    __tablename__ = "crypto_exceptions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(64))
    # None: every appliance, every domain
    appliance: Mapped[str | None] = mapped_column(String(255))
    domain: Mapped[str | None] = mapped_column(String(128))
    # A shell pattern (fnmatch) of the name of the object
    object_pattern: Mapped[str] = mapped_column(String(255))
    reason: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)
    created_by: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class CryptoFinding(Base):
    __tablename__ = "crypto_findings"
    __table_args__ = (Index("ix_crypto_findings_snapshot", "snapshot_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(_snapshot())
    rule_id: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))
    # The asset (mast.crypto.models), if the finding is about one (core
    # migration 0003)
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("crypto_assets.id", ondelete="CASCADE"))
    # What the finding is about, as text: domain/class/name, or a file
    subject: Mapped[str] = mapped_column(String(800))
    message: Mapped[str] = mapped_column(Text)
    remediation: Mapped[str] = mapped_column(Text)
    exception_id: Mapped[int | None] = mapped_column(
        ForeignKey("crypto_exceptions.id", ondelete="SET NULL"))


class CryptoProbeResult(Base):
    __tablename__ = "crypto_probe_results"
    __table_args__ = (
        Index("ix_crypto_probe_results_appliance_at", "appliance_id",
              "probed_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # The snapshot whose listeners were probed (None for a port given
    # by hand, or once the snapshot is gone)
    snapshot_id: Mapped[int | None] = mapped_column(
        ForeignKey("crypto_snapshots.id", ondelete="SET NULL"))
    appliance_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"))
    job_id: Mapped[str | None] = mapped_column(String(32))
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer)
    probed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # What was probed and what it answered (mast.datapower.crypto.probe)
    result: Mapped[dict] = mapped_column(JSON)
