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
_module_: `mast.crypto.models`

The tables of the crypto inventory, in the job database.

* `crypto_snapshots`: one run of a collector on one target
(`target_id`), with how complete it is and the facts of the target.
* `crypto_findings`: what the posture rules found in a snapshot, each on
its asset if it has one. A finding that an exception covered when the
rules ran points to it.
* `crypto_exceptions`: an accepted finding, with its reason and an
expiry date. An exception that has expired no longer applies.
* `crypto_probe_results`: what one TLS port answered: the protocol,
cipher and group, the certificate chain, and which offers it accepts.

The normalized records (core migration 0002), which `mast.crypto.writer`
keeps from a `mast.crypto.records.Collected`. Each belongs to a snapshot
and is deleted with it.

* `crypto_assets`: one row for each asset, with its role, its state,
the facts that are missing, and its native record (`native_class`, and
`native` as JSON without secrets), which core keeps and never reads.
* `crypto_certificates`, `crypto_keys`, `crypto_tls` and
`crypto_endpoints`: the details of the assets of the roles that have
them, one row for each such asset.
* `crypto_relations`: which asset is linked to which, and how.

A plugin's rules and pages read the native records of its assets; core
does not. No password, key or file content is stored; a certificate is
public.
"""
from datetime import datetime

from sqlalchemy import JSON, Boolean, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from mast.jobs.models import Base, UTCDateTime

__all__ = ["CryptoSnapshot", "CryptoFinding", "CryptoException",
           "CryptoProbeResult", "CryptoAsset", "CryptoCertificate",
           "CryptoKeyDetails", "CryptoTLS", "CryptoEndpoint",
           "CryptoRelation"]


def _snapshot():
    return ForeignKey("crypto_snapshots.id", ondelete="CASCADE")


def _asset(ondelete="CASCADE"):
    return ForeignKey("crypto_assets.id", ondelete=ondelete)


class CryptoSnapshot(Base):
    __tablename__ = "crypto_snapshots"
    __table_args__ = (
        Index("ix_crypto_snapshots_target_at", "target_id",
              "collected_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(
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
        Index("ix_crypto_probe_results_target_at", "target_id",
              "probed_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # The snapshot whose listeners were probed (None for a port given
    # by hand, or once the snapshot is gone)
    snapshot_id: Mapped[int | None] = mapped_column(
        ForeignKey("crypto_snapshots.id", ondelete="SET NULL"))
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"))
    job_id: Mapped[str | None] = mapped_column(String(32))
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer)
    probed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # What was probed and what it answered (mast.datapower.crypto.probe)
    result: Mapped[dict] = mapped_column(JSON)


class CryptoAsset(Base):
    __tablename__ = "crypto_assets"
    __table_args__ = (
        Index("ix_crypto_assets_snapshot_role", "snapshot_id", "role"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(_snapshot())
    role: Mapped[str] = mapped_column(String(32))
    scope: Mapped[str] = mapped_column(String(128))
    name: Mapped[str] = mapped_column(String(512))
    state: Mapped[str] = mapped_column(String(16))
    state_reason: Mapped[str | None] = mapped_column(Text)
    # {fact: reason}, reasons of mast.crypto.records.MISSING
    facts_missing: Mapped[dict | None] = mapped_column(JSON)
    native_class: Mapped[str | None] = mapped_column(String(128))
    native: Mapped[dict | None] = mapped_column(JSON)


class CryptoCertificate(Base):
    __tablename__ = "crypto_certificates"
    __table_args__ = (
        Index("ix_crypto_certificates_snapshot", "snapshot_id"),
        Index("ix_crypto_certificates_sha256", "sha256"))

    asset_id: Mapped[int] = mapped_column(_asset(), primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(_snapshot())
    sha256: Mapped[str] = mapped_column(String(64))
    subject: Mapped[str | None] = mapped_column(Text)
    issuer: Mapped[str | None] = mapped_column(Text)
    serial: Mapped[str | None] = mapped_column(String(128))
    sig_alg: Mapped[str | None] = mapped_column(String(64))
    key_alg: Mapped[str | None] = mapped_column(String(64))
    key_bits: Mapped[int | None] = mapped_column(Integer)
    curve: Mapped[str | None] = mapped_column(String(64))
    not_before: Mapped[datetime | None] = mapped_column(UTCDateTime)
    not_after: Mapped[datetime | None] = mapped_column(UTCDateTime)
    sans: Mapped[list | None] = mapped_column(JSON)
    self_signed: Mapped[bool | None] = mapped_column(Boolean)


class CryptoKeyDetails(Base):
    __tablename__ = "crypto_keys"
    __table_args__ = (Index("ix_crypto_keys_snapshot", "snapshot_id"),)

    asset_id: Mapped[int] = mapped_column(_asset(), primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(_snapshot())
    algorithm: Mapped[str | None] = mapped_column(String(64))
    bits: Mapped[int | None] = mapped_column(Integer)
    curve: Mapped[str | None] = mapped_column(String(64))
    location: Mapped[str] = mapped_column(String(16))
    certificate_id: Mapped[int | None] = mapped_column(_asset("SET NULL"))
    # A key file that is not read: what a rule judges it by
    path: Mapped[str | None] = mapped_column(String(1024))
    owner: Mapped[str | None] = mapped_column(String(128))
    group: Mapped[str | None] = mapped_column("group_name", String(128))
    mode: Mapped[str | None] = mapped_column(String(4))
    size: Mapped[int | None] = mapped_column(Integer)


class CryptoTLS(Base):
    __tablename__ = "crypto_tls"
    __table_args__ = (Index("ix_crypto_tls_snapshot", "snapshot_id"),)

    asset_id: Mapped[int] = mapped_column(_asset(), primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(_snapshot())
    protocols: Mapped[list | None] = mapped_column(JSON)
    ciphers: Mapped[list | None] = mapped_column(JSON)
    groups: Mapped[list | None] = mapped_column(JSON)
    signature_algorithms: Mapped[list | None] = mapped_column(JSON)
    peer_authenticated: Mapped[bool | None] = mapped_column(Boolean)
    source: Mapped[str] = mapped_column(String(16))


class CryptoEndpoint(Base):
    __tablename__ = "crypto_endpoints"
    __table_args__ = (Index("ix_crypto_endpoints_snapshot", "snapshot_id"),)

    asset_id: Mapped[int] = mapped_column(_asset(), primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(_snapshot())
    address: Mapped[str | None] = mapped_column(String(255))
    port: Mapped[int | None] = mapped_column(Integer)
    tls_id: Mapped[int | None] = mapped_column(_asset("SET NULL"))


class CryptoRelation(Base):
    __tablename__ = "crypto_relations"
    __table_args__ = (
        Index("ix_crypto_relations_snapshot", "snapshot_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(_snapshot())
    source_id: Mapped[int] = mapped_column(_asset())
    target_id: Mapped[int] = mapped_column(_asset())
    type: Mapped[str] = mapped_column(String(16))
    via: Mapped[str | None] = mapped_column(String(128))
