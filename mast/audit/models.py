# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.audit.models`

The tables of the audit trail, in the job database.

* `AuditEvent`: One event: who did what, to which object, from where,
and with which result. It never has a secret in it. Each event holds
the hash of the event before it (`prev_hash`) and its own (`hash`).
* `AuditHead`: One row, the hash of the newest event. A writer locks it
to add an event, so that the events are chained in the order that they
are written.
* `AuditSink`: One destination of a copy of the events (syslog, a
webhook): the last event that it got, and its failures.

A change to these tables needs a migration in
`mast/jobs/migrations/versions`.
"""
from datetime import datetime

from sqlalchemy import JSON, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from mast.jobs.models import Base, UTCDateTime

__all__ = ["AuditEvent", "AuditHead", "AuditSink"]


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    # Who: a user, "schedule:NAME", or "mast" (MAST itself)
    principal: Mapped[str] = mapped_column(String(200))
    # From where: cli, web, api, worker, scheduler or system
    source: Mapped[str] = mapped_column(String(16))
    # The address of the web client
    address: Mapped[str | None] = mapped_column(String(255))
    # For example "core.credential.create"
    action: Mapped[str] = mapped_column(String(64), index=True)
    # What was changed, for example "credential:dp-collect"
    object: Mapped[str] = mapped_column(String(255))
    # ok, denied or failed
    outcome: Mapped[str] = mapped_column(String(8))
    detail: Mapped[dict] = mapped_column(JSON)
    # The hash of the event before (64 zeros for the first one)
    prev_hash: Mapped[str] = mapped_column(String(64))
    # sha256(prev_hash + the event as canonical JSON), see
    # mast.audit.digest
    hash: Mapped[str] = mapped_column(String(64))


class AuditHead(Base):
    __tablename__ = "audit_head"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # The hash of the newest event
    hash: Mapped[str] = mapped_column(String(64))
    event_id: Mapped[int | None] = mapped_column(Integer)


class AuditSink(Base):
    __tablename__ = "audit_sinks"

    # syslog, or webhook.NAME (a section of audit.conf)
    name: Mapped[str] = mapped_column(String(80), primary_key=True)
    # The last event that the destination got (its cursor)
    last_id: Mapped[int] = mapped_column(Integer)
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    # Tries that failed in a row, the error of the last one, and when
    # to try again
    failures: Mapped[int] = mapped_column(Integer)
    last_error: Mapped[str | None] = mapped_column(String(500))
    next_try_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    # A worker that sends to it now holds it until then
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
