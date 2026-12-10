# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The table of the backups that MAST keeps (`mast.backups`)."""
from datetime import datetime

from sqlalchemy import JSON, BigInteger, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from mast.jobs.models import Base, UTCDateTime

__all__ = ["BackupRecord"]


class BackupRecord(Base):
    __tablename__ = "backups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # The target, by id (a renamed target keeps its backups; a removed
    # one takes them along), and its name when the backup was taken
    target_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    target: Mapped[str] = mapped_column(String(255))
    # The command that took it, and its job (None outside a job)
    command: Mapped[str] = mapped_column(String(200))
    job_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # The file: relative to MAST_HOME when it is in it
    path: Mapped[str] = mapped_column(Text)
    size: Mapped[int] = mapped_column(BigInteger)
    taken_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    # What it holds, for people (`domains default, mydomain`)
    label: Mapped[str] = mapped_column(Text)
    # The values that its restore command needs, besides the file
    # (`{"Domain": "mydomain"}`)
    values: Mapped[dict] = mapped_column(JSON)
