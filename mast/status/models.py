# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.status.models`

The tables of status monitoring, which core owns (revision 0008 of
`mast.jobs.migrations`). `core.collect-status` writes them
(`mast.status.writer`), `mast status` and the Status page read them
(`mast.status.store`), and `mast.jobs.retention` prunes them.

* `monitor_latest`: the last poll of each target.
* `monitor_samples`: the values of each poll, for the charts of the
last hours.
* `monitor_rollups`: the samples of each metric summed up by hour and
by day, for longer ranges. The row whose metric is "" has the ratio of
the polls that worked (`avg`).
* `monitor_settings`: how each polled fleet is polled
(`mast monitoring set`).

No configuration of a target is stored: only numbers, states and names.
"""
from datetime import datetime

from sqlalchemy import (
    JSON, Boolean, Float, ForeignKey, Index, Integer, String, Text)
from sqlalchemy.orm import Mapped, mapped_column

from mast.jobs.models import Base, UTCDateTime

__all__ = ["MonitorLatest", "MonitorSample", "MonitorRollup",
           "MonitorSetting", "HOUR", "DAY", "OK_METRIC"]

HOUR = "hour"
DAY = "day"
# The metric of the rollups that has the ratio of the polls that worked
OK_METRIC = ""


def _target():
    return ForeignKey("targets.id", ondelete="CASCADE")


class MonitorLatest(Base):
    __tablename__ = "monitor_latest"

    target_id: Mapped[int] = mapped_column(_target(), primary_key=True)
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime)
    ok: Mapped[bool] = mapped_column(Boolean)
    # The last poll that worked: the values are from it
    last_ok_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    # Why the poll failed; None when it worked
    error: Mapped[str | None] = mapped_column(Text)
    # The name of the stored credential of the poll, if any
    credential: Mapped[str | None] = mapped_column(String(64))
    # The fleet whose poll it was, if any
    fleet: Mapped[str | None] = mapped_column(String(64))
    # {metric: number or None}
    values: Mapped[dict | None] = mapped_column(JSON)
    # {fact: text or number}
    facts: Mapped[dict | None] = mapped_column(JSON)
    # What the monitor keeps for its panel and its next poll
    detail: Mapped[dict | None] = mapped_column(JSON)


class MonitorSample(Base):
    __tablename__ = "monitor_samples"
    __table_args__ = (
        Index("ix_monitor_samples_target_at", "target_id", "collected_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(_target())
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime)
    ok: Mapped[bool] = mapped_column(Boolean)
    # {metric: number or None}; None when the poll failed
    values: Mapped[dict | None] = mapped_column(JSON)


class MonitorRollup(Base):
    __tablename__ = "monitor_rollups"

    target_id: Mapped[int] = mapped_column(_target(), primary_key=True)
    # HOUR or DAY
    period: Mapped[str] = mapped_column(String(8), primary_key=True)
    start: Mapped[datetime] = mapped_column(UTCDateTime, primary_key=True)
    # The name of a metric, or OK_METRIC
    metric: Mapped[str] = mapped_column(String(64), primary_key=True)
    samples: Mapped[int] = mapped_column(Integer)
    avg: Mapped[float | None] = mapped_column(Float)
    min: Mapped[float | None] = mapped_column(Float)
    max: Mapped[float | None] = mapped_column(Float)
    last: Mapped[float | None] = mapped_column(Float)


class MonitorSetting(Base):
    __tablename__ = "monitor_settings"

    fleet_id: Mapped[int] = mapped_column(
        ForeignKey("fleets.id", ondelete="CASCADE"), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean)
    every_minutes: Mapped[int] = mapped_column(Integer)
    # The name of the stored credential of its polls
    credential: Mapped[str | None] = mapped_column(String(64))
    # {metric: [warn, critical]}: those that differ from the monitor's
    thresholds: Mapped[dict | None] = mapped_column(JSON)
    # The user whose identity its polls run as
    owner: Mapped[str] = mapped_column(String(200))
    updated_by: Mapped[str] = mapped_column(String(200))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)
