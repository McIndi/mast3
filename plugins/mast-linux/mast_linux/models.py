# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.models`

The tables of the host index (see `mast_linux.index`). A snapshot is one
collection of one host; its users, groups, packages and services are
rows of their own tables, so that a search across every host is one
query. The firewall and the listening ports of a snapshot are JSON on
the snapshot: they are read whole, never searched by their fields.
"""
from datetime import datetime

from sqlalchemy import (
    JSON, Boolean, ForeignKey, Index, Integer, String, Text)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from mast.jobs.models import Base, UTCDateTime

__all__ = ["IndexSnapshot", "IndexUser", "IndexGroup", "IndexPackage",
           "IndexService", "TABLES"]

TABLES = ("linux_index_snapshots", "linux_index_users", "linux_index_groups",
          "linux_index_packages", "linux_index_services")


class IndexSnapshot(Base):
    """One collection of the index of one host."""
    __tablename__ = "linux_index_snapshots"
    __table_args__ = (Index("ix_linux_index_snapshots_target_collected",
                            "target_id", "collected_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"))
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # The job that collected it, if a job did
    job_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    # The parts read from the host this time (users, groups, ...); the
    # others are copied from the snapshot before (a change command
    # refreshes only what it changed)
    parts: Mapped[str] = mapped_column(String(200))
    # A part could not be read (no helper, a command failed)
    partial: Mapped[bool] = mapped_column(Boolean)
    problem: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The firewall: backend, active, policy and rules (inventory)
    firewall: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # The ports where it listens (mast_linux.network), read with the
    # firewall: protocol, address and port of each
    listening: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # The version of the root helper on the host (None: not installed,
    # or not a number), read with no sudo
    helper_version: Mapped[int | None] = mapped_column(Integer,
                                                       nullable=True)

    users = relationship("IndexUser", cascade="all, delete-orphan",
                         passive_deletes=True)
    groups = relationship("IndexGroup", cascade="all, delete-orphan",
                          passive_deletes=True)
    packages = relationship("IndexPackage", cascade="all, delete-orphan",
                            passive_deletes=True)
    services = relationship("IndexService", cascade="all, delete-orphan",
                            passive_deletes=True)


def _snapshot():
    return mapped_column(ForeignKey("linux_index_snapshots.id",
                                    ondelete="CASCADE"), index=True)


class IndexUser(Base):
    __tablename__ = "linux_index_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = _snapshot()
    name: Mapped[str] = mapped_column(String(100), index=True)
    uid: Mapped[int] = mapped_column(Integer)
    gid: Mapped[int] = mapped_column(Integer)
    home: Mapped[str] = mapped_column(String(500))
    shell: Mapped[str] = mapped_column(String(200))
    # Its groups, the primary first
    groups: Mapped[list] = mapped_column(JSON)
    # In a group whose members can become root (or uid 0)
    admin: Mapped[bool] = mapped_column(Boolean)
    # The state of its password: set, empty, locked or unknown
    password: Mapped[str] = mapped_column(String(20))
    changed_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    expires_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # The fingerprints of its authorized keys (None: not read)
    keys: Mapped[list | None] = mapped_column(JSON, nullable=True)


class IndexGroup(Base):
    __tablename__ = "linux_index_groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = _snapshot()
    name: Mapped[str] = mapped_column(String(100), index=True)
    gid: Mapped[int] = mapped_column(Integer)
    members: Mapped[list] = mapped_column(JSON)


class IndexPackage(Base):
    __tablename__ = "linux_index_packages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = _snapshot()
    name: Mapped[str] = mapped_column(String(200), index=True)
    version: Mapped[str] = mapped_column(String(200))
    arch: Mapped[str] = mapped_column(String(50))
    source: Mapped[str] = mapped_column(String(200))
    # Seconds since 1970, when the package manager says
    installed: Mapped[int | None] = mapped_column(Integer, nullable=True)


class IndexService(Base):
    __tablename__ = "linux_index_services"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = _snapshot()
    name: Mapped[str] = mapped_column(String(200), index=True)
    # yes, no, static, masked, ... ("" when the manager does not say)
    enabled: Mapped[str] = mapped_column(String(20))
    # running, stopped, failed, exited, ...
    state: Mapped[str] = mapped_column(String(20))
