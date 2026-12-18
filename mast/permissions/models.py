# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.permissions.models`

The tables of the permission sets and the groups, in the job database.

* `PermissionSet`: A named list of rules (see `mast.permissions`). The
scopes of its rules hold the ids of targets and fleets, not their
names. A `managed` set is a role of MAST (`mast.permissions.roles`):
MAST makes its rules, and nobody edits them.
* `UserGroup`: A named group of users.
* `GroupPermissionSet`: A permission set that a group has: with a
`scope` (targets or fleets) and `providers` when the set is a role that
acts on targets.
* `GroupMember`: A user in a group.

A change to these tables needs a migration in
`mast/jobs/migrations/versions`.
"""
from datetime import datetime

from sqlalchemy import JSON, Boolean, ForeignKey, Integer, String, Text, false
from sqlalchemy.orm import Mapped, mapped_column

from mast.jobs.models import Base, UTCDateTime

__all__ = ["PermissionSet", "UserGroup", "GroupPermissionSet",
           "GroupMember"]


class PermissionSet(Base):
    __tablename__ = "permission_sets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(Text)
    # [{"path": ..., "allow": [...], "deny": [...], "scope": ...}]
    rules: Mapped[list] = mapped_column(JSON)
    updated_by: Mapped[str] = mapped_column(String(200))
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # A role of MAST (mast-viewer, ...): its rules follow the commands
    managed: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false())


class UserGroup(Base):
    __tablename__ = "user_groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(Text)


class GroupPermissionSet(Base):
    __tablename__ = "group_permission_sets"

    group_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("user_groups.id", ondelete="CASCADE"),
        primary_key=True)
    set_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("permission_sets.id", ondelete="CASCADE"),
        primary_key=True, index=True)
    # What a role is bound to for the group: {"targets": [ids]} or
    # {"fleets": [ids]} in place of all targets, or None for all
    scope: Mapped[dict | None] = mapped_column(
        JSON(none_as_null=True), nullable=True)
    # The plugins whose commands the role gives the group: a list of
    # providers ([] is core only), or None for every installed plugin
    providers: Mapped[list | None] = mapped_column(
        JSON(none_as_null=True), nullable=True)


class GroupMember(Base):
    __tablename__ = "group_members"

    group_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("user_groups.id", ondelete="CASCADE"),
        primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True, index=True)
