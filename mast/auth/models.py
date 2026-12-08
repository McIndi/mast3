# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.auth.models`

The table of the local users, in the job database.

* `User`: One person who can log in, or a service account (`kind`
`service`) that uses only tokens.
* `ApiToken`: A token of a user for the command line or the API.
* `SsoGroupMap`: Which group of the identity provider gives which group of
MAST (`mast.auth.sso`).

A change to this table needs a migration in
`mast/jobs/migrations/versions`, as for the tables of the job queue.
"""
from datetime import datetime

from sqlalchemy import (
    JSON, Boolean, ForeignKey, Index, Integer, String, UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column

from mast.jobs.models import Base, UTCDateTime

__all__ = ["User", "ApiToken", "SsoGroupMap"]


class User(Base):
    __tablename__ = "users"
    __table_args__ = (Index("ix_users_sso", "sso_issuer", "sso_subject",
                            unique=True),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Always lower case
    name: Mapped[str] = mapped_column(String(64), unique=True)
    # See mast.auth.passwords
    password_hash: Mapped[str] = mapped_column(String(255))
    # "person", or "service": an account for scripts and services, which
    # has no password and uses only tokens (mast.auth.tokens)
    kind: Mapped[str] = mapped_column(String(16))
    disabled: Mapped[bool] = mapped_column(Boolean)
    # The user must choose a new password before anything else
    must_change: Mapped[bool] = mapped_column(Boolean)
    # A session of the web UI is valid only with the epoch that it was
    # made with. A new epoch logs out every session of the user.
    session_epoch: Mapped[int] = mapped_column(Integer)
    failed_logins: Mapped[int] = mapped_column(Integer)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    # Who a user of single sign-on is at the identity provider, and the
    # groups that it sent at their last login; None for a local user
    sso_issuer: Mapped[str | None] = mapped_column(String(255))
    sso_subject: Mapped[str | None] = mapped_column(String(255))
    sso_groups: Mapped[list | None] = mapped_column(JSON(none_as_null=True))
    # A local user who may move to single sign-on (mast sso link): the
    # name at the provider (lower case) whose login takes the account
    sso_link_name: Mapped[str | None] = mapped_column(String(255))
    sso_link_until: Mapped[datetime | None] = mapped_column(UTCDateTime)


class ApiToken(Base):
    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), index=True)
    # What it is for: "mast login on host", "nightly backups"
    name: Mapped[str] = mapped_column(String(200))
    # The SHA-256 of the secret part of the token (hex); the token
    # itself is never stored
    secret_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    created_by: Mapped[str] = mapped_column(String(200))
    last_used_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class SsoGroupMap(Base):
    __tablename__ = "sso_group_maps"
    __table_args__ = (UniqueConstraint("provider_group", "group_id",
                                       name="uq_sso_group_maps"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # As the provider sends it: a name, a path or an id
    provider_group: Mapped[str] = mapped_column(String(255))
    group_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("user_groups.id", ondelete="CASCADE"), index=True)
