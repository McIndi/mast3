# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.auth.users`

The local users of MAST: add, change and remove them, and check a
login.

A user has a name and a password (none for a service account). What a
user may do is the permission sets of their groups (`mast.permissions`):
there are no roles.
Nothing here returns the hash of a password: the functions return a
`UserInfo`, which does not have it.

A login (`authenticate`) takes the same time whether the user exists
or not, and it fails with the same error whatever the reason. After
`MAX_FAILURES` failed logins in a row the user is locked for
`LOCK_MINUTES` minutes.

`set_password` and `disable` give the user a new session
epoch, which logs out every session of the user in the web UI.
"""
import re
from datetime import datetime, timedelta, timezone

from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select

from mast import audit
from mast.auth import passwords
from mast.auth.models import ApiToken, User
from mast.jobs import db

__all__ = [
    "UserInfo", "UserNotFound", "UserExists", "InvalidName",
    "LoginFailed", "add", "add_hashed", "set_password", "change_password",
    "disable", "enable", "delete", "get", "get_by_id", "list_users",
    "any_users", "authenticate", "new_epoch", "MAX_FAILURES",
    "LOCK_MINUTES", "add_service", "PERSON", "SERVICE",
]

MAX_FAILURES = 5
LOCK_MINUTES = 15

# Lower case letters, digits and . _ @ -, starting with a letter or a
# digit. There is no ":", so that no user can have the name of a
# principal that is not a user ("os:...", "schedule:...").
_NAME = re.compile(r"^[a-z0-9][a-z0-9._@-]{0,63}$")


class UserNotFound(LookupError):
    """There is no user with this name or id."""


class UserExists(ValueError):
    """There is already a user with this name."""


class InvalidName(ValueError):
    """The name cannot be the name of a user."""


class SsoUser(ValueError):
    """A user of single sign-on has no password in MAST."""

    def __init__(self, name):
        super().__init__(
            "{} logs in with single sign-on and has no password in MAST: "
            "change it at the identity provider.".format(name))


class LoginFailed(Exception):
    """
    _class_: `mast.auth.users.LoginFailed`

    A login failed. The message is the same for every reason, so that
    it does not tell whether the user exists. `reason` says why, for
    the log only: `"unknown"`, `"password"`, `"disabled"`, `"locked"`
    or `"locked-now"` (this failure locked the user), or `"service"`
    (a service account, which has no password) or `"sso"` (a user of
    single sign-on, who has none either).
    """
    MESSAGE = "The user name or the password is not correct."

    def __init__(self, reason):
        super().__init__(self.MESSAGE)
        self.reason = reason


class UserInfo(BaseModel):
    """
    _class_: `mast.auth.users.UserInfo`

    What MAST knows about a user, without the hash of the password.
    """
    model_config = ConfigDict(from_attributes=True, frozen=True)

    id: int
    name: str
    kind: str = "person"
    disabled: bool
    must_change: bool
    session_epoch: int
    failed_logins: int
    locked_until: datetime | None
    created_at: datetime
    last_login_at: datetime | None
    sso_issuer: str | None = None
    sso_link_name: str | None = None
    sso_link_until: datetime | None = None

    @property
    def sso_link(self):
        """The name at the identity provider whose next login takes this
        local account (`mast.auth.sso.allow_link`), or None."""
        return self.sso_link_name if self.sso_link_until is not None \
            and self.sso_link_until > _now() else None

    @property
    def sso(self):
        """Whether the user logs in with single sign-on (`mast.auth.sso`)."""
        return self.sso_issuer is not None


# The kinds of user
PERSON = "person"
SERVICE = "service"


def _now():
    return datetime.now(timezone.utc)


def normalize(name):
    """
    _function_: `mast.auth.users.normalize(name)`

    Return `name` in lower case, without spaces around it. Raises
    `InvalidName` if it cannot be the name of a user.
    """
    name = (name or "").strip().lower()
    if not _NAME.match(name):
        raise InvalidName(
            "A user name has 1 to 64 lower case letters, digits, '.', "
            "'_', '@' or '-', and starts with a letter or a digit: "
            "{!r}".format(name))
    if name == "mast":
        # The name of MAST itself in the jobs (mast.jobs.auth.SYSTEM)
        raise InvalidName("mast is the name of MAST itself, not of a user")
    return name


def _check_groups(groups):
    """Return the names of the groups `groups` (a name or several),
    which must exist. Raises `mast.permissions.UnknownName`."""
    # Imported here: mast.permissions imports this module
    from mast import permissions
    if isinstance(groups, str):
        groups = [groups]
    groups = list(dict.fromkeys(groups or ()))
    for group in groups:
        permissions.get_group(group)
    return groups


def _join(name, groups):
    from mast import permissions
    for group in groups:
        permissions.add_member(group, name)


def _require(session, name):
    user = session.scalars(
        select(User).where(User.name == normalize(name))).first()
    if user is None:
        raise UserNotFound(name)
    return user


def add(name, password, groups=(), temporary=True):
    """
    _function_: `mast.auth.users.add(name, password, groups=(),
    temporary=True)`

    Add a user and return its `UserInfo`. The password is temporary
    unless `temporary` is False: the user must choose a new one at the
    first login.

    Raises `InvalidName`, `UserExists`, `mast.permissions.UnknownName`
    or `mast.auth.passwords.WeakPassword`.

    Parameters:

    * `name`: The name of the user. It is kept in lower case.
    * `password`: The first password.
    * `groups`: The groups to put the user in (`mast groups list`): a
    name, or several.
    * `temporary`: Whether the user must choose a new password first.
    """
    name = normalize(name)
    groups = _check_groups(groups)
    passwords.check_strength(password, name)
    hashed = passwords.hash_password(password)
    with db.session() as session:
        if session.scalars(select(User.id).where(User.name == name)).first():
            raise UserExists(name)
        user = User(
            name=name, password_hash=hashed, kind=PERSON,
            disabled=False, must_change=bool(temporary), session_epoch=1,
            failed_logins=0, locked_until=None, created_at=_now(),
            last_login_at=None)
        session.add(user)
        session.flush()
        audit.record("core.user.add", "user:" + name, session=session,
                     kind=PERSON, groups=list(groups),
                     temporary=bool(temporary))
        found = UserInfo.model_validate(user)
    _join(name, groups)
    return found


def add_hashed(name, password_hash, groups=(), disabled=False,
               must_change=False):
    """
    _function_: `mast.auth.users.add_hashed(name, password_hash,
    groups=(), disabled=False, must_change=False)`

    Add a user whose password is known only by its hash
    (`mast.auth.passwords.hash_password`), as the import of a 3.x
    installation does: the user logs in with the same password. Return
    its `UserInfo`. Raises `InvalidName`, `UserExists` or
    `mast.permissions.UnknownName`.
    """
    name = normalize(name)
    groups = _check_groups(groups)
    if not isinstance(password_hash, str) or not password_hash:
        raise ValueError("A user needs the hash of a password.")
    with db.session() as session:
        if session.scalars(select(User.id).where(User.name == name)).first():
            raise UserExists(name)
        user = User(
            name=name, password_hash=password_hash, kind=PERSON,
            disabled=bool(disabled), must_change=bool(must_change),
            session_epoch=1, failed_logins=0, locked_until=None,
            created_at=_now(), last_login_at=None)
        session.add(user)
        session.flush()
        audit.record("core.user.add", "user:" + name, session=session,
                     kind=PERSON, groups=list(groups), imported=True,
                     disabled=bool(disabled))
        found = UserInfo.model_validate(user)
    _join(name, groups)
    return found


def add_service(name, groups=()):
    """
    _function_: `mast.auth.users.add_service(name, groups=())`

    Add a service account and return its `UserInfo`: an identity for
    cron jobs, scripts and services. It has no password, cannot log in
    to the web UI, and uses only tokens (`mast.auth.tokens`). It is put
    in the groups `groups`.
    """
    name = normalize(name)
    groups = _check_groups(groups)
    hashed = no_password()
    with db.session() as session:
        if session.scalars(select(User.id).where(User.name == name)).first():
            raise UserExists(name)
        user = User(
            name=name, password_hash=hashed, kind=SERVICE,
            disabled=False, must_change=False, session_epoch=1,
            failed_logins=0, locked_until=None, created_at=_now(),
            last_login_at=None)
        session.add(user)
        session.flush()
        audit.record("core.user.add", "user:" + name, session=session,
                     kind=SERVICE, groups=list(groups))
        found = UserInfo.model_validate(user)
    _join(name, groups)
    return found


def no_password():
    """The hash of a password that nobody knows: no password works."""
    import secrets as _secrets
    return passwords.hash_password(_secrets.token_urlsafe(48))


def new_sso(session, name, issuer, subject, groups):
    """The new `User` of single sign-on, in the transaction `session`,
    for `mast.auth.sso`: the name is checked there."""
    user = User(
        name=name, kind=PERSON, password_hash=no_password(),
        disabled=False, must_change=False, session_epoch=1, failed_logins=0,
        locked_until=None, created_at=_now(), last_login_at=None,
        sso_issuer=issuer, sso_subject=subject, sso_groups=list(groups))
    session.add(user)
    session.flush()
    audit.record("core.user.add", "user:" + name, session=session,
                 principal="mast", kind=PERSON, via="sso", issuer=issuer)
    return user


# [sso] login_days of sso.conf
LOGIN_DAYS = 7


def login_days():
    """
    _function_: `mast.auth.users.login_days()`

    The days after the last login of a user of single sign-on at which
    their tokens and schedules stop (`login_days` in `sso.conf`).
    """
    from mast.config import get_config
    try:
        found = int(get_config("sso.conf").get("sso", "login_days"))
    except Exception:
        return LOGIN_DAYS
    return min(max(found, 1), 365)


def lapsed(info, now=None):
    """
    _function_: `mast.auth.users.lapsed(info, now=None)`

    Why nobody may act for the user of `info` (a `UserInfo`) until they
    log in again, or None: a user of single sign-on who did not log in
    for `login_days`. The identity provider does not tell MAST when
    somebody leaves; they can then no longer log in.
    """
    if not info.sso:
        return None
    age = (now or _now()) - (info.last_login_at or info.created_at)
    # A day is the least: most often, no file is read
    if age <= timedelta(days=1):
        return None
    days = login_days()
    if age <= timedelta(days=days):
        return None
    return "{} did not log in with single sign-on for {} days".format(
        info.name, days)


def set_password(name, password, temporary=False):
    """
    _function_: `mast.auth.users.set_password(name, password,
    temporary=False)`

    Give a user a new password. This logs out every session of the
    user, revokes the tokens of the user (of mast login: whoever knew
    the old password could have made one), and ends a lock after failed
    logins.

    Parameters:

    * `name`: The name of the user.
    * `password`: The new password.
    * `temporary`: If True, the user must choose a new password at
    the next login.
    """
    return _set_password(name, password, temporary, "core.user.set-password")


def _set_password(name, password, temporary, action):
    passwords.check_strength(password, normalize(name))
    hashed = passwords.hash_password(password)
    with db.session() as session:
        user = _require(session, name)
        if user.sso_issuer is not None:
            raise SsoUser(user.name)
        audit.record(action, "user:" + user.name, session=session,
                     temporary=bool(temporary))
        user.password_hash = hashed
        user.must_change = bool(temporary)
        user.failed_logins = 0
        user.locked_until = None
        user.session_epoch += 1
        if user.kind == PERSON:
            # A service account has no password; its token is how it
            # logs in
            now = datetime.now(timezone.utc)
            for token in session.scalars(select(ApiToken).where(
                    ApiToken.user_id == user.id,
                    ApiToken.revoked_at.is_(None))):
                token.revoked_at = now
        return UserInfo.model_validate(user)


def change_password(name, current, password):
    """
    _function_: `mast.auth.users.change_password(name, current,
    password)`

    A user changes their own password. `current` must be the password
    that they have now: a wrong one counts as a failed login and
    raises `LoginFailed`. Returns the `UserInfo` with the new session
    epoch.
    """
    if current == password:
        raise passwords.WeakPassword(
            "The new password must not be the same as the old one.")
    passwords.check_strength(password, normalize(name))
    authenticate(name, current, _purpose="change-password")
    return _set_password(name, password, False, "core.user.change-password")


def disable(name):
    """
    _function_: `mast.auth.users.disable(name)`

    Stop a user from logging in, and log out every session of the
    user. The user and the jobs of the user stay.
    """
    with db.session() as session:
        user = _require(session, name)
        audit.record("core.user.disable", "user:" + user.name,
                     session=session)
        user.disabled = True
        user.session_epoch += 1
        return UserInfo.model_validate(user)


def enable(name):
    """
    _function_: `mast.auth.users.enable(name)`

    Let a disabled user log in again.
    """
    with db.session() as session:
        user = _require(session, name)
        audit.record("core.user.enable", "user:" + user.name,
                     session=session)
        user.disabled = False
        return UserInfo.model_validate(user)


def unlock(name):
    """
    _function_: `mast.auth.users.unlock(name)`

    End the lock of a user that failed to log in `MAX_FAILURES` times,
    and count their failures from 0. Does nothing to a user who is not
    locked. Anyone can lock any user by typing a wrong password: this is
    the way back in before `LOCK_MINUTES` end, also for the admin
    (`mast users unlock` on the MAST host).
    """
    with db.session() as session:
        user = _require(session, name)
        audit.record("core.user.unlock", "user:" + user.name,
                     session=session, was_locked=is_locked(
                         UserInfo.model_validate(user)))
        user.failed_logins = 0
        user.locked_until = None
        return UserInfo.model_validate(user)


def is_locked(info, now=None):
    """
    _function_: `mast.auth.users.is_locked(info, now=None)`

    Whether the user of the `UserInfo` `info` is locked now.
    """
    until = info.locked_until
    if until is None:
        return False
    if until.tzinfo is None:
        until = until.replace(tzinfo=timezone.utc)
    return until > (now or _now())


def new_epoch(user_id):
    """
    _function_: `mast.auth.users.new_epoch(user_id)`

    Log out every session of a user, for example at a logout. Returns
    the `UserInfo`, or None if there is no such user.
    """
    with db.session() as session:
        user = session.get(User, user_id)
        if user is None:
            return None
        user.session_epoch += 1
        return UserInfo.model_validate(user)


def delete(name):
    """
    _function_: `mast.auth.users.delete(name)`

    Remove a user. The jobs that the user submitted stay, with the
    name of the user.
    """
    with db.session() as session:
        user = _require(session, name)
        audit.record("core.user.delete", "user:" + user.name,
                     session=session, kind=user.kind)
        session.delete(user)


def get(name):
    """
    _function_: `mast.auth.users.get(name)`

    Return the `UserInfo` of a user. Raises `UserNotFound`.
    """
    with db.session(write=False) as session:
        return UserInfo.model_validate(_require(session, name))


def get_by_id(user_id):
    """
    _function_: `mast.auth.users.get_by_id(user_id)`

    Return the `UserInfo` of the user with the id `user_id`, or None.
    """
    with db.session(write=False) as session:
        user = session.get(User, user_id)
        return None if user is None else UserInfo.model_validate(user)


def list_users():
    """
    _function_: `mast.auth.users.list_users()`

    Return every user, by name, as a list of `UserInfo`.
    """
    with db.session(write=False) as session:
        return [UserInfo.model_validate(user) for user in
                session.scalars(select(User).order_by(User.name))]


def any_users():
    """
    _function_: `mast.auth.users.any_users()`

    Return True if there is at least one user.
    """
    with db.session(write=False) as session:
        return bool(session.scalar(select(func.count(User.id))))


_dummy_hash = None


def _login_event(session, name, reason, purpose):
    """Record a login (`core.login`): ok, or failed with its reason. A
    failure is not of the user that was named: anyone can type a name."""
    detail = {"reason": reason} if reason else {}
    if purpose:
        detail["purpose"] = purpose
    audit.record(
        "core.login", "user:" + (name or "?"),
        audit.FAILED if reason else audit.OK, session=session,
        principal=name if not reason else "anonymous", **detail)


def _dummy():
    # The hash that a login for an unknown user is checked against, so
    # that it takes as long as a login for a user who exists
    global _dummy_hash
    if _dummy_hash is None or passwords.needs_rehash(_dummy_hash):
        _dummy_hash = passwords.hash_password("not the password of anyone")
    return _dummy_hash


def authenticate(name, password, now=None, _purpose=None):
    """
    _function_: `mast.auth.users.authenticate(name, password, now=None)`

    Check a login. Return the `UserInfo` of the user if `password` is
    the password of the user, and the user is neither disabled nor
    locked. Otherwise raise `LoginFailed`.

    The password is checked in every case, so that a login for an
    unknown, disabled or locked user takes as long as any other.

    A failed login counts against the user. The `MAX_FAILURES`th
    failure in a row locks the user for `LOCK_MINUTES` minutes. A good
    login sets the count back to 0, and stores a new hash if the old
    one was made with weaker parameters.

    Parameters:

    * `name`: The name that the user typed.
    * `password`: The password that the user typed.
    * `now`: The time, for tests.
    """
    now = now or _now()
    try:
        name = normalize(name)
    except InvalidName:
        passwords.verify_password(password, _dummy())
        # Not the name that was typed: it may be a password
        _login_event(None, None, "unknown", _purpose)
        raise LoginFailed("unknown")
    # 1. Read the user. The password is checked outside of any
    # transaction: scrypt takes a while, and on SQLite a write
    # transaction holds the lock of the whole database
    with db.session(write=False) as session:
        user = session.scalars(select(User).where(User.name == name)).first()
        stored = None if user is None else user.password_hash
    # 2. Check the password, and make the new hash if it needs one
    good = passwords.verify_password(password,
                                     _dummy() if stored is None else stored)
    rehashed = passwords.hash_password(password) \
        if good and stored is not None and passwords.needs_rehash(stored) \
        else None
    # 3. Apply the outcome to the user as it is now
    info = None
    with db.session() as session:
        # FOR UPDATE: on PostgreSQL, failures at the same time wait for
        # each other and add up (SQLite has one writer)
        user = None if stored is None else session.scalars(
            select(User).where(User.name == name).with_for_update()).first()
        if user is None:
            failure = LoginFailed("unknown")
        else:
            failure = None
            if user.disabled:
                failure = LoginFailed("disabled")
            elif user.kind == SERVICE:
                failure = LoginFailed("service")
            elif user.sso_issuer is not None:
                failure = LoginFailed("sso")
            elif user.locked_until is not None and user.locked_until > now:
                failure = LoginFailed("locked")
            elif good and user.password_hash != stored:
                # The password changed while it was checked: the old one
                # does not log in, and it is not counted as a failure
                failure = LoginFailed("password")
            elif not good:
                if user.locked_until is not None:
                    # The lock is over: count again from the start
                    user.locked_until = None
                    user.failed_logins = 0
                # The count as it is now: failures at the same time add up
                user.failed_logins += 1
                if user.failed_logins >= MAX_FAILURES:
                    user.failed_logins = 0
                    user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
                    failure = LoginFailed("locked-now")
                else:
                    failure = LoginFailed("password")
            else:
                user.failed_logins = 0
                user.locked_until = None
                user.last_login_at = now
                if rehashed is not None:
                    user.password_hash = rehashed
                info = UserInfo.model_validate(user)
        _login_event(session, name,
                     failure.reason if failure is not None else None,
                     _purpose)
        if failure is not None and failure.reason == "locked-now":
            audit.record("core.user.lock", "user:" + name, session=session,
                         principal="mast", minutes=LOCK_MINUTES,
                         failures=MAX_FAILURES)
    # The session commits the count of failures before the error
    if failure is not None:
        raise failure
    return info
