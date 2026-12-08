# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.auth.sso`

Single sign-on: people log in to the web UI with an identity provider
(docs/design/mast-sso.md). `mast.auth.oidc` talks to the provider; this
module has the settings (`sso.conf`), which group of the provider gives
which group of MAST, and the accounts.

* **Who gets an account.** Someone who is in a group of the provider
that is mapped to a group of MAST, at their first login.
* **Who they are.** The issuer and the subject (`sub`) of the provider,
which never change; not their name. A login never takes an account that
someone else has: a local user or a service account of the same name
stays as it is, and the login is refused. Only an admin can let the next
login of a name at the provider take a local account (`allow_link`).
* **Their groups** are those that the mapping gives, from the groups that
the provider sent at their last login. Nobody changes them by hand. A
change to the mapping applies at once.
* **When they leave**, the provider does not tell MAST. Their tokens and
schedules stop `login_days` after their last login
(`mast.auth.users.lapsed`), and work again after the next.
* **The local users stay**, so an admin can log in when the provider
cannot be reached.
"""
import os
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from mast import audit
from mast.auth import oidc, users
from mast.auth.models import SsoGroupMap, User
from mast.auth.oidc import OidcError, Unreachable
from mast.jobs import db

__all__ = ["Settings", "SsoError", "Refused", "settings", "enabled",
           "secret", "secret_path", "set_secret", "Mapping", "mappings",
           "add_mapping", "remove_mapping", "allow_link", "cancel_link", "LINK_DAYS",
           "sign_in", "finish", "check",
           "CALLBACK"]

CALLBACK = "/login/sso/callback"
# Names that the audit trail and the jobs use for something else
_RESERVED = frozenset(("anonymous", "unknown", "local", "system"))
# The most groups of the provider that an event of the audit trail names
_SHOWN = 50


class SsoError(Exception):
    """Single sign-on is not set up, or not correctly. The message says
    what to change."""


class Refused(Exception):
    """
    _class_: `mast.auth.sso.Refused`

    The provider knows the person, and MAST does not let them in. The
    message is for them; `reason` is for the log: `no-group`,
    `name-taken`, `bad-name`, `too-many-groups` or `disabled`.
    """

    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class Settings(object):
    """
    _class_: `mast.auth.sso.Settings`

    `[sso]` of `sso.conf`, checked.
    """
    issuer: str
    client_id: str
    url: str
    name: str = "single sign-on"
    scopes: str = "openid profile"
    username_claim: str = "preferred_username"
    groups_claim: str = "groups"
    ca_file: str = ""

    @property
    def redirect_uri(self):
        """The URL of MAST that the provider sends the browser back to."""
        return self.url + CALLBACK


def _conf():
    from mast.config import get_config
    config = get_config("sso.conf")
    # raw: a % in a value is a %
    return dict(config.items("sso", raw=True)) \
        if config.has_section("sso") else {}


def enabled():
    """
    _function_: `mast.auth.sso.enabled()`

    Whether `sso.conf` turns single sign-on on.
    """
    return _conf().get("enabled", "").strip().lower() in (
        "1", "true", "yes", "on", "y", "t")


def settings():
    """
    _function_: `mast.auth.sso.settings()`

    The `Settings`. Raises `SsoError` if one is missing or not valid.
    """
    conf = {key: value.strip() for key, value in _conf().items()}
    for name in ("issuer", "client_id", "url"):
        if not conf.get(name):
            raise SsoError("{0} is not set in sso.conf: mast config set -f "
                           "sso -s sso -o {0} -v VALUE".format(name))
    try:
        oidc.check_url(conf["issuer"], "issuer in sso.conf")
        oidc.check_url(conf["url"], "url in sso.conf")
    except OidcError as exc:
        raise SsoError(str(exc))
    if "openid" not in conf.get("scopes", "openid").split():
        raise SsoError("scopes in sso.conf must have openid.")
    if conf.get("ca_file"):
        from mast.config import MAST_HOME
        conf["ca_file"] = os.path.join(MAST_HOME, conf["ca_file"])
        if not os.path.isfile(conf["ca_file"]):
            raise SsoError("ca_file in sso.conf is not a file: {}".format(
                conf["ca_file"]))
    conf["url"] = conf["url"].rstrip("/")
    known = Settings.__dataclass_fields__
    return Settings(**{key: value for key, value in conf.items()
                       if key in known and value})


def secret_path():
    """
    _function_: `mast.auth.sso.secret_path()`

    The file of the client secret: `etc/local/sso-client.secret`.
    """
    from mast.config import MAST_HOME
    return os.path.join(MAST_HOME, "etc", "local", "sso-client.secret")


def secret():
    """
    _function_: `mast.auth.sso.secret()`

    The secret that the provider gave MAST. Raises `SsoError`.
    """
    try:
        with open(secret_path(), encoding="ascii") as fin:
            found = fin.read().strip()
    except (OSError, UnicodeDecodeError):
        found = ""
    if not found:
        raise SsoError("MAST has no client secret, or cannot read it: mast "
                       "sso set-secret writes it to {}.".format(
                           secret_path()))
    return found


def set_secret(value):
    """
    _function_: `mast.auth.sso.set_secret(value)`

    Keep the client secret `value` in `secret_path()`, readable only by
    its owner.
    """
    from mast.auth.identity import write_token
    value = (value or "").strip()
    if not value or not value.isascii() or not value.isprintable():
        raise SsoError("A client secret is one line of ASCII characters.")
    write_token(secret_path(), value)
    audit.record("core.sso.set-secret", "sso:client")


# The groups
# ==========


@dataclass(frozen=True)
class Mapping(object):
    """
    _class_: `mast.auth.sso.Mapping`

    Who is in `provider_group` at the provider is in `group` of MAST.
    """
    id: int
    provider_group: str
    group: str

    def json(self):
        return {"id": self.id, "provider_group": self.provider_group,
                "group": self.group}


def _mappings(session):
    from mast.permissions.models import UserGroup
    return [Mapping(*row) for row in session.execute(
        select(SsoGroupMap.id, SsoGroupMap.provider_group, UserGroup.name)
        .join(UserGroup, UserGroup.id == SsoGroupMap.group_id)
        .order_by(SsoGroupMap.provider_group, UserGroup.name))]


def mappings():
    """
    _function_: `mast.auth.sso.mappings()`

    Every `Mapping`, by the group of the provider.
    """
    with db.session(write=False) as session:
        return _mappings(session)


def _apply(session, user, principal=None):
    """Put the user of single sign-on `user` in exactly the groups that
    the mapping gives them. `principal` is who does it in the audit trail:
    MAST itself at a login, otherwise the admin who changes the
    mapping."""
    from mast.permissions.models import GroupMember, UserGroup
    session.flush()
    given = set(user.sso_groups or ())
    wanted = {m.group for m in _mappings(session)
              if m.provider_group in given}
    ids = dict(session.execute(select(UserGroup.name, UserGroup.id)).all())
    has = {name for name, in session.execute(
        select(UserGroup.name)
        .join(GroupMember, GroupMember.group_id == UserGroup.id)
        .where(GroupMember.user_id == user.id))}
    for name in sorted(has - wanted):
        session.execute(delete(GroupMember).where(
            GroupMember.group_id == ids[name],
            GroupMember.user_id == user.id))
        audit.record("core.group.remove-member", "group:" + name,
                     session=session, principal=principal, user=user.name,
                     via="sso")
    for name in sorted(wanted - has):
        session.add(GroupMember(group_id=ids[name], user_id=user.id))
        audit.record("core.group.add-member", "group:" + name,
                     session=session, principal=principal, user=user.name,
                     via="sso")
    session.flush()


def _apply_all(session):
    for user in session.scalars(select(User).where(
            User.sso_issuer.is_not(None)).order_by(User.id)).all():
        _apply(session, user)


def add_mapping(provider_group, group):
    """
    _function_: `mast.auth.sso.add_mapping(provider_group, group)`

    Who is in `provider_group` at the provider is in the group `group` of
    MAST: at once if they have an account, otherwise from their first
    login. `provider_group` is exactly what the provider sends (a name, a
    path, or an id), upper and lower case too. Return the `Mapping`.
    Raises `mast.permissions.PermissionError`.
    """
    from mast import permissions
    provider_group = (provider_group or "").strip()
    if not 1 <= len(provider_group) <= 255 or \
            not provider_group.isprintable():
        raise permissions.PermissionError(
            "A group of the identity provider has 1 to 255 characters.")
    permissions.sync_plugin_groups()
    with db.session() as session:
        group_id = permissions._group(session, group).id
        if session.scalars(select(SsoGroupMap.id).where(
                SsoGroupMap.provider_group == provider_group,
                SsoGroupMap.group_id == group_id)).first():
            raise permissions.NameTaken("{} already gives the group {}."
                                        .format(provider_group, group))
        record = SsoGroupMap(provider_group=provider_group,
                             group_id=group_id)
        session.add(record)
        session.flush()
        audit.record("core.sso.map-group", "group:" + group,
                     session=session, provider_group=provider_group)
        _apply_all(session)
        return Mapping(record.id, provider_group, group)


def remove_mapping(mapping_id):
    """
    _function_: `mast.auth.sso.remove_mapping(mapping_id)`

    Remove a mapping (its id). Who had the group of MAST only by it is
    out of that group at once. Return the `Mapping`. Raises
    `mast.permissions.UnknownName`.
    """
    from mast import permissions
    with db.session() as session:
        found = [m for m in _mappings(session) if m.id == mapping_id]
        if not found:
            raise permissions.UnknownName("There is no mapping {}.".format(
                mapping_id))
        session.execute(delete(SsoGroupMap).where(
            SsoGroupMap.id == mapping_id))
        audit.record("core.sso.unmap-group", "group:" + found[0].group,
                     session=session,
                     provider_group=found[0].provider_group)
        _apply_all(session)
        return found[0]


# A local user moves to single sign-on
# ====================================

# The days in which the person must log in
LINK_DAYS = 7


class LinkError(ValueError):
    """The account cannot move to single sign-on. The message says why."""


def _link_name(name):
    """The name at the provider, as `sso_link_name` has it."""
    return name.strip().lower() if isinstance(name, str) else ""


def allow_link(user, provider_name=None):
    """
    _function_: `mast.auth.sso.allow_link(user, provider_name=None)`

    Let the local user `user` move to single sign-on: the next login of
    the person whom the provider calls `provider_name` (by default, the
    name of the user), within `LINK_DAYS`, takes the account. It keeps its
    name, tokens, schedules and jobs. Its password stops then, and its
    groups are those that the provider gives. Return the `UserInfo`.
    Raises `LinkError` or `mast.auth.users.UserNotFound`.
    """
    with db.session() as session:
        record = users._require(session, user)
        if record.sso_issuer is not None:
            raise LinkError("{} already logs in with single sign-on.".format(
                record.name))
        if record.kind != users.PERSON:
            raise LinkError("{} is a service account: only a person logs in "
                            "with single sign-on.".format(record.name))
        if record.disabled:
            raise LinkError("{} is disabled: enable the user first.".format(
                record.name))
        name = _link_name(provider_name or record.name)
        if not 1 <= len(name) <= 255 or not name.isprintable():
            raise LinkError("A name at the identity provider has 1 to 255 "
                            "characters.")
        now = users._now()
        other = session.scalars(select(User.name).where(
            User.sso_link_name == name, User.sso_link_until > now,
            User.id != record.id)).first()
        if other:
            raise LinkError("The login of {} already takes the account {}."
                            .format(name, other))
        # They logged in before this: each login finds that account
        if session.scalars(select(User.id).where(
                User.name == name, User.sso_issuer.is_not(None))).first():
            raise LinkError(
                "{0} already logged in with single sign-on and has the "
                "account {0}. To give them the account {1} instead, delete "
                "the user {0} first (mast users delete -u {0}), then do this "
                "again.".format(name, record.name))
        record.sso_link_name = name
        record.sso_link_until = now + timedelta(days=LINK_DAYS)
        audit.record("core.sso.allow-link", "user:" + record.name,
                     session=session, provider_name=name,
                     until=record.sso_link_until)
        session.flush()
        return users.UserInfo.model_validate(record)


def cancel_link(user):
    """
    _function_: `mast.auth.sso.cancel_link(user)`

    Undo `allow_link`, before the person logged in. Return the
    `UserInfo`. Raises `LinkError` if there is nothing to undo.
    """
    with db.session() as session:
        record = users._require(session, user)
        if record.sso_link_name is None:
            raise LinkError("{} does not wait for a login with single "
                            "sign-on.".format(record.name))
        record.sso_link_name = record.sso_link_until = None
        audit.record("core.sso.cancel-link", "user:" + record.name,
                     session=session)
        session.flush()
        return users.UserInfo.model_validate(record)


def _waiting(session, name):
    """The local user whose account the login of `name` may take now, or
    None."""
    name = _link_name(name)
    if not name:
        return None
    # Locked (PostgreSQL): of two logins at once, only one takes it
    return session.scalars(select(User).where(
        User.sso_link_name == name, User.sso_link_until > users._now(),
        User.sso_issuer.is_(None), User.disabled.is_(False))
        .with_for_update()).first()


def _not_linked(session, name, has):
    """The login of `name` has the account `has` already, under another
    name than `allow_link` could see: end the approval, and record why."""
    user = _waiting(session, name)
    if user is None:
        return
    user.sso_link_name = user.sso_link_until = None
    audit.record("core.user.link-sso", "user:" + user.name, audit.FAILED,
                 session=session, principal="mast",
                 provider_name=_link_name(name),
                 reason="this person already has the account " + has)


def _linked(session, name, issuer, subject, groups):
    """The local user whom an admin let the login of `name` take, now a
    user of single sign-on, or None."""
    user = _waiting(session, name)
    if user is None:
        return None
    user.sso_issuer, user.sso_subject = issuer, subject
    user.sso_groups = groups
    user.sso_link_name = user.sso_link_until = None
    user.password_hash = users.no_password()
    user.must_change = False
    user.failed_logins, user.locked_until = 0, None
    # The sessions that the password opened end
    user.session_epoch += 1
    audit.record("core.user.link-sso", "user:" + user.name, session=session,
                 principal="mast", provider_name=_link_name(name),
                 issuer=issuer)
    return user


# The login
# =========


def finish(conf, code, verifier, nonce):
    """
    _function_: `mast.auth.sso.finish(conf, code, verifier, nonce)`

    The end of a login, with the `code` that the browser brought back:
    ask the provider who it is, and return their `UserInfo`. Raises
    `OidcError`, `SsoError` or `Refused`.
    """
    answer = oidc.exchange(conf, secret(), code, verifier)
    claims = oidc.verify(conf, answer["id_token"], nonce)
    subject = claims["sub"]
    more = claims.get("_claim_names")
    if conf.groups_claim not in claims and isinstance(more, dict) \
            and conf.groups_claim in more:
        # Entra ID, for someone in more groups than fit in a token
        _refuse(None, "too-many-groups", "You are in too many groups for "
                "the identity provider to send them. Ask an admin of MAST "
                "to have it send only the groups that are assigned to MAST.")
    if any(name not in claims for name in (conf.username_claim,
                                           conf.groups_claim)):
        # Some providers give these only there. What the ID token says
        # wins: it is signed
        claims = dict(oidc.userinfo(conf, answer.get("access_token"),
                                    subject), **claims)
    groups = claims.get(conf.groups_claim)
    if groups is None:
        groups = []
    if isinstance(groups, str):
        groups = [groups]
    if not isinstance(groups, list):
        raise OidcError("The claim {} of the identity provider is not a "
                        "list of groups.".format(conf.groups_claim))
    return sign_in(conf.issuer, subject, claims.get(conf.username_claim),
                   [g for g in groups if isinstance(g, str)])


def _event(session, name, groups, refused=None):
    detail = {"reason": refused.reason} if refused else {}
    audit.record(
        "core.login", "user:" + (name or "?"),
        audit.FAILED if refused else audit.OK, session=session,
        principal="anonymous" if refused else name, method="sso",
        provider_groups=sorted(groups)[:_SHOWN], **detail)


def _refuse(name, reason, message):
    refused = Refused(reason, message)
    _event(None, name, (), refused)
    raise refused


def sign_in(issuer, subject, name, groups):
    """
    _function_: `mast.auth.sso.sign_in(issuer, subject, name, groups)`

    Log in the person whom the provider `issuer` calls `subject`, and who
    is in `groups` there: find or make their account, and give it the
    groups of MAST that the mapping says. `name` is only for a new
    account. Return the `UserInfo`, or raise `Refused`.
    """
    from mast import permissions
    if not isinstance(subject, str) or not 1 <= len(subject) <= 255:
        raise OidcError("The identity provider gave no valid subject (sub).")
    groups = sorted(set(groups))
    permissions.sync_plugin_groups()
    try:
        info, refused = _sign_in(issuer, subject, name, groups)
    except IntegrityError:
        # Another request made the account at the same moment
        info, refused = _sign_in(issuer, subject, name, groups)
    if refused is not None:
        raise refused
    return info


def _new_name(session, name):
    """`(name, None)` for a new account, or `(name, Refused)`."""
    try:
        name = users.normalize(name if isinstance(name, str) else "")
        if name in _RESERVED:
            raise users.InvalidName(name)
    except users.InvalidName:
        return None, Refused(
            "bad-name", "The name that the identity provider gives you "
            "cannot be the name of a user of MAST. Ask an admin of MAST to "
            "check username_claim.")
    if session.scalars(select(User.id).where(User.name == name)).first():
        return name, Refused(
            "name-taken", "MAST already has another account called {}. Ask "
            "an admin of MAST.".format(name))
    return name, None


def _sign_in(issuer, subject, name, groups):
    with db.session() as session:
        user = session.scalars(select(User).where(
            User.sso_issuer == issuer, User.sso_subject == subject)).first()
        given = set(groups)
        mapped = any(m.provider_group in given for m in _mappings(session))
        refused = None
        if not mapped:
            refused = Refused(
                "no-group", "The identity provider knows you, but none of "
                "your groups there may use MAST. Ask an admin of MAST.")
        if user is not None:
            _not_linked(session, name, user.name)
            name = user.name
            # Also if they are refused: they lose what they no longer have
            user.sso_groups = groups
            _apply(session, user, "mast")
            if user.disabled:
                refused = Refused("disabled", "Your account in MAST is "
                                  "disabled. Ask an admin of MAST.")
        elif refused is None:
            user = _linked(session, name, issuer, subject, groups)
            if user is not None:
                name = user.name
                _apply(session, user, "mast")
            else:
                name, refused = _new_name(session, name)
            if user is None and refused is None:
                user = users.new_sso(session, name, issuer, subject, groups)
                _apply(session, user, "mast")
        else:
            # Only a name that a user could have: it goes to the trail
            name = _new_name(session, name)[0]
        if refused is None:
            user.last_login_at = users._now()
        _event(session, name, groups, refused)
        session.flush()
        return (None if user is None
                else users.UserInfo.model_validate(user)), refused


# The check
# =========


def check():
    """
    _function_: `mast.auth.sso.check()`

    Try what can be tried without a person: the settings, the provider
    and its keys, and whether it accepts the client id and the secret.
    Return `[(what, True, False or None if it cannot be told, detail)]`.
    """
    found = []
    try:
        conf = settings()
        found.append(("Settings", True, "sso.conf"))
        value = secret()
        found.append(("Client secret", True, "etc/local/sso-client.secret"))
        oidc.discover(conf, fresh=True)
        found.append(("Identity provider", True, conf.issuer))
        found.append(("Signing keys", True, "{} usable".format(
            len(oidc.keys(conf)))))
        # A code that cannot exist: the provider first checks the client
        status, answer = oidc.token_request(conf, value, "mast-check",
                                            "mast-check-" + "0" * 43)
        error = oidc._error_name(answer)
        good = {"invalid_grant": True, "invalid_client": False,
                "unauthorized_client": False}.get(error)
        found.append(("Client id and secret", good, {
            True: "accepted", False: "refused ({})".format(error)}.get(
                good, "cannot be told: the provider answered {} {}".format(
                    status, error))))
    except (SsoError, OidcError) as exc:
        found.append((("Settings", "Client secret", "Identity provider",
                       "Signing keys", "Client id and secret")[len(found)],
                      False, str(exc)))
        return found
    count = len(mappings())
    found.append(("Groups", count > 0, "{} mapped".format(count) if count
                  else "none is mapped, so nobody can log in: mast sso map"))
    found.append(("Turned on", enabled(), "enabled in sso.conf" if enabled()
                  else "mast config set -f sso -s sso -o enabled -v true"))
    return found
