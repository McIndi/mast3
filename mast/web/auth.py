# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.auth`

Login, logout and the change of a password in the web UI, and the
check of the session on every request.

The session is in the signed session cookie. It holds:

* `user_id` and `epoch`: The user, and the session epoch of the user
at the login. A new epoch (a new password, a new role, a disable, or
a logout) ends every session of the user.
* `login_at` and `seen_at`: When the user logged in, and when the
session was last used. A session ends `idle_minutes` after it was last
used, and `max_hours` after the login (`[auth]` in `server.conf`).
* `csrf`: The CSRF token, see `mast.web.security`.

* `sso`: While a login with single sign-on is open (`mast.auth.sso`),
what its end is checked with.

Each request loads the user again, so a change to the user takes
effect at once.

Every login, failed login, lockout and logout is logged to
`mast.web.auth.log`, with the user name and the address of the
client. A password is never logged.
"""
import collections
import hmac
import math
import secrets
import threading
import time
from urllib.parse import quote, urlsplit

import flask

from mast import audit
from mast.auth import oidc, passwords, sso, users
from mast.jobs.auth import Principal
from mast.logging import make_logger
from mast.web import security

__all__ = [
    "blueprint", "sso_settings", "session_user", "require_login", "principal",
    "IDLE_SECONDS", "MAX_SECONDS",
]

# The defaults of [auth] in server.conf
IDLE_SECONDS = 30 * 60
MAX_SECONDS = 12 * 60 * 60

# Failed logins from one address in a window, then 429 (FailureLimit)
MAX_FAILURES_PER_ADDRESS = 10
FAILURE_WINDOW = 5 * 60

# How long a login with single sign-on may take at the provider
SSO_SECONDS = 10 * 60

LOGIN_PATH = "/login"
SSO_PATH = "/login/sso"
API_PREFIX = "/api/"
PASSWORD_PATH = "/account/password"

blueprint = flask.Blueprint("auth", __name__)


def _log():
    return make_logger("mast.web.auth")


def _client():
    return flask.request.remote_addr or "unknown"


class FailureLimit(object):
    """
    _class_: `mast.web.auth.FailureLimit(max_failures, window)`

    The failed logins of each client address in this process: after
    `max_failures` in `window` seconds, the address must wait until the
    oldest of them is older than `window`. Then MAST does not check the
    password at all: no scrypt and no event in the audit trail for each
    try. Behind a reverse proxy every client has the address of the
    proxy.
    """

    def __init__(self, max_failures=MAX_FAILURES_PER_ADDRESS,
                 window=FAILURE_WINDOW, clock=time.monotonic):
        self.max_failures = max(1, int(max_failures))
        self.window = max(1, int(window))
        self.clock = clock
        self.lock = threading.Lock()
        self.failures = {}
        self.warned = {}
        self.swept = clock()

    def _sweep(self, now):
        """Forget every address whose failures are all older than the
        window, once a window: the memory follows the addresses that
        failed lately, not all that ever failed."""
        if now - self.swept < self.window:
            return
        self.swept = now
        for address in list(self.failures):
            self._recent(address, now)

    def _recent(self, address, now):
        found = self.failures.get(address)
        while found and found[0] <= now - self.window:
            found.popleft()
        if found is not None and not found:
            del self.failures[address]
            self.warned.pop(address, None)
            return None
        return found

    def wait(self, address):
        """
        _function_: `mast.web.auth.FailureLimit.wait(address)`

        The seconds that `address` must wait before it may try again, or
        0.
        """
        with self.lock:
            now = self.clock()
            found = self._recent(address, now)
            if found is None or len(found) < self.max_failures:
                return 0
            return max(1, math.ceil(found[0] + self.window - now))

    def failed(self, address):
        """
        _function_: `mast.web.auth.FailureLimit.failed(address)`

        Count a failed login of `address`. Return True the first time
        that the address reaches the limit in a window, for one warning.
        """
        with self.lock:
            now = self.clock()
            self._sweep(now)
            found = self._recent(address, now)
            if found is None:
                found = self.failures[address] = collections.deque()
            found.append(now)
            while len(found) > self.max_failures:
                found.popleft()
            if len(found) >= self.max_failures and \
                    not self.warned.get(address):
                self.warned[address] = True
                return True
            return False


def _limit():
    config = flask.current_app.config
    limit = config.get("MAST_LOGIN_LIMIT")
    if limit is None:
        limit = config["MAST_LOGIN_LIMIT"] = FailureLimit()
    return limit


def _too_many(target):
    """The login page with 429 if the client failed too often, else
    None."""
    wait = _limit().wait(_client())
    if not wait:
        return None
    minutes = max(1, math.ceil(wait / 60))
    return _login_page(target, "Too many failed logins from this address. "
                       "Wait {} minute{}.".format(
                           minutes, "" if minutes == 1 else "s"), 429)


def _count_failure():
    if _limit().failed(_client()):
        _log().warning("{} failed logins from {} in {} minutes: logins "
                       "from this address wait".format(
                           _limit().max_failures, _client(),
                           _limit().window // 60))


def _limits():
    config = flask.current_app.config
    return (config.get("MAST_IDLE_SECONDS", IDLE_SECONDS),
            config.get("MAST_MAX_SECONDS", MAX_SECONDS))


def session_user():
    """
    _function_: `mast.web.auth.session_user()`

    Return the `UserInfo` of the user of this request's session, or
    None if there is no valid session. A session that is no longer
    valid is cleared: the user was deleted or disabled, the epoch
    changed, or it was idle or open for too long. A valid session is
    marked as used now.
    """
    session = flask.session
    user_id = session.get("user_id")
    if user_id is None:
        return None
    now = time.time()
    idle, longest = _limits()
    user = users.get_by_id(user_id)
    valid = (
        user is not None
        and not user.disabled
        and not users.lapsed(user)
        and session.get("epoch") == user.session_epoch
        and now - float(session.get("seen_at") or 0) <= idle
        and now - float(session.get("login_at") or 0) <= longest)
    if not valid:
        session.clear()
        return None
    session["seen_at"] = now
    return user


def principal():
    """
    _function_: `mast.web.auth.principal()`

    Return the `mast.jobs.Principal` of the user of this request. Only
    call it in a request that `require_login` let through.
    """
    return flask.g.mast_principal


def _safe_next(target):
    """Return `target` if it is a path on this server, else `/`. A link
    to the login page must not send the user to another site after the
    login."""
    if not target or not isinstance(target, str):
        return "/"
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") \
            or target.startswith("//") or "\\" in target:
        return "/"
    return target


def _full_path():
    request = flask.request
    path = request.script_root + request.path
    if request.query_string:
        path += "?" + request.query_string.decode("latin-1")
    return path


def require_login(exempt=()):
    """
    _function_: `mast.web.auth.require_login(exempt=())`

    Return a `before_request` function that lets a request through
    only with a valid session, or, for the API, a token in the header
    `Authorization: Bearer TOKEN` (`mast.auth.tokens`). Without one, it
    redirects to the login page (302). A user who must change their password is sent to the
    page for that first. The function puts the user in `flask.g.mast_user`
    and the principal in `flask.g.mast_principal`.

    Parameters:

    * `exempt`: The endpoints that need no session (the login page).
    Static files never need one.
    """
    exempt = set(exempt)
    may_change = {"auth.password", "auth.logout", "auth.password_post"}

    def check():
        endpoint = flask.request.endpoint or ""
        if endpoint == "static" or endpoint.endswith(".static") \
                or endpoint in exempt:
            return None
        api = flask.request.path.startswith(API_PREFIX)
        header = flask.request.headers.get("Authorization", "")
        if api and header[:7].lower() == "bearer ":
            # A token of mast login or of a service account
            # (mast.auth.tokens), for scripts that use the API
            from mast.auth import tokens
            try:
                user = tokens.authenticate(header[7:].strip())
            except tokens.BadToken as exc:
                return _json_error(401, str(exc))
            if user.must_change:
                # As the web UI: nothing but a new password first
                return _json_error(
                    403, "{} must choose a new password first (in the web "
                         "UI, or mast users set-password).".format(user.name))
            flask.g.mast_user = user
            flask.g.mast_principal = Principal(user.name)
            flask.g.mast_by_token = True
            return None
        user = session_user()
        if user is None:
            if api:
                return _json_error(401, "Log in first.")
            target = _full_path() if flask.request.method == "GET" else "/"
            return flask.redirect("{}?next={}".format(
                LOGIN_PATH, quote(target, safe="/")))
        flask.g.mast_user = user
        flask.g.mast_principal = Principal(user.name)
        if user.must_change and endpoint not in may_change:
            if api:
                return _json_error(
                    403, "Change your password first, at {}.".format(
                        PASSWORD_PATH))
            return flask.redirect(PASSWORD_PATH)
        return None
    return check


def _json_error(status, message):
    return flask.jsonify({"error": message}), status


def _no_users():
    return flask.render_template("setup.html"), 503


@blueprint.route(LOGIN_PATH, methods=["GET"])
def login():
    """
    _function_: `mast.web.auth.login()`

    The login page. With no users yet, a page that says how to add the
    first admin.

    Exposed at: `/login` via GET
    """
    if not users.any_users():
        return _no_users()
    return _login_page(_safe_next(flask.request.args.get("next")))


def sso_settings():
    """
    _function_: `mast.web.auth.sso_settings()`

    The `mast.auth.sso.Settings`, or None if single sign-on is off, or not
    set up correctly: then the log says why, and the local users can
    still log in.
    """
    if not sso.enabled():
        return None
    try:
        return sso.settings()
    except sso.SsoError as exc:
        _log().error("Single sign-on is off: {}".format(exc))
        return None


def _login_page(target, error=None, status=200, username=None):
    security.csrf_token()
    conf = flask.current_app.config.get("MAST_SSO")
    return flask.render_template(
        "login.html", next=target, error=error, username=username,
        sso_name=conf.name if conf else None,
        # At the URL that the provider sends the browser back to: the
        # cookie of the login is only for that host
        sso_url=conf.url + SSO_PATH + "?next=" + quote(target, safe="/")
        if conf else None), status


@blueprint.route(LOGIN_PATH, methods=["POST"])
def login_post():
    """
    _function_: `mast.web.auth.login_post()`

    Check the user name and password of the login form. On success,
    start a new session (with a new CSRF token, so that a session that
    someone made before the login is not used after it) and go to the
    page in `next`.

    Exposed at: `/login` via POST
    """
    if not users.any_users():
        return _no_users()
    form = flask.request.form
    name = (form.get("username") or "").strip()
    target = _safe_next(form.get("next"))
    refused = _too_many(target)
    if refused is not None:
        return refused
    try:
        user = users.authenticate(name, form.get("password") or "")
    except users.LoginFailed as exc:
        _count_failure()
        if exc.reason == "locked-now":
            _log().warning("Locked the user {!r} for {} minutes after {} "
                           "failed logins, from {}".format(
                               name, users.LOCK_MINUTES, users.MAX_FAILURES,
                               _client()))
        _log().warning("Failed login for {!r} from {} ({})".format(
            name, _client(), exc.reason))
        return _login_page(target, str(exc), 401, name)
    _start_session(user)
    _log().info("Login of {} from {}".format(user.name, _client()))
    if user.must_change:
        return flask.redirect(PASSWORD_PATH)
    return flask.redirect(target)


def _start_session(user):
    session = flask.session
    session.clear()
    now = time.time()
    session["user_id"] = user.id
    session["epoch"] = user.session_epoch
    session["login_at"] = now
    session["seen_at"] = now
    security.csrf_token(new=True)


@blueprint.route(SSO_PATH, methods=["GET"])
def sso_start():
    """
    _function_: `mast.web.auth.sso_start()`

    Send the browser to the identity provider to log in. It comes back to
    `sso_callback`, and then goes to the page in `next`.

    Exposed at: `/login/sso` via GET
    """
    conf = flask.current_app.config.get("MAST_SSO")
    if conf is None:
        flask.abort(404)
    if not users.any_users():
        return _no_users()
    target = _safe_next(flask.request.args.get("next"))
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    try:
        url = oidc.authorization_url(conf, state, nonce, verifier)
    except oidc.OidcError as exc:
        return _sso_failed(exc, target)
    flask.session["sso"] = {"state": state, "nonce": nonce,
                            "verifier": verifier, "next": target,
                            "at": time.time()}
    return flask.redirect(url)


def _sso_failed(exc, target):
    """The login page with what went wrong: in full only in the log."""
    _log().error("Failed login with single sign-on from {}: {}".format(
        _client(), exc))
    if isinstance(exc, oidc.Unreachable):
        return _login_page(target, "The identity provider cannot be "
                           "reached. Try again later, or log in with a "
                           "local user.", 503)
    return _login_page(target, "The login with single sign-on failed. Try "
                       "again. If it fails again, ask an admin of MAST: the "
                       "log mast.web.auth.log says why.", 502)


@blueprint.route(sso.CALLBACK, methods=["GET"])
def sso_callback():
    """
    _function_: `mast.web.auth.sso_callback()`

    The end of a login with single sign-on: the identity provider sent
    the browser back with a code. It must be the login that this browser
    started (`state`), not long ago. On success, start a new session, as
    `login_post` does.

    Exposed at: `/login/sso/callback` via GET
    """
    conf = flask.current_app.config.get("MAST_SSO")
    if conf is None:
        flask.abort(404)
    args = flask.request.args
    # Once: a second request with the same code finds nothing
    started = flask.session.pop("sso", None)
    if not isinstance(started, dict) or not hmac.compare_digest(
            started["state"].encode("utf-8"),
            args.get("state", "").encode("utf-8")) \
            or time.time() - started["at"] > SSO_SECONDS:
        _log().warning("Refused the end of a login with single sign-on from "
                       "{}: this browser did not start it, or too long "
                       "ago".format(_client()))
        return _login_page("/", "This login took too long, or another one "
                           "was started after it. Log in again.", 400)
    target = _safe_next(started["next"])
    refused = _too_many(target)
    if refused is not None:
        return refused
    if args.get("iss", conf.issuer) != conf.issuer:
        return _sso_failed("the answer is of another issuer", target)
    if args.get("error") or not args.get("code"):
        if args.get("error") == "access_denied":
            _log().warning("The identity provider refused a login from "
                           "{}".format(_client()))
            return _login_page(target, "The identity provider did not let "
                               "you in, or you cancelled the login.", 403)
        return _sso_failed("the provider answered the error {!r}".format(
            args.get("error", "")[:64]), target)
    try:
        user = sso.finish(conf, args["code"], started["verifier"],
                          started["nonce"])
    except sso.Refused as exc:
        _count_failure()
        _log().warning("Refused login with single sign-on from {} ({})"
                       .format(_client(), exc.reason))
        return _login_page(target, str(exc), 403)
    except (oidc.OidcError, sso.SsoError) as exc:
        return _sso_failed(exc, target)
    _start_session(user)
    _log().info("Login of {} with single sign-on from {}".format(
        user.name, _client()))
    return flask.redirect(target)


@blueprint.route("/logout", methods=["POST"])
def logout():
    """
    _function_: `mast.web.auth.logout()`

    Log out: end every session of the user (a copy of the session
    cookie no longer works either), and go to the login page.

    Exposed at: `/logout` via POST
    """
    user = flask.g.mast_user
    users.new_epoch(user.id)
    audit.record("core.logout", "user:" + user.name, principal=user.name)
    flask.session.clear()
    _log().info("Logout of {} from {}".format(user.name, _client()))
    return flask.redirect(LOGIN_PATH)


@blueprint.route(PASSWORD_PATH, methods=["GET"])
def password():
    """
    _function_: `mast.web.auth.password()`

    The form to change the password of the user.

    Exposed at: `/account/password` via GET
    """
    if flask.g.mast_user.sso:
        flask.abort(404)
    return flask.render_template(
        "password.html", user=flask.g.mast_user,
        min_length=passwords.MIN_LENGTH)


@blueprint.route(PASSWORD_PATH, methods=["POST"])
def password_post():
    """
    _function_: `mast.web.auth.password_post()`

    Change the password of the user. The user types the password that
    they have now, and the new one twice. Every other session of the
    user ends; this one goes on.

    Exposed at: `/account/password` via POST
    """
    user = flask.g.mast_user
    if user.sso:
        flask.abort(404)
    form = flask.request.form
    new = form.get("new") or ""
    error = None
    if new != (form.get("confirm") or ""):
        error = "The two new passwords are not the same."
    else:
        try:
            changed = users.change_password(
                user.name, form.get("current") or "", new)
        except users.LoginFailed:
            error = "The current password is not correct."
            _log().warning("Failed change of the password of {} from {}"
                           .format(user.name, _client()))
        except passwords.WeakPassword as exc:
            error = str(exc)
    if error is not None:
        return flask.render_template(
            "password.html", user=user, error=error,
            min_length=passwords.MIN_LENGTH), 400
    flask.session["epoch"] = changed.session_epoch
    security.csrf_token(new=True)
    _log().info("{} changed their password, from {}".format(
        user.name, _client()))
    return flask.redirect("/")
