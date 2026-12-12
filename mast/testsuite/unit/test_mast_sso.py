# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Tests of single sign-on (mast.auth.oidc, mast.auth.sso, the login pages
and mast sso), with a small identity provider on this host that signs its
ID tokens, or signs them wrongly.
"""
import base64
import contextlib
import hashlib
import io
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, unquote_plus, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from mast import audit, permissions
from mast.auth import oidc, sso, tokens, users
from mast.auth.models import User
from mast.auth.sso_cli import cli as sso_cli
from mast.jobs import auth as jobs_auth
from mast.jobs import db, schedules
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase, server_conf
from mast.web.app import create_app

SECRET = "client secret+/%&"
URL = "http://localhost"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())


def jwk(key, kid, algorithm=jwt.algorithms.RSAAlgorithm, **more):
    return dict(algorithm.to_jwk(key.public_key(), as_dict=True), kid=kid,
                **more)


class Provider(object):
    """An identity provider. `claims` are of who logs in; a test changes
    `sign`, `token` or `discovery` for a provider that does wrong."""

    def __init__(self, test):
        self.claims = {"sub": "s-1", "preferred_username": "Alice",
                       "groups": ["/staff"]}
        self.userinfo = {"sub": "s-1"}
        self.discovery = {}
        self.keys = [jwk(KEY, "k1", use="sig"),
                     jwk(OTHER_KEY, "enc", use="enc")]
        self.sign = lambda claims: jwt.encode(claims, KEY, "RS256",
                                              {"kid": "k1"})
        self.codes = {}
        self.requests = []
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                provider.requests.append(self.path)
                if self.path.endswith("/openid-configuration"):
                    return self.answer(200, provider.describe())
                if self.path == "/keys":
                    return self.answer(200, {"keys": provider.keys})
                if self.path == "/userinfo" and \
                        self.headers["Authorization"] == "Bearer at":
                    return self.answer(200, provider.userinfo)
                return self.answer(404, {})

            def do_POST(self):
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(
                    self.headers["Content-Length"])).decode()).items()}
                self.answer(*provider.exchange(
                    form, self.headers.get("Authorization")))
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.issuer = "http://127.0.0.1:{}".format(
            self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        test.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def describe(self):
        return dict({"issuer": self.issuer,
                     "authorization_endpoint": self.issuer + "/authorize",
                     "token_endpoint": self.issuer + "/token",
                     "userinfo_endpoint": self.issuer + "/userinfo",
                     "jwks_uri": self.issuer + "/keys"}, **self.discovery)

    def authorize(self, url):
        """What the browser does at the provider: the query of the
        callback."""
        asked = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        code = "code-{}".format(len(self.codes))
        self.codes[code] = asked
        return {"code": code, "state": asked["state"]}

    def exchange(self, form, authorization):
        if authorization:
            pair = base64.b64decode(authorization.split()[1]).decode()
            client = tuple(unquote_plus(p) for p in pair.split(":"))
        else:
            client = (form.get("client_id"), form.get("client_secret"))
        if client != ("mast", SECRET):
            return 401, {"error": "invalid_client"}
        asked = self.codes.pop(form["code"], None)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(
            form["code_verifier"].encode()).digest()).rstrip(b"=").decode()
        if asked is None or asked["code_challenge"] != challenge or \
                asked["redirect_uri"] != form["redirect_uri"]:
            return 400, {"error": "invalid_grant"}
        now = int(time.time())
        claims = dict({"iss": self.issuer, "aud": "mast", "iat": now,
                       "exp": now + 300, "nonce": asked["nonce"]},
                      **self.claims)
        claims = {k: v for k, v in claims.items() if v is not None}
        return 200, {"id_token": self.sign(claims), "access_token": "at"}


class SsoCase(WebCase):

    def setUp(self):
        super().setUp()
        self.provider = Provider(self)
        self.conf = {"enabled": "true", "issuer": self.provider.issuer,
                     "client_id": "mast", "url": URL, "name": "Example ID"}
        for patch in (mock.patch.object(sso, "_conf", lambda: self.conf),
                      mock.patch.object(sso, "secret", lambda: SECRET)):
            patch.start()
            self.addCleanup(patch.stop)
        oidc._discovered.clear()
        self.app = create_app(server_conf())
        self.client = self.app.test_client()
        sso.add_mapping("/staff", "viewer")

    def start(self, client=None, path="/login/sso?next=/jobs"):
        answer = (client or self.client).get(path)
        self.assertEqual(answer.status_code, 302, answer.get_data(True))
        return self.provider.authorize(answer.headers["Location"])

    def sso_login(self, client=None):
        client = client or self.client
        return client.get(sso.CALLBACK, query_string=self.start(client))

    def me(self, client=None):
        answer = (client or self.client).get("/api/v1/me")
        return answer.get_json()["name"] if answer.status_code == 200 \
            else None

    def refused(self, status, text):
        answer = self.sso_login()
        self.assertEqual(answer.status_code, status)
        self.assertIn(text, answer.get_data(as_text=True))
        self.assertIsNone(self.me())
        return answer

    def age(self, name, days):
        """The last login of `name` was `days` ago."""
        with db.session() as session:
            user = session.query(User).filter_by(name=name).one()
            user.last_login_at = datetime.now(timezone.utc) - timedelta(
                days=days)


class TestLogin(SsoCase):

    def test_the_first_login_makes_the_account(self):
        answer = self.sso_login()
        self.assertEqual((answer.status_code, answer.headers["Location"]),
                         (302, "/jobs"))
        self.assertEqual(self.me(), "alice")
        found = users.get("alice")
        self.assertTrue(found.sso)
        self.assertEqual(permissions.groups_of("alice"), ["viewer"])
        events = {e.action: e for e in audit.find(limit=20)}
        login = events["core.login"]
        self.assertEqual((login.principal, login.outcome,
                          login.detail["method"]), ("alice", "ok", "sso"))
        self.assertEqual(events["core.group.add-member"].principal, "mast")
        # The next login is the same account
        self.sso_login(self.app.test_client())
        self.assertEqual(users.get("alice").id, found.id)

    def test_the_login_page(self):
        page = self.client.get("/login?next=/jobs").get_data(as_text=True)
        self.assertIn("Log in with Example ID", page)
        self.assertIn('href="http://localhost/login/sso?next=/jobs"', page)
        self.assertIn('name="password"', page)

    def test_off(self):
        for conf in ({"enabled": "false"}, {"enabled": "true"},
                     dict(self.conf, issuer="http://sso.example.com")):
            with self.subTest(conf):
                self.conf = conf
                client = create_app(server_conf()).test_client()
                self.assertNotIn("/login/sso", client.get(
                    "/login").get_data(as_text=True))
                for path in ("/login/sso", sso.CALLBACK):
                    self.assertEqual(client.get(path).status_code, 404)

    def test_next_stays_on_this_server(self):
        query = self.start(path="/login/sso?next=https://evil.example")
        self.assertEqual(self.client.get(
            sso.CALLBACK, query_string=query).headers["Location"], "/")

    def test_the_subject_decides_not_the_name(self):
        self.sso_login()
        # Renamed at the provider: the same account
        self.provider.claims["preferred_username"] = "alice.new"
        self.client = self.app.test_client()
        self.sso_login()
        self.assertEqual(self.me(), "alice")
        # Someone else with the name that alice had
        self.provider.claims.update(sub="s-2", preferred_username="alice")
        self.client = self.app.test_client()
        self.refused(403, "already has another account")

    def test_it_never_takes_a_local_account(self):
        self.provider.claims["preferred_username"] = "ADMIN"
        self.refused(403, "already has another account")
        self.assertFalse(users.get("admin").sso)
        self.assertEqual(self.login("admin").status_code, 302)

    def test_names_that_no_user_can_have(self):
        for name in ("mast", "anonymous", "a b", "", None, 7, "x" * 65):
            with self.subTest(name):
                self.provider.claims["preferred_username"] = name
                self.client = self.app.test_client()
                self.refused(403, "cannot be the name")

    def test_no_mapped_group(self):
        for groups in (["/sales"], ["/Staff"], [], None):
            with self.subTest(groups):
                self.provider.claims["groups"] = groups
                self.client = self.app.test_client()
                self.refused(403, "none of your groups")
        with self.assertRaises(users.UserNotFound):
            users.get("alice")
        event = audit.find(limit=1)[0]
        self.assertEqual((event.principal, event.outcome,
                          event.detail["reason"]),
                         ("anonymous", "failed", "no-group"))

    def test_too_many_groups_for_the_token(self):
        self.provider.claims.update(groups=None, _claim_names={
            "groups": "src1"})
        self.refused(403, "too many groups")

    def test_groups_from_userinfo(self):
        self.provider.claims["groups"] = None
        self.provider.userinfo = {"sub": "s-1", "groups": ["/staff"],
                                  "preferred_username": "other"}
        self.sso_login()
        # The name is of the ID token, which is signed
        self.assertEqual(self.me(), "alice")
        self.provider.userinfo["sub"] = "s-9"
        self.client = self.app.test_client()
        self.refused(502, "failed")

    def test_a_disabled_user(self):
        self.sso_login()
        users.disable("alice")
        self.assertIsNone(self.me())
        self.refused(403, "disabled")

    def test_the_provider_is_down(self):
        self.provider.stop()
        answer = self.client.get("/login/sso")
        self.assertEqual(answer.status_code, 503)
        self.assertIn("cannot be reached", answer.get_data(as_text=True))
        # The way in that is left
        self.assertEqual(self.login("admin").status_code, 302)


class TestAttacks(SsoCase):

    def test_a_login_that_this_browser_did_not_start(self):
        query = self.start()
        other = self.app.test_client()
        self.assertEqual(other.get(sso.CALLBACK,
                                   query_string=query).status_code, 400)
        self.assertIsNone(self.me(other))
        for state in ("", "é", "x"):
            self.start()
            self.assertEqual(self.client.get(sso.CALLBACK, query_string=dict(
                query, state=state)).status_code, 400)

    def test_the_callback_works_once(self):
        query = self.start()
        self.client.get(sso.CALLBACK, query_string=query)
        self.assertEqual(self.client.get(
            sso.CALLBACK, query_string=query).status_code, 400)

    def test_a_login_that_took_too_long(self):
        query = self.start()
        with self.client.session_transaction() as session:
            session["sso"] = dict(session["sso"], at=time.time() - 601)
        self.assertEqual(self.client.get(
            sso.CALLBACK, query_string=query).status_code, 400)

    def test_the_session_is_new(self):
        self.client.get("/login")
        before = self.token()
        self.sso_login()
        self.assertNotEqual(self.token(), before)
        with self.client.session_transaction() as session:
            self.assertNotIn("sso", session)

    def test_an_answer_of_another_issuer_or_an_error(self):
        for more, status in (({"iss": "https://evil.example"}, 502),
                             ({"error": "server_error"}, 502),
                             ({"error": "access_denied"}, 403)):
            with self.subTest(more):
                answer = self.client.get(sso.CALLBACK, query_string=dict(
                    self.start(), **more))
                self.assertEqual(answer.status_code, status)
                self.assertIsNone(self.me())

    def test_claims_that_are_refused(self):
        now = int(time.time())
        for claims in ({"aud": "other"}, {"aud": ["mast", "other"]},
                       {"azp": "other"}, {"iss": "https://evil.example"},
                       {"exp": now - 120}, {"exp": None}, {"iat": None},
                       {"iat": now + 600}, {"nonce": "x"}, {"nonce": None},
                       {"sub": None}, {"sub": ""}, {"sub": "s" * 256},
                       {"groups": {"a": 1}}):
            with self.subTest(claims):
                good = dict(self.provider.claims)
                self.provider.claims.update(claims)
                self.client = self.app.test_client()
                self.refused(502, "failed")
                self.provider.claims = good

    def test_signatures_that_are_refused(self):
        def hmac_with(secret):
            # By hand: PyJWT itself refuses to make some of these
            def sign(claims):
                import hmac

                def part(value):
                    return base64.urlsafe_b64encode(value).rstrip(b"=")
                head = part(json.dumps({"alg": "HS256",
                                        "kid": "k1"}).encode())
                body = head + b"." + part(json.dumps(claims).encode())
                return (body + b"." + part(hmac.new(
                    secret, body, hashlib.sha256).digest())).decode()
            return sign
        from cryptography.hazmat.primitives import serialization as s
        public = KEY.public_key().public_bytes(
            s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo)
        signers = {
            "another key": lambda c: jwt.encode(c, OTHER_KEY, "RS256",
                                                {"kid": "k1"}),
            "the key for encryption": lambda c: jwt.encode(
                c, OTHER_KEY, "RS256", {"kid": "enc"}),
            "an unknown key": lambda c: jwt.encode(c, KEY, "RS256",
                                                   {"kid": "k9"}),
            "none": lambda c: jwt.encode(c, None, "none", {"kid": "k1"}),
            "the client secret": hmac_with(SECRET.encode()),
            "the public key as a secret": hmac_with(public),
            "the wrong algorithm": lambda c: jwt.encode(
                c, EC_KEY, "ES256", {"kid": "k1"}),
            "no token": lambda c: "x.y.z",
        }
        for what, sign in signers.items():
            with self.subTest(what):
                self.provider.sign = sign
                self.client = self.app.test_client()
                self.refused(502, "failed")

    def test_other_keys_that_work(self):
        self.provider.keys = [jwk(EC_KEY, "e1",
                                  jwt.algorithms.ECAlgorithm)]
        self.provider.sign = lambda c: jwt.encode(c, EC_KEY, "ES256",
                                                  {"kid": "e1"})
        self.sso_login()
        self.assertEqual(self.me(), "alice")
        # A new key works at once; one key needs no kid
        self.provider.keys = [jwk(OTHER_KEY, "k2")]
        self.provider.sign = lambda c: jwt.encode(c, OTHER_KEY, "RS256")
        self.client = self.app.test_client()
        self.sso_login()
        self.assertEqual(self.me(), "alice")

    def test_a_provider_that_describes_itself_wrongly(self):
        for found in ({"issuer": self.provider.issuer + "/"},
                      {"token_endpoint": "http://sso.example.com/token"},
                      {"jwks_uri": "file:///etc/passwd"},
                      {"authorization_endpoint": None}):
            with self.subTest(found):
                oidc._discovered.clear()
                self.provider.discovery = found
                self.assertEqual(self.client.get("/login/sso").status_code,
                                 502)

    def test_the_secret_in_the_body(self):
        self.provider.discovery = {
            "token_endpoint_auth_methods_supported": ["client_secret_post"]}
        self.sso_login()
        self.assertEqual(self.me(), "alice")


class TestAccount(SsoCase):

    def test_the_provider_gives_the_groups(self):
        sso.add_mapping("/ops", "operator")
        self.provider.claims["groups"] = ["/staff", "/ops", "/else"]
        self.sso_login()
        self.assertEqual(permissions.groups_of("alice"),
                         ["operator", "viewer"])
        self.provider.claims["groups"] = ["/staff"]
        self.sso_login(self.app.test_client())
        self.assertEqual(permissions.groups_of("alice"), ["viewer"])
        # Out of every group: refused, and the open session may do nothing
        self.provider.claims["groups"] = []
        self.assertEqual(self.sso_login(self.app.test_client()).status_code,
                         403)
        self.assertEqual(permissions.groups_of("alice"), [])

    def test_a_change_of_the_mapping_applies_at_once(self):
        self.provider.claims["groups"] = ["/staff", "/ops"]
        self.sso_login()
        ops = sso.add_mapping("/ops", "operator")
        also = sso.add_mapping("/ops", "viewer")
        self.assertEqual(permissions.groups_of("alice"),
                         ["operator", "viewer"])
        sso.remove_mapping(ops.id)
        # viewer is of /staff too
        sso.remove_mapping(also.id)
        self.assertEqual(permissions.groups_of("alice"), ["viewer"])
        with self.assertRaises(permissions.UnknownName):
            sso.remove_mapping(ops.id)
        # A group that is removed takes its mappings with it
        permissions.add_group("temp")
        sso.add_mapping("/staff", "temp")
        permissions.remove_group("temp")
        self.assertEqual([m.group for m in sso.mappings()], ["viewer"])

    def test_nobody_changes_the_groups_by_hand(self):
        self.sso_login()
        for change in (lambda: permissions.add_member("admin", "alice"),
                       lambda: permissions.remove_member("viewer", "alice"),
                       lambda: permissions.set_groups("alice", ["admin"])):
            with self.assertRaisesRegex(permissions.PermissionError,
                                        "identity provider"):
                change()
        self.client = self.app.test_client()
        self.login("admin")
        self.assertEqual(self.client.patch(
            "/api/v1/users/alice", json={"groups": ["admin"]},
            headers={"X-CSRF-Token": self.token()}).status_code, 422)
        # Nothing of a change to a group is made
        self.assertEqual(self.client.patch(
            "/api/v1/groups/admin",
            json={"description": "x", "members": ["admin", "alice"]},
            headers={"X-CSRF-Token": self.token()}).status_code, 422)
        self.assertNotEqual(permissions.get_group("admin").description, "x")
        self.assertEqual(permissions.groups_of("alice"), ["viewer"])

    def test_no_password(self):
        self.sso_login()
        with self.assertRaises(users.SsoUser):
            users.set_password("alice", PASSWORD)
        with self.assertRaises(users.LoginFailed) as caught:
            users.authenticate("alice", PASSWORD)
        self.assertEqual(caught.exception.reason, "sso")
        self.assertEqual(users.get("alice").failed_logins, 0)
        self.assertEqual(self.client.get("/account/password").status_code,
                         404)
        self.assertNotIn("/account/password",
                         self.client.get("/jobs").get_data(as_text=True))

    def test_tokens_stop_without_a_login(self):
        self.sso_login()
        token = tokens.issue("alice", "script", hours=24 * 90)[1]
        self.age("alice", 6.9)
        self.assertEqual(tokens.authenticate(token).name, "alice")
        self.age("alice", 7.1)
        with self.assertRaisesRegex(tokens.BadToken, "log in"):
            tokens.authenticate(token)
        with self.assertRaises(jobs_auth.Lapsed):
            jobs_auth.user_principal("alice")
        self.assertIsNone(self.me())
        with mock.patch.object(users, "login_days", lambda: 30):
            self.assertEqual(tokens.authenticate(token).name, "alice")
        self.sso_login()
        self.assertEqual(tokens.authenticate(token).name, "alice")

    def test_local_users_and_service_accounts_do_not_lapse(self):
        users.add_service("nightly")
        for name in ("admin", "nightly"):
            self.age(name, 4000)
            self.assertIsNone(users.lapsed(users.get(name)))

    def test_a_schedule_skips_its_runs_and_goes_on(self):
        self.sso_login()
        info = mock.Mock(id=1, run_as="alice", last_job_id=None,
                         command="core.x", params={})
        info.name = "nightly"
        self.age("alice", 8)
        with mock.patch.object(schedules, "_record") as record:
            job, reason = schedules._fire(info)
        self.assertIsNone(job)
        self.assertIn("Skipped", reason)
        # Not paused (and the skip goes in the audit trail)
        record.assert_called_once_with(1, reason=reason, audit=True)
        self.sso_login()
        with mock.patch.object(schedules, "_record"), mock.patch.object(
                schedules.queue, "submit", return_value="j1"):
            self.assertEqual(schedules._fire(info), ("j1", None))

    def test_the_way_back_in_is_open(self):
        # The only admin who is left uses single sign-on
        from mast.auth import cli
        sso.add_mapping("/staff", "admin")
        self.sso_login()
        self.assertEqual(cli._somebody_manages_users(), "admin")
        users.disable("admin")
        self.assertIsNone(cli._somebody_manages_users())


class TestLink(SsoCase):
    """An admin lets a local user move to single sign-on."""

    def setUp(self):
        super().setUp()
        users.add("asmith", PASSWORD, ["operator"], temporary=False)

    def test_the_account_moves(self):
        before = users.get("asmith")
        local = self.app.test_client()
        self.login("asmith", client=local)
        token = tokens.issue("asmith", "script", hours=24)[1]
        sso.allow_link("asmith", " Alice ")
        # Nothing changes before the login
        self.assertEqual(self.me(local), "asmith")
        self.sso_login()
        self.assertEqual(self.me(), "asmith")
        found = users.get("asmith")
        self.assertEqual((found.id, found.sso, found.sso_link),
                         (before.id, True, None))
        self.assertEqual(permissions.groups_of("asmith"), ["viewer"])
        self.assertEqual(tokens.authenticate(token).name, "asmith")
        # The password and its sessions stop
        self.assertIsNone(self.me(local))
        with self.assertRaises(users.LoginFailed):
            users.authenticate("asmith", PASSWORD)
        event = audit.find(action="core.user.link-sso", limit=1)[0]
        self.assertEqual((event.principal, event.object),
                         ("mast", "user:asmith"))
        # The next login is the same account, and someone else who takes
        # the name at the provider is not
        self.client = self.app.test_client()
        self.sso_login()
        self.assertEqual(self.me(), "asmith")
        self.provider.claims["sub"] = "s-2"
        self.client = self.app.test_client()
        self.sso_login()
        self.assertEqual(self.me(), "alice")

    def test_only_the_name_that_the_admin_gave(self):
        sso.allow_link("asmith", "alice.smith@example.com")
        self.provider.claims["preferred_username"] = "asmith"
        self.refused(403, "already has another account")
        self.assertFalse(users.get("asmith").sso)

    def test_what_stops_it(self):
        def late():
            with db.session() as session:
                session.query(User).filter_by(name="asmith").one() \
                    .sso_link_until = datetime.now(
                        timezone.utc) - timedelta(minutes=1)
        self.provider.claims["preferred_username"] = "asmith"
        for stop in (late, lambda: sso.cancel_link("asmith"),
                     lambda: users.disable("asmith")):
            sso.allow_link("asmith")
            stop()
            self.client = self.app.test_client()
            self.refused(403, "already has another account")
            self.assertFalse(users.get("asmith").sso)

    def test_a_login_without_a_mapped_group_does_not_take_it(self):
        sso.allow_link("asmith", "alice")
        self.provider.claims["groups"] = ["/sales"]
        self.refused(403, "none of your groups")
        self.assertEqual(users.get("asmith").sso_link, "alice")
        self.assertEqual(permissions.groups_of("asmith"), ["operator"])

    def test_who_logged_in_before_has_an_account(self):
        self.sso_login()
        with self.assertRaisesRegex(sso.LinkError, "users delete -u alice"):
            sso.allow_link("asmith", "Alice")
        # Renamed at the provider since: only the login can tell
        self.provider.claims["preferred_username"] = "alice.new"
        sso.allow_link("asmith", "alice.new")
        self.client = self.app.test_client()
        self.sso_login()
        self.assertEqual(self.me(), "alice")
        self.assertIsNone(users.get("asmith").sso_link)
        event = audit.find(action="core.user.link-sso", limit=1)[0]
        self.assertEqual((event.outcome, event.object),
                         ("failed", "user:asmith"))
        self.assertIn("account alice", event.detail["reason"])
        # What the message says to do
        users.delete("alice")
        sso.allow_link("asmith", "alice.new")
        self.client = self.app.test_client()
        self.sso_login()
        self.assertEqual(self.me(), "asmith")

    def test_who_cannot_move(self):
        users.add_service("nightly")
        with self.assertRaisesRegex(sso.LinkError, "service"):
            sso.allow_link("nightly")
        with self.assertRaisesRegex(sso.LinkError, "does not wait"):
            sso.cancel_link("asmith")
        sso.allow_link("asmith", "alice")
        with self.assertRaisesRegex(sso.LinkError, "asmith"):
            sso.allow_link("viewer", "ALICE")
        self.sso_login()
        with self.assertRaisesRegex(sso.LinkError, "already"):
            sso.allow_link("asmith")
        users.disable("viewer")
        with self.assertRaisesRegex(sso.LinkError, "disabled"):
            sso.allow_link("viewer")

    def test_the_api(self):
        self.login("admin")
        headers = {"X-CSRF-Token": self.token()}
        path = "/api/v1/sso/links/"
        made = self.client.put(path + "asmith", headers=headers,
                               json={"provider_name": "alice"})
        self.assertEqual(made.get_json()["sso_link"], "alice")
        self.assertEqual(self.client.delete(
            path + "asmith", headers=headers).get_json()["sso_link"], None)
        self.assertEqual(self.client.delete(
            path + "asmith", headers=headers).status_code, 422)
        self.assertEqual(self.client.put(
            path + "nobody", headers=headers, json={}).status_code, 404)
        self.client = self.app.test_client()
        self.login("operator")
        self.assertEqual(self.client.put(
            path + "asmith", headers={"X-CSRF-Token": self.token()},
            json={}).status_code, 403)


class TestManage(SsoCase):

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = sso_cli.run(list(argv)) or 0
            except SystemExit as exc:
                code = exc.code or 0
        return code, out.getvalue() + err.getvalue()

    def test_commands(self):
        code, text = self.run_cli("map", "-p", "/ops", "-g", "operator")
        self.assertEqual(code, 0, text)
        code, text = self.run_cli("map", "-p", "/ops", "-g", "operator")
        self.assertIn("already gives", text)
        self.assertNotEqual(code, 0)
        self.assertIn("no group", self.run_cli(
            "map", "-p", "/ops", "-g", "nope")[1])
        text = self.run_cli("show")[1]
        self.assertIn(URL + sso.CALLBACK, text)
        found = [m for m in sso.mappings() if m.group == "operator"][0]
        self.assertIn("{}: /ops gives operator".format(found.id), text)
        self.assertEqual(self.run_cli("unmap", "-i", str(found.id))[0], 0)

    def test_check(self):
        def results():
            return {what: good for what, good, _ in sso.check()}
        self.assertEqual(set(results().values()), {True})
        with mock.patch.object(sso, "secret", lambda: "wrong"):
            self.assertIs(results()["Client id and secret"], False)
        self.provider.stop()
        self.assertEqual(results(), {"Settings": True, "Client secret": True,
                                     "Identity provider": False})
        self.conf = {}
        self.assertEqual(results(), {"Settings": False})

    def test_the_api(self):
        self.login("admin")
        found = self.client.get("/api/v1/sso").get_json()
        self.assertEqual(found["redirect_uri"], URL + sso.CALLBACK)
        self.assertNotIn(SECRET, json.dumps(found))
        made = self.post("/api/v1/sso/groups", json={
            "provider_group": "/ops", "group": "operator"})
        self.assertEqual(made.status_code, 201)
        path = "/api/v1/sso/groups/{}".format(made.get_json()["id"])
        headers = {"X-CSRF-Token": self.token()}
        self.assertEqual(self.client.delete(
            path, headers=headers).status_code, 204)
        self.assertEqual(self.client.delete(
            path, headers=headers).status_code, 404)
        self.assertEqual(self.post("/api/v1/sso/check", json={}).status_code,
                         200)
        # Nobody else
        self.client = self.app.test_client()
        self.login("operator")
        self.assertEqual(self.client.get("/api/v1/sso").status_code, 403)
        self.assertEqual(self.post("/api/v1/sso/groups", json={
            "provider_group": "/staff", "group": "admin"}).status_code, 403)

    def test_the_settings_are_not_changed_in_the_web_ui(self):
        from mast.config import settings
        self.assertTrue(settings.protected("sso.conf", "sso", "issuer"))


def test_the_secret_file(tmp_path):
    path = str(tmp_path / "sso-client.secret")
    with mock.patch.object(sso, "secret_path", lambda: path), \
            mock.patch.object(audit, "record") as record:
        try:
            sso.secret()
        except sso.SsoError as exc:
            assert "set-secret" in str(exc)
        else:
            raise AssertionError("there is no secret")
        sso.set_secret(SECRET + "\n")
        assert sso.secret() == SECRET
        assert SECRET not in repr(record.call_args)
    if os.name == "posix":
        assert os.stat(path).st_mode & 0o777 == 0o600
