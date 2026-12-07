# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""What the audit trail records of logins, users, tokens and
permissions (A2a of docs/design/mast-4.1.md)."""
import unittest

from sqlalchemy import select

from mast import audit, permissions
from mast.audit.models import AuditEvent
from mast.auth import tokens, users
from mast.jobs import auth as jobs_auth
from mast.jobs import db
from mast.jobs.auth import Principal
from mast.testsuite.unit.test_mast_auth import GOOD, as_role
from mast.testsuite.unit.test_mast_jobs import SqliteCase
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase, fast_hashes


def trail(prefix="core."):
    with db.session(write=False) as session:
        return [(e.action, e.object, e.outcome, e.principal, e.detail)
                for e in session.scalars(
                    select(AuditEvent).order_by(AuditEvent.id))
                if e.action.startswith(prefix)]


class Case(SqliteCase):
    def setUp(self):
        super().setUp()
        fast_hashes(self)
        db.engine()
        # The groups of the plugins are made when they are first read
        permissions.list_groups()

    def since(self, prefix="core."):
        """The events after the setUp of the test."""
        found = trail(prefix)
        start = getattr(self, "_start", 0)
        return found[start:]

    def mark(self):
        self._start = len(trail())


class TestUsers(Case):
    def test_the_life_of_a_user(self):
        self.mark()
        with audit.acting("alice", source="cli"):
            users.add("bob", GOOD)
            users.set_password("bob", GOOD + "!", temporary=True)
            users.disable("bob")
            users.enable("bob")
            users.unlock("bob")
            users.add_service("robot")
            users.delete("bob")
        self.assertEqual([e[:3] for e in self.since()], [
            ("core.user.add", "user:bob", "ok"),
            ("core.user.set-password", "user:bob", "ok"),
            ("core.user.disable", "user:bob", "ok"),
            ("core.user.enable", "user:bob", "ok"),
            ("core.user.unlock", "user:bob", "ok"),
            ("core.user.add", "user:robot", "ok"),
            ("core.user.delete", "user:bob", "ok")])
        self.assertEqual({e[3] for e in self.since()}, {"alice"})
        self.assertNotIn(GOOD, str(trail()))
        self.assertEqual(self.since()[5][4],
                         {"kind": "service", "groups": []})

    def test_a_change_that_fails_records_nothing(self):
        users.add("bob", GOOD)
        self.mark()
        with self.assertRaises(users.UserExists):
            users.add("bob", GOOD)
        with self.assertRaises(users.UserNotFound):
            users.disable("nobody")
        self.assertEqual(self.since(), [])


class TestLogins(Case):
    def setUp(self):
        super().setUp()
        users.add("bob", GOOD, temporary=False)
        self.mark()

    def test_a_login(self):
        users.authenticate("bob", GOOD)
        self.assertEqual(self.since(), [
            ("core.login", "user:bob", "ok", "bob", {})])

    def test_a_failed_login_is_not_of_the_user(self):
        with self.assertRaises(users.LoginFailed):
            users.authenticate("bob", "wrong")
        self.assertEqual(self.since(), [
            ("core.login", "user:bob", "failed", "anonymous",
             {"reason": "password"})])

    def test_an_unknown_user(self):
        with self.assertRaises(users.LoginFailed):
            users.authenticate("nobody", "x")
        # A name that no user can have may be a password: it is not kept
        with self.assertRaises(users.LoginFailed):
            users.authenticate("Hunter2 is my password", "x")
        self.assertEqual([e[1:3] + (e[4],) for e in self.since()], [
            ("user:nobody", "failed", {"reason": "unknown"}),
            ("user:?", "failed", {"reason": "unknown"})])

    def test_a_lockout(self):
        for _ in range(users.MAX_FAILURES):
            with self.assertRaises(users.LoginFailed):
                users.authenticate("bob", "wrong")
        found = self.since()
        self.assertEqual(found[-2][4], {"reason": "locked-now"})
        self.assertEqual(found[-1][:4],
                         ("core.user.lock", "user:bob", "ok", "mast"))
        with self.assertRaises(users.LoginFailed):
            users.authenticate("bob", GOOD)
        self.assertEqual(self.since()[-1][4], {"reason": "locked"})

    def test_a_change_of_ones_password(self):
        with audit.acting("bob", source="web"):
            users.change_password("bob", GOOD, GOOD + "?")
        self.assertEqual([e[:4] for e in self.since()], [
            ("core.login", "user:bob", "ok", "bob"),
            ("core.user.change-password", "user:bob", "ok", "bob")])
        self.assertEqual(self.since()[0][4], {"purpose": "change-password"})


class TestTokens(Case):
    def test_issue_and_revoke(self):
        users.add("bob", GOOD)
        self.mark()
        info, secret = tokens.issue("bob", "laptop", hours=1,
                                    principal="alice")
        tokens.revoke(info.id)
        # Revoked already: nothing changes, nothing is recorded
        tokens.revoke(info.id)
        tokens.issue("bob", "other")
        self.assertEqual(tokens.revoke_all("bob"), 1)
        found = self.since()
        self.assertEqual([e[:2] for e in found], [
            ("core.token.issue", "user:bob"),
            ("core.token.revoke", "user:bob"),
            ("core.token.issue", "user:bob"),
            ("core.token.revoke-all", "user:bob")])
        self.assertEqual(found[0][3], "alice")
        self.assertEqual(found[0][4]["token_id"], info.id)
        self.assertEqual(found[3][4], {"count": 1})
        self.assertNotIn(secret.split("_", 2)[2], str(found))


class TestPermissions(Case):
    def test_sets_groups_and_members(self):
        users.add("bob", GOOD)
        self.mark()
        with audit.acting("alice", source="web"):
            permissions.add_set("ops", [{"path": "mast/core/*",
                                         "allow": ["r"]}])
            permissions.add_rule("ops", {"path": "mast/datapower/*",
                                         "allow": ["x"]})
            permissions.add_group("team", "the team")
            permissions.grant("team", "ops")
            permissions.grant("team", "ops")
            permissions.add_member("team", "bob")
            permissions.add_member("team", "bob")
            permissions.remove_member("team", "bob")
            permissions.remove_member("team", "bob")
            permissions.revoke("team", "ops")
            permissions.update_group("team", "renamed")
            permissions.remove_group("team")
            permissions.remove_set("ops")
        found = self.since()
        self.assertEqual([e[:2] for e in found], [
            ("core.permission-set.add", "permission-set:ops"),
            ("core.permission-set.update", "permission-set:ops"),
            ("core.group.add", "group:team"),
            ("core.group.grant", "group:team"),
            ("core.group.add-member", "group:team"),
            ("core.group.remove-member", "group:team"),
            ("core.group.revoke", "group:team"),
            ("core.group.update", "group:team"),
            ("core.group.remove", "group:team"),
            ("core.permission-set.remove", "permission-set:ops")])
        update = found[1][4]
        self.assertEqual(len(update["before"]), 1)
        self.assertEqual(len(update["rules"]), 2)
        self.assertEqual(found[4][4], {"user": "bob"})


class TestThePluginGroups(SqliteCase):
    def test_a_group_that_a_plugin_brings_is_recorded(self):
        db.engine()
        with audit.acting("alice", source="web"):
            permissions.list_groups()
        found = [e for e in trail() if e[1] == "group:conformance-operator"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0][:4], ("core.group.add",
                                        "group:conformance-operator", "ok",
                                        "mast"))
        self.assertEqual(found[0][4]["plugin"], "conformance")


class TestDenials(Case):
    def setUp(self):
        super().setUp()
        users.add("vera", GOOD, as_role("viewer"))
        self.mark()

    def test_a_refused_change_is_recorded(self):
        with self.assertRaises(jobs_auth.Denied):
            jobs_auth.authorize(Principal("vera"), "core.add-user")
        found = self.since()
        self.assertEqual(found[-1][:4], ("core.permission.deny",
                                         "command:core.add-user", "denied",
                                         "vera"))
        self.assertIn("vera may not run core.add-user",
                      found[-1][4]["reason"])

    def test_a_refused_read_is_not(self):
        with self.assertRaises(jobs_auth.Denied):
            jobs_auth.authorize(Principal("vera"), "core.list-users")
        self.assertEqual(
            [e for e in self.since() if e[0] == "core.permission.deny"], [])

    def test_what_a_page_asks_is_not_a_refusal(self):
        self.assertFalse(jobs_auth.may(Principal("vera"), "core.add-user"))
        self.assertEqual(
            [e for e in self.since() if e[0] == "core.permission.deny"], [])


class TestTheWeb(WebCase):
    def test_login_and_logout_with_the_address(self):
        db.engine()
        start = len(trail())
        self.login("viewer", "wrong")
        self.login("viewer")
        self.post("/logout")
        with db.session(write=False) as session:
            found = session.scalars(select(AuditEvent).order_by(
                AuditEvent.id)).all()[start:]
        self.assertEqual(
            [(e.action, e.outcome, e.principal, e.source, e.address)
             for e in found], [
                ("core.login", "failed", "anonymous", "web", "127.0.0.1"),
                ("core.login", "ok", "viewer", "web", "127.0.0.1"),
                ("core.logout", "ok", "viewer", "web", "127.0.0.1")])
        self.assertEqual(PASSWORD in str([e.detail for e in found]), False)
        self.assertTrue(audit.verify().ok)


if __name__ == "__main__":
    unittest.main()
