# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Reading, exporting and checking the audit trail: `mast audit`, the
API, Admin → Audit and the group auditor (A3 of
docs/design/mast-4.1.md)."""
import contextlib
import csv
import io
import json
import os
import unittest

from sqlalchemy import text, update

from mast import audit, permissions
from mast.audit.cli import cli as audit_cli
from mast.audit.models import AuditEvent
from mast.auth import users
from mast.jobs import db
from mast.testsuite.unit.test_mast_identity import act_as
from mast.testsuite.unit.test_mast_jobs import SqliteCase
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase, fast_hashes


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = audit_cli.run(list(argv)) or 0
        except SystemExit as exc:
            code = exc.code or 0
    return code, out.getvalue(), err.getvalue()


def seed():
    with audit.acting("alice", source="web", address="10.0.0.1"):
        audit.record("core.user.add", "user:bob", groups=["viewer"])
        audit.record("core.target.add", "target:dp1")
    with audit.acting("bob", source="cli"):
        audit.record("core.permission.deny", "command:core.add-user",
                     audit.DENIED, reason="no")


class TestFind(SqliteCase):
    def setUp(self):
        super().setUp()
        db.engine()
        seed()

    def test_filters(self):
        self.assertEqual([e.object for e in audit.find()],
                         ["command:core.add-user", "target:dp1", "user:bob"])
        self.assertEqual([e.object for e in audit.find(principal="alice")],
                         ["target:dp1", "user:bob"])
        self.assertEqual([e.object for e in audit.find(action="core.user.*")],
                         ["user:bob"])
        self.assertEqual([e.object for e in audit.find(outcome="denied")],
                         ["command:core.add-user"])
        self.assertEqual([e.object for e in audit.find(source="cli")],
                         ["command:core.add-user"])
        self.assertEqual([e.object for e in audit.find(object="target:*")],
                         ["target:dp1"])
        # A _ or a % is not a wildcard
        self.assertEqual(audit.find(object="target_*"), [])
        first = audit.find(limit=1)[0]
        self.assertEqual([e.object for e in audit.find(before=first.id)],
                         ["target:dp1", "user:bob"])

    def test_get(self):
        event = audit.find(limit=1)[0]
        self.assertEqual(audit.get(event.id), event)
        with self.assertRaises(audit.UnknownEvent):
            audit.get(999999)

    def test_export_has_the_hashes_and_is_recorded(self):
        out = io.StringIO()
        self.assertEqual(audit.export(out), 3)
        lines = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([e["object"] for e in lines],
                         ["user:bob", "target:dp1", "command:core.add-user"])
        # A copy is checked against the chain
        prev = audit.GENESIS
        for event in lines:
            self.assertEqual(event["prev_hash"], prev)
            self.assertEqual(audit.digest(prev, event), event["hash"])
            prev = event["hash"]
        exported = audit.find(limit=1)[0]
        self.assertEqual((exported.action, exported.detail["count"]),
                         ("core.audit.export", 3))
        out = io.StringIO()
        self.assertEqual(audit.export(out, format="csv", principal="alice"),
                         2)
        rows = list(csv.DictReader(io.StringIO(out.getvalue())))
        self.assertEqual(json.loads(rows[0]["detail"]), {"groups": ["viewer"]})


class TestTheCommandLine(SqliteCase):
    def setUp(self):
        super().setUp()
        fast_hashes(self)
        db.engine()
        seed()

    def test_list_show_verify_and_export(self):
        code, out, err = run("list", "-a", "core.user.*")
        self.assertEqual(code, 0, err)
        self.assertIn("user:bob", out)
        self.assertNotIn("target:dp1", out)
        event = audit.find(limit=1)[0]
        code, out, err = run("show", "-i", str(event.id))
        self.assertEqual(json.loads(out)["hash"], event.hash)
        code, out, err = run("verify")
        self.assertEqual(code, 0, err)
        self.assertIn("whole: 3 events", out)
        path = os.path.join(self.tmp, "trail.jsonl")
        code, out, err = run("export", "--out", path, "-u", "alice")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(open(path).read().splitlines()), 2)
        if os.name == "posix":
            # No POSIX modes on Windows: the file has the access list of its folder
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        code, _, err = run("export", "--out", path)
        self.assertEqual(code, 1)
        self.assertIn("exists already", err)

    def test_a_broken_chain_exits_with_1(self):
        with db.session() as session:
            session.execute(update(AuditEvent).values(object="user:eve")
                            .where(AuditEvent.object == "user:bob"))
        code, _, err = run("verify")
        self.assertEqual(code, 1)
        self.assertIn("broken at the event", err)

    def test_an_auditor_reads_and_a_viewer_does_not(self):
        from mast.testsuite.unit.test_mast_auth import as_role
        users.add("audrey", PASSWORD, ["auditor"])
        users.add("vic", PASSWORD, as_role("viewer"))
        act_as(self, "audrey")
        code, out, err = run("list")
        self.assertEqual(code, 0, err)
        self.assertIn("user:bob", out)
        self.assertEqual(run("verify")[0], 0)
        act_as(self, "vic")
        code, _, err = run("list")
        self.assertNotEqual(code, 0)
        self.assertIn("read-audit", err)


class TestTheAuditorGroup(SqliteCase):
    def test_it_is_made_with_viewer(self):
        db.engine()
        group = permissions.get_group("auditor")
        self.assertEqual(set(group.sets), {"mast-auditor"})
        users.add("audrey", PASSWORD, ["auditor"])
        for command, allowed in (("core.read-audit", True),
                                 ("core.export-audit", True),
                                 ("core.list-users", True),
                                 ("core.list-jobs", True),
                                 ("core.add-user", False),
                                 ("core.set-config", False),
                                 ("core.add-target", False)):
            with self.subTest(command=command):
                decisions = permissions.check_command("audrey", command)
                self.assertEqual(all(d.allowed for d in decisions), allowed)

    def test_an_auditor_of_ones_own_is_kept(self):
        from mast.jobs import schemas
        db.engine()
        from mast.testsuite.unit.test_mast_schemas import downgrade_core
        downgrade_core("0010", db.engine())
        self.addCleanup(schemas.upgrade, db.engine())
        # As revision 0010 has it: the code of MAST needs the newest
        # tables, so the group is made with SQL
        with db.engine().begin() as connection:
            connection.execute(text(
                "INSERT INTO user_groups (name, description) "
                "VALUES ('auditor', 'ours')"))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            schemas.upgrade(db.engine())
        self.assertIn("left as it is", out.getvalue())
        self.assertEqual(permissions.get_group("auditor").description, "ours")


class TestTheWeb(WebCase):
    def setUp(self):
        super().setUp()
        db.engine()
        seed()
        users.add("audrey", PASSWORD, ["auditor"])
        users.set_password("audrey", PASSWORD)

    def test_the_page_and_the_api(self):
        self.login("audrey")
        page = self.client.get("/admin/audit?action=core.user.*")
        self.assertEqual(page.status_code, 200)
        text = page.get_data(as_text=True)
        self.assertIn("<td>user:bob</td>", text)
        self.assertNotIn("<td>target:dp1</td>", text)
        self.assertIn("Verify the chain", text)
        checked = self.client.get("/admin/audit?verify=1")
        self.assertIn("The chain is whole", checked.get_data(as_text=True))
        found = self.client.get("/api/v1/audit?principal=alice&limit=1")
        body = found.get_json()
        self.assertEqual(len(body["events"]), 1)
        self.assertIsNotNone(body["next"])
        event = body["events"][0]
        self.assertEqual(self.client.get(
            "/api/v1/audit/{}".format(event["id"])).get_json()["hash"],
            event["hash"])
        self.assertEqual(self.client.get("/api/v1/audit/999999").status_code,
                         404)
        self.assertEqual(self.client.get("/api/v1/audit?since=x").status_code,
                         422)
        self.assertTrue(self.client.get("/api/v1/audit/verify")
                        .get_json()["ok"])
        export = self.client.get("/api/v1/audit/export?format=csv")
        self.assertEqual(export.status_code, 200)
        self.assertIn("attachment", export.headers["Content-Disposition"])
        self.assertIn("user:bob", export.get_data(as_text=True))
        exported = audit.find(action="core.audit.export", limit=1)[0]
        self.assertEqual((exported.principal, exported.source),
                         ("audrey", "api"))

    def test_a_set_of_ones_own_that_only_reads_the_trail(self):
        from mast import permissions
        permissions.add_set("trail-only", [
            {"path": "mast/core/" + name, "allow": ["r", "x"]}
            for name in ("read-audit", "show-audit", "verify-audit",
                         "export-audit")])
        permissions.add_group("trail-only", sets=["trail-only"])
        users.add("tess", PASSWORD, ["trail-only"])
        users.set_password("tess", PASSWORD)
        self.login("tess")
        self.assertEqual(self.client.get("/admin/audit").status_code, 200)
        found = self.client.get("/api/v1/audit?limit=1").get_json()
        self.assertEqual(len(found["events"]), 1)
        for path in ("/api/v1/audit/{}".format(found["events"][0]["id"]),
                     "/api/v1/audit/export", "/api/v1/audit/verify"):
            self.assertEqual(self.client.get(path).status_code, 200, path)
        # The rest of Admin still needs its own permission
        self.assertEqual(self.client.get("/admin/users").status_code, 403)

    def test_a_viewer_may_not(self):
        self.login("viewer")
        self.assertEqual(self.client.get("/admin/audit").status_code, 403)
        self.assertEqual(self.client.get("/api/v1/audit").status_code, 403)
        self.assertEqual(
            self.client.get("/api/v1/audit/export").status_code, 403)


if __name__ == "__main__":
    unittest.main()
