# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the Targets page of the web UI (mast.web.pages.targets):
each target that a user may see, with its kind, fleets, last collection,
freshness and errors, the crypto inventory of core, and the status that
a plugin gives (Manifest.status, DataPower's from status_latest).
"""
from datetime import datetime, timedelta, timezone

from mast import permissions, registry
from mast.auth import users
from mast.crypto import writer
from mast.jobs import db
from mast.testsuite.unit.web_helpers import PASSWORD, WebCase
from mast.web.pages import targets

NOW = datetime.now(timezone.utc)


class TestTargets(WebCase):

    def setUp(self):
        super().setUp()
        registry.add("dp1", "datapower", "10.0.0.1")
        registry.add("dp2", "datapower", "10.0.0.2")
        registry.add("web1", "linux", "10.0.0.7")
        registry.fleet_add("lab", "datapower", members=["dp1", "dp2"])
        # dp1: polled now, and a crypto inventory two days old
        from mast_datapower.status.models import StatusLatest
        with db.session() as session:
            session.add(StatusLatest(
                appliance_id=registry.by_name("dp1").id, collected_at=NOW,
                ok=True, firmware="IDG.11.0.0.3", domains_total=3,
                domains_down=1, cpu_1m=12.0))
            session.add(StatusLatest(
                appliance_id=registry.by_name("dp2").id, collected_at=NOW,
                ok=False, error="ConnectionRefusedError: refused"))
        writer.write(registry.by_name("dp1").id, None, error="timed out",
                     kind="datapower", collector="datapower.config",
                     at=NOW - timedelta(days=2))
        writer.write(registry.by_name("web1").id, {
            "kind": "linux", "collector": "linux.files",
            "collected_at": NOW - timedelta(hours=1)})

    def rows(self, client=None):
        answer = (client or self.client).get("/api/v1/targets-overview")
        self.assertEqual(answer.status_code, 200, answer.get_data())
        return {r["name"]: r for r in answer.get_json()["targets"]}

    def test_what_a_viewer_sees(self):
        self.login("viewer")
        rows = self.rows()
        self.assertEqual(set(rows), {"dp1", "dp2", "web1"})
        dp1, dp2, web1 = rows["dp1"], rows["dp2"], rows["web1"]
        self.assertEqual((dp1["kind"], dp1["fleets"]), ("datapower", ["lab"]))
        # The newest of the status (now) and the inventory (2 days)
        self.assertEqual(dp1["freshness"], "fresh")
        self.assertEqual(dp1["inventory"]["freshness"], "stale")
        self.assertEqual(dp1["status"], [{
            "provider": "datapower", "ok": True,
            "summary": "IDG.11.0.0.3, 3 domains, 1 down, CPU 12%",
            "collected_at": dp1["status"][0]["collected_at"]}])
        self.assertEqual(dp1["errors"], ["crypto inventory: timed out"])
        self.assertEqual(dp2["errors"],
                         ["status: ConnectionRefusedError: refused"])
        self.assertIsNone(dp2["inventory"])
        # A Linux host: no page of a plugin, the inventory of core
        self.assertEqual((web1["kind"], web1["freshness"], web1["status"]),
                         ("linux", "fresh", []))
        self.assertEqual(web1["inventory"]["completeness"], "complete")

    def test_the_page(self):
        self.login("viewer")
        page = self.client.get("/targets").get_data(as_text=True)
        self.assertIn('data-target="web1"', page)
        self.assertIn("IDG.11.0.0.3, 3 domains, 1 down", page)
        self.assertIn('data-freshness="fresh"', page)
        # It is in the navigation of every user that may list targets
        self.assertIn('href="/targets"', page)

    def test_a_user_sees_only_their_targets(self):
        permissions.add_set("web-only", [{
            "path": "mast/core/list-targets", "allow": ["x"],
            "scope": {"targets": ["web1"]}}])
        permissions.add_group("web-only", sets=["web-only"])
        users.add("alice", PASSWORD, ["web-only"])
        users.set_password("alice", PASSWORD)
        self.login("alice")
        self.assertEqual(set(self.rows()), {"web1"})

    def test_a_user_who_may_not_list_targets(self):
        permissions.add_group("nothing")
        users.add("bob", PASSWORD, ["nothing"])
        users.set_password("bob", PASSWORD)
        self.login("bob")
        self.assertEqual(self.client.get(
            "/api/v1/targets-overview").status_code, 403)
        self.assertEqual(self.client.get("/targets").status_code, 403)

    def test_a_status_that_fails(self):
        # A plugin whose status fails is left out, the rest is shown
        from unittest import mock
        with mock.patch(
                "mast_datapower.status.summary.summary",
                side_effect=RuntimeError("broken")):
            self.login("viewer")
            rows = self.rows()
        self.assertEqual(rows["dp1"]["status"], [])
        self.assertEqual(rows["dp1"]["inventory"]["freshness"], "stale")

    def test_freshness(self):
        self.assertEqual(targets.freshness(None, NOW), "never")
        self.assertEqual(targets.freshness(
            NOW - timedelta(hours=targets.STALE_HOURS - 1), NOW), "fresh")
        self.assertEqual(targets.freshness(
            NOW - timedelta(hours=targets.STALE_HOURS + 1), NOW), "stale")
