# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests of the appliance index (mast_datapower.index): what it
reads of an appliance, its findings and changes, and the views of the
IBM DataPower tab that show it (Users, Groups, Checkpoints, Changes,
Findings, Crypto profiles)."""
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

from lxml import etree

from mast import registry
from mast.testsuite.unit.test_mast_jobs import SqliteCase
from mast_datapower import index, views

NS = "http://www.datapower.com/schemas/management"
CONFIG = """<env xmlns:dp="{ns}"><dp:response><dp:config>
<User name="admin"><mAdminState>enabled</mAdminState>
  <UserSummary>Administrator</UserSummary><AccessLevel>privileged</AccessLevel></User>
<User name="ops"><mAdminState>enabled</mAdminState><AccessLevel>privileged</AccessLevel></User>
<User name="reader"><AccessLevel>group-defined</AccessLevel>
  <GroupName class="UserGroup">readers</GroupName></User>
<UserGroup name="readers"><AccessPolicies>*/*/*?Access=r</AccessPolicies></UserGroup>
<UserGroup name="all"><AccessPolicies>*/*/*?Access=r+w+a+d+x</AccessPolicies>
  <AccessPolicies>*/app/*?Access=r</AccessPolicies></UserGroup>
</dp:config></dp:response></env>""".format(ns=NS)

DATA = {"users": [{"name": "admin", "access_level": "privileged",
                   "group": "", "state": "enabled", "summary": ""},
                  {"name": "ops", "access_level": "privileged",
                   "group": "", "state": "enabled", "summary": ""}],
        "groups": [{"name": "all", "state": "enabled", "summary": "",
                    "policies": ["*/*/*?Access=r+w+a+d+x"]}],
        "domains": ["app", "default", "spare"],
        "checkpoints": [{"domain": "app", "name": "before",
                         "at": "2026-12-01 10:00:00"}]}


class FakeAppliance(object):
    hostname = "dp1"
    domains = ["default", "app"]

    def get_config(self, cls, persisted=False):
        return SimpleNamespace(xml=etree.fromstring(CONFIG.encode()))

    def get_existing_checkpoints(self, domain):
        if domain == "app":
            return {"before": {"date": ["2026", "12", "01"],
                               "time": ["10", "00", "00"]}}
        return {}


class TestRead(unittest.TestCase):

    def test_it_reads_users_groups_domains_and_checkpoints(self):
        data, problems = index.read(FakeAppliance())
        self.assertEqual(problems, [])
        self.assertEqual([(u["name"], u["access_level"], u["group"])
                          for u in data["users"]],
                         [("admin", "privileged", ""),
                          ("ops", "privileged", ""),
                          ("reader", "group-defined", "readers")])
        self.assertEqual(data["groups"][1]["policies"],
                         ["*/*/*?Access=r+w+a+d+x", "*/app/*?Access=r"])
        self.assertEqual(data["checkpoints"], [
            {"domain": "app", "name": "before", "at": "2026-12-01 10:00:00"}])

    def test_a_part_that_fails_is_a_problem(self):
        appliance = FakeAppliance()
        appliance.get_existing_checkpoints = mock.Mock(
            side_effect=RuntimeError("refused"))
        data, problems = index.read(appliance)
        self.assertEqual(len(data["users"]), 3)
        self.assertIn("checkpoints of default: refused", problems)
        self.assertEqual(data["unread"], ["checkpoints/app",
                                          "checkpoints/default"])


    def test_an_error_instead_of_the_configuration_is_a_problem(self):
        # Not an empty list of users: they would look removed
        appliance = FakeAppliance()
        error = ("<env xmlns:dp='{}'><dp:response><dp:result>Authentication "
                 "failure</dp:result></dp:response></env>").format(NS)
        appliance.get_config = lambda cls, persisted=False: SimpleNamespace(
            xml=etree.fromstring(error.encode()))
        data, problems = index.read(appliance)
        self.assertEqual(data["users"], [])
        self.assertEqual(data["unread"], ["users", "groups"])
        self.assertIn("users: the appliance did not return the "
                      "configuration: Authentication failure", problems)


class TestFindingsAndChanges(unittest.TestCase):

    def test_findings(self):
        detail = {"statistics": "disabled",
                  "domains": [{"name": "app", "admin_state": "enabled"},
                              {"name": "spare", "admin_state": "enabled"},
                              {"name": "default", "admin_state": "enabled"}]}
        found = {(f["rule"], f["object"])
                 for f in index.findings(DATA, detail)}
        self.assertEqual(found, {
            ("datapower.privileged-user", "ops"),
            ("datapower.group-full-access", "all"),
            ("datapower.no-checkpoint", "spare"),
            ("datapower.statistics-off", "Statistics")})

    def test_differences(self):
        new = dict(DATA, users=DATA["users"][:1] + [
            {"name": "eve", "access_level": "privileged", "group": "",
             "state": "enabled"}],
            checkpoints=[])
        rows = index.differences(DATA, new)
        self.assertIn(("user", "eve", "added", "", "privileged - enabled"),
                      rows)
        self.assertIn(("user", "ops", "removed", "privileged - enabled", ""),
                      rows)
        self.assertIn(("checkpoint", "app/before", "removed",
                       "2026-12-01 10:00:00", ""), rows)
        self.assertEqual(index.differences(DATA, DATA), [])

    def test_what_one_snapshot_could_not_read_is_not_a_change(self):
        unread = dict(DATA, users=[], checkpoints=[],
                      unread=["users", "checkpoints/app"])
        self.assertEqual(index.differences(DATA, unread), [])
        self.assertEqual(index.differences(unread, DATA), [])
        # The rest is still compared
        changed = dict(unread, domains=["app", "default"])
        self.assertEqual(index.differences(DATA, changed),
                         [("domain", "spare", "removed", "", "")])


class TestViews(SqliteCase):

    def setUp(self):
        super().setUp()
        registry.add("dp1", "datapower", "10.0.0.1")
        registry.add("dp2", "datapower", "10.0.0.2")
        self.targets = [registry.get("dp1"), registry.get("dp2")]
        now = datetime.now(timezone.utc)
        old = dict(DATA, users=DATA["users"][:1])
        index.save(self.targets[0].id, old, [], at=now - timedelta(days=1))
        index.save(self.targets[0].id, DATA, ["groups: slow"], at=now)
        patch = mock.patch("mast.status.store.statuses", return_value=[
            {"target": "dp1", "detail": {"statistics": "enabled"}}])
        patch.start()
        self.addCleanup(patch.stop)

    def test_users_groups_and_checkpoints(self):
        found = views.users(self.targets, "")
        self.assertEqual([r["user"] for r in found.rows], ["admin", "ops"])
        self.assertIn("No index yet of dp2", found.notes[0])
        self.assertIn("dp1: groups: slow", found.notes)
        self.assertEqual(views.groups(self.targets, "").rows[0]["policies"],
                         "*/*/*?Access=r+w+a+d+x")
        self.assertEqual(views.checkpoints(self.targets, "").rows[0][
            "checkpoint"], "before")

    def test_changes_and_findings(self):
        rows = views.changes(self.targets, "").rows
        self.assertEqual([(r["what"], r["name"], r["change"]) for r in rows],
                         [("user", "ops", "added")])
        findings = views.findings(self.targets, "").rows
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual({r["rule"] for r in findings}, {
            "datapower.group-full-access", "datapower.privileged-user",
            "datapower.no-checkpoint"})

    def test_crypto_profiles_without_an_inventory(self):
        found = views.crypto_profiles(self.targets, "")
        self.assertEqual(found.rows, [])
        self.assertIn("No TLS profile", found.notes[0])

    def test_the_tab_has_the_views(self):
        self.assertEqual([v.name for v in views.VIEWS], [
            "summary", "domains", "services", "findings", "users",
            "groups", "checkpoints", "changes", "crypto-profiles",
            "objects"])

    def test_the_views_of_accounts_need_the_commands_that_read_them(self):
        # Not the status: a viewer of core alone must not see the
        # accounts and the access policies of an appliance
        requires = {v.name: v.requires for v in views.VIEWS}
        self.assertEqual(requires["users"], "datapower.list-users")
        self.assertEqual(requires["groups"], "datapower.list-groups")
        self.assertEqual(requires["checkpoints"],
                         "datapower.list-checkpoints")
        self.assertEqual(requires["findings"], "datapower.collect-index")
        self.assertEqual(requires["changes"], "datapower.collect-index")


if __name__ == "__main__":
    unittest.main()
