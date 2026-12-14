# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests of the host index of the Linux plugin (mast_linux.index): its
tables and their migration, a collection from a fake host with the root
helper and one without, a refresh after a change, the searches, the
changes between snapshots, the comparison of hosts, the rules and the
retention.
"""
import shlex
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import func, select

from mast import registry
from mast.jobs import db, schemas
from mast.jobs.models import Base
from mast.testsuite.unit.test_mast_schemas import SchemaCase
from mast.testsuite.unit.web_helpers import WebCase
from mast_linux import host as hosts
from mast_linux import index, privileged

PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "ops:x:1000:1000:Ops:/home/ops:/bin/bash\n"
          "toor:x:0:0::/root:/bin/sh\n"
          "web:x:1001:1001::/srv/web:/sbin/nologin\n")
GROUP = "root:x:0:\nwheel:x:10:ops\nops:x:1000:\nweb:x:1001:ops\n"
SHADOW = ("root\tL\t19000\t\t\n"
          "ops\tP\t19000\t99999\t\n"
          "toor\tN\t19000\t\t\n"
          "web\tL\t19000\t\t\n")
PACKAGES = ("openssl\t3.0.13-r0\tx86_64\topenssl\t1700000000\n"
            "busybox\t1.37.0-r20\tx86_64\tbusybox\t\n")
SERVICES = ("F\tsshd.service\tenabled\n"
            "U\tsshd.service\tactive\trunning\n"
            "F\tnginx.service\tenabled\n"
            "U\tnginx.service\tfailed\tfailed\n")
FIREWALL = ("backend ufw\nactive yes\nnative\nStatus: active\n"
            "Default: deny (incoming), allow (outgoing)\n"
            "To Action From\n-- ------ ----\n"
            "22/tcp ALLOW IN Anywhere\n"
            "80/tcp ALLOW IN Anywhere\n")
NETWORK = ("#arch\nx86_64\n#addr\n#route4\n#route6\n"
           "#tcp\n  sl  local_address rem_address   st\n"
           "   0: 00000000:0016 00000000:0000 0A 00000000:00000000\n"
           "   1: 00000000:0050 00000000:0000 0A 00000000:00000000\n"
           "   2: 0100007F:1538 00000000:0000 0A 00000000:00000000\n"
           "#tcp6\n#udp\n#udp6\n")


class FakeHost(object):
    """A host whose fixed operations and helper answer from dicts."""

    def __init__(self, helper=True, **helper_outputs):
        self.name = "fake"
        self.username = "ops"
        self.helper_state = {"version": privileged.VERSION or 1,
                             "users": ["ops"]} if helper else \
            {"version": None, "users": []}
        self.runs = {hosts.OPERATIONS["passwd"]: PASSWD,
                     hosts.OPERATIONS["group"]: GROUP,
                     hosts.OPERATIONS["network"]: NETWORK}
        self.helper = {"shadow-summary": SHADOW, "packages": PACKAGES,
                       "services": SERVICES, "firewall": FIREWALL,
                       "keys-list": ""}
        self.helper.update(helper_outputs)
        self.calls = []

    def run(self, operation, timeout=None):
        return self.runs[hosts.OPERATIONS[operation]]

    def exchange(self, command, data=None, timeout=None, **history):
        words = shlex.split(command)[3:]
        while words and words[0] == "-d":
            words = words[2:]
        self.calls.append(words)
        if words[0] == "keys-list" and words[1] == "ops":
            return 0, b"1\tSHA256:abc\tssh-ed25519 AAAA ops@lab\n", b""
        return 0, self.helper[words[0]].encode(), b""


class IndexCase(SchemaCase):

    def setUp(self):
        super().setUp()
        self.web1 = registry.add("web1", "linux", "10.0.0.5")
        self.web2 = registry.add("web2", "linux", "10.0.0.6")

    def snapshots(self):
        from mast_linux.models import IndexSnapshot
        with db.session(write=False) as session:
            return session.scalar(select(func.count()).select_from(
                IndexSnapshot))


class TestTables(IndexCase):

    def test_the_plugin_declares_its_tables(self):
        from mast_linux.models import TABLES
        from mast_linux.plugin import manifest
        self.assertEqual(tuple(manifest.migrations.tables), TABLES)
        self.assertFalse(set(TABLES) & schemas.CORE_TABLES)
        self.assertEqual(schemas.revisions(db.engine())["linux"], "0002")

    def test_the_migration_makes_the_tables_of_the_models(self):
        import mast_linux.models  # noqa: F401

        def ours(obj, name, type_, reflected, compare_to):
            if type_ == "table":
                return name.startswith("linux_index_")
            table = getattr(obj, "table", None)
            return table is None or table.name.startswith("linux_index_")

        with db.engine().connect() as connection:
            context = MigrationContext.configure(
                connection, opts={"include_object": ours})
            self.assertEqual(compare_metadata(context, Base.metadata), [])


class TestCollect(IndexCase):

    def test_a_host_with_the_helper(self):
        from mast_linux.models import IndexSnapshot
        host = FakeHost()
        number = index.collect(host, self.web1, job_id="j1")
        with db.session(write=False) as session:
            snapshot = session.get(IndexSnapshot, number)
            users = {u.name: u for u in snapshot.users}
            self.assertFalse(snapshot.partial)
            self.assertEqual(snapshot.job_id, "j1")
            self.assertEqual(users["ops"].password, "set")
            self.assertEqual(users["toor"].password, "empty")
            self.assertTrue(users["ops"].admin)
            self.assertEqual(users["ops"].keys, ["SHA256:abc"])
            # A user who cannot log in: its keys are not read
            self.assertIsNone(users["web"].keys)
            self.assertEqual(users["ops"].groups, ["ops", "wheel", "web"])
            self.assertEqual({p.name: p.version for p in snapshot.packages},
                             {"openssl": "3.0.13-r0",
                              "busybox": "1.37.0-r20"})
            self.assertEqual({s.name: s.state for s in snapshot.services},
                             {"sshd": "running", "nginx": "failed"})
            self.assertEqual(snapshot.firewall["backend"], "ufw")
            self.assertNotIn("native", snapshot.firewall)
            self.assertEqual(sorted(i["port"] for i in snapshot.listening),
                             [22, 80, 5432])

    def test_a_host_without_the_helper_is_partial(self):
        from mast_linux.models import IndexSnapshot
        number = index.collect(FakeHost(helper=False), self.web1)
        with db.session(write=False) as session:
            snapshot = session.get(IndexSnapshot, number)
            self.assertTrue(snapshot.partial)
            self.assertIn("packages:", snapshot.problem)
            self.assertEqual({u.password for u in snapshot.users},
                             {"unknown"})
            self.assertEqual(len(snapshot.groups), 4)
            self.assertEqual(snapshot.packages, [])
            self.assertIsNone(snapshot.firewall)
            self.assertEqual(len(snapshot.listening), 3)

    def test_a_refresh_copies_the_other_parts(self):
        from mast_linux.models import IndexSnapshot
        self.assertIsNone(index.refresh(FakeHost(), self.web1,
                                        ("packages",)))
        self.assertEqual(self.snapshots(), 0)
        index.collect(FakeHost(), self.web1)
        host = FakeHost(packages="openssl\t3.0.14-r0\tx86_64\topenssl\t\n")
        number = index.refresh(host, self.web1, ("packages",))
        self.assertEqual([c[0] for c in host.calls], ["packages"])
        with db.session(write=False) as session:
            snapshot = session.get(IndexSnapshot, number)
            self.assertEqual(snapshot.parts, "packages")
            self.assertEqual([p.version for p in snapshot.packages],
                             ["3.0.14-r0"])
            self.assertEqual(len(snapshot.users), 4)
            self.assertEqual(snapshot.firewall["backend"], "ufw")

    def test_a_refresh_after_a_change_command(self):
        from mast_linux import actions
        index.collect(FakeHost(), self.web1)
        with mock.patch.object(index, "refresh") as refresh:
            actions._refresh(object(), self.web1, ("users", "groups"))
        refresh.assert_called_once()

    def test_an_unknown_part(self):
        with self.assertRaises(ValueError):
            index.collect(FakeHost(), self.web1, ("kernels",))


class TestVersions(unittest.TestCase):

    def test_compare(self):
        for a, b, expected in (
                ("3.0.13", "3.0.13", 0),
                ("3.0.13-r0", "3.0.13", 1),
                ("3.0.9", "3.0.13", -1),
                ("1:1.0", "2.0", 1),
                ("1.0~rc1", "1.0", -1),
                ("1.0a", "1.0", 1),
                ("1.0a", "1.0.1", -1),
                ("3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3", 1)):
            with self.subTest(a=a, b=b):
                self.assertEqual(index.compare_versions(a, b), expected)
                self.assertEqual(index.compare_versions(b, a), -expected)

    def test_queries(self):
        name, test = index.package_query("openssl<3.0.13")
        self.assertEqual(name, "openssl")
        self.assertTrue(test("3.0.12-r1"))
        self.assertFalse(test("3.0.13-r0"))
        name, test = index.package_query("lib*")
        self.assertEqual(name, "lib*")
        self.assertTrue(test("anything"))
        self.assertTrue(index.package_query("a>=2")[1]("2"))
        self.assertTrue(index.package_query("a!=2")[1]("3"))
        for bad in ("", "openssl<", "<3"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                index.package_query(bad)


class TestSearches(IndexCase):

    def setUp(self):
        super().setUp()
        index.collect(FakeHost(), self.web1)
        index.collect(FakeHost(
            packages="openssl\t3.0.14-r0\tx86_64\topenssl\t\n",
            services="F\tsshd.service\tenabled\n"
                     "U\tsshd.service\tactive\trunning\n"), self.web2)

    def test_find_package(self):
        found = index.find_package(index.FindPackage(
            query="openssl<3.0.14"))
        self.assertEqual([row[:3] for row in found.rows],
                         [["web1", "openssl", "3.0.13-r0"]])
        found = index.find_package(index.FindPackage(query="openssl"))
        self.assertEqual([row[0] for row in found.rows], ["web1", "web2"])

    def test_find_package_in_given_hosts(self):
        found = index.find_package(index.FindPackage(
            query="openssl", targets=["web2"]))
        self.assertEqual([row[0] for row in found.rows], ["web2"])

    def test_find_user(self):
        found = index.find_user(index.FindUser(admin=True, name="o*"))
        self.assertEqual([row[:2] for row in found.rows],
                         [["web1", "ops"], ["web2", "ops"]])
        found = index.find_user(index.FindUser(password="empty"))
        self.assertEqual([row[1] for row in found.rows], ["toor", "toor"])

    def test_find_group(self):
        found = index.find_group(index.FindGroup(member="ops",
                                                 targets=["web1"]))
        self.assertEqual([row[1] for row in found.rows],
                         ["ops", "web", "wheel"])

    def test_find_service(self):
        found = index.find_service(index.FindService(state="failed"))
        self.assertEqual([row[:2] for row in found.rows],
                         [["web1", "nginx"]])

    def test_find_port(self):
        found = index.find_port(index.FindPort(port=80))
        self.assertEqual([row[0] for row in found.rows], ["web1", "web2"])
        self.assertEqual(found.rows[0][3:5], ["0.0.0.0", "allowed from any"])
        found = index.find_port(index.FindPort(port=5432))
        self.assertEqual(found.rows[0][3:5], ["127.0.0.1", "blocked"])
        self.assertEqual(index.find_port(index.FindPort(port=443)).rows, [])

    def test_a_host_with_no_index(self):
        registry.add("web3", "linux", "10.0.0.7")
        found = index.find_package(index.FindPackage(query="openssl"))
        self.assertNotIn("web3", [row[0] for row in found.rows])


class TestChanges(IndexCase):

    def test_changes_between_snapshots(self):
        index.collect(FakeHost(), self.web1)
        index.collect(FakeHost(
            packages="openssl\t3.0.14-r0\tx86_64\topenssl\t\n"
                     "curl\t8.0\tx86_64\tcurl\t\n"), self.web1)
        found = index.index_changes(index.IndexChanges(targets=["web1"]))
        rows = [row[1:6] for row in found.rows]
        self.assertIn(["package", "openssl", "changed", "3.0.13-r0",
                       "3.0.14-r0"], rows)
        self.assertIn(["package", "curl", "added", "", "8.0"], rows)
        self.assertIn(["package", "busybox", "removed", "1.37.0-r20", ""],
                      rows)
        self.assertEqual(len(rows), 3)

    def test_changes_since_a_date(self):
        index.collect(FakeHost(), self.web1)
        later = datetime.now(timezone.utc) + timedelta(days=1)
        with mock.patch.object(index, "_now", return_value=later):
            index.collect(FakeHost(packages=""), self.web1)
        found = index.index_changes(index.IndexChanges(
            targets=["web1"], since=(later - timedelta(hours=1))
            .strftime("%Y-%m-%dT%H:%M")))
        self.assertEqual(len(found.rows), 2)
        with self.assertRaises(ValueError):
            index.index_changes(index.IndexChanges(since="yesterday"))

    def test_compare_hosts(self):
        index.collect(FakeHost(), self.web1)
        index.collect(FakeHost(services=""), self.web2)
        found = index.compare_hosts(index.CompareHosts(baseline="web1"))
        self.assertEqual(list(found.header[4:6]), ["web1", "this host"])
        self.assertEqual(sorted(row[2] for row in found.rows),
                         ["nginx", "sshd"])
        self.assertEqual({row[3] for row in found.rows},
                         {"only on the baseline"})

    def test_compare_with_a_host_with_no_index(self):
        with self.assertRaises(ValueError):
            index.compare_hosts(index.CompareHosts(baseline="web1"))


class TestRules(IndexCase):

    def rules(self, target, **outputs):
        index.collect(FakeHost(**outputs), target)
        found = index.check_index(index.IndexParams(targets=[target.name]))
        return {(row[2], row[3]) for row in found.rows}

    def test_the_rules(self):
        found = self.rules(self.web1)
        self.assertIn(("linux.uid-zero", "toor has uid 0"), found)
        self.assertIn(("linux.empty-password", "toor has an empty password"),
                      found)
        self.assertIn(("linux.failed-service", "nginx failed"), found)
        # 80 is let in from anywhere; 22 is the SSH port of the host,
        # 5432 listens on loopback only
        self.assertEqual({f for f in found if f[0] == "linux.open-port"},
                         {("linux.open-port", "80/tcp listens on 0.0.0.0 "
                                              "(allowed from any)")})
        self.assertNotIn("linux.no-firewall", {f[0] for f in found})
        # admin_groups is empty: the rule is off
        self.assertNotIn("linux.unexpected-admin", {f[0] for f in found})

    def test_an_outdated_helper(self):
        host = FakeHost()
        host.helper_state["version"] = privileged.MIN_VERSION - 1
        index.collect(host, self.web1)
        found = index.check_index(index.IndexParams(targets=["web1"]))
        rows = [row for row in found.rows if row[2] == "linux.helper-outdated"]
        self.assertEqual(len(rows), 1, found.rows)
        self.assertEqual(rows[0][1], "high")
        self.assertIn("install-helper", rows[0][3])

    def test_a_helper_with_an_update(self):
        host = FakeHost()
        host.helper_state["version"] = privileged.MIN_VERSION
        with mock.patch.object(privileged, "VERSION",
                               privileged.MIN_VERSION + 1):
            index.collect(host, self.web1)
            found = index.check_index(index.IndexParams(targets=["web1"]))
        rules = {(row[1], row[2]) for row in found.rows}
        self.assertIn(("low", "linux.helper-update"), rules)
        self.assertNotIn("linux.helper-outdated", {r for _, r in rules})

    def test_a_current_helper_is_no_finding(self):
        found = self.rules(self.web1)
        self.assertFalse({f for f in found if f[0].startswith(
            "linux.helper-")})

    def test_no_firewall(self):
        found = self.rules(self.web1, firewall="backend nftables\nactive no\n"
                                               "native\n")
        self.assertIn(("linux.no-firewall", "no firewall is on (nftables)"),
                      found)

    def test_an_expired_password(self):
        today = int(datetime.now(timezone.utc).timestamp() // 86400)
        found = self.rules(self.web1, **{
            "shadow-summary": "ops\tP\t{}\t30\t\n".format(today - 40)})
        self.assertIn(("linux.expired-password",
                       "the password of ops expired 10 days ago"), found)

    def test_unexpected_admin(self):
        registry.update("web1", attributes={"admin_groups": "admins"})
        web1 = registry.by_name("web1")
        found = self.rules(web1)
        self.assertIn(("linux.unexpected-admin", "ops can become root "
                       "(wheel) and is in no group of admin_groups"), found)

    def test_pinned_drift_in_a_fleet(self):
        registry.fleet_add("web", "linux", members=("web1", "web2"))
        for name in ("web1", "web2"):
            registry.update(name, attributes={"pinned_packages": "openssl"})
        index.collect(FakeHost(), registry.by_name("web2"))
        found = self.rules(registry.by_name("web1"),
                           packages="openssl\t3.0.14-r0\tx86_64\t\t\n")
        self.assertIn(("linux.pinned-drift",
                       "openssl is 3.0.14-r0 here, 3.0.13-r0 on web2"),
                      found)


class TestRetention(IndexCase):

    def test_old_snapshots_go_but_the_newest(self):
        old = datetime.now(timezone.utc) - timedelta(days=200)
        with mock.patch.object(index, "_now", return_value=old):
            index.collect(FakeHost(), self.web1)
            index.collect(FakeHost(), self.web1)
            index.collect(FakeHost(), self.web2)
        index.collect(FakeHost(), self.web1)
        now = datetime.now(timezone.utc)

        def cutoff(rule):
            raise KeyError(rule)
        self.assertEqual(index.prune(now, True, cutoff, 1),
                         {index.RULE: 2})
        self.assertEqual(self.snapshots(), 4)
        self.assertEqual(index.prune(now, False, cutoff, 1),
                         {index.RULE: 2})
        # The newest of web2 stays, however old
        self.assertEqual(self.snapshots(), 2)

    def test_the_rule_of_core_when_it_knows_it(self):
        index.collect(FakeHost(), self.web1)
        now = datetime.now(timezone.utc)
        self.assertEqual(index.prune(now, False, lambda rule: None, 10), {})


class TestPage(WebCase):

    def setUp(self):
        super().setUp()
        self.web1 = registry.add("web1", "linux", "10.0.0.5")
        self.web2 = registry.add("web2", "linux", "10.0.0.6")
        index.collect(FakeHost(), self.web1)

    def view(self, name, **args):
        answer = self.client.get("/api/v1/views/linux/" + name,
                                 query_string=args)
        self.assertEqual(answer.status_code, 200, answer.get_data())
        return answer.get_json()

    def test_the_page_lists_the_views(self):
        self.login()
        text = self.client.get("/linux-index").get_data(as_text=True)
        self.assertIn('id="mast-page-help"', text)
        for name in ("summary", "findings", "users", "packages", "ports",
                     "firewall", "changes"):
            self.assertIn('data-view="linux/{}"'.format(name), text)

    def test_the_old_searches_go_to_a_view(self):
        self.login()
        answer = self.client.get("/linux-index?record=packages&q=openssl"
                                 "%3C3.0.14&search=1")
        self.assertEqual(answer.status_code, 302)
        self.assertIn("view=packages", answer.location)
        self.assertIn("q=openssl", answer.location)

    def test_remove_a_firewall_rule_as_the_command_takes_it(self):
        self.login()
        rows = self.view("firewall")["rows"]
        self.assertEqual(rows[0]["cells"]["source"], "any")
        values = [a["values"] for r in rows for a in r["actions"]]
        self.assertTrue(values)
        for found in values:
            # "any" is no source; ufw has no zone
            self.assertEqual((found["source"], found["zone"]), ("", ""))

    def test_every_row_first_then_a_search(self):
        self.login()
        everything = self.view("packages")
        self.assertGreater(len(everything["rows"]), 1)
        self.assertEqual(everything["targets"], ["web1", "web2"])
        self.assertIn("No index yet of web2", everything["notes"][0])
        found = self.view("packages", q="openssl<3.0.14")
        self.assertEqual([r["cells"]["version"] for r in found["rows"]],
                         ["3.0.13-r0"])
        bad = self.client.get("/api/v1/views/linux/packages",
                              query_string={"q": "openssl<"})
        self.assertEqual(bad.status_code, 400)

    def test_one_host_and_its_findings(self):
        self.login()
        found = self.view("findings", targets="web1")
        self.assertIn("toor has an empty password",
                      [r["cells"]["finding"] for r in found["rows"]])
        summary = self.view("summary", targets="web1")["rows"][0]["cells"]
        self.assertEqual(summary["users"], 4)
        self.assertEqual(summary["admins"].count(" ") + 1, 3)

    def test_row_actions_carry_the_row(self):
        self.login()
        found = self.view("users", targets="web1")
        commands = {a["index"]: a["command"] for a in found["actions"]}
        row = next(r for r in found["rows"] if r["cells"]["user"] == "toor")
        filled = {commands[a["index"]]: a["values"] for a in row["actions"]}
        if filled:
            self.assertEqual(filled["linux.lock-user"], {"user": "toor"})


# The commands of the plugin that write backups to var/backups (the test
# of core test_backups_are_not_in_tmp_by_default reads it); the others
# write to tmp/
BACKUPS = {"linux.backup", "linux.predeploy", "linux.deploy",
           "linux.postdeploy"}


class TestOutDirs(unittest.TestCase):

    def test_the_backups_dir_is_the_same_as_the_conformance_plugin_s(self):
        import os
        from mast.testsuite.conformance import commands
        from mast_linux import actions, backups
        self.assertEqual(os.path.normpath(backups.BACKUPS_DIR),
                         commands.BACKUPS_DIR)
        self.assertEqual(os.path.normpath(actions.OUT_DIR).split(os.sep)[0],
                         "tmp")


class TestImports(unittest.TestCase):

    def test_each_module_imports_first(self):
        # A module of commands imports commands, which imports them all:
        # none may need another that is still being imported
        import subprocess
        import sys
        for name in ("files", "accounts", "services", "backups", "netconf",
                     "index", "index_page"):
            with self.subTest(module=name):
                done = subprocess.run(
                    [sys.executable, "-c", "import mast_linux." + name],
                    capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stderr[-500:])


class TestScopes(IndexCase):
    """A search reads only the hosts that the user may run it on, also
    when no host is given, and the baseline and fleet peers too."""

    def setUp(self):
        super().setUp()
        index.collect(FakeHost(), self.web1)
        index.collect(FakeHost(
            packages="openssl\t3.0.14-r0\tx86_64\topenssl\t\n"), self.web2)
        patcher = mock.patch.object(
            index, "_may_run",
            side_effect=lambda principal, command, target:
            target.name == "web1")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_an_empty_target_list(self):
        found = index.find_package(index.FindPackage(query="openssl"))
        self.assertEqual([row[0] for row in found.rows], ["web1"])
        found = index.index_changes(index.IndexChanges())
        self.assertNotIn("web2", [row[0] for row in found.rows])

    def test_a_baseline_that_may_not_be_read(self):
        with self.assertRaises(ValueError):
            index.compare_hosts(index.CompareHosts(baseline="web2",
                                                   targets=["web1"]))

    def test_fleet_peers_that_may_not_be_read(self):
        registry.fleet_add("web", "linux", members=("web1", "web2"))
        for name in ("web1", "web2"):
            registry.update(name, attributes={"pinned_packages": "openssl"})
        found = index.check_index(index.IndexParams())
        self.assertEqual({row[0] for row in found.rows}, {"web1"})
        self.assertNotIn("linux.pinned-drift", {row[2] for row in found.rows})


class TestFirewallWalk(unittest.TestCase):

    def wall(self, rules, policy="drop"):
        return {"active": True, "policy": policy, "rules": [
            {"action": "allow", "proto": "tcp", "port": "443",
             "source": source} for source in rules]}

    def test_a_restricted_rule_then_one_for_anyone(self):
        self.assertEqual(index._let_in(self.wall(["10.0.0.0/8", "any"]),
                                       "tcp", 443),
                         (True, "allowed from any"))

    def test_a_restricted_rule_then_an_accept_policy(self):
        self.assertEqual(index._let_in(self.wall(["10.0.0.0/8"], "accept"),
                                       "tcp", 443),
                         (True, "policy accept"))

    def test_only_restricted_rules(self):
        self.assertEqual(index._let_in(self.wall(["10.0.0.0/8"]), "tcp",
                                       443),
                         (False, "allowed from 10.0.0.0/8"))


class TestViewActions(unittest.TestCase):

    def test_actions_name_real_options(self):
        from types import SimpleNamespace
        from mast.cli.params import options
        from mast.jobs import registry
        from mast_linux import views
        for view in views.VIEWS + (SimpleNamespace(actions=views.ACTIONS),):
            for action in view.actions:
                with self.subTest(action=action.command):
                    command = registry.resolve(action.command)
                    names = {s.name for s in options(command.model)}
                    self.assertLessEqual(set(action.values or {}), names)
