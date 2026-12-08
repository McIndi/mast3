# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the import of a MAST 3.x installation (mast.setup.import_v3,
step 13 of docs/design/mast-4.0.md), from a 3.x home made here: its
database at the revision 0011 (the tables that the import reads), its
key of credentials, a user, two appliances in an environment, a stored
credential and schedules. And from a home of the released 3.x, whose
appliances and environments are in files.
"""
import hashlib
import io
import json
import os
import shutil
import sqlite3
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

from cryptography.fernet import Fernet

from mast import keyfile, registry
from mast.auth import passwords, users
from mast.credentials import store
from mast.jobs import schedules
from mast.setup import import_v3
from mast.testsuite.unit.test_mast_credentials import CredentialsCase

SECRET = "The-3x-pass-word"
TABLES = """
CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL);
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, password_hash TEXT,
  role TEXT, disabled BOOLEAN, must_change BOOLEAN);
CREATE TABLE appliances (id INTEGER PRIMARY KEY, name TEXT, address TEXT,
  soma_port INTEGER, web_port INTEGER, ssh_port INTEGER, soma_scheme TEXT,
  soma_uri TEXT, soma_spec_file TEXT, retry_interval INTEGER,
  tls_mode TEXT, ca_bundle TEXT, pin_sha256 TEXT, ssh_host_key TEXT,
  poll BOOLEAN, notes TEXT);
CREATE TABLE environments (id INTEGER PRIMARY KEY, name TEXT,
  description TEXT, production BOOLEAN);
CREATE TABLE environment_members (environment_id INTEGER,
  appliance_id INTEGER, position INTEGER);
CREATE TABLE credentials (id INTEGER PRIMARY KEY, name TEXT, username TEXT,
  token TEXT, purpose TEXT, description TEXT);
CREATE TABLE credential_bindings (id INTEGER PRIMARY KEY,
  credential_id INTEGER, appliance_id INTEGER, environment_id INTEGER);
CREATE TABLE schedules (id INTEGER PRIMARY KEY, name TEXT, command TEXT,
  params JSON, cron TEXT, enabled BOOLEAN, description TEXT,
  created_by TEXT);
CREATE TABLE jobs (id TEXT PRIMARY KEY, status TEXT);
"""


def make_v3_home(folder, revision="0011"):
    """A 3.x home with a database at `revision`."""
    for name in ("etc/default", "etc/local", "var/jobs"):
        os.makedirs(os.path.join(folder, *name.split("/")), exist_ok=True)
    Path(folder, "etc", "default", "server.conf").write_text("[server]\n")
    Path(folder, "etc", "default", "jobs.conf").write_text(
        "[database]\nurl = sqlite:///var/jobs/jobs.db\n"
        "[credentials]\nkey_file = etc/local/credentials.key\n")
    os.chmod(os.path.join(folder, "etc", "local"), 0o700)
    key_file = os.path.join(folder, "etc", "local", "credentials.key")
    keys = keyfile.add_key(key_file)
    # As 3.x seals it (mast.credentials.store._seal of 3.x)
    token = Fernet(keys[0]).encrypt(json.dumps({
        "v": 1, "id": 1, "username": "reader",
        "password": SECRET}).encode()).decode()
    # A token that is another credential's: refused, as 3.x refuses it
    stolen = Fernet(keys[0]).encrypt(json.dumps({
        "v": 1, "id": 1, "username": "reader",
        "password": SECRET}).encode()).decode()
    path = os.path.join(folder, "var", "jobs", "jobs.db")
    connection = sqlite3.connect(path)
    connection.executescript(TABLES)
    pin = hashlib.sha256(b"a certificate").hexdigest()
    connection.executescript("""
INSERT INTO alembic_version VALUES ('{revision}');
INSERT INTO users VALUES (1, 'alice', '{hash}', 'operator', 0, 0);
INSERT INTO appliances VALUES (1, 'dp1', '10.0.0.1', 5550, 9090, 22,
  'https', NULL, NULL, NULL, 'pin', NULL, '{pin}',
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl',
  1, 'the first');
INSERT INTO appliances VALUES (2, 'dp2', '10.0.0.2', NULL, NULL, NULL,
  NULL, NULL, NULL, NULL, 'ca', NULL, NULL, NULL, 0, '');
INSERT INTO environments VALUES (1, 'prod', 'Production', 1);
INSERT INTO environment_members VALUES (1, 2, 1);
INSERT INTO environment_members VALUES (1, 1, 2);
INSERT INTO credentials VALUES (1, 'collector', 'reader', '{token}',
  'collect', 'reads');
INSERT INTO credentials VALUES (2, 'copied', 'reader', '{stolen}',
  'collect', '');
INSERT INTO credential_bindings VALUES (1, 1, NULL, 1);
INSERT INTO schedules VALUES (1, 'nightly', 'backups.normal-backup',
  '{{"appliances": ["prod"], "credential": "collector",
    "Domain": ["default"]}}', '0 2 * * *', 1, 'backups', 'alice');
INSERT INTO schedules VALUES (2, 'deploy', 'deployment.git-deploy',
  '{{}}', '0 3 * * *', 1, '', 'alice');
INSERT INTO jobs VALUES ('j1', 'succeeded');
INSERT INTO jobs VALUES ('j2', 'queued');
""".format(revision=revision, hash=passwords.hash_password(SECRET + "!u"),
           pin=pin, token=token, stolen=stolen))
    connection.commit()
    connection.close()
    return path


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class ImportCase(CredentialsCase):

    def setUp(self):
        super().setUp()
        self.source = tempfile.mkdtemp(dir=self.tmp)
        self.database = make_v3_home(self.source)
        # The import makes a new installation: none of the targets of
        # the base case
        for name in ("lab",):
            registry.fleet_remove(name)
        for name in ("dp1", "dp2", "dp3"):
            registry.remove(name)
        for user in users.list_users():
            users.delete(user.name)


class TestPlan(ImportCase):

    def test_the_rehearsal(self):
        before = digest(self.database)
        found = import_v3.plan(self.source)
        self.assertEqual(found.revision, "0011")
        self.assertEqual(found.users, [
            ("alice", "groups operator, datapower-operator")])
        self.assertEqual([t[0] for t in found.targets], ["dp1", "dp2"])
        self.assertIn("pinned", found.targets[0][1])
        self.assertEqual(found.fleets, [
            ("prod", "2 member(s), production"),
            ("datapower-polled", "1 member(s), the appliances that were "
                                 "polled")])
        self.assertEqual(found.credentials[0], (
            "collector", "reader for collect, password readable"))
        self.assertIn("NOT importable", found.credentials[1][1])
        self.assertEqual([s[0] for s in found.schedules], ["nightly"])
        self.assertIn("datapower.normal-backup", found.schedules[0][1])
        self.assertEqual(found.unsupported[0][0], "deploy")
        self.assertIn("git-deploy was removed", found.unsupported[0][1])
        self.assertIn("2 job(s), 1 waiting or running", found.left[0][1])
        # Nothing was imported, and the source did not change
        self.assertEqual(registry.list_targets(), [])
        self.assertEqual(digest(self.database), before)
        self.assertNotIn(SECRET, json.dumps(found.json()))

    def test_the_rehearsal_tells_the_schedules_that_apply_refuses(self):
        connection = sqlite3.connect(self.database)
        connection.executescript("""
INSERT INTO schedules VALUES (3, 'odd', 'backups.normal-backup',
  '{"appliances": ["prod"], "credential": "collector", "bogus": 1}',
  '0 4 * * *', 1, '', 'alice');
INSERT INTO schedules VALUES (4, 'elsewhere', 'backups.normal-backup',
  '{"appliances": ["nowhere"], "credential": "collector"}',
  '0 5 * * *', 1, '', 'alice');
""")
        connection.commit()
        connection.close()
        found = dict(import_v3.plan(self.source).unsupported)
        self.assertIn("4.0 refuses it", found["odd"])
        self.assertIn("nowhere are not appliances", found["elsewhere"])
        # And apply does not import them either
        done = import_v3.apply(self.source)
        self.assertEqual([s[0] for s in done.schedules], ["nightly"])
        self.assertEqual([s.name for s in schedules.list_schedules()],
                         ["nightly"])

    def test_another_revision_is_refused(self):
        other = tempfile.mkdtemp(dir=self.tmp)
        make_v3_home(other, revision="0010")
        with self.assertRaises(import_v3.ImportRefused) as found:
            import_v3.plan(other)
        self.assertIn("revision 0010", str(found.exception))

    def test_not_a_home(self):
        with self.assertRaises(import_v3.ImportRefused):
            import_v3.plan(tempfile.mkdtemp(dir=self.tmp))


def make_released_home(folder, database=True):
    """A home of the released 3.x (3.15.2.1), whose database has only
    jobs, or of 3.14 (no `database`)."""
    for name in ("etc/default", "etc/local", "var/jobs"):
        os.makedirs(os.path.join(folder, *name.split("/")), exist_ok=True)
    for name in ("server", "hosts", "environments", "appliances"):
        Path(folder, "etc", "default", name + ".conf").write_text(
            "[global]\nsoma_port: 5550\n" if name == "appliances" else "")
    Path(folder, "etc", "local", "hosts.conf").write_text(
        "[hosts]\nDP1: 10.0.0.1\ndp2: 10.0.0.2\nsolo: 10.0.0.9\n")
    Path(folder, "etc", "local", "environments.conf").write_text(
        "[prod]\nappliances: dp1 DP2 gw.example.com dp1\n"
        "[solo]\nappliances: solo\n[bad name]\nappliances: dp2\n")
    Path(folder, "etc", "local", "appliances.conf").write_text(
        "[global]\nsoma_port: 5551\n[DP1]\nsoma_port: 15550\n"
        "ssh_port: 12222\n[dp2]\nsoma_spec_file: etc/my-spec.xml\n"
        "[broken]\nsoma_port: none\n")
    Path(folder, "etc", "crontab").write_text(
        "# nightly\n"
        "0 2 * * * ./mast-backups normal-backup -a prod -c a:{0} -n\n"
        "0 3 * * * C:\\mast\\mast-deployment.bat git-deploy -c a:{0}\n"
        "0 4 * * * /opt/report --password {0}\n".format(SECRET))
    path = os.path.join(folder, "var", "jobs", "jobs.db")
    if database:
        connection = sqlite3.connect(path)
        connection.executescript("""
PRAGMA journal_mode = WAL;
CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL);
CREATE TABLE jobs (id TEXT PRIMARY KEY, status TEXT);
INSERT INTO alembic_version VALUES ('0001');
INSERT INTO jobs VALUES ('j1', 'succeeded');
""")
        connection.close()
    return path


def tree(folder):
    """Each file of `folder` and its digest."""
    return {str(p.relative_to(folder)): digest(p)
            for p in sorted(Path(folder).rglob("*")) if p.is_file()}


class TestReleased(ImportCase):
    """The import of a released 3.x: 3.15.2.1 and 3.14."""

    def setUp(self):
        super().setUp()
        self.source = tempfile.mkdtemp(dir=self.tmp)
        self.database = make_released_home(self.source)

    def check(self):
        # The same appliances as 3.x finds for these names: the case of
        # an alias does not matter, and [global] is for all
        self.assertEqual(
            {f.name: f.members for f in registry.fleet_list()},
            {"prod": ["DP1", "dp2", "gw.example.com"], "solo": ["solo-1"]})
        found = {t.name: (t.address, t.attributes["soma_port"])
                 for t in registry.list_targets()}
        self.assertEqual(found, {
            "DP1": ("10.0.0.1", 15550), "dp2": ("10.0.0.2", 5551),
            "gw.example.com": ("gw.example.com", 5551),
            "solo-1": ("10.0.0.9", 5551)})
        dp1 = registry.by_name("DP1")
        self.assertEqual(dp1.attributes["ssh_port"], 12222)
        self.assertEqual(dp1.trust_for("soma").mode, "ca")
        self.assertIn("solo in MAST 3.x", registry.by_name("solo-1").notes)

    def test_the_rehearsal_is_what_apply_does(self):
        before = tree(self.source)
        planned = import_v3.plan(self.source)
        self.assertEqual(planned.revision, "0001")
        self.assertEqual(registry.list_targets(), [])
        done = import_v3.apply(self.source)
        self.assertEqual(planned.json(), done.json())
        self.check()
        # Not even the files that SQLite makes next to a database
        self.assertEqual(tree(self.source), before)
        self.assertEqual(planned.left, [
            ("jobs", "1 job(s), 0 waiting or running")])

    def test_what_is_not_imported(self):
        found = import_v3.plan(self.source)
        self.assertIn("etc/my-spec.xml is not in this home",
                      dict(found.targets)["dp2"])
        why = dict(found.unsupported)
        self.assertIn("soma_port of datapower is a number", why["broken"])
        self.assertIn("the environment is not imported", why["bad name"])
        self.assertIn("datapower.normal-backup",
                      why["etc/crontab, line 2"])
        self.assertIn("git-deploy was removed", why["etc/crontab, line 3"])
        self.assertIn("not a command", why["etc/crontab, line 4"])
        # The tasks have passwords
        self.assertNotIn(SECRET, json.dumps(found.json()))

    def test_without_a_database(self):
        # 3.14 and older, or a 3.15 that never ran a command
        self.source = tempfile.mkdtemp(dir=self.tmp)
        make_released_home(self.source, database=False)
        before = tree(self.source)
        self.assertIsNone(import_v3.apply(self.source).revision)
        self.check()
        self.assertEqual(tree(self.source), before)

    def test_changes_that_are_not_in_the_database_file_yet(self):
        # 3.x was killed: its last changes are in jobs.db-wal
        connection = sqlite3.connect(self.database)
        self.addCleanup(connection.close)
        connection.execute("INSERT INTO jobs VALUES ('j2', 'queued')")
        connection.commit()
        self.assertTrue(os.path.getsize(self.database + "-wal"))
        before = tree(self.source)
        found = import_v3.plan(self.source)
        self.assertIn("2 job(s), 1 waiting", found.left[0][1])
        self.assertEqual(tree(self.source), before)

    def test_the_first_admin_may_be_there(self):
        # There are no users to import, so they cannot conflict
        users.add("root-admin", SECRET + "!u", ["admin"])
        import_v3.apply(self.source)
        self.check()

    def test_a_file_that_cannot_be_read(self):
        Path(self.source, "etc", "local", "hosts.conf").write_text("dp1\n")
        with self.assertRaisesRegex(import_v3.ImportRefused,
                                    "cannot be read"):
            import_v3.plan(self.source)


class TestApply(ImportCase):

    def test_the_global_settings_of_the_source(self):
        Path(self.source, "etc", "local", "appliances.conf").write_text(
            "[global]\nsoma_port: 5551\nretry_interval: 3\n")
        import_v3.apply(self.source)
        found = {t.name: (t.attributes["soma_port"],
                          t.attributes["retry_interval"])
                 for t in registry.list_targets()}
        self.assertEqual(found, {"dp1": (5550, 3), "dp2": (5551, 3)})

    def test_the_import(self):
        before = digest(self.database)
        import_v3.apply(self.source)
        self.assertEqual(digest(self.database), before)
        # The user, with the same password and the groups of its role
        from mast import permissions
        self.assertEqual(set(permissions.groups_of("alice")),
                         {"operator", "datapower-operator"})
        users.authenticate("alice", SECRET + "!u")
        # The targets, their attributes and their trust
        dp1 = registry.by_name("dp1")
        self.assertEqual((dp1.kind, dp1.address), ("datapower", "10.0.0.1"))
        # Polling is a fleet, whose settings an admin makes
        self.assertNotIn("poll", dp1.attributes)
        self.assertEqual(registry.fleet_by_name("datapower-polled").members,
                         ["dp1"])
        self.assertEqual(dp1.trust_for("soma").mode, "pin")
        self.assertTrue(dp1.trust_for("ssh").pin)
        fleet = registry.fleet_by_name("prod")
        self.assertEqual((fleet.members, fleet.production),
                         (["dp2", "dp1"], True))
        # The credential: the same password, bound to the fleet
        found = store.get("collector")
        self.assertEqual((found.username, found.purpose),
                         ("reader", "collect"))
        # Encrypted again with the keys of this MAST
        from sqlalchemy import select
        from cryptography.fernet import MultiFernet
        from mast.credentials import keys
        from mast.credentials.models import CredentialRecord
        from mast.jobs import db
        with db.session(write=False) as session:
            token = session.scalars(select(CredentialRecord.token).where(
                CredentialRecord.name == "collector")).one()
        cipher = MultiFernet([Fernet(k) for k in keys.provider().keys()])
        self.assertEqual(json.loads(cipher.decrypt(token.encode()))[
            "password"], SECRET)
        # The token of another credential is not imported
        self.assertEqual([c.name for c in store.list_credentials()],
                         ["collector"])
        # The schedule: a disabled draft, as its author
        info = schedules.get("nightly")
        self.assertEqual((info.command, info.enabled, info.run_as),
                         ("datapower.normal-backup", False, "alice"))
        self.assertEqual([s.name for s in schedules.list_schedules()],
                         ["nightly"])

    def test_a_draft_is_enabled_after_a_review(self):
        # 3.x let an operator use any credential; 4.0 needs a rule. The
        # draft cannot be enabled until its author may use the credential
        from mast import permissions
        import_v3.apply(self.source)
        with self.assertRaises(schedules.ScheduleError) as found:
            schedules.update("nightly", enabled=True)
        self.assertIn("may not use the credential collector",
                      str(found.exception))
        permissions.add_set("use-collector", [{
            "path": "mast/credentials/collector", "allow": ["x"],
            "scope": {"all": True}}])
        permissions.grant("operator", "use-collector")
        self.assertTrue(schedules.update("nightly", enabled=True).enabled)

    def test_only_into_a_new_home(self):
        registry.add("other", "datapower", "10.0.0.9")
        with self.assertRaises(import_v3.ImportRefused) as found:
            import_v3.apply(self.source)
        self.assertIn("1 targets", str(found.exception))
        self.assertIsNone(registry.by_name("dp1"))


class TestCommand(ImportCase):

    def run_cli(self, *argv):
        from mast.setup import cli
        out = io.StringIO()
        with redirect_stdout(out):
            status = cli.main(list(argv))
        return status, out.getvalue()

    def test_a_relative_source(self):
        # SOURCE is taken from where the command runs, not from the home
        # that it enters
        here = os.getcwd()
        self.addCleanup(os.chdir, here)
        os.chdir(os.path.dirname(self.source))
        status, out = self.run_cli("import-v3",
                                   os.path.basename(self.source))
        self.assertEqual(status, 0, out)
        self.assertIn(self.source, out)

    def test_rehearse_then_apply(self):
        status, out = self.run_cli("import-v3", self.source)
        self.assertEqual(status, 0)
        self.assertIn("The import would bring in", out)
        self.assertIn("Nothing was changed", out)
        self.assertIn("deploy: git-deploy was removed", out)
        self.assertEqual(registry.list_targets(), [])
        status, out = self.run_cli("import-v3", self.source, "--apply")
        self.assertEqual(status, 0)
        self.assertIn("Imported the MAST 3.x installation", out)
        self.assertIn("review each one and enable it", out)
        self.assertEqual([t.name for t in registry.list_targets()],
                         ["dp1", "dp2"])
        self.assertNotIn(SECRET, out)

