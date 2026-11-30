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
Unit tests for the import of a MAST 3.x installation (mast.setup.import_v3,
step 13 of docs/design/mast-4.0.md), from a 3.x home made here: its
database at the revision 0011 (the tables that the import reads), its
key of credentials, a user, two appliances in an environment, a stored
credential and schedules.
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
        self.assertEqual(found.fleets, [("prod", "2 member(s), production")])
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


class TestApply(ImportCase):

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
        self.assertTrue(dp1.attr("poll"))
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

