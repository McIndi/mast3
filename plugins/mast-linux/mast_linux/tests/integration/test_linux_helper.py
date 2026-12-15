# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Integration tests of the root helper of MAST and the commands that
change a Linux host (LX1 to LX11 of docs/design/mast-4.x-linux.md),
against the containers of `linux_container`. They are skipped
when no container runtime is found.

`admin` (in wheel, which sudo lets in with its password) installs the
helper for `mast`; the commands then run as `mast`, which can only run
the helper as root. Each test runs on Alpine, Ubuntu and Rocky Linux
(TestHelper, TestHelperUbuntu, TestHelperRocky). The containers have no
init, so services are not tested here.
"""
import os
import shutil
import subprocess
import tempfile
import time
import unittest

from mast.testsuite.integration.runtime import (
    ContainerUnavailable, integration_unavailable)
from mast_linux.tests.integration.linux_container import (
    PASSWORD, USERNAME, LinuxContainer)

LOGIN = ["{}:{}".format(USERNAME, PASSWORD)]


class HelperCase(unittest.TestCase):

    # The family of distributions of the host (linux_container.FAMILIES)
    family = "alpine"

    @classmethod
    def setUpClass(cls):
        try:
            cls.host = LinuxContainer(cls.family)
            cls.host.start()
        except (ContainerUnavailable, OSError, subprocess.TimeoutExpired) as exc:
            integration_unavailable(exc)
        cls.addClassCleanup(cls.host.stop)
        cls.installed = False

    def setUp(self):
        from mast import registry
        from mast.jobs import db
        self.workdir = tempfile.mkdtemp(prefix="mast-test-helper-")
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)
        db.configure("sqlite:///" + os.path.join(self.workdir, "t.sqlite"))
        self.addCleanup(db.configure, None)
        registry.add("web1", "linux", "127.0.0.1", attributes={
            "ssh_port": self.host.ssh_port, "connect_timeout": 10,
            "confirm_seconds": 20})
        registry.pin("web1", "ssh", self.host.host_key(), "test")
        if not type(self).installed:
            from mast_linux import files
            result = files.install_helper(
                targets=["web1"], credentials=["admin:" + PASSWORD],
                user=USERNAME)
            self.assertEqual(result.outcomes(), [True], result.data())
            type(self).installed = True

    def helper(self, *args, data=None):
        """Run the helper on the host as the user of MAST: `(status,
        output, error)`."""
        from mast import registry
        from mast_linux import host as hosts
        from mast_linux import privileged
        with hosts.connect(registry.by_name("web1"), USERNAME,
                           PASSWORD) as host:
            return host.exchange(privileged.command(args[0], args[1:]),
                                 data=data)

    def rows(self, result, ok=True):
        if ok:
            self.assertTrue(all(result.outcomes()), result.data())
        return result.rows


class TestHelper(HelperCase):

    def test_check_credentials_sees_it(self):
        from mast_linux import commands
        rows = self.rows(commands.check_credentials(
            targets=["web1"], credentials=LOGIN))
        self.assertTrue(rows[0][3].startswith("installed ("), rows)

    def test_the_deny_list(self):
        from mast_linux import files
        for path in ("/etc/shadow", "/etc/ssh/ssh_host_ed25519_key",
                     "/etc/../etc/shadow", "/etc/sudoers.d/mast-helper"):
            with self.subTest(path=path):
                result = files.get_file(targets=["web1"], credentials=LOGIN,
                                        path=path, out_dir=self.workdir)
                self.assertEqual(result.outcomes(), [False])
                self.assertIn("Denied", result.rows[0][-1])
        # A link to a denied file is denied too
        self.host.root("ln -sf /etc/shadow /tmp/shadow-link")
        result = files.get_file(targets=["web1"], credentials=LOGIN,
                                path="/tmp/shadow-link", out_dir=self.workdir)
        self.assertEqual(result.outcomes(), [False])

    def test_a_file_round_trip(self):
        from mast_linux import files
        source = os.path.join(self.workdir, "motd")
        with open(source, "wb") as handle:
            handle.write(b"hello from MAST\n")
        self.rows(files.set_file(targets=["web1"], credentials=LOGIN,
                                 file_in=source, path="/etc/mast-test.txt",
                                 mode="0640"))
        self.assertEqual(self.host.root("cat /etc/mast-test.txt"),
                         "hello from MAST\n")
        self.assertIn("640", self.host.root("stat -c %a /etc/mast-test.txt"))
        self.rows(files.get_file(targets=["web1"], credentials=LOGIN,
                                 path="/etc/mast-test.txt",
                                 out_dir=self.workdir))
        self.rows(files.del_file(targets=["web1"], credentials=LOGIN,
                                 path="/etc/mast-test.txt"))

    def test_users_and_groups(self):
        from mast_linux import accounts
        self.rows(accounts.add_group(targets=["web1"], credentials=LOGIN,
                                     group="deployers"))
        self.rows(accounts.add_user(targets=["web1"], credentials=LOGIN,
                                    user="deploy", shell="/bin/sh"))
        self.rows(accounts.add_group_member(
            targets=["web1"], credentials=LOGIN, user="deploy",
            group="deployers"))
        self.assertIn("deploy", self.host.root("getent group deployers"))
        self.rows(accounts.lock_user(targets=["web1"], credentials=LOGIN,
                                     user="deploy"))
        rows = self.rows(accounts.list_users(targets=["web1"],
                                             credentials=LOGIN))
        deploy = [row for row in rows if row[1] == "deploy"]
        self.assertTrue(deploy and "locked" in deploy[0], rows)
        # The user of MAST and root are protected
        for user in (USERNAME, "root"):
            with self.subTest(user=user):
                result = accounts.del_user(targets=["web1"],
                                           credentials=LOGIN, user=user)
                self.assertEqual(result.outcomes(), [False])
        self.rows(accounts.del_user(targets=["web1"], credentials=LOGIN,
                                    user="deploy"))
        self.rows(accounts.del_group(targets=["web1"], credentials=LOGIN,
                                     group="deployers"))

    def test_hosts_entries(self):
        from mast_linux import netconf
        self.rows(netconf.add_hosts_entry(
            targets=["web1"], credentials=LOGIN, address="10.9.9.9",
            name=["db9", "db9.lab"]))
        self.assertIn("db9.lab", self.host.root("cat /etc/hosts"))
        rows = self.rows(netconf.list_hosts_entries(targets=["web1"],
                                                    credentials=LOGIN))
        self.assertTrue(any("10.9.9.9" in row for row in rows), rows)
        self.rows(netconf.del_hosts_entry(
            targets=["web1"], credentials=LOGIN, address="10.9.9.9"))
        self.assertNotIn("db9", self.host.root("cat /etc/hosts"))

    def test_an_address_is_confirmed(self):
        from mast_linux import netconf
        self.rows(netconf.add_address(targets=["web1"], credentials=LOGIN,
                                      interface="lo",
                                      address="10.99.0.5/32"))
        self.assertIn("10.99.0.5", self.host.root("ip addr show dev lo"))
        self.rows(netconf.del_address(targets=["web1"], credentials=LOGIN,
                                      interface="lo",
                                      address="10.99.0.5/32"))
        self.assertNotIn("10.99.0.5", self.host.root("ip addr show dev lo"))

    def unconfirmed(self, *args):
        """Make a change with the helper and do not confirm it: its
        token."""
        from mast_linux import privileged
        status, out, err = self.helper(*args)
        self.assertEqual(status, 0, err)
        return privileged.token_of(out.decode())[0]

    def test_a_change_that_is_not_confirmed_is_undone(self):
        before = self.host.root("ip -o addr show dev lo")
        token = self.unconfirmed("addr-add", "lo", "10.99.0.6/32", "3")
        self.assertIn("10.99.0.6", self.host.root("ip addr show dev lo"))
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and \
                self.host.root("ip -o addr show dev lo") != before:
            time.sleep(0.5)
        self.assertEqual(self.host.root("ip -o addr show dev lo"), before)
        self.assertNotIn("10.99.0.6",
                         self.host.root("cat /var/lib/mast-helper/network"))
        status, _, err = self.helper("confirm", token)
        self.assertEqual(status, 7)
        self.assertIn(b"too late", err)

    def test_a_change_that_is_not_confirmed_is_undone_at_boot(self):
        token = self.unconfirmed("addr-add", "lo", "10.99.0.7/32", "600")
        pending = "/var/lib/mast-helper/pending/" + token
        # A change of this boot still waits
        self.assertEqual(self.helper("undo-at-boot")[0], 0)
        self.assertIn("10.99.0.7", self.host.root("ip addr show dev lo"))
        self.host.root("echo another-boot >{}/boot".format(pending))
        self.assertEqual(self.helper("undo-at-boot")[0], 0)
        self.assertNotIn("10.99.0.7", self.host.root("ip addr show dev lo"))
        self.assertNotIn("10.99.0.7",
                         self.host.root("cat /var/lib/mast-helper/network"))

    def test_the_ssh_service_cannot_be_stopped(self):
        for name in ("sshd", "ssh.service", "ssh.socket", "sshd.socket"):
            for action in ("stop", "disable"):
                with self.subTest(service=name, action=action):
                    self.assertEqual(
                        self.helper("service", name, action)[0], 3)

    def test_a_backup_and_its_restore(self):
        from mast_linux import backups
        self.host.root("echo before > /etc/mast-backup.txt")
        rows = self.rows(backups.backup(
            targets=["web1"], credentials=LOGIN,
            path=["/etc/mast-backup.txt", "/etc/shadow"],
            out_dir=self.workdir))
        name = rows[0][1]
        self.assertTrue(os.path.exists(name))
        self.assertIn("/etc/shadow", rows[0][3])
        self.host.root("echo after > /etc/mast-backup.txt")
        self.rows(backups.restore(targets=["web1"], credentials=LOGIN,
                                  file_in=name))
        self.assertEqual(self.host.root("cat /etc/mast-backup.txt"),
                         "before\n")

    def test_a_backup_cannot_reach_a_denied_file_by_another_name(self):
        self.host.root("ln -sfn /etc /tmp/etc-link")
        for path in ("/etc/./shadow", "/tmp/etc-link/shadow",
                     "/etc/ssh/../shadow"):
            with self.subTest(path=path):
                status, out, err = self.helper("backup", path)
                self.assertNotEqual(status, 0)
                self.assertIn(b"left out", err)

    def test_a_restore_cannot_reach_a_denied_file(self):
        import io
        import tarfile

        def archive(name):
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w:gz") as tar:
                info = tarfile.TarInfo(name)
                info.size = 4
                tar.addfile(info, io.BytesIO(b"pwn\n"))
            return out.getvalue()
        self.host.root("mkdir -p /srv && ln -sfn /etc /srv/etc-link")
        before = self.host.root("md5sum /etc/shadow")
        for name in ("etc/./shadow", "./etc/shadow", "srv/etc-link/shadow",
                     "srv/etc-link/mast-new"):
            with self.subTest(member=name):
                status, out, err = self.helper("restore", data=archive(name))
                self.assertNotEqual(status, 0, err)
        self.assertEqual(self.host.root("md5sum /etc/shadow"), before)
        self.assertNotIn("mast-new", self.host.root("ls /etc"))

    def test_the_index(self):
        from mast_linux import index
        rows = self.rows(index.collect_index(targets=["web1"],
                                             credentials=LOGIN))
        self.assertEqual(rows[0][-2], "", rows)
        found = index.find_package(index.FindPackage(query="openssl"))
        self.assertEqual([row[0] for row in found.rows], ["web1"])
        found = index.find_user(index.FindUser(name=USERNAME))
        self.assertEqual(found.rows[0][5], "set")

    def test_the_firewall(self):
        from mast_linux import netconf
        if "nft" not in self.host.root("command -v nft || true"):
            self.skipTest("no nft in the container")
        self.rows(netconf.enable_firewall(targets=["web1"],
                                          credentials=LOGIN))
        try:
            self.rows(netconf.allow_port(targets=["web1"], credentials=LOGIN,
                                         port="8080"))
            rows = self.rows(netconf.get_firewall(targets=["web1"],
                                                  credentials=LOGIN))
            self.assertTrue(any("8080" in row for row in rows), rows)
            # MAST still logs in: its SSH port is let in
            from mast_linux import commands
            self.rows(commands.check_credentials(targets=["web1"],
                                                 credentials=LOGIN))
        finally:
            self.rows(netconf.disable_firewall(targets=["web1"],
                                               credentials=LOGIN))


class TestHelperUbuntu(TestHelper):
    family = "ubuntu"


class TestHelperRocky(TestHelper):
    family = "rocky"


KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEMastTestKeyOfBobXXXXXXXXXXXXXXXXXXXXXXX bob@lab"


class TestHelperAgainstALocalUser(HelperCase):
    """A local user, bob, who plants links in what he owns, must not get
    the helper to write or chown as root through them (W1); the helper
    grants no access to a privileged account unless the host allows it
    (W2); and MAST refuses an outdated helper (W3)."""

    def setUp(self):
        super().setUp()
        for user in ("bob", "alice"):
            self.host.root("id {0} >/dev/null 2>&1 || adduser -D -s /bin/sh "
                           "{0} >/dev/null 2>&1 || useradd -m -s /bin/sh "
                           "{0}".format(user))
        self.host.root(
            "getent group www-data >/dev/null || addgroup -S www-data "
            ">/dev/null 2>&1 || groupadd -r www-data; "
            "id www-data >/dev/null 2>&1 || adduser -S -D -H -G www-data "
            "www-data >/dev/null 2>&1 || useradd -r -g www-data www-data")
        # bob's home starts empty of what the tests make
        self.host.root("rm -rf /home/bob/.ssh /home/bob/app /home/bob/d "
                       "/home/bob/motd.txt /home/bob/notes.txt /home/bob/x "
                       "/home/bob/copied /home/bob/f /home/bob/.mast-helper.* "
                       "/srv/shared /var/www/html /etc/mast-copied "
                       "/etc/mast-via-link")
        # A file of root that bob aims at (/etc/hostname is a mount in a
        # container, which a write or a removal fails on anyway)
        self.host.root("echo root-only >/etc/mast-target; chmod 644 "
                       "/etc/mast-target; chown root:root /etc/mast-target")
        self.before = {path: self.host.root("stat -c '%U:%G %a' " + path)
                       for path in ("/etc", "/etc/passwd", "/etc/mast-target")}
        self.target = self.host.root("cat /etc/mast-target")
        self.addCleanup(self.root_unchanged)

    def root_unchanged(self):
        for path, before in self.before.items():
            self.assertEqual(self.host.root("stat -c '%U:%G %a' " + path),
                             before, path)
        self.assertEqual(self.host.root("cat /etc/mast-target"), self.target)

    def as_bob(self, command):
        return self.host.root("su -s /bin/sh bob -c '{}'".format(command))

    def upload(self, data=b"hello\n"):
        path = os.path.join(self.workdir, "upload")
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def set_file(self, path, owner="", group="", mode=""):
        from mast_linux import files
        return files.set_file(targets=["web1"], credentials=LOGIN,
                              file_in=self.upload(), path=path, owner=owner,
                              group=group, mode=mode)

    def failed(self, result, text=None):
        self.assertEqual(result.outcomes(), [False], result.rows)
        if text:
            self.assertIn(text, result.rows[0][-1])

    def owner(self, path):
        return self.host.root("stat -c '%U:%G %a' " + path).strip()

    def test_an_empty_file_is_read(self):
        # GNU stat says "regular empty file" for it: the helper must not
        # take that for another kind of file
        self.host.root("rm -f /etc/mast-empty; : > /etc/mast-empty")
        status, output, error = self.helper("read-file", "/etc/mast-empty")
        self.assertEqual((status, output), (0, b""), error)

    # W1: links that bob plants

    def test_add_key_through_a_link_reaches_only_bob(self):
        from mast_linux import accounts
        self.as_bob("mkdir -p ~/.ssh && ln -s /etc/passwd "
                    "~/.ssh/authorized_keys")
        # The work runs as bob: his link is replaced by his own file
        accounts.add_authorized_key(targets=["web1"], credentials=LOGIN,
                                    user="bob", key=KEY)
        self.assertNotIn("bob@lab", self.host.root("cat /etc/passwd"))

    def test_make_dir_on_a_link_is_refused(self):
        from mast_linux import files
        self.as_bob("ln -s /etc ~/app")
        self.failed(files.create_dir(targets=["web1"], credentials=LOGIN,
                                     path="/home/bob/app", owner="bob",
                                     mode="0755"))

    def test_set_file_through_a_link_is_refused(self):
        self.as_bob("ln -s /etc/mast-target ~/motd.txt")
        self.failed(self.set_file("/home/bob/motd.txt", owner="bob",
                                  mode="0600"))

    def test_copy_from_a_link_is_refused(self):
        from mast_linux import files
        self.as_bob("ln -s /etc/mast-target ~/motd.txt")
        self.failed(files.copy_file(targets=["web1"], credentials=LOGIN,
                                    source="/home/bob/motd.txt",
                                    destination="/etc/mast-copied"))
        self.assertNotIn("mast-copied", self.host.root("ls /etc"))

    def test_delete_through_a_link_dir_is_refused(self):
        from mast_linux import files
        self.as_bob("ln -s /etc ~/d")
        self.failed(files.del_file(targets=["web1"], credentials=LOGIN,
                                   path="/home/bob/d/mast-target"))

    def test_a_race_on_the_temporary_file(self):
        # bob turns each new temporary file of his home into a link to
        # /etc/mast-target, while the helper writes there 200 times
        self.host.root(
            "su -s /bin/sh bob -c 'while :; do for f in /home/bob/.mast-helper.*; "
            "do [ -L \"$f\" ] || [ ! -e \"$f\" ] || { rm -f \"$f\"; "
            "ln -s /etc/mast-target \"$f\"; }; done; done' >/dev/null 2>&1 & "
            "echo $! >/tmp/race.pid")
        try:
            self.host.root(
                "i=0; while [ $i -lt 200 ]; do i=$((i + 1)); echo x | "
                "SUDO_USER=mast /usr/local/libexec/mast-helper write-file "
                "/home/bob/f 600 '' '' >/dev/null 2>&1; done; true")
        finally:
            self.host.root("pkill -u bob sh || true; kill $(cat /tmp/race.pid)"
                           " 2>/dev/null; true")

    # W1: what still works

    def test_a_file_of_bob_in_his_home(self):
        self.assertTrue(all(self.set_file("/home/bob/notes.txt",
                                          owner="bob").outcomes()))
        self.assertEqual(self.owner("/home/bob/notes.txt").split()[0],
                         "bob:" + self.host.root("id -gn bob").strip())

    def test_a_key_for_bob_with_no_ssh_directory(self):
        from mast_linux import accounts
        self.rows(accounts.add_authorized_key(
            targets=["web1"], credentials=LOGIN, user="bob", key=KEY))
        self.assertTrue(self.owner("/home/bob/.ssh").startswith("bob:"))
        self.assertTrue(self.owner("/home/bob/.ssh").endswith("700"))
        self.assertTrue(self.owner(
            "/home/bob/.ssh/authorized_keys").startswith("bob:"))
        self.assertTrue(self.owner(
            "/home/bob/.ssh/authorized_keys").endswith(" 600"))
        rows = self.rows(accounts.list_authorized_keys(
            targets=["web1"], credentials=LOGIN, user="bob"))
        self.assertEqual(len(rows), 1, rows)

    def test_a_link_that_root_owns(self):
        self.host.root("mkdir -p /srv && ln -sfn /etc /srv/etc-link")
        self.rows(self.set_file("/srv/etc-link/mast-via-link"))
        self.assertEqual(self.owner("/etc/mast-via-link"), "root:root 644")
        self.host.root("rm -f /etc/mast-via-link")

    def test_a_directory_that_a_group_can_write(self):
        self.host.root("install -d -m 0775 -g bob /srv/shared")
        self.failed(self.set_file("/srv/shared/x"), "--owner")
        self.rows(self.set_file("/srv/shared/x", owner="bob"))
        self.assertTrue(self.owner("/srv/shared/x").startswith("bob:"))

    def test_an_owner_who_may_not_write_there(self):
        self.failed(self.set_file("/home/bob/x", owner="alice"),
                    "alice may not write")

    def test_a_web_root(self):
        self.host.root("install -d -m 2775 -g www-data /var/www/html")
        self.rows(self.set_file("/var/www/html/i.html", owner="www-data"))
        self.assertTrue(self.owner("/var/www/html/i.html").startswith(
            "www-data:"))
        self.failed(self.set_file("/var/www/html/j.html"), "Name an owner")
        self.failed(self.set_file("/var/www/html/j.html", owner="root"))

    def test_a_deployment_with_a_refused_file_writes_nothing(self):
        import io
        import json
        import tarfile
        from mast_linux import backups
        self.host.root("install -d -m 2775 -g www-data /var/www/html")
        bundle = {"files": [
            {"source": "a", "path": "/var/www/html/a.html",
             "owner": "www-data"},
            {"source": "b", "path": "/var/www/html/b.html"}]}
        name = os.path.join(self.workdir, "bundle.tar")
        with tarfile.open(name, "w") as tar:
            for member, data in ((backups.BUNDLE,
                                  json.dumps(bundle).encode()),
                                 ("a", b"a\n"), ("b", b"b\n")):
                info = tarfile.TarInfo(member)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        result = backups.deploy(targets=["web1"], credentials=LOGIN,
                                file_in=name, out_dir=self.workdir)
        self.failed(result, "/var/www/html/b.html")
        self.assertNotIn("/var/www/html/a.html", result.rows[0][-1])
        self.assertEqual(self.host.root("ls -A /var/www/html"), "")

    def test_check_paths(self):
        from mast_linux import files
        self.host.root("install -d -m 2775 -g www-data /var/www/html")
        rows = self.rows(files.check_paths(
            targets=["web1"], credentials=LOGIN,
            path=["/etc/mast-x", "/home/bob/x:bob", "/var/www/html/x:www-data",
                  "/var/www/html/y", "/etc/shadow"]))
        verdicts = [row[2] for row in rows]
        self.assertEqual(verdicts[:3], ["as root", "as bob", "as www-data"])
        self.assertTrue(verdicts[3].startswith("refused: "), verdicts)
        self.assertTrue(verdicts[4].startswith("refused: "), verdicts)

    # W2: privileged accounts

    def admin_group(self):
        groups = self.host.root("id -Gn admin").split()
        return "sudo" if "sudo" in groups else "wheel"

    def account(self, name, group=None):
        self.host.root("id {0} >/dev/null 2>&1 || adduser -D -s /bin/sh {0} "
                       ">/dev/null 2>&1 || useradd -m -s /bin/sh {0}".format(
                           name))
        if group:
            self.host.root("addgroup {0} {1} 2>/dev/null || usermod -a -G {1} "
                           "{0}".format(name, group))
        self.addCleanup(self.host.root, "deluser {0} >/dev/null 2>&1 || "
                        "userdel {0} >/dev/null 2>&1; true".format(name))

    def refused(self, *args, data=None):
        status, _, err = self.helper(*args, data=data)
        self.assertEqual(status, 3, err)
        self.assertIn(b"refused", err)
        return err

    def done(self, *args, data=None):
        status, out, err = self.helper(*args, data=data)
        self.assertEqual(status, 0, err)
        return out

    def test_access_to_privileged_accounts_is_refused(self):
        group = self.admin_group()
        self.account("oldadmin", group)
        self.host.root("echo 'ruler ALL=(ALL) ALL' >/etc/sudoers.d/ruler; "
                       "chmod 440 /etc/sudoers.d/ruler")
        self.addCleanup(self.host.root, "rm -f /etc/sudoers.d/ruler")
        self.account("ruler")
        self.account("plain")
        self.refused("user-password", "root", data=b"Pw-123456\n")
        self.refused("keys-add", "root", data=(KEY + "\n").encode())
        self.refused("user-unlock", "oldadmin")
        self.refused("group-member-add", "plain", group)
        self.refused("user-add", "uidzero", "0", "", "", "", "", "n")
        self.refused("user-add", "wheely", "", group, "", "", "", "n")
        self.refused("user-password", "ruler", data=b"Pw-123456\n")
        self.refused("user-groups", "plain", group)
        self.refused("user-shell", "oldadmin", "/bin/sh")

    def test_removing_access_from_an_admin_works(self):
        group = self.admin_group()
        self.account("oldadmin", group)
        self.host.root("mkdir -p /home/oldadmin/.ssh && echo '{}' > "
                       "/home/oldadmin/.ssh/authorized_keys && chown -R "
                       "oldadmin /home/oldadmin/.ssh".format(KEY))
        self.done("user-lock", "oldadmin")
        self.done("user-expire", "oldadmin")
        self.done("keys-del", "oldadmin", "1")
        self.done("user-groups", "oldadmin", "")
        self.assertNotIn(group, self.host.root("id -Gn oldadmin"))
        self.host.root("addgroup oldadmin {0} 2>/dev/null || usermod -a -G "
                       "{0} oldadmin".format(group))
        self.done("group-member-del", "oldadmin", group)
        self.done("user-del", "oldadmin", "y")

    def test_root_and_the_user_of_mast_lose_no_access(self):
        for user in ("root", USERNAME):
            with self.subTest(user=user):
                self.refused("user-lock", user)
                self.refused("user-del", user, "n")

    def test_the_key_of_an_admin_who_left_comes_off_root(self):
        # The most common offboarding: a key on root (a review found it
        # refused, even with allow_privileged_accounts)
        self.host.root("mkdir -p /root/.ssh && chmod 700 /root/.ssh && "
                       "cp -p /root/.ssh/authorized_keys /root/keys.saved "
                       "2>/dev/null; printf '%s\n%s\n' '{0}' '{0} left' "
                       ">/root/.ssh/authorized_keys && chmod 600 "
                       "/root/.ssh/authorized_keys".format(KEY))
        self.addCleanup(self.host.root,
                        "if [ -f /root/keys.saved ]; then mv /root/keys.saved "
                        "/root/.ssh/authorized_keys; else rm -f "
                        "/root/.ssh/authorized_keys; fi")
        # Through the command of MAST, whose default file_deny has /root:
        # that list is for the file operations
        from mast_linux import accounts
        self.rows(accounts.del_authorized_key(
            targets=["web1"], credentials=LOGIN, user="root", key="2"))
        self.assertNotIn("left", self.host.root(
            "cat /root/.ssh/authorized_keys"))
        # root may lose its last key: MAST does not log in as root
        self.done("keys-del", "root", "1")

    def test_the_keys_of_the_user_of_mast_are_denied(self):
        home = self.host.root("getent passwd {} | cut -d: -f6".format(
            USERNAME)).strip()
        keys = home + "/.ssh/authorized_keys"
        self.host.root(
            "mkdir -p {0}/.ssh && chmod 700 {0}/.ssh && (cp -p {1} "
            "/root/mast-keys.saved 2>/dev/null || :) && printf '%s\\n%s\\n' "
            "'{2} mast' '{2} extra' > {1} && chmod 600 {1} && chown -R "
            "{3} {0}/.ssh".format(home, keys, KEY, USERNAME))
        self.addCleanup(self.host.root,
                        "if [ -f /root/mast-keys.saved ]; then mv "
                        "/root/mast-keys.saved {0}; else rm -f {0}; fi"
                        .format(keys))
        # MAST logs in with them: not even an extra one comes off
        for line in ("2", "1"):
            status, _, err = self.helper("keys-del", USERNAME, line)
            self.assertEqual(status, 3, err)
            self.assertIn(b"denied", err)
        self.assertEqual(self.host.root("grep -c . {}".format(keys)).strip(),
                         "2")

    def test_sudo_rights(self):
        self.account("plain")
        self.account("ruler")
        self.host.root("echo 'Defaults env_reset' >/etc/sudoers.d/defaults; "
                       "echo 'ruler ALL=(root) /bin/true' "
                       ">/etc/sudoers.d/ruler; chmod 440 /etc/sudoers.d/*")
        self.addCleanup(self.host.root,
                        "rm -f /etc/sudoers.d/defaults /etc/sudoers.d/ruler")
        self.done("user-password", "plain", data=b"Pw-123456\n")
        err = self.refused("user-password", "ruler", data=b"Pw-123456\n")
        self.assertIn(b"sudo", err)

    def test_the_host_may_allow_privileged_accounts(self):
        self.host.root("cp /etc/mast-helper.conf /tmp/conf.bak; echo "
                       "'allow_privileged_accounts yes' >>/etc/mast-helper.conf")
        self.addCleanup(self.host.root,
                        "cp /tmp/conf.bak /etc/mast-helper.conf")
        self.done("user-password", "root", data=b"Root-Pw-123456\n")
        self.refused("user-lock", USERNAME)
        self.refused("user-add", "uidzero", "0", "", "", "", "", "n")

    def test_a_plain_user_and_group(self):
        self.account("plain")
        self.done("group-add", "plainers", "")
        self.addCleanup(self.host.root, "delgroup plainers 2>/dev/null || "
                        "groupdel plainers 2>/dev/null; true")
        self.done("group-member-add", "plain", "plainers")
        self.done("user-password", "plain", data=b"Pw-123456\n")
        self.done("keys-add", "plain", data=(KEY + "\n").encode())

    # W3: an outdated helper

    def test_an_outdated_helper_is_refused_until_installed_again(self):
        from mast_linux import accounts, files
        self.host.root("sed -i 's/^VERSION=.*/VERSION=2/' "
                       "/usr/local/libexec/mast-helper")
        type(self).installed = False
        result = accounts.list_authorized_keys(
            targets=["web1"], credentials=LOGIN, user="bob")
        self.failed(result, "HelperOutdated")
        self.assertIn("install-helper", result.rows[0][-1])
        result = files.install_helper(targets=["web1"],
                                      credentials=["admin:" + PASSWORD],
                                      user=USERNAME)
        self.assertEqual(result.outcomes(), [True], result.rows)
        self.assertEqual(result.rows[0][1], "2")
        type(self).installed = True
        self.rows(accounts.list_authorized_keys(
            targets=["web1"], credentials=LOGIN, user="bob"))


class TestHelperAgainstALocalUserUbuntu(TestHelperAgainstALocalUser):
    family = "ubuntu"


class TestHelperAgainstALocalUserRocky(TestHelperAgainstALocalUser):
    family = "rocky"


class TestLoginKeyRotation(HelperCase):
    """The user of MAST gets a new login key (rotate-login-key): through
    the root helper only, never without the key that MAST logs in with."""

    def setUp(self):
        super().setUp()
        from unittest import mock
        patcher = mock.patch("mast.jobs.config.credentials_key_file",
                             return_value=os.path.join(self.workdir, "c.key"))
        patcher.start()
        self.addCleanup(patcher.stop)
        home = self.host.root("getent passwd {} | cut -d: -f6".format(
            USERNAME)).strip()
        self.keys = home + "/.ssh/authorized_keys"
        self.host.root(
            "mkdir -p {0}/.ssh && chmod 700 {0}/.ssh && (cp -p {1} "
            "/root/mast-keys.saved 2>/dev/null || :) && : > {1} && chmod "
            "600 {1} && chown -R {2} {0}/.ssh".format(home, self.keys,
                                                     USERNAME))
        self.addCleanup(self.host.root,
                        "if [ -f /root/mast-keys.saved ]; then mv "
                        "/root/mast-keys.saved {0}; else rm -f {0}; fi"
                        .format(self.keys))

    def public(self, private):
        import io
        import paramiko
        key = paramiko.Ed25519Key.from_private_key(io.StringIO(private))
        return "{} {}".format(key.get_name(), key.get_base64())

    def fingerprint(self, line):
        import base64
        from mast_linux import accounts
        return accounts._fingerprint(base64.b64decode(line.split()[1]))

    def stored(self, bindings=("web1",)):
        from mast.credentials import store
        from mast.testing import ssh_key
        private = ssh_key()
        line = self.public(private)
        self.host.root("echo '{} old' >> {}".format(line, self.keys))
        store.create("mast-key", USERNAME, type=store.SSH_KEY,
                     private_key=private, bindings=list(bindings))
        return private, line

    def rotate(self, targets=("web1",), **params):
        from mast import jobs
        from mast.jobs.auth import SYSTEM
        job_id = jobs.submit("linux.rotate-login-key", dict(
            targets=list(targets), credential="mast-key", **params),
            principal=SYSTEM)
        self.assertEqual(jobs.claim("w1", job_id=job_id), job_id)
        jobs.run_job(job_id, "w1")
        return jobs.get(job_id), jobs.result(job_id)

    def logs_in(self, private):
        from mast import registry
        from mast.cli.results import SSHIdentity
        from mast_linux import host as hosts
        try:
            with hosts.connect(registry.by_name("web1"), USERNAME, None,
                               SSHIdentity(USERNAME, private)) as host:
                return host.run("kernel") is not None
        except Exception:
            return False

    def secret(self):
        from mast.credentials import store
        return store.open_secret("mast-key", "web1", "test", "test")[2][
            "private_key"]

    def test_the_helper_never_removes_the_key_that_mast_logs_in_with(self):
        from mast.testing import ssh_key
        mine, other = (self.public(ssh_key()) for _ in range(2))
        status, _, err = self.helper("self-keys-add",
                                     data=(mine + " mine\n").encode())
        self.assertEqual(status, 0, err)
        self.host.root("echo '{} other' >> {}".format(other, self.keys))
        kept, gone = self.fingerprint(mine), self.fingerprint(other)
        for args, word in (((kept, kept), b"logs in with"),
                           ((gone, "SHA256:NotThere"), b"not in"),
                           (("1", kept), b"fingerprint")):
            with self.subTest(args=args):
                status, _, err = self.helper("self-keys-del", *args)
                self.assertIn(status, (2, 3), err)
                self.assertIn(word, err)
        self.assertEqual(self.host.root("grep -c . " + self.keys).strip(),
                         "2")
        status, _, err = self.helper("self-keys-del", gone, kept)
        self.assertEqual(status, 0, err)
        self.assertNotIn("other", self.host.root("cat " + self.keys))
        # The other operations still deny the keys of the user of MAST
        status, _, err = self.helper("keys-del", USERNAME, kept)
        self.assertEqual(status, 3, err)
        status, _, err = self.helper("keys-add", USERNAME,
                                     data=(other + "\n").encode())
        self.assertEqual(status, 3, err)

    def test_root_on_the_host_can_deny_it(self):
        self.host.root("cp /etc/mast-helper.conf /tmp/conf.bak; echo "
                       "'deny {}' >>/etc/mast-helper.conf".format(self.keys))
        self.addCleanup(self.host.root,
                        "cp /tmp/conf.bak /etc/mast-helper.conf")
        status, _, err = self.helper("self-keys-add", data=(KEY + "\n")
                                     .encode())
        self.assertEqual(status, 3, err)
        self.assertIn(b"denied", err)

    def test_a_rotation(self):
        from mast import jobs
        old, line = self.stored()
        info, result = self.rotate()
        self.assertEqual(info.status, jobs.SUCCEEDED,
                         (info.error, result and result.data))
        new = self.secret()
        self.assertNotEqual(new, old)
        self.assertTrue(self.logs_in(new))
        self.assertFalse(self.logs_in(old))
        keys = self.host.root("cat " + self.keys)
        self.assertNotIn(line.split()[1], keys)
        self.assertIn("mast-login-key:mast-key", keys)
        self.assertEqual(result.data["rows"][0][2], "removed")
        # The new key is in the store only: not in the job
        import json
        from mast.jobs import db
        from mast.jobs.models import Job, JobEvent, JobResult
        with db.session() as session:
            kept = json.dumps([
                [j.params for j in session.query(Job)],
                [e.message for e in session.query(JobEvent)],
                [(r.text, r.html, r.history, r.data)
                 for r in session.query(JobResult)]], default=str)
        for part in new.splitlines():
            if "PRIVATE KEY" not in part:
                self.assertNotIn(part, kept)
        # A second rotation leaves one key of the credential
        info, result = self.rotate()
        self.assertEqual(info.status, jobs.SUCCEEDED, info.error)
        self.assertEqual(self.host.root("grep -c . " + self.keys).strip(),
                         "1")
        self.assertTrue(self.logs_in(self.secret()))
        self.assertFalse(self.logs_in(new))

    def test_keep_the_old_key(self):
        from mast import jobs
        old, line = self.stored()
        info, _ = self.rotate(keep_old_key=True)
        self.assertEqual(info.status, jobs.SUCCEEDED, info.error)
        self.assertTrue(self.logs_in(old))
        self.assertTrue(self.logs_in(self.secret()))

    def test_a_host_that_fails_undoes_the_others(self):
        from mast import jobs, registry
        # web2 is a host whose key is not pinned: no stored credential
        # goes to it
        registry.add("web2", "linux", "127.0.0.2", attributes={
            "ssh_port": self.host.ssh_port, "connect_timeout": 5})
        old, line = self.stored(bindings=("web1", "web2"))
        before = self.host.root("cat " + self.keys)
        info, result = self.rotate(targets=("web1", "web2"))
        self.assertEqual(info.status, jobs.FAILED)
        self.assertEqual(self.secret(), old)
        self.assertEqual(self.host.root("cat " + self.keys), before)
        rows = result.data["rows"]
        self.assertTrue(rows[0][-1].startswith("undone: web2 failed"), rows)

    def test_every_host_of_the_credential(self):
        from mast import jobs, registry
        registry.add("web2", "linux", "127.0.0.2", attributes={
            "ssh_port": self.host.ssh_port})
        old, _ = self.stored(bindings=("web1", "web2"))
        info, _ = self.rotate(targets=("web1",))
        self.assertEqual(info.status, jobs.FAILED)
        self.assertIn("also bound to web2", info.error)
        self.assertEqual(self.secret(), old)


    def stopped_at(self, at, targets=("web1", "web2")):
        """Run rotate-login-key, as a job that is cancelled when it says
        a message that starts with `at`: what it returns, or the cancel
        that it raised."""
        from mast import registry
        from mast.cli import listening
        from mast.cli.results import (
            SSHIdentity, stored_credential, stored_identity)
        from mast_linux import accounts

        class Cancelled(BaseException):
            pass
        # web2 is the same host by another name
        registry.add("web2", "linux", "127.0.0.1", attributes={
            "ssh_port": self.host.ssh_port, "connect_timeout": 10})
        registry.pin("web2", "ssh", self.host.host_key(), "test")
        from mast.credentials import store
        store.rebind("mast-key", list(targets))

        def sink(message):
            if message.startswith(at):
                raise Cancelled()
        with stored_credential("mast-key"), stored_identity(
                SSHIdentity(USERNAME, self.secret())), listening(sink):
            try:
                return accounts.rotate_login_key(targets=list(targets))
            except Cancelled as exc:
                return exc

    def test_a_cancel_while_adding_takes_the_new_key_back(self):
        # Found by a review: the cancel is a BaseException
        old, _ = self.stored()
        before = self.host.root("cat " + self.keys)
        found = self.stopped_at("Adding the new key on web2")
        self.assertIsInstance(found, BaseException)
        self.assertEqual(self.host.root("cat " + self.keys), before)
        self.assertEqual(self.secret(), old)

    def test_a_cancel_after_the_change_still_removes_the_old_key(self):
        # Found by a review: a progress message raises the cancel
        old, line = self.stored()
        found = self.stopped_at("Removing the old key from web1")
        self.assertNotIsInstance(found, BaseException)
        self.assertNotIn(line.split()[1], self.host.root("cat " + self.keys))
        self.assertTrue(self.logs_in(self.secret()))
        self.assertFalse(self.logs_in(old))


class TestLoginKeyRotationUbuntu(TestLoginKeyRotation):
    family = "ubuntu"


class TestLoginKeyRotationRocky(TestLoginKeyRotation):
    family = "rocky"
