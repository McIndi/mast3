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
import tempfile
import time
import unittest

from mast.testsuite.integration.runtime import ContainerUnavailable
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
        except ContainerUnavailable as exc:
            raise unittest.SkipTest(str(exc))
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

    def rows(self, result, ok=True):
        if ok:
            self.assertTrue(all(result.outcomes()), result.data())
        return result.rows


class TestHelper(HelperCase):

    def test_check_credentials_sees_it(self):
        from mast_linux import commands
        rows = self.rows(commands.check_credentials(
            targets=["web1"], credentials=LOGIN))
        self.assertTrue(rows[0][3].startswith("version "), rows)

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
