# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the Linux plugin (mast_linux): the parsing of its fixed
operations, get-status and check-credentials against an SSH server in
this process (paramiko), a password and a stored SSH key, the pinned
host key, and the key that reaches the command only in memory.
"""
import json
import socket
import threading
import time
import unittest
from unittest import mock

import paramiko

from mast import jobs, permissions, registry
from mast.cli.results import SSHIdentity, stored_credential
from mast.credentials import store, testing
from mast.jobs import db
from mast.jobs.auth import Principal
from mast.jobs.models import Job, JobEvent, JobResult
from mast_linux import commands, host as hosts, status
from mast.testing import PluginCase, ssh_key

OS_RELEASE = """# A comment
NAME="Fedora Linux"
VERSION_ID=45
PRETTY_NAME="Fedora Linux 45 (Server Edition)"
ID=fedora
EVIL=$(touch /tmp/pwned)
not a line
"""

OUTPUTS = {
    "cat /etc/os-release": OS_RELEASE,
    "uname -r": "7.3.4-300.fc45.x86_64\n",
    "cat /proc/uptime": "273845.12 1000.00\n",
    "cat /proc/loadavg": "0.25 0.10 0.05 1/300 4242\n",
    "cat /proc/meminfo": "MemTotal:       16000000 kB\n"
                         "MemFree:         1000000 kB\n"
                         "MemAvailable:    4000000 kB\n"
                         "SwapTotal:       2000000 kB\n"
                         "SwapFree:        1500000 kB\n",
    "nproc": "4\n",
    "df -kP /": "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
                "/dev/vda1 100000 70000 30000 70% /\n",
    "true": "",
    # The user of the fake server is not root, in no admin group, and
    # can write no system file
    hosts.OPERATIONS["privileges"]: "1000\nops users\n",
    # The root helper is not installed on the fake server
    hosts.OPERATIONS["helper"]: "",
    "getent passwd": "root:x:0:0:root:/root:/bin/bash\n"
                     "ops:x:1000:1000:Ops:/home/ops:/bin/bash\n"
                     "web:x:1001:1001::/srv/web:/sbin/nologin\n",
    "getent group": "root:x:0:\nwheel:x:10:ops\nops:x:1000:\n"
                    "web:x:1001:ops\n",
    "ip -o link show": (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state "
        "UNKNOWN mode DEFAULT group default qlen 1000\\    link/loopback "
        "00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
        "2: eth0@if7: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc "
        "noqueue state UP mode DEFAULT group default \\    link/ether "
        "52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff\n"),
    "cat /etc/hosts": "# The hosts\n127.0.0.1 localhost\n"
                      "10.0.0.9 db1 db1.lab # the database\n",
    hosts.OPERATIONS["network"]: (
        "#arch\nx86_64\n#addr\n"
        "2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n"
        "#route4\ndefault via 10.0.0.1 dev eth0 metric 100\n#route6\n"
        "#tcp\n  sl  local_address rem_address   st\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000\n"
        "#tcp6\n#udp\n#udp6\n"),
}


class SSHServer(object):
    """An SSH server on 127.0.0.1 that takes the password `secret` of
    the user `ops`, or the key `authorized`, and answers the fixed
    operations. `commands` has every command that it was asked to run,
    and `logins` how each login was made. With `run`, a command that is
    not a fixed operation is given to `run(command)`, which returns
    `(status, stdout)`; `sent` has all that the server sent."""

    def __init__(self, authorized=None, run=None):
        self.host_key = paramiko.Ed25519Key.from_private_key(
            __import__("io").StringIO(ssh_key()))
        self.authorized = authorized
        self.run = run
        self.sent = []
        self.commands = []
        self.logins = []
        # The terminal types of the shells, and the lines that they got
        self.terms = []
        self.lines = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    @property
    def pin(self):
        return "{} {}".format(self.host_key.get_name(),
                              self.host_key.get_base64())

    def stop(self):
        self.stopped.set()
        self.sock.close()

    def _serve(self):
        while not self.stopped.is_set():
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._session, args=(client,),
                             daemon=True).start()

    def _session(self, client):
        server = self
        transport = paramiko.Transport(client)
        transport.add_server_key(self.host_key)

        class Interface(paramiko.ServerInterface):
            def get_allowed_auths(self, username):
                return "password,publickey"

            def check_auth_password(self, username, password):
                if username == "ops" and password == "secret":
                    server.logins.append("password")
                    return paramiko.AUTH_SUCCESSFUL
                return paramiko.AUTH_FAILED

            def check_auth_publickey(self, username, key):
                if server.authorized is not None and username == "ops" \
                        and key.get_base64() == server.authorized:
                    server.logins.append("key")
                    return paramiko.AUTH_SUCCESSFUL
                return paramiko.AUTH_FAILED

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED

            def check_channel_pty_request(self, channel, term, *args):
                server.terms.append(term.decode() if isinstance(
                    term, bytes) else term)
                return True

            def check_channel_shell_request(self, channel):
                threading.Thread(target=server._shell, args=(channel,),
                                 daemon=True).start()
                return True

            def check_channel_exec_request(self, channel, command):
                command = command.decode()
                server.commands.append(command)

                def answer():
                    # After paramiko answers the request
                    time.sleep(0.05)
                    if command in OUTPUTS:
                        channel.sendall(OUTPUTS[command].encode())
                        channel.send_exit_status(0)
                    elif server.run is not None:
                        status, out = server.run(command)
                        server.sent.append(out)
                        if out:
                            channel.sendall(out)
                        channel.send_exit_status(status)
                    else:
                        channel.send_stderr(b"not allowed\n")
                        channel.send_exit_status(127)
                    channel.close()
                threading.Thread(target=answer, daemon=True).start()
                return True

        try:
            transport.start_server(server=Interface())
            while transport.is_active() and not self.stopped.is_set():
                transport.join(0.2)
        except Exception:
            pass
        finally:
            transport.close()


def _shell_of(server, channel):
    """An interactive shell, as a terminal sees one: it echoes each line,
    has a prompt of its own until the terminal sets PS1, asks for a
    password after `ask`, and gives no prompt after `quiet`."""
    prompt = "$ "
    channel.sendall(b"Welcome to web1\r\nLast login: never\r\n" +
                    prompt.encode())
    buffer = b""
    asking = False
    while not channel.closed:
        try:
            data = channel.recv(1024)
        except Exception:
            return
        if not data:
            return
        buffer += data
        while b"\n" in buffer:
            raw, buffer = buffer.split(b"\n", 1)
            line = raw.decode()
            server.lines.append(line)
            if asking:
                asking = False
                channel.sendall(b"\r\nchanged\r\n" + prompt.encode())
            elif "PS1=" in line:
                prompt = "ops@web1:~$ "
                channel.sendall(line.encode() + b"\r\n" + prompt.encode())
            elif line == "ask":
                asking = True
                channel.sendall(b"ask\r\n[sudo] password for ops: ")
            elif line == "quiet":
                channel.sendall(b"quiet\r\nworking")
            elif line == "exit":
                channel.sendall(b"exit\r\nlogout\r\n")
                channel.close()
                return
            else:
                channel.sendall(line.encode() + b"\r\nout of " +
                                line.encode() + b"\r\n" + prompt.encode())


SSHServer._shell = _shell_of


def public_base64(private_key):
    """The base64 of the public key of an OpenSSH private key."""
    return paramiko.Ed25519Key.from_private_key(
        __import__("io").StringIO(private_key)).get_base64()


class TestStatus(unittest.TestCase):

    def test_os_release_is_data(self):
        found = status.os_release(OS_RELEASE)
        self.assertEqual(found["PRETTY_NAME"],
                         "Fedora Linux 45 (Server Edition)")
        self.assertEqual(found["VERSION_ID"], "45")
        # Not run: kept as the text that it is
        self.assertEqual(found["EVIL"], "$(touch /tmp/pwned)")
        self.assertNotIn("not a line", " ".join(found))

    def test_numbers(self):
        self.assertEqual(status.uptime("273845.12 1000.00\n"), 273845.12)
        self.assertIsNone(status.uptime(""))
        self.assertEqual(status.loadavg("0.25 0.10 0.05 1/300 4242"),
                         (0.25, 0.10, 0.05))
        self.assertEqual(status.meminfo(OUTPUTS["cat /proc/meminfo"]),
                         (16000000, 4000000))
        self.assertEqual(status.describe_uptime(273845), "3d 4h 4m")
        self.assertEqual(status.swap(OUTPUTS["cat /proc/meminfo"]),
                         (2000000, 1500000))
        self.assertEqual(status.swap("MemTotal: 1 kB"), (None, None))
        self.assertEqual(status.nproc("4\n"), 4)
        for text in ("", "zero", "0"):
            self.assertIsNone(status.nproc(text))
        self.assertEqual(status.df_free_pct(OUTPUTS["df -kP /"]), 30.0)
        # A long device name on a line of its own is not POSIX output,
        # but the numbers are still the last columns
        self.assertEqual(status.df_free_pct(
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
            "/dev/mapper/a 100 25 75 25% /\n"), 75.0)
        for text in ("", "header only\n", "h\n/dev/x a b c d /\n",
                     "h\n/dev/x 0 0 0 0% /\n"):
            self.assertIsNone(status.df_free_pct(text), text)

    def test_privileges(self):
        cases = {
            "0\nroot\n": (True, "it is root"),
            "1000\nops wheel docker\n":
                (True, "it is in the group wheel, docker"),
            "1000\nops\nwritable /etc/sudoers.d\n":
                (True, "it can write /etc/sudoers.d"),
            "1000\nops users\n": (False, ""),
            # A group whose name only looks like one
            "1000\nops sudoers wheels\n": (False, ""),
            "": (None, ""),
            "id: unknown\n": (None, ""),
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(status.privileges(text), expected)

    def test_only_fixed_operations(self):
        self.assertEqual(set(hosts.OPERATIONS.values()), set(OUTPUTS))


ADMIN = Principal("alice")


class LinuxCase(PluginCase):

    def setUp(self):
        super().setUp()
        self.as_user(ADMIN.name, ["admin"])
        self.as_user("olga", ["viewer", "operator"], roles=["operator"])
        self.key = ssh_key()
        self.server = SSHServer(authorized=public_base64(self.key))
        self.addCleanup(self.server.stop)
        registry.add("web1", "linux", "127.0.0.1",
                     attributes={"ssh_port": self.server.port,
                                 "connect_timeout": 5})

    def pin(self, name="web1"):
        registry.pin(name, "ssh", self.server.pin, "test")


class TestCommands(LinuxCase):

    def test_get_network(self):
        self.pin()
        result = commands.get_network(targets=["web1"],
                                      credentials=["ops:secret"])
        self.assertEqual(result.outcomes(), [True])
        self.assertEqual(result.networks["web1"]["addresses"][0]["address"],
                         "10.0.0.5")
        self.assertIn("10.0.0.5/24", result.text())
        self.assertLessEqual(set(self.server.commands), set(OUTPUTS))

    def test_get_network_of_a_host_that_cannot_be_read(self):
        self.pin()
        result = commands.get_network(targets=["web1"],
                                      credentials=["ops:wrong"])
        self.assertEqual(result.outcomes(), [False])
        self.assertIn("web1", result.problems)

    def test_get_status_with_a_password(self):
        self.pin()
        result = commands.get_status(targets=["web1"],
                                     credentials=["ops:secret"])
        self.assertEqual(list(result.header), [
            "target", "os", "kernel", "uptime", "load", "memory", "problem"])
        self.assertEqual(result.rows, [[
            "web1", "Fedora Linux 45 (Server Edition)",
            "7.3.4-300.fc45.x86_64", "3d 4h 4m", "0.25 0.10 0.05",
            "75% of 15.3 GiB used", ""]])
        self.assertEqual(result.outcomes(), [True])
        self.assertEqual(self.server.logins, ["password"])
        # Nothing but the fixed operations
        self.assertLessEqual(set(self.server.commands), set(OUTPUTS))

    def test_whether_the_user_can_change_the_host(self):
        self.pin()
        result = commands.check_credentials(targets=["web1"],
                                            credentials=["ops:secret"])
        self.assertEqual(result.rows[0][:4],
                         ["web1", "yes", "no", "not installed"])
        self.assertIn(hosts.OPERATIONS["privileges"], self.server.commands)
        # Whether the helper is there is read with no sudo
        self.assertIn(hosts.OPERATIONS["helper"], self.server.commands)
        self.assertFalse([c for c in self.server.commands if "sudo -" in c])
        self.assertNotIn("sudo -", hosts.OPERATIONS["privileges"])

    def test_a_wrong_password_is_a_failure(self):
        self.pin()
        result = commands.check_credentials(targets=["web1"],
                                            credentials=["ops:wrong"])
        self.assertEqual(result.rows[0][:3], ["web1", "no", "unknown"])
        self.assertIn("Authentication", result.rows[0][-1])
        self.assertEqual(result.outcome, jobs.FAILED)

    def test_a_host_key_that_is_not_the_pin(self):
        registry.pin("web1", "ssh", "ssh-ed25519 " + public_base64(ssh_key()),
                     "test")
        result = commands.check_credentials(targets=["web1"],
                                            credentials=["ops:secret"])
        self.assertEqual(result.rows[0][1], "no")
        self.assertIn("HostKeyMismatch", result.rows[0][-1])
        self.assertEqual(self.server.logins, [])

    def test_a_stored_credential_needs_a_pin(self):
        with stored_credential("deploy"):
            result = commands.check_credentials(
                targets=["web1"], credentials=["ops:secret"])
        self.assertIn("NotPinned", result.rows[0][-1])
        self.assertEqual(self.server.logins, [])

    def test_a_key_in_memory(self):
        self.pin()
        from mast.cli.results import stored_identity
        with stored_credential("deploy"), stored_identity(
                SSHIdentity("ops", self.key)):
            result = commands.check_credentials(targets=["web1"])
        self.assertEqual(result.rows[0][1], "yes", result.rows)
        self.assertEqual(self.server.logins, ["key"])
        self.assertNotIn(self.key, repr(SSHIdentity("ops", self.key)))

    def test_an_encrypted_key(self):
        key = ssh_key(passphrase="Key-Passphrase-1")
        loaded = hosts.load_key(SSHIdentity("ops", key, "Key-Passphrase-1"))
        self.assertEqual(loaded.get_base64(),
                         paramiko.Ed25519Key.from_private_key(
                             __import__("io").StringIO(key),
                             password="Key-Passphrase-1").get_base64())
        with self.assertRaises(ValueError):
            hosts.load_key(SSHIdentity("ops", key, "wrong"))


class TestMonitor(LinuxCase):
    """The status of a host for the status monitoring of core."""

    def test_a_poll_reads_the_fixed_operations(self):
        from mast.status import commands as status_commands
        from mast.status.models import MonitorLatest
        self.pin()
        result = status_commands.collect(status_commands.Collect(
            targets=["web1"], credentials=["ops:secret"], timeout=10))
        self.assertEqual(result.outcomes(), [True], result.rows)
        self.assertLessEqual(set(self.server.commands), set(OUTPUTS))
        with db.session() as session:
            latest = session.get(MonitorLatest, registry.get("web1").id)
            self.assertEqual(latest.values, {
                "load_per_cpu": 0.0625, "load_1m": 0.25, "load_5m": 0.1,
                "load_15m": 0.05, "mem_used_pct": 75.0,
                "swap_used_pct": 25.0, "root_free_pct": 30.0})
            self.assertEqual(latest.facts, {
                "os": "Fedora Linux 45 (Server Edition)",
                "kernel": "7.3.4-300.fc45.x86_64",
                "uptime_seconds": 273845, "cpus": 4})
            # And its network, for the page of the host
            network = latest.detail["network"]
            self.assertIsNone(network["error"])
            self.assertEqual([a["address"] for a in network["addresses"]],
                             ["10.0.0.5"])
            self.assertEqual([r["gateway"] for r in network["routes"]],
                             ["10.0.0.1"])
            self.assertEqual([p["port"] for p in network["listening"]],
                             [22])

    def test_the_timeout_covers_the_whole_read(self):
        """Operations that are each quick enough but too slow together:
        the read stops at its deadline, and says so, rather than after
        core has given up on it."""
        import time
        from mast.status import commands as status_commands
        from mast.status.models import MonitorLatest
        from mast_linux.host import Host
        self.pin()
        real = Host.run
        ran = []

        def slow(host, operation):
            ran.append(operation)
            time.sleep(0.4)
            return real(host, operation)

        with mock.patch.object(Host, "run", slow):
            result = status_commands.collect(status_commands.Collect(
                targets=["web1"], credentials=["ops:secret"], timeout=1))
        self.assertEqual(result.outcomes(), [False])
        self.assertLess(len(ran), 7)
        with db.session() as session:
            latest = session.get(MonitorLatest, registry.get("web1").id)
        self.assertEqual(latest.error,
                         "TimeoutError: no status in 1 seconds")

    def test_the_health_of_a_host(self):
        from mast.status import commands as status_commands
        from mast.status import store
        self.pin()
        status_commands.collect(status_commands.Collect(
            targets=["web1"], credentials=["ops:secret"]))
        found = store.statuses(kind="linux")
        self.assertEqual([(s["target"], s["health"]) for s in found],
                         [("web1", "ok")])

    def test_a_host_whose_key_is_not_pinned_is_not_read_with_a_stored_key(
            self):
        from mast.status import Login
        from mast_linux import monitor
        identity = SSHIdentity("ops", self.key)
        with stored_credential("web-key"):
            with self.assertRaises(Exception):
                monitor.read(registry.get("web1"),
                             Login("ops", identity=identity,
                                   stored="web-key"), 5, None)
        self.assertEqual(self.server.commands, [])

    def test_a_host_without_swap(self):
        from mast.status import Login
        from mast_linux import monitor
        self.pin()
        OUTPUTS_BEFORE = dict(OUTPUTS)
        self.addCleanup(OUTPUTS.update, OUTPUTS_BEFORE)
        OUTPUTS["cat /proc/meminfo"] = ("MemTotal: 1000 kB\n"
                                        "MemAvailable: 500 kB\n"
                                        "SwapTotal: 0 kB\nSwapFree: 0 kB\n")
        found = monitor.read(registry.get("web1"),
                             Login("ops", password="secret"), 5, None)
        self.assertIsNone(found.values["swap_used_pct"])
        self.assertEqual(found.values["mem_used_pct"], 50.0)


class TestStoredKeyJobs(LinuxCase):
    """A job with a stored SSH key, through the queue and the runner."""

    def setUp(self):
        super().setUp()
        # The Linux commands that read are the viewer role for linux
        permissions.add_group("linux-readers")
        permissions.grant("linux-readers", "mast-viewer",
                          providers=["linux"])
        permissions.add_member("linux-readers", "alice")
        self.pin()
        store.create("web-key", "ops", type=store.SSH_KEY,
                     private_key=self.key, bindings=["web1"],
                     principal=ADMIN)

    def run_job(self, command, **params):
        job_id = jobs.submit(command, dict(targets=["web1"],
                                           credential="web-key", **params),
                             principal=ADMIN)
        self.assertEqual(jobs.claim("w1", job_id=job_id), job_id)
        jobs.run_job(job_id, "w1")
        return job_id

    def test_a_poll_with_a_stored_key(self):
        from mast.status.models import MonitorLatest
        job_id = jobs.submit("core.collect-status", dict(
            targets=["web1"], credential="web-key"), principal=ADMIN,
            passive=True)
        self.assertEqual(jobs.claim("w1", job_id=job_id), job_id)
        jobs.run_job(job_id, "w1")
        info = jobs.get(job_id)
        self.assertEqual(info.status, jobs.SUCCEEDED, info.error)
        self.assertEqual(self.server.logins, ["key"])
        with db.session() as session:
            latest = session.get(MonitorLatest, registry.get("web1").id)
            self.assertEqual((latest.ok, latest.credential),
                             (True, "web-key"))
            self.assertEqual(latest.values["mem_used_pct"], 75.0)

    def test_get_status_with_a_stored_key(self):
        job_id = self.run_job("linux.get-status")
        info = jobs.get(job_id)
        self.assertEqual(info.status, jobs.SUCCEEDED, info.error)
        self.assertEqual(self.server.logins, ["key"])
        data = jobs.result(job_id).data
        self.assertEqual(data["rows"][0][2], "7.3.4-300.fc45.x86_64")
        self.assertEqual([u.appliance for u in store.uses("web-key")],
                         ["web1"])
        # The key is nowhere in the database
        lines = [line for line in self.key.splitlines()
                 if "PRIVATE KEY" not in line]
        with db.session() as session:
            stored = json.dumps([
                session.get(Job, job_id).params,
                [e.message for e in session.query(JobEvent)],
                [(r.text, r.html, r.history, r.data)
                 for r in session.query(JobResult)]], default=str)
        for line in lines:
            self.assertNotIn(line, stored)

    def test_mast_credentials_test(self):
        command = testing.command("web1")
        self.assertEqual(command, "linux.check-credentials")
        job_id = jobs.submit(command, testing.params("web-key", "web1"),
                             principal=ADMIN)
        jobs.claim("w1", job_id=job_id)
        jobs.run_job(job_id, "w1")
        outcome = testing._outcome(jobs.get(job_id), jobs.result(job_id))
        self.assertTrue(outcome.ok, outcome.problem)
        # The user of the fake server is not root and in no admin group
        self.assertIs(outcome.can_write, False)
        self.assertEqual(outcome.firmware,
                         "Fedora Linux 45 (Server Edition)")

    def test_a_key_is_not_bound_to_a_kind_that_takes_only_passwords(self):
        # A device of the conformance plugin of core's tests takes only
        # passwords, as a DataPower appliance
        registry.add("dp9", "device", "127.0.0.1")
        with self.assertRaises(store.InvalidValue):
            store.rebind("web-key", ["web1", "dp9"], principal=ADMIN)

    def test_the_viewer_role_for_the_plugin(self):
        group = permissions.get_group("linux-readers")
        self.assertEqual(group.sets, ("mast-viewer",))
        self.assertEqual(group.members, ("alice",))
        permissions.add_member("linux-readers", "olga")
        decision = permissions.check_command("olga", "linux.get-status",
                                             ["web1"])
        self.assertTrue(all(d.allowed for d in decision))
        self.assertTrue(Principal("olga"))

    def test_the_viewer_leaves_out_the_sensitive_reads_without_denying_them(
            self):
        from mast.jobs import registry as commands
        sensitive = {c.name for c in commands.commands("linux")
                     if c.access == "sensitive"}
        self.assertEqual(sensitive, {
            "get-file", "get-directory", "fetch-logs", "backup",
            "get-diag-info", "check-paths"})
        permissions.add_member("linux-readers", "olga")
        for command, allowed in (("linux.get-status", True),
                                 ("linux.get-file", False),
                                 ("linux.backup", False)):
            with self.subTest(command=command):
                self.assertEqual(all(d.allowed for d in
                                     permissions.check_command(
                                         "olga", command, ["web1"])),
                                 allowed)
        # A set that is copied from the template of the plugin may back up:
        # the viewer takes nothing from it
        template = permissions.template("linux-files")
        permissions.add_set("files", list(template.rules))
        permissions.add_group("files-group", sets=["files"])
        permissions.add_member("files-group", "olga")
        for command in ("linux.backup", "linux.get-file"):
            with self.subTest(command=command, also="linux-files"):
                self.assertTrue(all(d.allowed for d in
                                    permissions.check_command(
                                        "olga", command, ["web1"])))


class TestTerminal(LinuxCase):
    """The shell of a Linux host on the Terminal page (mast_linux.terminal)."""

    def shell(self, login=None):
        from mast.terminal.shell import Login
        from mast_linux.terminal import LinuxShell
        self.pin()
        shell = LinuxShell(registry.by_name("web1"),
                           login or Login("ops", "secret"), {})
        self.addCleanup(shell.close)
        return shell

    def test_it_logs_in_and_knows_its_prompt(self):
        shell = self.shell()
        banner = shell.connect(5)
        self.assertIn("Welcome to web1", banner)
        # Its own prompt replaces that of the login
        self.assertTrue(banner.endswith("ops@web1:~$ "), banner)
        self.assertNotIn("PS1", banner)
        self.assertEqual(self.server.terms, ["dumb"])
        self.assertIn("PS1=", self.server.lines[0])
        self.assertEqual(shell.run("hostname", 5).replace("\r", ""),
                         "hostname\nout of hostname\nops@web1:~$ ")
        self.assertTrue(shell.connected())

    def test_a_password_prompt_and_a_quiet_program(self):
        from mast.terminal.shell import is_password_prompt
        shell = self.shell()
        shell.connect(5)
        answer = shell.run("ask", 5)
        self.assertTrue(is_password_prompt(answer), answer)
        self.assertIn("changed", shell.run("hunter2", 5))
        # No prompt: the answer ends after the quiet seconds
        shell.quiet_seconds = 0.3
        started = time.monotonic()
        self.assertIn("working", shell.run("quiet", 5))
        self.assertLess(time.monotonic() - started, 3)

    def test_exit_ends_it(self):
        shell = self.shell()
        shell.connect(5)
        self.assertIn("logout", shell.run("exit", 5))
        for _ in range(20):
            if not shell.connected():
                break
            time.sleep(0.05)
        self.assertFalse(shell.connected())
        with self.assertRaises(ConnectionError):
            shell.run("hostname", 5)

    def test_with_a_stored_key(self):
        from mast.terminal.shell import Login
        shell = self.shell(Login("ops", identity=SSHIdentity("ops", self.key)))
        self.assertIn("ops@web1", shell.connect(5))
        self.assertEqual(self.server.logins, ["key"])

    def test_an_unpinned_host_key_with_a_stored_credential(self):
        from mast.terminal.shell import Login
        from mast_linux.terminal import LinuxShell
        shell = LinuxShell(registry.by_name("web1"), Login("ops", "secret"),
                           {})
        self.addCleanup(shell.close)
        with stored_credential(True), self.assertRaises(Exception):
            shell.connect(5)
        self.assertEqual(self.server.logins, [])

    def test_the_kind_has_the_shell_and_its_command(self):
        from mast.jobs import registry as commands_registry
        from mast.terminal.shell import shell_of
        from mast_linux.terminal import LinuxShell
        self.assertIs(shell_of("linux"), LinuxShell)
        command = commands_registry.resolve("linux.terminal")
        self.assertEqual(command.effect, "change")
        with self.assertRaises(RuntimeError):
            commands.terminal(targets=["web1"])


class TestBackupIsKept(LinuxCase):
    """A backup is listed on the page of its host (mast.backups), with
    the restore task of the kind."""

    def test_a_backup_is_kept(self):
        import io
        import os
        import tarfile
        import tempfile
        from mast import backups as kept
        from mast_linux import backups
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as tout:
            info = tarfile.TarInfo("etc/hosts")
            info.size = 3
            tout.addfile(info, io.BytesIO(b"ok\n"))
        target = registry.get("web1")
        out = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(out))

        def each(params, verb, save, header):
            return save(None, target, None)
        with mock.patch.object(backups.privileged, "notes",
                               return_value=(data.getvalue(), [])), \
                mock.patch.object(backups, "for_each_host", each):
            name, count, left = backups.backup(backups.Backup(
                targets=["web1"], credentials=["ops:secret"],
                path=["/etc/hosts"], out_dir=out))
        [found] = kept.list_for("web1")
        self.assertEqual((found.path, found.command, found.label),
                         (os.path.realpath(name), "linux.backup",
                          "/etc/hosts"))
        self.assertEqual(kept.restore_task("web1").command, "linux.restore")


def _tar(*members):
    """A gzip tar (bytes) of `(name, bytes)`."""
    import io
    import tarfile
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tout:
        for name, content in members:
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tout.addfile(info, io.BytesIO(content))
    return data.getvalue()


class TestLargeBackups(LinuxCase):
    """Backups are read and written in parts, through files, and stop at
    max_backup_bytes (W11)."""

    def test_a_round_trip_through_files(self):
        import tempfile
        from mast_linux import backups
        data = _tar(("etc/a", b"a" * 3000000), ("etc/b", b"b\n"))
        with tempfile.TemporaryFile() as out, \
                tempfile.TemporaryFile() as again:
            _, manifest = backups.with_manifest(data, "web1", ["/etc"],
                                                out=out)
            self.assertEqual(sorted(manifest["files"]), ["/etc/a", "/etc/b"])
            out.seek(0)
            found, archive = backups.check_backup(out, out=again)
            self.assertEqual(found["files"], manifest["files"])
        # As bytes, as before
        archive, manifest = backups.with_manifest(data, "web1", ["/etc"])
        self.assertEqual(backups.check_backup(archive)[0]["host"], "web1")

    def test_a_backup_past_the_limit_stops_and_leaves_nothing(self):
        import os
        import tempfile
        from mast_linux import backups
        # Many members: none too large alone, too many together; and one
        # that compresses to little (a gzip bomb)
        many = _tar(*[("etc/f{}".format(n), b"x" * 1000)
                      for n in range(50)])
        bomb = _tar(("etc/zeros", b"\0" * 5000000))
        self.assertLess(len(bomb), 20000)
        for data, limit in ((many, 20000), (bomb, 1000000)):
            with self.subTest(limit=limit):
                with self.assertRaisesRegex(backups.TooLarge,
                                            "max_backup_bytes"):
                    backups.with_manifest(data, "web1", ["/etc"],
                                          limit=limit)
        archive, _ = backups.with_manifest(many, "web1", ["/etc"])
        with self.assertRaises(backups.TooLarge):
            backups.check_backup(archive, limit=20000)
        # A backup command: no file is left in out_dir or in tmp
        target = registry.get("web1")
        out = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(out))

        def notes(host, target, operation, *paths, out_file=None, **kw):
            out_file.write(many)
            return b"", []
        name = os.path.join(out, "web1.tar.gz")
        from mast.config import MAST_HOME
        tmp = os.path.join(MAST_HOME, "tmp")
        os.makedirs(tmp, exist_ok=True)
        before = sorted(os.listdir(tmp))
        with mock.patch.object(backups.privileged, "notes", notes), \
                mock.patch.object(backups, "max_backup_bytes",
                                  return_value=20000):
            with self.assertRaises(backups.TooLarge):
                backups._write_backup(None, target, ["/etc"], name)
        self.assertEqual(os.listdir(out), [])
        self.assertEqual(sorted(os.listdir(tmp)), before)

    def test_a_backup_that_was_made_can_be_restored(self):
        # From the Codex review: a manifest over a fixed cap of 16 MiB
        # made a backup that could not be restored. The manifest counts
        # against max_backup_bytes on both sides now
        from mast_linux import backups
        data = _tar(*[("etc/{}/f{}".format("d" * 100, n), b"")
                      for n in range(300)])
        archive, manifest = backups.with_manifest(data, "web1", ["/etc"])
        size = len(json.dumps(manifest, indent=1, sort_keys=True))
        with mock.patch.object(backups, "CHUNK", 1024):
            self.assertGreater(size, 16 * 1024)
            found, _ = backups.check_backup(archive)
        self.assertEqual(found["files"], manifest["files"])
        # Past the limit, both refuse it
        with self.assertRaises(backups.TooLarge):
            backups.with_manifest(data, "web1", ["/etc"], limit=size - 1)
        with self.assertRaises(backups.TooLarge):
            backups.check_backup(archive, limit=size - 1)

    def test_the_limit_is_in_linux_conf(self):
        from mast_linux import backups
        self.assertEqual(backups.max_backup_bytes(), 10 * 1024 ** 3)
        with mock.patch("mast.config.get_config") as get_config:
            get_config.return_value.getint.return_value = 1234
            self.assertEqual(backups.max_backup_bytes(), 1234)


class TestRawLimit(LinuxCase):
    """What the helper sends for a backup stops at a limit too, so that a
    large or hostile host cannot fill the disk of MAST (from a review)."""

    def host(self, chunks):
        stdin, stdout, stderr = mock.Mock(), mock.Mock(), mock.Mock()
        stdout.read.side_effect = list(chunks) + [b""]
        stderr.read.return_value = b""
        stdout.channel.recv_exit_status.return_value = 0
        client = mock.Mock()
        client.exec_command.return_value = (stdin, stdout, stderr)
        return hosts.Host("web1", client, 5, username="mast"), stdout

    def test_exchange_stops_past_the_limit(self):
        import io
        from mast.jobs import transcript
        host, stdout = self.host([b"x" * 1000] * 5)
        out = io.BytesIO()
        with transcript.collecting() as kept, \
                self.assertRaises(hosts.OutputTooLarge):
            host.exchange("helper backup /", out_file=out, out_limit=2500)
        # Not a byte past it is kept, and the host is not waited for
        self.assertEqual(len(out.getvalue()), 2000)
        stdout.channel.close.assert_called_once_with()
        stdout.channel.recv_exit_status.assert_not_called()
        self.assertIn("stopped: more than 2500 bytes", kept[0])
        # Up to the limit, it is whole
        host, _ = self.host([b"x" * 1000] * 2)
        out = io.BytesIO()
        host.exchange("helper backup /", out_file=out, out_limit=2000)
        self.assertEqual(len(out.getvalue()), 2000)

    def test_a_backup_past_the_raw_limit_leaves_nothing(self):
        import os
        import tempfile
        from mast.config import MAST_HOME
        from mast_linux import backups
        self.assertGreater(backups.raw_limit(1000), 1000)
        target = registry.get("web1")
        out = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(out))
        tmp = os.path.join(MAST_HOME, "tmp")
        os.makedirs(tmp, exist_ok=True)
        before = sorted(os.listdir(tmp))

        def notes(host, target, operation, *paths, out_file=None,
                  out_limit=None, **kw):
            self.assertEqual(out_limit, backups.raw_limit(20000))
            out_file.write(b"x" * 100)
            raise hosts.OutputTooLarge("web1: too much")
        name = os.path.join(out, "web1.tar.gz")
        with mock.patch.object(backups.privileged, "notes", notes), \
                mock.patch.object(backups, "max_backup_bytes",
                                  return_value=20000):
            with self.assertRaisesRegex(backups.TooLarge, "max_backup_bytes"):
                backups._write_backup(None, target, ["/etc"], name)
        self.assertEqual(os.listdir(out), [])
        self.assertEqual(sorted(os.listdir(tmp)), before)


class TestHistory(unittest.TestCase):
    """What a host was sent and answered goes in the history of the job
    (mast.jobs.transcript): a password on the input and the contents of
    files only by their size."""

    def host(self, out=b"", err=b"", status=0):
        stdin, stdout, stderr = mock.Mock(), mock.Mock(), mock.Mock()
        stdout.read.return_value = out
        stderr.read.return_value = err
        stdout.channel.recv_exit_status.return_value = status
        client = mock.Mock()
        client.exec_command.return_value = (stdin, stdout, stderr)
        return hosts.Host("web1", client, 5, username="mast")

    def test_a_command_and_its_output(self):
        from mast.jobs import transcript
        with transcript.collecting() as kept:
            self.host(out=b"Linux 7.3\n", err=b"a warning").run("kernel")
        [entry] = kept
        self.assertIn("web1 SSH", entry)
        self.assertIn("stdout: Linux 7.3", entry)
        self.assertIn("stderr: a warning", entry)
        self.assertIn("exit status: 0", entry)

    def test_a_password_and_the_contents_of_files_are_not_kept(self):
        from mast.jobs import transcript
        from mast_linux import privileged
        with transcript.collecting() as kept:
            self.host().exchange("helper user-password bob",
                                 data=b"hunter2\n",
                                 **privileged._history("user-password"))
            self.host(out=b"root:$6$saltsalt$hash:1:::\n").exchange(
                "helper read-file /etc/shadow",
                **privileged._history("read-file"))
            self.host().exchange("helper keys-add bob", data=b"ssh-ed25519 AAAA\n",
                                 **privileged._history("keys-add"))
        text = "\n".join(kept)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("saltsalt", text)
        self.assertIn("(8 bytes: the new password, not kept)", text)
        self.assertIn("bytes: the contents of files, not kept)", text)
        self.assertIn("stdin: ssh-ed25519 AAAA", text)

    def test_outside_a_job_nothing_is_kept(self):
        self.host(out=b"x").run("kernel")
