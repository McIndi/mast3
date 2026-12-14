# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the network of a Linux host (`mast_linux.network`): the
output of the operation `network` on BusyBox (the lab's Alpine), on
iproute2, on a big-endian machine and on a host without `ip`.
"""
import unittest
from datetime import datetime, timezone

from mast_linux import netconf, network, privileged
from mast_linux.host import OPERATIONS, HostError

T0 = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)

# linux1 of the lab (Alpine, BusyBox ip), cut short
BUSYBOX = """#arch
x86_64
#addr
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
1: lo    inet6 ::1/128 scope host \\       valid_lft forever preferred_lft forever
2: eth0    inet 172.19.62.224/20 brd 172.19.63.255 scope global noprefixroute eth0\\       valid_lft forever preferred_lft forever
2: eth0    inet6 fe80::54c0:9eff:fe09:54e2/64 scope link flags 02 \\       valid_lft forever preferred_lft forever
#route4
default via 172.19.48.1 dev eth0  metric 100
172.19.48.0/20 dev eth0 scope link  metric 100
#route6
fe80::/64 dev eth0  metric 256
default via fe80::1 dev eth0  metric 1024
#tcp
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:08AE 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 52850520 1 00000000ee13722c 100 0 0 10 0
   1: 00000000:20FB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 52854831 1 0000000058a81a41 100 0 0 10 0
   2: E03E13AC:BBBA E03E13AC:08AE 06 00000000:00000000 03:000015BB 00000000     0        0 0 3 00000000d7c232cd
#tcp6
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:08AE 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 52850522 1 0000000000000000 100 0 0 10 0
#udp
   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
#udp6
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
"""

# A host with iproute2: a veth (eth0@if12), a route over two next hops,
# an unreachable route, a bound and a connected UDP socket, and ::1
IPROUTE2 = """#arch
x86_64
#addr
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0@if12    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\\       valid_lft forever preferred_lft forever
#route4
default proto static metric 50
\tnexthop via 10.0.0.1 dev eth0 weight 1
\tnexthop via 10.0.0.2 dev eth0 weight 1
10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.5
unreachable 192.168.99.0/24
#route6
#tcp
  sl  local_address rem_address   st
   0: 0100007F:0019 00000000:0000 0A 00000000:00000000
#tcp6
  sl  local_address remote_address st
   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000
#udp
  sl  local_address rem_address   st
   0: 00000000:0035 00000000:0000 07 00000000:00000000
   1: 0500000A:C350 0100000A:0035 01 00000000:00000000
#udp6
"""


class Parse(unittest.TestCase):

    def test_busybox(self):
        found = network.parse(BUSYBOX, now=T0)
        self.assertIsNone(found["error"])
        self.assertEqual(
            [(a["interface"], a["family"], a["address"], a["prefix"])
             for a in found["addresses"]],
            [("eth0", "ipv4", "172.19.62.224", 20),
             ("eth0", "ipv6", "fe80::54c0:9eff:fe09:54e2", 64),
             ("lo", "ipv4", "127.0.0.1", 8), ("lo", "ipv6", "::1", 128)])
        self.assertEqual(
            [(r["destination"], r["gateway"], r["interface"], r["metric"])
             for r in found["routes"]],
            [("0.0.0.0/0", "172.19.48.1", "eth0", 100),
             ("172.19.48.0/20", None, "eth0", 100),
             ("::/0", "fe80::1", "eth0", 1024),
             ("fe80::/64", None, "eth0", 256)])
        # SSH (2222) on IPv4 and IPv6, NGINX (8443); not the connection
        self.assertEqual(
            [(p["protocol"], p["address"], p["port"])
             for p in found["listening"]],
            [("tcp", "0.0.0.0", 2222), ("tcp", "::", 2222),
             ("tcp", "0.0.0.0", 8443)])

    def test_iproute2(self):
        found = network.parse(IPROUTE2, now=T0)
        self.assertEqual([a["interface"] for a in found["addresses"]],
                         ["eth0", "lo"])
        self.assertEqual(
            [(r["destination"], r["gateway"], r["interface"], r["metric"])
             for r in found["routes"]],
            [("0.0.0.0/0", "10.0.0.1", "eth0", 50),
             ("0.0.0.0/0", "10.0.0.2", "eth0", 50),
             ("10.0.0.0/24", None, "eth0", None),
             ("192.168.99.0/24", None, "unreachable", None)])
        # The bound UDP socket listens, the connected one does not
        self.assertEqual(
            [(p["protocol"], p["address"], p["port"])
             for p in found["listening"]],
            [("tcp", "127.0.0.1", 25), ("tcp", "::1", 631),
             ("udp", "0.0.0.0", 53)])

    def test_a_big_endian_machine(self):
        text = ("#arch\ns390x\n#tcp\n  sl  local_address rem_address st\n"
                "   0: 7F000001:0019 00000000:0000 0A\n"
                "#tcp6\n   0: 00000000000000000000000000000001:0277 "
                "00000000000000000000000000000000:0000 0A\n")
        self.assertEqual(
            [(p["address"], p["port"])
             for p in network.parse(text)["listening"]],
            [("127.0.0.1", 25), ("::1", 631)])

    def test_a_host_without_ip(self):
        text = "#arch\nx86_64\n#no-ip\n#tcp\n   0: 00000000:0016 " \
               "00000000:0000 0A\n"
        found = network.parse(text)
        self.assertIn("ip is not installed", found["error"])
        self.assertEqual([p["port"] for p in found["listening"]], [22])
        self.assertEqual(found["addresses"], [])

    def test_nothing(self):
        found = network.parse("")
        self.assertEqual((found["addresses"], found["routes"],
                          found["listening"]), ([], [], []))

    def test_the_operation_is_fixed_and_reads_only(self):
        operation = OPERATIONS["network"]
        for word in ("ip -o addr show", "ip -4 route show",
                     "ip -6 route show", "/proc/net/$f"):
            self.assertIn(word, operation)
        # It writes nothing: its only redirections throw output away
        quiet = operation.replace("2>/dev/null", "").replace(
            ">/dev/null 2>&1", "")
        for word in ("sudo", " add ", " del ", "flush", ">"):
            self.assertNotIn(word, quiet)


class _Target:
    name = "web1"

    def attr(self, name, default=None):
        return {"confirm_seconds": 20}.get(name, default)


class _Host:
    """A host whose helper answers `answer`, or raises it."""

    name = "web1"
    username = "mast"

    def __init__(self, answer):
        self.answer = answer
        self.timeout = None
        self.helper_state = {"version": privileged.VERSION, "users": ["mast"]}

    def exchange(self, command, data=None, timeout=None, **history):
        self.timeout = timeout
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class TestAChangeThatCutsTheConnection(unittest.TestCase):

    def change(self, answer):
        host = _Host(answer)
        with self.assertRaises(privileged.HelperError) as caught:
            netconf._confirmed(host, _Target(), ("mast", "x", None),
                               "addr-add", "eth0", "10.0.0.5/24")
        return host, str(caught.exception)

    def test_it_says_that_the_helper_undoes_it(self):
        for answer in (HostError("web1: did not end: timed out"),
                       (-1, b"", b"")):
            with self.subTest(answer=answer):
                host, message = self.change(answer)
                self.assertIn("undoes it 20 seconds after", message)
                # Not long after the helper has undone it
                self.assertEqual(host.timeout, 35)

    def test_what_the_helper_refuses_is_said_as_it_is(self):
        _, message = self.change(
            (3, b"", b"mast-helper: refused: MAST reaches the host\n"))
        self.assertIn("refused: MAST reaches the host", message)
        self.assertNotIn("undoes", message)


if __name__ == "__main__":
    unittest.main()
