# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the status of the appliances: the parsing of a poll, the
monitor of DataPower on core's status monitoring (`mast status collect`
and `mast datapower collect-status` with fake appliances), its panel,
and DataPower's revision 0003, which moves the history into core.
"""
import json
import time
import threading
from datetime import datetime, timedelta, timezone
from unittest import mock
from xml.etree import ElementTree as etree

from pydantic import ValidationError
from sqlalchemy import inspect, select, text

from mast import jobs, registry
from mast.cli.results import stored_credential, using_stored_credential
from mast.jobs import db, schemas
from mast.jobs.models import PARTIAL
from mast.status import Login, store as status_store
from mast.status.models import (
    MonitorLatest, MonitorRollup, MonitorSample, MonitorSetting)
from mast.testsuite.unit.test_mast_jobs import PostgresMixin, SqliteCase
from mast_datapower.status import collector, monitor

UTC = timezone.utc
T0 = datetime(2026, 11, 23, 10, 0, tzinfo=UTC)

ENVELOPE = (
    '<env:Envelope xmlns:env="http://schemas.xmlsoap.org/soap/envelope/">'
    '<env:Body>'
    '<dp:response xmlns:dp="http://www.datapower.com/schemas/management">'
    '<dp:status>{}</dp:status>'
    '</dp:response></env:Body></env:Envelope>')

PROVIDERS = {
    "FirmwareVersion3": (
        "<FirmwareVersion3><Serial>S1</Serial><Version>IDG.11.0.0.3</Version>"
        "<DeliveryType>LTS</DeliveryType><MachineType>8436</MachineType>"
        "<ModelType>n/a</ModelType></FirmwareVersion3>"),
    "FirmwareVersion": (
        "<FirmwareVersion><Serial>S0</Serial><Version>IDG.10.5.0.23</Version>"
        "<ModelType>52X</ModelType></FirmwareVersion>"),
    "DateTimeStatus": (
        "<DateTimeStatus><time>Mon Nov 23 11:25:58 2026</time>"
        "<timezone>EST</timezone><uptime2>5 days 15:51:12</uptime2>"
        "</DateTimeStatus>"),
    "CPUUsage": "<CPUUsage><tenSeconds>11</tenSeconds>"
                "<oneMinute>6</oneMinute></CPUUsage>",
    "MemoryStatus": "<MemoryStatus><Usage>19</Usage></MemoryStatus>",
    "SystemUsage": "<SystemUsage><Load>7</Load></SystemUsage>",
    "FilesystemStatus": (
        "<FilesystemStatus><FreeEncrypted>900</FreeEncrypted>"
        "<FreeTemporary>250</FreeTemporary><TotalTemporary>1000"
        "</TotalTemporary><FreeInternal>800</FreeInternal>"
        "</FilesystemStatus>"),
    # As dp1 of the lab gives them (11.0.0.3)
    "IPAddressStatus": "".join(
        "<IPAddressStatus><Name>{}</Name><Index>1</Index><IPVersion>{}"
        "</IPVersion><PrefixLength>{}</PrefixLength><IP>{}</IP>"
        "</IPAddressStatus>".format(*row) for row in (
            ("lo", "ipv4", 8, "127.0.0.1"), ("lo", "ipv6", 128, "::1"),
            ("eth0", "ipv4", 20, "172.19.62.224"),
            ("eth0", "ipv6", 64, "fe80::54c0:9eff:fe09:54e2"))),
    "RoutingStatus3": "".join(
        "<RoutingStatus3><IPType>{}</IPType><Destination>{}</Destination>"
        "<PrefixLength>{}</PrefixLength><InterfaceType>Ethernet"
        "</InterfaceType><MacInterface>eth0</MacInterface><GatewayIPType>{}"
        "</GatewayIPType><Gateway>{}</Gateway><Metric>{}</Metric>"
        "</RoutingStatus3>".format(*row) for row in (
            ("ipv4", "0.0.0.0", 0, "ipv4", "172.19.48.1", 100),
            ("ipv4", "172.19.48.0", 20, "ipv4", "0.0.0.0", 100),
            ("ipv6", "::", 0, "ipv6", "fe80::1", 1024))),
    "RoutingStatus2": (
        "<RoutingStatus2><Destination>0.0.0.0/0</Destination>"
        "<MacInterface>eth0</MacInterface><VlanName/>"
        "<Gateway>10.0.0.254</Gateway><Metric>0</Metric></RoutingStatus2>"
        "<RoutingStatus2><Destination>10.0.0.0/24</Destination>"
        "<MacInterface>eth0</MacInterface><VlanName>vlan7</VlanName>"
        "<Gateway>0.0.0.0</Gateway><Metric>0</Metric></RoutingStatus2>"),
    "TCPTable": "".join(
        "<TCPTable><localIP>{}</localIP><localPort>{}</localPort>"
        "<remoteIP>{}</remoteIP><remotePort>{}</remotePort><state>{}"
        "</state><serviceDomain>{}</serviceDomain><serviceClass/>"
        "<serviceName>{}</serviceName></TCPTable>".format(*row) for row in (
            ("0.0.0.0", 5550, "0.0.0.0", 0, "listen", "default",
             "xml-mgmt"),
            ("0.0.0.0", 9090, "0.0.0.0", 0, "listen", "default",
             "web-mgmt"),
            ("10.0.0.1", 443, "0.0.0.0", 0, "listen", "app", "api-gw"),
            ("127.0.0.1", 16379, "0.0.0.0", 0, "listen", "", ""),
            ("10.0.0.1", 5550, "10.0.0.9", 51234, "established",
             "default", "xml-mgmt"))),
}


def _object(_class, name, op="up", admin="enabled", code="0x00000000"):
    return ("<ObjectStatus><Class>{}</Class><OpState>{}</OpState>"
            "<AdminState>{}</AdminState><Name>{}</Name>"
            "<EventCode>{}</EventCode><ErrorCode/><ConfigState>saved"
            "</ConfigState></ObjectStatus>").format(_class, op, admin, name,
                                                    code)


OBJECTS = {
    "default": "".join((
        _object("Domain", "default"), _object("Domain", "app"),
        _object("Domain", "old", "down", "disabled"),
        _object("Domain", "broken", "down"),
        _object("XMLFirewallService", "fw1", "down", code="0x00b30001"),
        _object("SNMPSettings", "snmp", "down", "disabled"),
        _object("HTTPService", "web"),
        _object("Statistics", "default", "down", "disabled"))),
    "app": _object("MultiProtocolGateway", "mpg", "down", code="0x123"),
}


SERVICES = {
    # As a real appliance answers: most fields are empty
    "app": ("<ServicesStatusPlus><LocalIP>0.0.0.0</LocalIP>"
            "<UnresolvedLocalAddress/><LocalPort>8080</LocalPort>"
            "<FshClass>HTTP handler</FshClass><FshName/>"
            "<ServiceClass>MultiProtocolGateway</ServiceClass>"
            "<ServiceName>mpg</ServiceName><GatewayStatus>down"
            "</GatewayStatus><BackendUrl/></ServicesStatusPlus>"),
}


class Response(object):
    def __init__(self, body):
        self.xml = etree.fromstring(ENVELOPE.format(body))


class FakeAppliance(object):
    history = "request: x\nresponse: y"

    def __init__(self, hostname, old_firmware=False, fail=None):
        self.hostname = hostname
        self._record = registry.by_name(hostname)
        self.old_firmware = old_firmware
        self.fail = fail
        self.calls = []
        self.strict = []
        self.timeout = None
        self.delay = 0
        self.request = mock.Mock()
        self.request.set_timeout.side_effect = self._set_timeout

    def _set_timeout(self, value):
        self.timeout = value

    def get_status(self, provider, domain="default"):
        self.calls.append((provider, domain))
        self.strict.append(using_stored_credential())
        # As the real one: each request goes through request.send
        self.request.send()
        if self.delay:
            time.sleep(self.delay)
        if self.fail:
            raise self.fail
        if provider == "ObjectStatus":
            return Response(OBJECTS.get(domain, ""))
        if provider == "ServicesStatusPlus":
            if self.old_firmware:
                # As a real appliance refuses it
                import urllib.error
                raise urllib.error.HTTPError("https://dp1:5550/", 500,
                                             "no such provider", {}, None)
            return Response(SERVICES.get(domain, ""))
        if provider == "RoutingStatus3" and self.old_firmware:
            import urllib.error
            raise urllib.error.HTTPError("https://dp1:5550/", 500,
                                         "no such provider", {}, None)
        if provider == "FirmwareVersion3" and self.old_firmware:
            raise self.old_firmware if isinstance(
                self.old_firmware, Exception) else RuntimeError(
                    "no such provider")
        return Response(PROVIDERS[provider])


class TestPoll(SqliteCase):

    def test_parse_uptime(self):
        for text, seconds in (("5 days 15:51:12", 5 * 86400 + 57072),
                              ("1 day 00:00:01", 86401), ("03:00:00", 10800),
                              ("", None), (None, None), ("soon", None)):
            with self.subTest(text=text):
                self.assertEqual(collector.parse_uptime(text), seconds)

    def test_a_poll(self):
        appliance = FakeAppliance("dp1")
        values = collector.poll(appliance, now=T0, delay=0)
        detail = values.pop("detail")
        self.assertEqual(values, {
            "firmware": "IDG.11.0.0.3", "delivery": "LTS", "model": "8436",
            "serial": "S1", "uptime_seconds": 5 * 86400 + 57072,
            "appliance_time": "Mon Nov 23 11:25:58 2026 EST",
            "cpu_10s": 11.0, "cpu_1m": 6.0, "mem_used_pct": 19.0,
            "load_pct": 7.0, "fs_free_encrypted_mb": 900,
            "fs_free_temporary_mb": 250, "fs_total_temporary_mb": 1000,
            "fs_free_internal_mb": 800, "domains_total": 4,
            "domains_down": 1, "objects_down": 3})
        self.assertEqual(sorted(values), sorted(collector.VALUES))
        # Disabled objects are not down; the broken domain is
        self.assertEqual(
            [(o["domain"], o["class"], o["name"], o["event_code"])
             for o in detail["objects_down"]],
            [("default", "Domain", "broken", "0x00000000"),
             ("default", "XMLFirewallService", "fw1", "0x00b30001"),
             ("app", "MultiProtocolGateway", "mpg", "0x123")])
        self.assertEqual([d["name"] for d in detail["domains"]],
                         ["app", "broken", "default", "old"])
        # Only the domains that are up are asked for their objects
        self.assertEqual([c for c in appliance.calls if c[0] == "ObjectStatus"],
                         [("ObjectStatus", "default"), ("ObjectStatus", "app")])
        self.assertEqual(set(detail), {"network", "domains", "objects_down",
                                       "statistics", "objects_checked_at",
                                       "services", "services_checked_at"})
        self.assertEqual(detail["statistics"], "disabled")

    def test_the_services_of_each_domain_that_is_up(self):
        appliance = FakeAppliance("dp1")
        detail = collector.poll(appliance, now=T0, delay=0)["detail"]
        self.assertEqual(detail["services"], [
            {"domain": "app", "LocalIP": "0.0.0.0", "LocalPort": "8080",
             "FshClass": "HTTP handler", "ServiceClass": "MultiProtocolGateway",
             "ServiceName": "mpg", "GatewayStatus": "down"}])
        self.assertEqual(
            sorted(c[1] for c in appliance.calls
                   if c[0] == "ServicesStatusPlus"), ["app", "default"])
        # Asked again only when due; kept in between
        again = FakeAppliance("dp1")
        values = collector.poll(again, previous=detail,
                                now=T0 + timedelta(minutes=5), delay=0)
        self.assertNotIn("ServicesStatusPlus", [c[0] for c in again.calls])
        self.assertEqual(len(values["detail"]["services"]), 1)

    def test_older_firmware_without_services(self):
        detail = collector.poll(FakeAppliance("dp1", old_firmware=True),
                                now=T0, delay=0)["detail"]
        self.assertEqual(detail["services"], [])

    def test_the_other_domains_are_asked_less_often(self):
        first = collector.poll(FakeAppliance("dp1"), now=T0, delay=0)
        again = FakeAppliance("dp1")
        values = collector.poll(again, previous=first["detail"],
                                now=T0 + timedelta(minutes=5), delay=0,
                                object_status_minutes=15)
        self.assertNotIn(("ObjectStatus", "app"), again.calls)
        # The objects of app are kept from the last time
        self.assertEqual(values["objects_down"], 3)
        later = FakeAppliance("dp1")
        collector.poll(later, previous=values["detail"],
                       now=T0 + timedelta(minutes=16), delay=0,
                       object_status_minutes=15)
        self.assertIn(("ObjectStatus", "app"), later.calls)

    def test_the_network(self):
        detail = collector.poll(FakeAppliance("dp1"), now=T0,
                                delay=0)["detail"]
        network = detail["network"]
        self.assertEqual(network["read_at"], T0.isoformat())
        self.assertIsNone(network["error"])
        self.assertEqual(
            [(a["interface"], a["address"], a["prefix"])
             for a in network["addresses"]],
            [("eth0", "172.19.62.224", 20),
             ("eth0", "fe80::54c0:9eff:fe09:54e2", 64),
             ("lo", "127.0.0.1", 8), ("lo", "::1", 128)])
        # The default route first; a route on the link has no gateway
        self.assertEqual(
            [(r["destination"], r["gateway"], r["interface"], r["metric"])
             for r in network["routes"]],
            [("0.0.0.0/0", "172.19.48.1", "eth0", 100),
             ("172.19.48.0/20", None, "eth0", 100),
             ("::/0", "fe80::1", "eth0", 1024)])
        # Only what listens, with the domain and the name of its service
        self.assertEqual(
            [(p["address"], p["port"], p["service"])
             for p in network["listening"]],
            [("10.0.0.1", 443, "app/api-gw"),
             ("0.0.0.0", 5550, "default/xml-mgmt"),
             ("0.0.0.0", 9090, "default/web-mgmt"),
             ("127.0.0.1", 16379, None)])

    def test_the_network_is_read_less_often(self):
        first = collector.poll(FakeAppliance("dp1"), now=T0, delay=0)
        again = FakeAppliance("dp1")
        values = collector.poll(again, previous=first["detail"],
                                now=T0 + timedelta(minutes=5), delay=0)
        self.assertNotIn(("TCPTable", "default"), again.calls)
        self.assertEqual(values["detail"]["network"],
                         first["detail"]["network"])
        later = FakeAppliance("dp1")
        collector.poll(later, previous=values["detail"],
                       now=T0 + timedelta(minutes=15), delay=0)
        self.assertIn(("TCPTable", "default"), later.calls)

    def test_a_network_that_cannot_be_read_keeps_the_status(self):
        appliance = FakeAppliance("dp1")
        real = appliance.get_status

        def get_status(provider, domain="default"):
            if provider == "TCPTable":
                raise RuntimeError("Authentication failure")
            return real(provider, domain)
        appliance.get_status = get_status
        values = collector.poll(appliance, now=T0, delay=0)
        self.assertEqual(values["firmware"], "IDG.11.0.0.3")
        network = values["detail"]["network"]
        self.assertEqual(network["error"],
                         "RuntimeError: Authentication failure")
        self.assertEqual(network["addresses"], [])

    def test_the_network_of_older_firmware(self):
        network = collector.read_network(
            FakeAppliance("dp1", old_firmware=True), delay=0, now=T0)
        self.assertEqual(
            [(r["family"], r["destination"], r["gateway"], r["interface"])
             for r in network["routes"]],
            [("ipv4", "0.0.0.0/0", "10.0.0.254", "eth0"),
             ("ipv4", "10.0.0.0/24", None, "vlan7")])

    def test_older_firmware(self):
        values = collector.poll(FakeAppliance("dp1", old_firmware=True),
                                now=T0, delay=0)
        self.assertEqual((values["firmware"], values["model"],
                          values["delivery"], values["serial"]),
                         ("IDG.10.5.0.23", "52X", None, "S0"))

    def test_older_firmware_that_refuses_with_an_http_error(self):
        # An HTTPError is an OSError, but the appliance answered
        import urllib.error
        refused = urllib.error.HTTPError("https://dp1:5550/", 500,
                                         "no such provider", {}, None)
        values = collector.poll(FakeAppliance("dp1", old_firmware=refused),
                                now=T0, delay=0)
        self.assertEqual(values["firmware"], "IDG.10.5.0.23")

    def test_an_appliance_that_does_not_answer_is_asked_once(self):
        # A paused appliance: the TLS handshake timed out. Asking for the
        # older FirmwareVersion would wait the whole timeout again.
        for error in (TimeoutError("The handshake operation timed out"),
                      ConnectionRefusedError(111, "refused")):
            appliance = FakeAppliance("dp1", fail=error)
            with self.assertRaises(type(error)):
                collector._Poller(appliance, 0).firmware()
            self.assertEqual(appliance.calls, [("FirmwareVersion3", "default")])

    def test_requests_to_one_appliance_wait_between_them(self):
        with mock.patch.object(collector.time, "sleep") as sleep:
            collector.poll(FakeAppliance("dp1"), now=T0, delay=0.25)
        self.assertTrue(sleep.call_args_list)
        self.assertEqual({c.args for c in sleep.call_args_list}, {(0.25,)})




class CollectCase(SqliteCase):

    def setUp(self):
        super().setUp()
        for name, address in (("dp1", "10.0.0.1"), ("dp2", "10.0.0.2"),
                              ("dp3", "10.0.0.3")):
            if registry.by_name(name) is None:
                registry.add(name, "datapower", address)
        self.appliances = {}
        patcher = mock.patch("mast_datapower.datapower.DataPower",
                             self.make)
        patcher.start()
        self.addCleanup(patcher.stop)

    def make(self, name, credentials, check_hostname=True):
        self.assertEqual(credentials, "u:p")
        appliance = self.appliances.setdefault(name, FakeAppliance(name))
        appliance.check_hostname = check_hostname
        return appliance

    def poll_fleet(self, *names):
        """A fleet of `names` whose polling is on."""
        registry.fleet_add("polled", "datapower", members=list(names))
        with db.session() as session:
            session.add(MonitorSetting(
                fleet_id=registry.fleet_by_name("polled").id, enabled=True,
                every_minutes=5, credential="collector", thresholds={},
                owner="admin", updated_by="admin",
                updated_at=datetime.now(UTC)))

    def collect(self, *names, now=T0):
        params = {"credentials": ["u:p"]}
        if names:
            params["appliances"] = list(names)
        with mock.patch("mast.status.commands._now", return_value=now):
            return collector.collect(**params)

    def latest(self, name):
        with db.session(write=False) as session:
            return session.get(MonitorLatest, registry.by_name(name).id)


class TestCollect(CollectCase):

    def test_no_appliances_means_the_polled_ones(self):
        with self.assertRaises(ValidationError) as found:
            collector.Collect()
        self.assertIn("no appliance is polled", str(found.exception))
        self.poll_fleet("dp1", "dp2")
        params = collector.Collect(credentials=["u:p"])
        self.assertEqual(params.appliances, ["dp1", "dp2"])
        self.assertEqual(collector.Collect(appliances=["dp3"]).appliances,
                         ["dp3"])

    def test_no_check_hostname_reaches_the_reads(self):
        collector.collect(collector.Collect(
            appliances=["dp1"], credentials=["u:p"], no_check_hostname=True))
        self.assertIs(self.appliances["dp1"].check_hostname, False)
        collector.collect(collector.Collect(
            appliances=["dp1"], credentials=["u:p"]))
        self.assertIs(self.appliances["dp1"].check_hostname, True)
        with self.assertRaises(ValidationError):
            collector.Collect(appliances=["dp1"], credential="collector",
                              no_check_hostname=True)

    def test_the_timeout_covers_the_whole_poll(self):
        """Requests that are each quick enough but too slow together:
        the read stops at its deadline, and each request gets only what
        is left."""
        from mast_datapower.status import monitor
        from mast.status import Login
        slow = self.appliances["dp1"] = FakeAppliance("dp1")
        slow.delay = 0.4
        with self.assertRaisesRegex(TimeoutError, "no status in 1 seconds"):
            monitor.read(registry.by_name("dp1"), Login("u", "p"), 1, None)
        self.assertLess(len(slow.calls), 6)
        self.assertEqual(slow.timeout, 1)

    def test_xor_encoded_credentials_are_decoded(self):
        """As for every DataPower command: the output of mast datapower
        xor works as the credentials of a poll."""
        from mast.xor import xorencode
        encoded = xorencode("u:p")
        if isinstance(encoded, bytes):
            encoded = encoded.decode("utf-8")
        self.assertNotIn(":", encoded)
        result = collector.collect(collector.Collect(
            appliances=["dp1"], credentials=[encoded]))
        self.assertEqual(result.outcomes(), [True], result.rows)

    def test_a_passive_command_only_reads(self):
        self.assertTrue(collector.cli.commands["collect-status"].passive)
        job_id = jobs.submit("datapower.collect-status",
                             {"appliances": ["dp1"], "credentials": ["u:p"]})
        self.assertTrue(jobs.get(job_id).passive)

    def test_a_collect_keeps_the_status_in_core(self):
        self.appliances["dp2"] = FakeAppliance(
            "dp2", fail=RuntimeError("the appliance is away"))
        result = self.collect("dp1", "dp2")
        self.assertEqual(result.outcome, PARTIAL)
        rows = {row[0]: row for row in result.data()["rows"]}
        self.assertEqual(rows["dp1"][2], "yes")
        self.assertEqual(rows["dp2"][2], "no")
        self.assertIn("the appliance is away", rows["dp2"][-1])
        dp1, dp2 = self.latest("dp1"), self.latest("dp2")
        self.assertTrue(dp1.ok)
        self.assertEqual((dp1.collected_at, dp1.last_ok_at), (T0, T0))
        self.assertEqual(dp1.values, {
            "cpu_1m": 6.0, "mem_used_pct": 19.0, "load_pct": 7.0,
            "fs_free_temporary_mb": 250, "fs_used_temporary_pct": 75.0,
            "domains_down": 1, "objects_down": 3})
        self.assertEqual(dp1.facts["firmware"], "IDG.11.0.0.3")
        self.assertEqual(dp1.facts["uptime_seconds"], 489072)
        self.assertEqual(set(dp1.detail), {
            "network", "domains", "objects_down", "statistics",
            "objects_checked_at", "services", "services_checked_at"})
        # Each request waits at most the timeout of the poll: the last
        # one gets what is left of it
        self.assertLessEqual(self.appliances["dp1"].timeout, 15)
        self.assertGreaterEqual(self.appliances["dp1"].timeout, 10)
        self.assertFalse(dp2.ok)
        self.assertEqual(dp2.error, "RuntimeError: the appliance is away")
        with db.session(write=False) as session:
            self.assertEqual(
                len(session.scalars(select(MonitorSample)).all()), 2)
        # The health, from the thresholds of the monitor: an object down
        # warns
        (found,) = status_store.statuses({registry.by_name("dp1").id},
                                         now=T0)
        self.assertEqual(found["health"], "warn")
        # The detail of the last poll is passed to the next one: the
        # other domains are not asked again within 15 minutes
        self.appliances["dp1"] = FakeAppliance("dp1")
        self.collect("dp1", now=T0 + timedelta(minutes=5))
        self.assertNotIn(("ObjectStatus", "app"),
                         self.appliances["dp1"].calls)
        self.assertEqual(self.latest("dp1").values["objects_down"], 3)

    def test_a_login_with_a_key_is_refused(self):
        with self.assertRaises(ValueError):
            monitor.read(registry.by_name("dp1"),
                         Login("u", identity=object()), 15, None)

    def test_the_polls_run_with_the_checks_of_a_stored_credential(self):
        """The polls run in threads; each must still refuse what a
        stored credential refuses."""
        threads = set()
        real = FakeAppliance.get_status

        def get_status(appliance, provider, domain="default"):
            threads.add(threading.current_thread().name)
            return real(appliance, provider, domain)

        with mock.patch.object(FakeAppliance, "get_status", get_status), \
                stored_credential("collector"):
            self.collect("dp1", "dp2")
        self.assertTrue(all(n.startswith("mast-status") for n in threads))
        for appliance in self.appliances.values():
            self.assertTrue(appliance.strict)
            self.assertTrue(all(appliance.strict), appliance.hostname)
        self.assertEqual(self.latest("dp1").credential, "collector")


class TestCollectPostgres(PostgresMixin, TestCollect):
    pass


class TestPanel(CollectCase):

    def test_the_domains_and_the_objects_down(self):
        self.collect("dp1")
        target = registry.by_name("dp1")
        found = str(monitor.panel(target, self.latest("dp1").detail))
        self.assertIn("broken (down)", found)
        self.assertIn("old (disabled)", found)
        self.assertIn("<code>0x00b30001</code>", found)
        self.assertIn("mpg", found)
        self.assertIn("Statistics is off", found)
        self.assertNotIn("/commands", found)

    def test_text_is_escaped(self):
        target = registry.by_name("dp1")
        found = str(monitor.panel(target, {
            "domains": [{"name": "<script>", "op_state": "up",
                         "admin_state": "enabled"}],
            "objects_down": [{"domain": "d", "class": "<b>", "name": "&",
                              "event_code": "x"}]}))
        self.assertNotIn("<script>", found)
        self.assertIn("&lt;script&gt;", found)
        self.assertIn("&lt;b&gt;", found)
        self.assertIn("No object", str(monitor.panel(target, {})))


T1 = datetime(2026, 11, 20, tzinfo=UTC)


def _timed(sql):
    """`text(sql)`, whose times are bound as MAST binds them."""
    from sqlalchemy import bindparam
    from mast.jobs.models import UTCDateTime
    found = text(sql)
    if ":t" in sql:
        found = found.bindparams(bindparam("t", type_=UTCDateTime))
    return found


class MigrationCase(SqliteCase):
    """DataPower at 0002, with the status of an rc2 database: dp1 and
    dp2 polled, dp3 not, and the schedule status-poll."""

    def setUp(self):
        super().setUp()
        for name, address in (("dp1", "10.0.0.1"), ("dp2", "10.0.0.2"),
                              ("dp3", "10.0.0.3")):
            if registry.by_name(name) is None:
                registry.add(name, "datapower", address)
        self.ids = {n: registry.by_name(n).id for n in ("dp1", "dp2", "dp3")}
        schemas.downgrade(db.engine(), "0002", owner="datapower")
        self.addCleanup(schemas.upgrade, db.engine())
        with db.engine().begin() as connection:
            for name, on in (("dp1", True), ("dp2", True), ("dp3", False)):
                connection.execute(_timed(
                    "UPDATE targets SET attributes = :a WHERE id = :i"),
                    {"a": '{"poll": %s}' % ("true" if on else "false"),
                     "i": self.ids[name]})
            connection.execute(_timed(
                "INSERT INTO status_latest (appliance_id, collected_at, ok, "
                "last_ok_at, credential, firmware, model, uptime_seconds, "
                "cpu_1m, mem_used_pct, load_pct, fs_free_temporary_mb, "
                "fs_total_temporary_mb, domains_down, objects_down, detail) "
                "VALUES (:i, :t, :ok, :t, 'collector', 'IDG.10.6', '8436', "
                "100, 12.5, 40, 3, 200, 800, 0, 2, :d)"),
                {"i": self.ids["dp1"], "t": T1, "ok": True,
                 "d": '{"domains": [], "objects_down": []}'})
            for minute in range(3):
                connection.execute(_timed(
                    "INSERT INTO status_samples (appliance_id, collected_at, "
                    "ok, cpu_1m, mem_used_pct, load_pct, "
                    "fs_free_temporary_mb, objects_down) VALUES (:i, :t, :ok, "
                    ":c, 40, 3, 200, 2)"),
                    {"i": self.ids["dp1"], "ok": minute != 1,
                     "t": T1 + timedelta(minutes=minute),
                     "c": None if minute == 1 else 10.0 + minute})
            connection.execute(_timed(
                "INSERT INTO status_rollups (appliance_id, period, start, "
                "samples, ok_ratio, cpu_avg, cpu_max, mem_avg, mem_max, "
                "load_avg, objects_down_max) VALUES (:i, 'hour', :t, 12, 0.5, "
                "10, 20, 40, 45, 3, 2)"), {"i": self.ids["dp1"], "t": T1})
            connection.execute(_timed(
                "INSERT INTO schedules (name, command, params, cron, enabled, "
                "description, created_by, run_as, created_at, updated_at) "
                "VALUES ('status-poll', 'datapower.collect-status', "
                "'{\"credential\": \"collector\"}', '*/10 * * * *', :on, "
                "'old', 'admin', NULL, :t, :t)"), {"on": True, "t": T1})

    def rows(self, query, **params):
        with db.engine().connect() as connection:
            return connection.execute(text(query), params).all()


class TestRevision0003(MigrationCase):

    def test_the_upgrade_moves_the_history_and_the_polling(self):
        schemas.upgrade(db.engine())
        self.assertEqual(schemas.revisions(db.engine())["datapower"], "0003")
        tables = set(inspect(db.engine()).get_table_names())
        self.assertFalse({"status_latest", "status_samples",
                          "status_rollups"} & tables)
        # The polled appliances are a fleet, polled as status-poll was
        fleet = registry.fleet_by_name("datapower-polled")
        self.assertEqual(fleet.members, ["dp1", "dp2"])
        for name in ("dp1", "dp2", "dp3"):
            self.assertNotIn("poll", registry.by_name(name).attributes)
        with db.session(write=False) as session:
            setting = session.get(MonitorSetting, fleet.id)
            self.assertEqual((setting.enabled, setting.every_minutes,
                              setting.credential, setting.owner),
                             (True, 10, "collector", "admin"))
            latest = session.get(MonitorLatest, self.ids["dp1"])
            samples = session.scalars(select(MonitorSample).order_by(
                MonitorSample.collected_at)).all()
            rollups = {r.metric: r for r in session.scalars(
                select(MonitorRollup))}
        names = [r[0] for r in self.rows("SELECT name FROM schedules")]
        self.assertIn("monitor-datapower-polled", names)
        self.assertNotIn("status-poll", names)
        self.assertEqual(status_store.owners()["dp1"].fleet,
                         "datapower-polled")
        # The history
        self.assertEqual(latest.fleet, "datapower-polled")
        self.assertEqual(latest.values["cpu_1m"], 12.5)
        self.assertEqual(latest.values["fs_used_temporary_pct"], 75.0)
        self.assertEqual(latest.facts["firmware"], "IDG.10.6")
        self.assertEqual([s.values["cpu_1m"] for s in samples],
                         [10.0, None, 12.0])
        self.assertEqual([s.ok for s in samples], [True, False, True])
        self.assertEqual(set(rollups), {"", "cpu_1m", "mem_used_pct",
                                        "load_pct", "objects_down"})
        self.assertEqual((rollups[""].avg, rollups[""].samples), (0.5, 12))
        self.assertEqual((rollups["cpu_1m"].avg, rollups["cpu_1m"].max),
                         (10, 20))
        # The charts read it
        found = status_store.history(registry.by_name("dp1"), 24 * 30,
                                     None, now=T1 + timedelta(days=1))
        self.assertTrue(found["points"])

    def test_the_downgrade_gives_it_back(self):
        schemas.upgrade(db.engine())
        schemas.downgrade(db.engine(), "0002", owner="datapower")
        self.assertEqual(
            self.rows("SELECT cpu_1m, credential FROM status_latest"),
            [(12.5, "collector")])
        self.assertEqual(len(self.rows("SELECT id FROM status_samples")), 3)
        self.assertEqual(self.rows(
            "SELECT samples, ok_ratio, cpu_max, objects_down_max "
            "FROM status_rollups"), [(12, 0.5, 20, 2)])
        self.assertEqual(self.rows("SELECT count(*) FROM monitor_samples"),
                         [(0,)])
        self.assertEqual(self.rows(
            "SELECT command, cron FROM schedules WHERE name = 'status-poll'"),
            [("datapower.collect-status", "*/10 * * * *")])
        self.assertEqual(self.rows(
            "SELECT name FROM schedules WHERE name LIKE 'monitor-%'"), [])
        polled = self.rows("SELECT attributes FROM targets WHERE id = :i",
                           i=self.ids["dp1"])[0][0]
        # Text on SQLite, a dict on PostgreSQL
        if isinstance(polled, str):
            polled = json.loads(polled)
        self.assertIs(polled["poll"], True)
        # And up again, with no history twice, and polled again
        schemas.upgrade(db.engine())
        self.assertEqual(self.rows("SELECT count(*) FROM monitor_samples"),
                         [(3,)])
        self.assertEqual(self.rows(
            "SELECT command, cron, enabled FROM schedules "
            "WHERE name = 'monitor-datapower-polled'"),
            [("core.collect-status", "*/10 * * * *", True)])
        self.assertEqual(self.rows(
            "SELECT name FROM schedules WHERE name = 'status-poll'"), [])

    def test_a_fleet_of_another_kind_keeps_its_name(self):
        """And the downgrade finds the fleet the upgrade made. The other
        fleet is put in as rows: its plugin may not be installed."""
        with db.engine().begin() as connection:
            connection.execute(text(
                "INSERT INTO fleets (name, kind, description, production) "
                "VALUES ('datapower-polled', 'linux', '', :f)"), {"f": False})
        schemas.upgrade(db.engine())
        self.assertEqual(registry.fleet_by_name("datapower-polled-2").members,
                         ["dp1", "dp2"])
        self.assertEqual(registry.fleet_by_name("datapower-polled").members,
                         [])
        schemas.downgrade(db.engine(), "0002", owner="datapower")
        self.assertEqual(self.rows(
            "SELECT command FROM schedules WHERE name = 'status-poll'"),
            [("datapower.collect-status",)])
        polled = self.rows("SELECT attributes FROM targets WHERE id = :i",
                           i=self.ids["dp2"])[0][0]
        if isinstance(polled, str):
            polled = json.loads(polled)
        self.assertIs(polled["poll"], True)

    def test_a_datapower_fleet_with_unpolled_appliances_is_not_used(self):
        """A DataPower fleet datapower-polled that has dp3, which was not
        polled: polling it would poll dp3. The polled appliances get a
        fleet of their own."""
        registry.fleet_add("datapower-polled", "datapower", members=["dp3"])
        schemas.upgrade(db.engine())
        self.assertEqual(registry.fleet_by_name("datapower-polled").members,
                         ["dp3"])
        self.assertEqual(registry.fleet_by_name("datapower-polled-2").members,
                         ["dp1", "dp2"])
        self.assertEqual(self.rows(
            "SELECT name FROM schedules WHERE name LIKE 'monitor-%'"),
            [("monitor-datapower-polled-2",)])

    def test_an_owner_who_may_poll_datapower_may_poll_the_fleet(self):
        """status-poll ran as a user of datapower-reader, with a timeout of
        its own: the polls of the fleet run as them, with the timeout, and
        they may run them (on that fleet only)."""
        from mast import permissions
        from mast.auth import users
        users.add("dp-poller", "secret-password-1", [])
        permissions.add_member("datapower-reader", "dp-poller")
        with db.engine().begin() as connection:
            connection.execute(text(
                "UPDATE schedules SET run_as = 'dp-poller', params = "
                "'{\"credential\": \"collector\", \"timeout\": 120}' "
                "WHERE name = 'status-poll'"))
        schemas.upgrade(db.engine())
        (params,) = self.rows("SELECT params FROM schedules WHERE name = "
                              "'monitor-datapower-polled'")[0]
        if isinstance(params, str):
            params = json.loads(params)
        self.assertEqual(params["timeout"], 120)
        user = "dp-poller"
        self.assertTrue(all(d.allowed for d in permissions.check_command(
            user, "core.collect-status", ["datapower-polled"])))
        self.assertFalse(all(d.allowed for d in permissions.check_command(
            user, "core.collect-status", ["dp3"])))
        # And back: the timeout stays, the grant goes
        schemas.downgrade(db.engine(), "0002", owner="datapower")
        (params,) = self.rows("SELECT params FROM schedules WHERE name = "
                              "'status-poll'")[0]
        if isinstance(params, str):
            params = json.loads(params)
        self.assertEqual(params, {"credential": "collector", "timeout": 120})
        self.assertEqual(self.rows(
            "SELECT name FROM user_groups WHERE name = "
            "'datapower-polled-poll'"), [])

    def test_a_schedule_with_no_polled_appliance_only_goes(self):
        with db.engine().begin() as connection:
            connection.execute(text(
                "UPDATE targets SET attributes = '{}' WHERE kind = "
                "'datapower'"))
        schemas.upgrade(db.engine())
        self.assertIsNone(registry.fleet_by_name("datapower-polled"))
        self.assertEqual(self.rows(
            "SELECT name FROM schedules WHERE name LIKE 'monitor-%' "
            "OR name = 'status-poll'"), [])


class TestRevision0003Postgres(PostgresMixin, TestRevision0003):
    pass
