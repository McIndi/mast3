# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.testsuite.conformance.plugin`

The manifest of the conformance plugin (see `mast.testsuite.conformance`).
It imports nothing else of the plugin.
"""
from mast.plugins import (
    COLLECT_CRYPTO, COLLECT_STATUS, TEST_CREDENTIALS, Attribute, Collector,
    Endpoint, Kind, Manifest, Metric, Migrations, Monitor, SetTemplate, Task)

__all__ = ["manifest", "DEVICE", "HOST", "TEMPLATES", "READ_COMMANDS",
           "PROVIDER"]

PROVIDER = "conformance"

DEVICE = Kind(
    "device", "Conformance test device",
    capabilities=(COLLECT_CRYPTO, TEST_CREDENTIALS, COLLECT_STATUS),
    credential_types=("password",),
    credential_test="conformance.check-credentials",
    connectivity_test="conformance.test-connectivity",
    # The commands of the wizard Add a target (mast.onboarding)
    tasks=(Task("setup", "conformance.add-item"),
           Task("index", "conformance.list-items"),
           Task("backup", "conformance.backup"),
           Task("restore", "conformance.put-file")),
    scope="partition",
    attributes=(
        Attribute("api_port", "port", default=8443,
                  help="The port of the management API."),
        Attribute("web_port", "port", default=9090,
                  help="The port of the web UI."),
        Attribute("ssh_port", "port", default=22, help="The port of SSH."),
        Attribute("api_scheme", choices=("https", "http"),
                  help="The scheme of the management API."),
        Attribute("label", help="A label."),
        Attribute("retries", "int", help="How many times to retry."),
        Attribute("poll", "bool", default=False,
                  help="Collect the status of the device."),
    ),
    endpoints=(
        Endpoint("api", "tls", "api_port", "Management API"),
        Endpoint("ssh", "ssh", "ssh_port", "SSH"),
    ),
    terminal="mast.testsuite.conformance.terminal:DeviceShell")

# A second kind, with SSH only, and keys as well as passwords
HOST = Kind(
    "host", "Conformance test host",
    capabilities=(COLLECT_CRYPTO, TEST_CREDENTIALS),
    credential_types=("password", "ssh-key"),
    # No connectivity test: the Test button runs its credential test
    credential_test="conformance.check-credentials",
    attributes=(
        Attribute("ssh_port", "port", default=22, help="The port of SSH."),
        Attribute("connect_timeout", "int", default=15,
                  help="The seconds to wait to log in."),
    ),
    endpoints=(Endpoint("ssh", "ssh", "ssh_port", "SSH"),),
    terminal="mast.testsuite.conformance.terminal:HostShell")

# The commands whose effect is read
READ_COMMANDS = ("backup", "check-credentials", "collect-crypto", "echo",
                 "get-status", "greet", "list-items", "test-connectivity")

_LISTING = (
    {"path": "mast/core/list-targets", "allow": ["x"],
     "scope": {"all": True}},
    {"path": "mast/core/list-fleets", "allow": ["x"],
     "scope": {"all": True}},
)

TEMPLATES = (
    SetTemplate(
        "conformance-reader",
        "Run the conformance commands that only read, on every device.",
        tuple({"path": "mast/conformance/" + name, "allow": ["r", "x"],
               "scope": {"all": True}} for name in READ_COMMANDS)
        + _LISTING),
    SetTemplate(
        "conformance-operator",
        "Run every conformance command, on every device.",
        ({"path": "mast/conformance/*", "allow": ["r", "w", "x"],
          "scope": {"all": True}},) + _LISTING),
)

manifest = Manifest(
    provider=PROVIDER,
    title="Conformance tests",
    version="1.0.0",
    api=1,
    core=">=4.0.0.dev0,<5",
    commands="mast.testsuite.conformance.commands:cli",
    kinds=(DEVICE, HOST),
    templates=TEMPLATES,
    migrations=Migrations(
        "mast.testsuite.conformance:migrations",
        tables=("conformance_readings",), head="0001", core="0001"),
    retention="mast.testsuite.conformance.store:prune",
    rule_packs=("mast.testsuite.conformance.rules",),
    choices="mast.testsuite.conformance.choices",
    pages=("mast.testsuite.conformance.page:page",),
    status="mast.testsuite.conformance.store:summary",
    home="mast.testsuite.conformance",
    collectors=(Collector(
        "conformance.config", ("device", "host"),
        "conformance.collect-crypto"),),
    # The status of a device: its load and its free space
    monitors=(Monitor(
        ("device",), "mast.testsuite.conformance.monitor:read",
        metrics=(Metric("load", "Load", unit="%", warn=80, critical=95),
                 Metric("free_mb", "Free space", unit="MB", rollup="min",
                        warn=100, critical=10, lower_is_worse=True)),
        facts=("version",),
        panel="mast.testsuite.conformance.monitor:panel"),))
