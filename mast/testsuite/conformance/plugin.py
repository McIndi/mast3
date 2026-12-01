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
_module_: `mast.testsuite.conformance.plugin`

The manifest of the conformance plugin (see `mast.testsuite.conformance`).
It imports nothing else of the plugin.
"""
from mast.plugins import (
    COLLECT_CRYPTO, TEST_CREDENTIALS, Attribute, Collector, Endpoint, Group,
    Kind, Manifest, Migrations)

__all__ = ["manifest", "DEVICE", "HOST", "GROUPS", "READ_COMMANDS",
           "PROVIDER"]

PROVIDER = "conformance"

DEVICE = Kind(
    "device", "Conformance test device",
    capabilities=(COLLECT_CRYPTO, TEST_CREDENTIALS),
    credential_types=("password",),
    credential_test="conformance.check-credentials",
    connectivity_test="conformance.test-connectivity",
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
    ))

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
    endpoints=(Endpoint("ssh", "ssh", "ssh_port", "SSH"),))

# The commands whose effect is read
READ_COMMANDS = ("backup", "check-credentials", "collect-crypto", "echo",
                 "get-status", "greet", "list-items", "test-connectivity")

GROUPS = (
    Group("conformance-reader",
          "Run the conformance commands that only read, on every device.",
          tuple({"path": "mast/conformance/" + name, "allow": ["r", "x"],
                 "scope": {"all": True}} for name in READ_COMMANDS)),
    Group("conformance-operator",
          "Run every conformance command, on every device.",
          ({"path": "mast/conformance/*", "allow": ["r", "w", "x"],
            "scope": {"all": True}},)),
)

manifest = Manifest(
    provider=PROVIDER,
    title="Conformance tests",
    version="1.0.0",
    api=1,
    core=">=4.0.0.dev0,<5",
    commands="mast.testsuite.conformance.commands:cli",
    kinds=(DEVICE, HOST),
    groups=GROUPS,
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
        "conformance.collect-crypto"),))
