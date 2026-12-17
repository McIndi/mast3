# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The target registry checks Linux paths when they are set."""
import contextlib
import io
import unittest
from unittest import mock

from mast import registry
from mast.auth import identity
from mast.jobs.auth import user_principal
from mast.registry.cli import targets
from mast.testsuite.unit.web_helpers import WebCase
from mast.web import security


class TestPathAttributes(unittest.TestCase):
    def test_invalid_path_in_a_list(self):
        paths = ("etc/ssl", "C:/Program Files/Git/etc/ssl", "C:\\etc\\ssl",
                 "/etc\\ssl", "/C:/Program Files/Git/etc/ssl")
        for attribute in ("cert_sources", "cert_roots", "file_deny", "backup_paths"):
            for path in paths:
                with self.subTest(attribute=attribute, path=path):
                    with self.assertRaises(registry.InvalidValue) as error:
                        registry.check_attributes(
                            "linux", {attribute: "/etc/ssl\n\n" + path})
                    message = str(error.exception)
                    self.assertIn(attribute, message)
                    self.assertIn("line 3", message)
                    self.assertIn(repr(path), message)
                    self.assertIn("MSYS_NO_PATHCONV=1", message)

    def test_absolute_paths_and_non_path_attributes(self):
        values = {
            "cert_sources": "# sources\r\n /etc/ssl/my cert.pem \r\n",
            "cert_roots": "  # roots\n/etc/ssl\n",
            "file_deny": "# secrets\n/home/*/.ssh/id_* # private keys\n/root",
            "backup_paths": "/etc\n\n/var/lib",
            "tls_endpoints": "localhost:443",
        }
        self.assertEqual(registry.check_attributes("linux", values), values)
        self.assertEqual(
            registry.check_attributes("linux", {"cert_sources": ""}, values),
            {name: value for name, value in values.items() if name != "cert_sources"})

    def test_an_existing_invalid_path_can_be_cleared(self):
        current = {"cert_sources": "C:/Program Files/Git/etc/ssl"}
        self.assertEqual(
            registry.check_attributes("linux", {"ssh_port": "2222"}, current),
            {**current, "ssh_port": 2222})
        self.assertEqual(
            registry.check_attributes("linux", {"cert_sources": None}, current),
            {})


class TestTargetPaths(WebCase):
    def test_command_line_add_and_update(self):
        for args in (
                ["add", "-n", "web1", "-k", "linux"],
                ["update", "-n", "web2"]):
            with self.subTest(args=args):
                if args[0] == "update":
                    registry.add("web2", "linux",
                                 attributes={"cert_sources": "/etc/ssl"})
                stderr = io.StringIO()
                with (
                    mock.patch.object(identity, "cli_principal",
                                      return_value=user_principal("admin")),
                    contextlib.redirect_stderr(stderr),
                    self.assertRaises(SystemExit) as error,
                ):
                    targets.run(args + [
                        "-s", "cert_sources=C:/Program Files/Git/etc/ssl"])
                self.assertEqual(error.exception.code, 1)
                self.assertIn("cert_sources", stderr.getvalue())
                self.assertIn("MSYS_NO_PATHCONV=1", stderr.getvalue())
        self.assertIsNone(registry.by_name("web1"))
        self.assertEqual(registry.get("web2").attr("cert_sources"), "/etc/ssl")

    def test_api_add_and_update(self):
        self.login()
        attributes = {"backup_paths": "/etc\nrelative"}
        added = self.post("/api/v1/targets", json={
            "name": "web1", "kind": "linux", "attributes": attributes})
        registry.add("web2", "linux")
        updated = self.client.patch(
            "/api/v1/targets/web2", json={"attributes": attributes},
            headers={security.CSRF_HEADER: self.token()})
        for response in (added, updated):
            self.assertEqual(response.status_code, 422, response.get_data())
            self.assertIn(b"backup_paths", response.get_data())
            self.assertIn(b"line 2", response.get_data())
        self.assertIsNone(registry.by_name("web1"))
        self.assertNotIn("backup_paths", registry.get("web2").attributes)
