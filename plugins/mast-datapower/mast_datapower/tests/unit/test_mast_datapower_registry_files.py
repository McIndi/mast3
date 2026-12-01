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
Unit tests of the import of the files of MAST 3.x into the registry
(hosts.conf, environments.conf, appliances.conf), whose targets are
DataPower appliances (mast.registry.files): moved from core's tests
(step 14), as they need the DataPower plugin.
"""
import configparser
import os
from unittest import mock

from mast import registry
from mast.registry import files
from mast.testsuite.unit.test_mast_jobs import SqliteCase
from mast.testsuite.unit.test_mast_registry import TestMastTargets as _Cli

HOSTS = """\
# The aliases
[hosts]
dp1: 10.0.0.1
dp2: 10.0.0.2
DP-Upper: 10.0.0.9
"""

ENVIRONMENTS = """\
[lab]
appliances: dp1 dp2

[prod]
appliances: dp2 dp3.example.com 10.0.0.4
"""

APPLIANCES = """\
[global]
soma_port: 5550
retry_interval: 0

[dp1]
soma_port: 5551
soma_spec_file: etc/v10.6.0.11-C.xml

[dp3.example.com]
ssh_port: 2222
soma_scheme: http

[lonely.example.com]
web_port: 9443
"""


class FilesCase(SqliteCase):

    def write(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w") as fout:
            fout.write(text)
        return path

    def setUp(self):
        super().setUp()
        self.hosts = self.write("hosts.conf", HOSTS)
        self.environments = self.write("environments.conf", ENVIRONMENTS)
        self.appliances = self.write("appliances.conf", APPLIANCES)

    def import_(self, **kwargs):
        return files.import_files(self.hosts, self.environments,
                                  self.appliances, **kwargs)


class TestImport(FilesCase):

    def test_import(self):
        lines = self.import_()
        found = {a.name: a for a in registry.list_targets()}
        # Every alias, every name of an environment, every section
        self.assertEqual(sorted(found), [
            "10.0.0.4", "dp-upper", "dp1", "dp2", "dp3.example.com",
            "lonely.example.com"])
        self.assertEqual({a.kind for a in found.values()}, {"datapower"})
        self.assertEqual(found["dp1"].address, "10.0.0.1")
        self.assertEqual(found["dp1"].attributes, {
            "soma_port": 5551, "soma_spec_file": "etc/v10.6.0.11-C.xml"})
        self.assertEqual(found["dp3.example.com"].attributes,
                         {"ssh_port": 2222, "soma_scheme": "http"})
        self.assertEqual(found["lonely.example.com"].attributes,
                         {"web_port": 9443})
        self.assertEqual(found["10.0.0.4"].address, "10.0.0.4")
        # A host in two environments is one target in both fleets
        self.assertEqual(found["dp2"].fleets, ["lab", "prod"])
        self.assertEqual(registry.fleet_get("lab").kind, "datapower")
        self.assertEqual(registry.members("prod"),
                         ["dp2", "dp3.example.com", "10.0.0.4"])
        self.assertIn("Added the appliance dp1 (10.0.0.1), soma_port 5551, "
                      "soma_spec_file etc/v10.6.0.11-C.xml", lines)
        # The files are renamed; appliances.conf keeps [global]
        for path in (self.hosts, self.environments, self.appliances):
            self.assertTrue(os.path.exists(path + ".imported"))
        self.assertFalse(os.path.exists(self.hosts))
        self.assertFalse(os.path.exists(self.environments))
        kept = configparser.ConfigParser()
        kept.read(self.appliances)
        self.assertEqual(kept.sections(), ["global"])
        self.assertEqual(kept.get("global", "soma_port"), "5550")

    def test_a_dry_run_changes_nothing(self):
        lines = self.import_(dry_run=True)
        self.assertIn("Would add the environment lab: dp1 dp2", lines)
        self.assertEqual(registry.list_targets(), [])
        self.assertEqual(registry.fleet_list(), [])
        self.assertTrue(os.path.exists(self.hosts))

    def test_registered_names_are_kept(self):
        registry.add("dp1", "datapower", "192.168.0.1")
        registry.fleet_add("lab", "datapower", members=["dp1"])
        lines = self.import_()
        self.assertIn("Kept the appliance dp1: it is registered already.",
                      lines)
        self.assertIn("Kept the environment lab: it is registered already.",
                      lines)
        self.assertEqual(registry.get("dp1").address, "192.168.0.1")
        self.assertEqual(registry.members("lab"), ["dp1"])

    def test_appliances_conf_without_single_appliances_stays(self):
        self.write("appliances.conf", "[global]\nsoma_port: 5550\n")
        self.import_()
        self.assertTrue(os.path.exists(self.appliances))
        self.assertFalse(os.path.exists(self.appliances + ".imported"))

    def test_nothing_to_import(self):
        lines = files.import_files(*(os.path.join(self.tmp, n) for n in
                                     ("a.conf", "b.conf", "c.conf")))
        self.assertEqual(lines, ["There was nothing to import."])

    def test_import_then_export_gives_the_same_files(self):
        before = {name: self.parse(path) for name, path in (
            ("hosts.conf", self.hosts),
            ("environments.conf", self.environments))}
        settings_before = self.parse(self.appliances)
        with mock.patch.object(files, "_local",
                               lambda name: os.path.join(self.tmp, name)):
            self.import_()
            out = os.path.join(self.tmp, "out")
            files.export_files(out)
        after_hosts = self.parse(os.path.join(out, "hosts.conf"))
        # A name of an environment that is an address is not an alias
        self.assertEqual(after_hosts, before["hosts.conf"])
        self.assertEqual(self.parse(os.path.join(out, "environments.conf")),
                         before["environments.conf"])
        # [global] comes from etc/local/appliances.conf, which the import
        # rewrote with only that section
        self.assertEqual(self.parse(os.path.join(out, "appliances.conf")),
                         settings_before)

    def parse(self, path):
        config = configparser.ConfigParser()
        config.read(path)
        return {section: dict(config.items(section))
                for section in config.sections()}

    def test_export_does_not_replace_without_force(self):
        out = os.path.join(self.tmp, "out")
        os.makedirs(out)
        self.write(os.path.join("out", "hosts.conf"), "[hosts]\n")
        with self.assertRaises(FileExistsError):
            files.export_files(out)
        files.export_files(out, force=True)


class TestMastTargets(FilesCase):
    run_cli = _Cli.run_cli

    def test_import_and_export(self):
        status, out, _ = self.run_cli(
            "import", "--hosts", self.hosts, "--environments",
            self.environments, "--appliances", self.appliances, "-d")
        self.assertIn("Would add the appliance dp1", out)
        self.assertEqual(registry.list_targets(), [])
        self.run_cli("import", "--hosts", self.hosts, "--environments",
                     self.environments, "--appliances", self.appliances)
        self.assertEqual(len(registry.list_targets()), 6)
        out_dir = os.path.join(self.tmp, "back")
        status, out, _ = self.run_cli("export", "-o", out_dir)
        self.assertEqual(status, 0)
        self.assertTrue(os.path.exists(os.path.join(out_dir, "hosts.conf")))
        status, _, err = self.run_cli("export", "-o", out_dir)
        self.assertEqual(status, 1)
        self.assertIn("--force", err)
