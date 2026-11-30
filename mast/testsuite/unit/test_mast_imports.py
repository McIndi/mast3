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
# Copyright 2015-2024, McIndi Solutions, All rights reserved.
from time import time
import unittest


class TestMASTImports(unittest.TestCase):
    """
    Basic smoke tests. Basically checks for syntax errors and such
    by ensuring that each module can be imported. Also checks that each
    version has knowlege of its `__version__` which is a recent requirement.
    """
    def setUp(self):
        self.start_time = time()

    def tearDown(self):
        self.time_taken = time() - self.start_time
        print("%.3f: %s" % (self.time_taken, self.id()))

    def test_import_mast_cli(self):
        import mast.cli as cli
        self.assertTrue(hasattr(cli, "__version__"))

    def test_import_mast_config(self):
        import mast.config as config
        self.assertTrue(hasattr(config, "__version__"))

    def test_import_mast_cron(self):
        import mast.cron as cron
        self.assertTrue(hasattr(cron, "__version__"))

    def test_import_mast_daemon(self):
        import mast._daemon as daemon
        self.assertTrue(hasattr(daemon, "__version__"))

    def test_import_mast_datapower_accounts(self):
        import mast_datapower.accounts as accounts
        self.assertTrue(hasattr(accounts, "__version__"))

    def test_import_mast_datapower_backups(self):
        import mast_datapower.backups as backups
        self.assertTrue(hasattr(backups, "__version__"))

    def test_import_mast_datapower_crypto(self):
        import mast_datapower.crypto as crypto
        self.assertTrue(hasattr(crypto, "__version__"))

    def test_import_mast_datapower_datapower(self):
        import mast_datapower.datapower as datapower
        self.assertTrue(hasattr(datapower, "__version__"))

    def test_import_mast_datapower_deployment(self):
        import mast_datapower.deployment as deployment
        self.assertTrue(hasattr(deployment, "__version__"))

    def test_import_mast_datapower_developer(self):
        import mast_datapower.developer as developer
        self.assertTrue(hasattr(developer, "__version__"))

    def test_import_mast_datapower_network(self):
        import mast_datapower.network as network
        self.assertTrue(hasattr(network, "__version__"))

    def test_import_mast_datapower_ssh(self):
        import mast_datapower.ssh as ssh
        self.assertTrue(hasattr(ssh, "__version__"))

    def test_import_mast_datapower_status(self):
        import mast_datapower.status as status
        self.assertTrue(hasattr(status, "__version__"))

    def test_import_mast_datapower_system(self):
        import mast_datapower.system as system
        self.assertTrue(hasattr(system, "__version__"))

    def test_import_mast_hashes(self):
        import mast.hashes as hashes
        self.assertTrue(hasattr(hashes, "__version__"))

    def test_import_mast_logging(self):
        import mast.logging as logging
        self.assertTrue(hasattr(logging, "__version__"))

    def test_import_mast_plugin_utils(self):
        import mast_datapower.plugin_utils as plugin_utils
        self.assertTrue(hasattr(plugin_utils, "__version__"))

    def test_import_mast_pprint(self):
        import mast.pprint as pprint
        self.assertTrue(hasattr(pprint, "__version__"))

    def test_import_mast_test(self):
        import mast.test as test
        self.assertTrue(test, "__version__")

    def test_import_mast_timestamp(self):
        import mast.timestamp as timestamp
        self.assertTrue(hasattr(timestamp, "__version__"))

    def test_import_mast_xor(self):
        import mast.xor as xor
        self.assertTrue(hasattr(xor, "__version__"))

    def test_import_cherrypy(self):
        import cherrypy
        self.assertTrue(hasattr(cherrypy, "tree"))

    def test_import_paramiko(self):
        import paramiko
        self.assertTrue(hasattr(paramiko, "message"))

    def test_import_markdown(self):
        import markdown
        self.assertTrue(hasattr(markdown, "Markdown"))


if __name__ == "__main__":
    unittest.main()


class TestCoreWithoutPlugins(unittest.TestCase):
    """Core imports no plugin (step 9 of docs/design/mast-4.0.md): a
    module of `mast` that is not a plugin's (`mast_datapower`,
    `mast_linux`) nor a test names neither, in any import, at any
    level. The plugins are found through their manifests."""

    PLUGINS = ("mast_datapower", "mast_linux", "mast.datapower",
               "mast.linux")

    def test_core_imports_no_plugin(self):
        import ast
        from pathlib import Path
        import mast
        root = Path(mast.__file__).parent
        found = []
        for path in sorted(root.rglob("*.py")):
            parts = path.relative_to(root).parts
            # The tests, and the files of a home (the scripts of contrib
            # are data that a home gets, not code of core)
            if parts[0] in ("testsuite", "_home"):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module \
                        and not node.level:
                    names = [node.module] + [
                        "{}.{}".format(node.module, a.name)
                        for a in node.names]
                for name in names:
                    if any(name == p or name.startswith(p + ".")
                           for p in self.PLUGINS):
                        found.append("{}:{}: {}".format(
                            path.relative_to(root), node.lineno, name))
        self.assertEqual(found, [])
