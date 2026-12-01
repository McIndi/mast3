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

    def test_import_mast_hashes(self):
        import mast.hashes as hashes
        self.assertTrue(hasattr(hashes, "__version__"))

    def test_import_mast_logging(self):
        import mast.logging as logging
        self.assertTrue(hasattr(logging, "__version__"))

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

    def test_core_tests_import_no_plugin(self):
        # Core's tests run with no plugin installed: they import none,
        # except in a try whose handler catches ImportError (a test that
        # checks a plugin as well, when it is installed)
        import ast
        from pathlib import Path
        import mast.testsuite
        root = Path(mast.testsuite.__file__).parent
        found = []

        def guarded(tree):
            ids = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Try) and any(
                        isinstance(h.type, ast.Name)
                        and h.type.id in ("ImportError",
                                          "ModuleNotFoundError")
                        for h in node.handlers):
                    for inner in node.body:
                        ids.update(id(n) for n in ast.walk(inner))
            return ids
        for path in sorted(root.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            allowed = guarded(tree)
            for node in ast.walk(tree):
                if id(node) in allowed:
                    continue
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module \
                        and not node.level:
                    names = [node.module]
                for name in names:
                    if any(name == p or name.startswith(p + ".")
                           for p in self.PLUGINS):
                        found.append("{}:{}: {}".format(
                            path.relative_to(root), node.lineno, name))
                # A module that mock.patch names, as a string
                if isinstance(node, ast.Constant) and isinstance(
                        node.value, str) and any(
                        node.value.startswith(p + ".")
                        for p in self.PLUGINS):
                    found.append("{}:{}: {}".format(
                        path.relative_to(root), node.lineno, node.value))
        self.assertEqual(found, [])
