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
The CLI Migration Map that `contrib/gendocs.py` writes (step 14 of
docs/design/mast-4.0.md): every command of MAST 3.x, and what replaces
it in 4.0, from `mast.v3`.
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import tempfile
import types
import unittest
from unittest import mock

from mast import permissions, v3
from mast.jobs import registry
from mast.testsuite.unit.test_mast_jobs import SqliteCase


def _gendocs():
    path = os.path.join(os.environ["MAST_HOME"], "contrib", "gendocs.py")
    spec = importlib.util.spec_from_file_location("mast_gendocs", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestGendocs(unittest.TestCase):

    def test_it_writes_every_guide(self):
        out = tempfile.mkdtemp(prefix="mast-docs-")
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        with mock.patch.dict(os.environ), \
                contextlib.redirect_stdout(io.StringIO()):
            gendocs = _gendocs()
            gendocs.main(types.SimpleNamespace(out_dir=out))
            version = os.environ["MAST_VERSION"]
        templates = os.path.join(os.environ["MAST_HOME"], "contrib",
                                 "templates")
        for name in os.listdir(templates):
            if name.endswith(".md"):
                with self.subTest(guide=name):
                    with open(os.path.join(out, name)) as fp:
                        text = fp.read()
                    self.assertNotIn("{0}", text)
                    self.assertTrue(os.path.exists(os.path.join(
                        out, name.replace(".md", ".html"))))
        for name in ("CLIReference", "APIReference", "CLIMigration"):
            self.assertTrue(os.path.exists(os.path.join(out,
                                                        name + ".html")))
        with open(os.path.join(out, "index.md")) as fp:
            self.assertIn("Version {}".format(version), fp.read())


class TestCliMigrationMap(unittest.TestCase):

    def setUp(self):
        self.text = _gendocs().generate_cli_migration()

    def test_every_command_of_3x(self):
        for old, new in v3.COMMANDS.items():
            namespace, _, name = old.partition(".")
            with self.subTest(command=old):
                self.assertIn("| `mast-{} {}` |".format(namespace, name),
                              self.text)
                self.assertIn("| `{}` |".format(new), self.text)
        for old in v3.REMOVED:
            self.assertIn(old.partition(".")[2], self.text)
        for launcher in v3.LAUNCHERS:
            self.assertIn("| `{}` |".format(launcher), self.text)

    def test_the_command_lines_of_40(self):
        self.assertIn("| `mast crypto inventory` | `core.crypto-inventory` |",
                      self.text)
        for new in v3.COMMANDS.values():
            try:
                prog = registry.resolve(new).parser.prog
            except registry.UnknownCommand:
                # Its plugin is not installed
                self.assertIn("`{}` (needs the {} plugin)".format(
                    new, new.partition(".")[0]), self.text)
            else:
                self.assertIn("`{}`".format(prog), self.text)


def _json_examples(name):
    """The `:::json` blocks of the guide `name` (contrib/templates)."""
    path = os.path.join(os.environ["MAST_HOME"], "contrib", "templates",
                        name)
    with open(path) as fp:
        text = fp.read()
    found = []
    for block in re.findall(r"\n    :::json\n((?:    .*\n)+)", text):
        found.append(json.loads("".join(
            line[4:] + "\n" for line in block.splitlines())))
    return found


class TestPermissionSetExamples(SqliteCase):
    """The examples of the Operator's Guide are sets that MAST takes."""

    def setUp(self):
        super().setUp()
        from mast import registry as targets
        for fleet in ("lab", "prod", "web"):
            targets.fleet_add(fleet, "device")

    def test_each_example(self):
        examples = _json_examples("operations.md")
        self.assertGreaterEqual(len(examples), 4)
        for number, example in enumerate(examples):
            with self.subTest(example=example["description"]):
                found = permissions.add_set(
                    "example-{}".format(number), example["rules"],
                    example["description"])
                self.assertEqual(len(found.rules), len(example["rules"]))


if __name__ == "__main__":
    unittest.main()
