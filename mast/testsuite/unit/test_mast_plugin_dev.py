# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""The tools to write a plugin: `mast plugins check` and the public
surface (B2 of docs/design/mast-4.1.md)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

from mast import plugin_dev

REPOSITORY = os.path.dirname(os.path.dirname(os.path.abspath(
    plugin_dev.__file__)))
PLUGINS = os.path.join(REPOSITORY, "plugins")


def mast(*argv, env=None, cwd=None):
    """Run `mast` in a new process, with no MAST home."""
    environment = {key: value for key, value in os.environ.items()
                   if key not in ("MAST_HOME", "MAST_TESTING_HOME",
                                  "MAST_TOKEN", "MAST_TOKEN_FILE")}
    environment.update(env or {})
    return subprocess.run(
        [sys.executable, "-c", "from mast.main import entry; entry()"]
        + list(argv), cwd=cwd or tempfile.gettempdir(), env=environment,
        capture_output=True, text=True, timeout=900)


def write(folder, files):
    for name, text in files.items():
        path = os.path.join(folder, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as out:
            out.write(textwrap.dedent(text).lstrip())


class TestImports(unittest.TestCase):
    def test_the_modules_that_a_folder_imports(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        write(folder, {"a.py": """
            import os
            import mast.registry
            from mast import audit, __version__
            from mast.jobs import db, auth
            from mast.cli import Option
            from . import sibling
        """, "sub/b.py": "from mast.testsuite.unit import web_helpers\n"})
        found = plugin_dev.imports_of(folder)
        self.assertEqual(sorted(found), [
            "mast", "mast.audit", "mast.cli", "mast.jobs.auth",
            "mast.jobs.db", "mast.registry", "mast.testsuite.unit.web_helpers"])
        self.assertEqual(found["mast.registry"], ["a.py:2"])
        self.assertTrue(plugin_dev.is_public("mast.testing"))
        self.assertFalse(plugin_dev.is_public(
            "mast.testsuite.unit.web_helpers"))

    def test_a_module_is_matched_by_case(self):
        # Behave as a case-insensitive filesystem (Windows, macOS):
        # Params.py "exists" because params.py does
        real = os.path.isfile
        lower = {os.path.normcase(p).lower() for p in [
            os.path.join(os.path.dirname(plugin_dev.__file__), "cli",
                         "params.py")]}
        with mock.patch("os.path.isfile", lambda p: real(p) or
                        os.path.normcase(p).lower() in lower):
            self.assertTrue(plugin_dev._is_module("mast.cli.params"))
            self.assertFalse(plugin_dev._is_module("mast.cli.Params"))
            folder = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, folder)
            write(folder, {"a.py": "from mast.cli import Params\n"})
            self.assertEqual(list(plugin_dev.imports_of(folder)),
                             ["mast.cli"])

    def test_paths_of_imports_use_slashes(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        write(folder, {"sub/b.py": "import mast.registry\n"})
        self.assertEqual(plugin_dev.imports_of(folder),
                         {"mast.registry": ["sub/b.py:1"]})

    def test_our_plugins_import_only_the_public_surface(self):
        # A plugin of ours that imports a new module of core makes the
        # public surface bigger: add it to PUBLIC on purpose, or don't
        for package in ("mast-datapower/mast_datapower",
                        "mast-linux/mast_linux"):
            found = plugin_dev.imports_of(os.path.join(PLUGINS, package))
            private = {module: [w for w in where
                                if not w.startswith(("tests/", "_home/"))]
                       for module, where in found.items()
                       if not plugin_dev.is_public(module)}
            private = {m: w for m, w in private.items() if w}
            self.assertEqual(private, {}, package)


@unittest.skipUnless(os.path.isdir(PLUGINS), "needs a checkout")
class TestCheck(unittest.TestCase):
    def test_our_plugins_pass_with_no_home(self):
        from mast import plugins
        installed = {"datapower", "linux"} & set(plugins.manifests())
        if not installed:
            self.skipTest("neither plugin is installed")
        done = mast("plugins", "check", "--json", *sorted(installed))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        results = json.loads(done.stdout)
        self.assertEqual(set(results), installed)
        for provider, checks in results.items():
            self.assertEqual(
                [(c["name"], c["result"]) for c in checks
                 if c["name"] != "public surface"],
                [("loads", "ok"), ("manifest imports", "ok"),
                 ("core = requirement", "ok"), ("migrations", "ok"),
                 ("access", "ok"), ("fixtures", "ok")], provider)

    def test_the_public_modules(self):
        done = mast("plugins", "check", "--public")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("mast.testing", done.stdout.split())

    def test_a_plugin_that_breaks_the_rules(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        write(folder, {
            "mast_badcheck/__init__.py": "",
            "mast_badcheck/helpers.py": "VALUE = 1\n",
            "mast_badcheck/plugin.py": """
                from mast.plugins import Manifest, Migrations
                from mast_badcheck import helpers  # noqa: F401

                manifest = Manifest(
                    provider="badcheck", title="Bad check", version="0.1.0",
                    api=1, core=">=4.0.0.dev0,<6",
                    commands="mast_badcheck.commands:cli",
                    migrations=Migrations("mast_badcheck:migrations",
                                          tables=("badcheck_items",),
                                          head="0002"),
                    tests="mast_badcheck.tests")
            """,
            "mast_badcheck/commands.py": """
                from mast.cli import Cli, Params, Text
                from mast.jobs import retention  # noqa: F401

                cli = Cli(description="Bad.", provider="badcheck",
                          prog="mast badcheck")


                @cli.command("hello", effect="read", exclusive=False)
                def hello(params: Params):
                    \"\"\"Say hello.\"\"\"
                    return Text("hello")
            """,
            "mast_badcheck/migrations/__init__.py": "",
            "mast_badcheck/migrations/env.py": """
                from alembic import context
                try:
                    context.config
                except (AttributeError, NameError):
                    pass
                else:
                    from mast.jobs import schemas
                    schemas.run_env("badcheck")
            """,
            "mast_badcheck/migrations/versions/__init__.py": "",
            "mast_badcheck/migrations/versions/0001_items.py": """
                import sqlalchemy as sa
                from alembic import op

                # Annotated, as in the template of Alembic
                revision: str = "0001"
                down_revision: str | None = None


                def upgrade():
                    op.create_table("badcheck_items",
                                    sa.Column("id", sa.Integer(),
                                              primary_key=True))


                def downgrade():
                    pass
            """,
            "mast_badcheck/tests/__init__.py": "",
            "mast_badcheck/tests/data/config.ini":
                "password = Kq8-real-looking-3Zt\n",
            "mast_badcheck-0.1.0.dist-info/METADATA": """
                Metadata-Version: 2.1
                Name: mast-badcheck
                Version: 0.1.0
                Requires-Dist: mcindi-mast>=4.0.0.dev0,<5
            """,
            "mast_badcheck-0.1.0.dist-info/entry_points.txt": """
                [mast_plugin]
                badcheck = mast_badcheck.plugin:manifest
            """,
        })
        path = os.pathsep.join(
            [folder] + [p for p in os.environ.get("PYTHONPATH", "").split(
                os.pathsep) if p])
        done = mast("plugins", "check", "--json", "badcheck",
                    env={"PYTHONPATH": path})
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        results = {c["name"]: c for c in json.loads(done.stdout)["badcheck"]}
        self.assertEqual(results["loads"]["result"], "ok")
        self.assertIn("mast_badcheck.helpers",
                      results["manifest imports"]["detail"])
        self.assertEqual(results["core = requirement"]["result"], "failed")
        # The newest revision is found, annotated or not
        self.assertIn("the head is 0002 but the newest revision is 0001",
                      results["migrations"]["detail"])
        self.assertIn("0001_items.py has no downgrade()",
                      results["migrations"]["detail"])
        self.assertIn("config.ini", results["fixtures"]["detail"])
        self.assertEqual(results["public surface"]["result"], "warning")
        self.assertIn("mast.jobs.retention",
                      results["public surface"]["detail"])
        # As text, for a person
        text = mast("plugins", "check", "badcheck",
                    env={"PYTHONPATH": path})
        self.assertIn("failed   manifest imports", text.stdout)
        self.assertIn("What to do:", text.stdout)

    def test_a_plugin_that_is_not_installed(self):
        done = mast("plugins", "check", "nothing")
        self.assertEqual(done.returncode, 1)
        self.assertIn("not installed", done.stderr)




def install(folder, into):
    """Install the new plugin in `folder` as pip install -e would, for
    a new process with `into` on its PYTHONPATH: its dist-info, from its
    pyproject.toml, and the folder itself."""
    import tomllib
    with open(os.path.join(folder, "pyproject.toml"), "rb") as source:
        project = tomllib.load(source)["project"]
    info = os.path.join(into, "{}-{}.dist-info".format(
        project["name"].replace("-", "_"), project["version"]))
    os.makedirs(info)
    with open(os.path.join(info, "METADATA"), "w") as out:
        out.write("Metadata-Version: 2.1\nName: {}\nVersion: {}\n".format(
            project["name"], project["version"]))
        for requirement in project["dependencies"]:
            out.write("Requires-Dist: {}\n".format(requirement))
    with open(os.path.join(info, "entry_points.txt"), "w") as out:
        for group, entries in project["entry-points"].items():
            out.write("[{}]\n".format(group))
            for name, value in entries.items():
                out.write("{} = {}\n".format(name, value))
    return os.pathsep.join([into, folder] + [
        p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p])


@unittest.skipUnless(os.path.isdir(PLUGINS), "needs a checkout")
class TestNew(unittest.TestCase):
    """B3: a new plugin passes its own tests and mast plugins check at
    once, with and without --tables. The CI also installs it with pip
    (.github/workflows/tests.yml, plugin-new)."""

    def make(self, *options):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        done = mast("plugins", "new", "acmebox", "--directory", folder,
                    *options)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("mast plugins check acmebox", done.stdout)
        return os.path.join(folder, "mast-acmebox"), folder

    def passes(self, plugin, folder):
        path = install(plugin, os.path.join(folder, "site"))
        env = {"PYTHONPATH": path, "MAST_TEST_CONFORMANCE": ""}
        done = mast("plugins", "check", "--json", "acmebox", env=env)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        checks = json.loads(done.stdout)["acmebox"]
        self.assertEqual({c["result"] for c in checks}, {"ok"},
                         json.dumps(checks, indent=2))
        environment = {key: value for key, value in os.environ.items()
                       if key not in ("MAST_HOME", "MAST_TESTING_HOME",
                                      "MAST_TEST_CONFORMANCE")}
        environment["PYTHONPATH"] = path
        tests = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
            cwd=plugin, env=environment, capture_output=True, text=True,
            timeout=900)
        self.assertEqual(tests.returncode, 0, tests.stdout + tests.stderr)
        return checks, tests.stdout

    def assert_passed(self, out, tests):
        """Its TestPlugin passed `tests` tests, and its PostgreSQL copy
        as many when MAST_TEST_JOBS_DB_URL is set (it skips them if
        not)."""
        if os.environ.get("MAST_TEST_JOBS_DB_URL"):
            tests *= 2
        self.assertIn("{} passed".format(tests), out)

    def test_a_new_plugin_passes_at_once(self):
        plugin, folder = self.make()
        self.assertFalse(os.path.exists(os.path.join(plugin, "mast_acmebox",
                                                     "migrations")))
        self.assertFalse(os.path.exists(os.path.join(plugin, "LICENSE")))
        checks, out = self.passes(plugin, folder)
        self.assert_passed(out, 4)
        self.assertIn("the plugin has no tables",
                      {c["name"]: c for c in checks}["migrations"]["detail"])

    def test_with_tables(self):
        plugin, folder = self.make("--tables")
        checks, out = self.passes(plugin, folder)
        self.assert_passed(out, 5)
        self.assertIn("acmebox_readings",
                      {c["name"]: c for c in checks}["migrations"]["detail"])

    def test_a_name_that_a_plugin_cannot_have(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        for name in ("Acme", "jobs", "a_b", "a-b", "1a"):
            done = mast("plugins", "new", name, "--directory", folder)
            self.assertEqual(done.returncode, 1, name)
            self.assertIn("cannot be the name of a plugin", done.stderr)
        done = mast("plugins", "new", "acme", "--directory", folder)
        self.assertEqual(done.returncode, 0, done.stderr)
        again = mast("plugins", "new", "acme", "--directory", folder)
        self.assertEqual(again.returncode, 1)
        self.assertIn("exists already", again.stderr)


if __name__ == "__main__":
    unittest.main()
