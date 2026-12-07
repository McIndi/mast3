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
                 ("fixtures", "ok")], provider)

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


if __name__ == "__main__":
    unittest.main()
