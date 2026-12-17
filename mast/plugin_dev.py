# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.plugin_dev`

The tools to write a plugin (part B of docs/design/mast-4.1.md):

* `mast plugins new PROVIDER [--tables]`: make `./mast-PROVIDER`, a new
plugin that passes its own tests and `mast plugins check` at once.
* `mast plugins check [PROVIDER ...]`: check an installed plugin, as its
CI would. It exits with 1 if a check fails.

These commands need no MAST home: the CI of a plugin has none. `check`
makes a temporary home, runs the checks in a new process there, and
removes it. This module imports nothing that reads a home
(`mast.config`) at its top.

`PUBLIC` is the public surface of MAST: the modules that a plugin may
import and that 4.x keeps (D27 of docs/design/mast-4.0.md). An import
of another module of MAST is a warning: it may change in any release.
"""
import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass

__all__ = ["PUBLIC", "Check", "check_program", "run_checks", "imports_of",
           "is_public", "new_program", "make_plugin", "in_temporary_home",
           "describe"]

# The modules of MAST that a plugin may import. The list started with
# what the DataPower and Linux plugins import (4.1), with mast.audit and
# mast.testing; a test of core fails if one of them imports another, so
# that it grows only on purpose
PUBLIC = frozenset({
    "mast",
    "mast.audit",
    "mast.backups",
    "mast.cli",
    "mast.cli.results",
    "mast.cli.widgets",
    "mast.config",
    "mast.credentials.store",
    "mast.crypto.certificates",
    "mast.crypto.listening",
    "mast.crypto.models",
    "mast.crypto.posture",
    "mast.crypto.probe",
    "mast.crypto.records",
    "mast.crypto.rules",
    "mast.crypto.suites",
    "mast.crypto.writer",
    "mast.hashes",
    "mast.jobs",
    "mast.jobs.auth",
    "mast.jobs.config",
    "mast.jobs.db",
    "mast.jobs.models",
    "mast.jobs.runner",
    "mast.jobs.transcript",
    "mast.jobs.schemas",
    "mast.jobs.secrets",
    "mast.logging",
    "mast.permissions",
    "mast.plugins",
    "mast.pprint",
    "mast.registry",
    "mast.registry.files",
    "mast.status",
    "mast.status.commands",
    "mast.status.network",
    "mast.status.store",
    "mast.terminal.shell",
    "mast.testing",
    "mast.timestamp",
    "mast.trust",
    "mast.util",
    "mast.web.page",
    "mast.web.views",
    "mast.xor",
})

OK, WARN, FAIL = "ok", "warning", "failed"


@dataclass
class Check(object):
    """
    _class_: `mast.plugin_dev.Check(name, result, detail="", fix="")`

    One check of `mast plugins check`: its name, its result (`ok`,
    `warning` or `failed`), what it found, and what to do.
    """
    name: str
    result: str
    detail: str = ""
    fix: str = ""


def is_public(module):
    """
    _function_: `mast.plugin_dev.is_public(module)`

    Whether a plugin may import the module `module` of MAST.
    """
    return module in PUBLIC


def _is_module(name):
    """Whether `name` (mast.x.y) is a module of MAST, from its files:
    importing it could need a home."""
    import mast
    path = os.path.join(os.path.dirname(mast.__file__),
                        *name.split(".")[1:])
    folder, last = os.path.split(path)
    try:
        names = os.listdir(folder)
    except OSError:
        return False
    # Match the case too: a case-insensitive filesystem has Params.py
    # for params.py, and mast.cli.Params is a class, not a module.
    return last + ".py" in names or (last in names and os.path.isfile(
        os.path.join(path, "__init__.py")))


def imports_of(folder):
    """
    _function_: `mast.plugin_dev.imports_of(folder)`

    The modules of MAST that the Python files of `folder` import, as
    `{module: ["path:line", ...]}`. `from mast.x import y` is `mast.x.y`
    if `y` is a module, else `mast.x`.
    """
    found = {}
    for top, folders, files in os.walk(folder):
        folders[:] = sorted(f for f in folders
                            if f not in ("__pycache__", ".git", ".venv"))
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            path = os.path.join(top, name)
            try:
                with open(path, encoding="utf-8") as source:
                    tree = ast.parse(source.read(), path)
            except (SyntaxError, UnicodeDecodeError, OSError):
                continue
            where = os.path.relpath(path, folder).replace(os.sep, "/")
            for node in ast.walk(tree):
                modules = []
                if isinstance(node, ast.Import):
                    modules = [a.name for a in node.names
                               if a.name.startswith("mast.")]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 \
                        and node.module and (node.module == "mast" or
                                             node.module.startswith("mast.")):
                    # from mast.x import y: mast.x.y if y is a module,
                    # else mast.x
                    modules = sorted({
                        node.module + "." + a.name
                        if _is_module(node.module + "." + a.name)
                        else node.module for a in node.names})
                for module in modules:
                    found.setdefault(module, []).append(
                        "{}:{}".format(where, node.lineno))
    return found


# The checks, in the temporary home
# =================================

def _group():
    from mast.plugins import GROUP
    return GROUP


def _entry_point(provider):
    from importlib.metadata import entry_points
    for entry in entry_points(group=_group()):
        if entry.name == provider:
            return entry
    return None


def _load(provider):
    from mast import plugins
    from mast.jobs import registry
    failure = plugins.failure(provider)
    if failure is not None:
        return Check("loads", FAIL, "{}: {}".format(failure.problem,
                                                    failure.reason),
                     failure.fix)
    if provider not in plugins.manifests():
        return Check("loads", FAIL, "it is not installed",
                     "pip install -e . in the folder of the plugin")
    try:
        commands = registry.commands(provider)
    except Exception as exc:
        return Check("loads", FAIL, "its commands do not load: {}".format(
            exc), "run `mast plugins list` for what is wrong")
    failure = plugins.failure(provider)
    if failure is not None:
        return Check("loads", FAIL, "{}: {}".format(failure.problem,
                                                    failure.reason),
                     failure.fix)
    unavailable = registry.unavailable(provider)
    if unavailable:
        return Check("loads", WARN, "{} commands, of which {} accept only "
                     "kinds that are not installed: {}".format(
                         len(commands), len(unavailable),
                         ", ".join(c.id for c, _ in unavailable)),
                     "install the plugins of those kinds to test them")
    return Check("loads", OK, "{} commands".format(len(commands)))


def _manifest_alone(provider):
    """The module of the manifest imports nothing else of the plugin:
    MAST reads every manifest at its start, before a home is known."""
    entry = _entry_point(provider)
    if entry is None:
        return Check("manifest imports", FAIL, "no entry point "
                     "{} named {}".format(_group(), provider),
                     "add it to [project.entry-points.{}]".format(_group()))
    module = entry.value.partition(":")[0]
    package = module.partition(".")[0]
    code = ("import json, sys\n"
            "before = set(sys.modules)\n"
            "import {}\n"
            "print(json.dumps(sorted(m for m in set(sys.modules) - before"
            " if (m == {!r} or m.startswith({!r})) and m != {!r}"
            " and not {!r}.startswith(m + '.'))))").format(
                module, package, package + ".", module, module)
    done = subprocess.run([sys.executable, "-c", code],
                          capture_output=True, text=True, timeout=120)
    if done.returncode:
        return Check("manifest imports", FAIL, "{} cannot be imported: "
                     "{}".format(module, done.stderr.strip()[-300:]))
    others = json.loads(done.stdout.strip().splitlines()[-1])
    if others:
        return Check("manifest imports", FAIL, "{} imports {}".format(
            module, ", ".join(others)),
            "import them inside the functions that need them, or name "
            "them as module:attribute strings in the manifest")
    return Check("manifest imports", OK, "{} imports nothing else of "
                 "{}".format(module, package))


def _core_requirement(provider):
    """`Manifest.core` is the requirement of mcindi-mast of its
    distribution."""
    from packaging.requirements import Requirement
    from packaging.specifiers import SpecifierSet
    from importlib.metadata import distribution
    from mast import plugins
    manifest = plugins.manifests()[provider]
    name = plugins.distribution(provider)
    wanted = None
    for text in (distribution(name).requires if name else None) or ():
        requirement = Requirement(text)
        if requirement.name.lower().replace("_", "-") == "mcindi-mast" \
                and not requirement.marker:
            wanted = requirement.specifier
    if wanted is None:
        return Check("core = requirement", FAIL, "the distribution does "
                     "not require mcindi-mast",
                     "add \"mcindi-mast{}\" to dependencies".format(
                         manifest.core))
    if SpecifierSet(manifest.core) != wanted:
        return Check("core = requirement", FAIL,
                     "the manifest says {!r}, the distribution requires "
                     "mcindi-mast{}".format(manifest.core, wanted),
                     "make them the same")
    return Check("core = requirement", OK, "mcindi-mast{}".format(wanted))


def _revision_files(location):
    import importlib
    package, _, folder = location.partition(":")
    base = os.path.dirname(importlib.import_module(package).__file__)
    versions = os.path.join(base, *folder.split("/"), "versions")
    found = {}
    for name in sorted(os.listdir(versions)):
        if not name.endswith(".py") or name.startswith("__"):
            continue
        path = os.path.join(versions, name)
        with open(path, encoding="utf-8") as source:
            tree = ast.parse(source.read(), path)
        revision, down = None, None
        for node in tree.body:
            # revision = "0001", or revision: str = "0001" (the
            # template of Alembic)
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                variable = node.targets[0]
            elif isinstance(node, ast.AnnAssign):
                variable = node.target
            else:
                continue
            if not isinstance(variable, ast.Name) or \
                    not isinstance(node.value, ast.Constant):
                continue
            if variable.id == "revision":
                revision = node.value.value
            elif variable.id == "down_revision":
                down = node.value.value
        functions = {node.name: node for node in tree.body
                     if isinstance(node, ast.FunctionDef)}
        found[name] = (revision, down, functions.get("downgrade"))
    return found


def _does_nothing(function):
    body = [node for node in function.body
            if not (isinstance(node, ast.Expr)
                    and isinstance(node.value, ast.Constant))]
    return all(isinstance(node, ast.Pass) for node in body)


def _migrations(provider):
    from sqlalchemy import create_engine, inspect
    from mast import plugins
    from mast.jobs import db, schemas
    found = plugins.manifests()[provider].migrations
    if found is None:
        return Check("migrations", OK, "the plugin has no tables")
    problems = []
    try:
        files = _revision_files(found.location)
    except Exception as exc:
        return Check("migrations", FAIL, "its revisions cannot be read: "
                     "{}".format(exc))
    numbers = sorted(r for r, _, _ in files.values() if r)
    if not numbers or numbers[-1] != found.head:
        problems.append("the head is {} but the newest revision is "
                        "{}".format(found.head, numbers[-1] if numbers
                                    else "none"))
    for name, (revision, down, downgrade) in sorted(files.items()):
        if downgrade is None or _does_nothing(downgrade):
            problems.append("{} has no downgrade() that does "
                            "something".format(name))
    if problems:
        return Check("migrations", FAIL, "; ".join(problems),
                     "see \"Tables of a plugin\" in the Plugin Author's "
                     "Guide")
    folder = tempfile.mkdtemp(prefix="mast-check-db-")
    try:
        engine = create_engine("sqlite:///" + os.path.join(folder, "c.db"))
        db.configure(str(engine.url))
        db.upgrade(engine)
        everything = set(inspect(engine).get_table_names())
        schemas.downgrade(engine, "base", owner=provider)
        rest = set(inspect(engine).get_table_names())
        made = everything - rest - {schemas.version_table(provider)}
        owned = set(schemas.CORE_TABLES)
        for migrations in schemas.plugin_migrations().values():
            owned |= set(migrations.tables)
        nobody = {name for name in rest - owned
                  if not name.startswith(("mast_schema_",
                                          "alembic_version"))
                  and name not in {schemas.version_table(owner) for owner
                                   in [schemas.CORE] + list(
                                       schemas.plugin_migrations())}}
        left = set(found.tables) & rest
        if left:
            return Check("migrations", FAIL, "a downgrade to base leaves "
                         "{}".format(sorted(left)),
                         "drop each table in the downgrade() that undoes "
                         "the revision that made it")
        if nobody:
            return Check("migrations", FAIL, "the migrations make {}, "
                         "which no manifest names, and the downgrade "
                         "leaves them".format(sorted(nobody)),
                         "name them in Migrations.tables, and drop them "
                         "in the downgrade")
        if made != set(found.tables):
            return Check("migrations", FAIL, "the migrations make {}, the "
                         "manifest names {}".format(
                             sorted(made), sorted(found.tables)),
                         "make Migrations.tables the tables that the "
                         "migrations make")
        engine.dispose()
    except Exception as exc:
        return Check("migrations", FAIL, "{}: {}".format(
            type(exc).__name__, exc))
    finally:
        db.configure(None)
        shutil.rmtree(folder, ignore_errors=True)
    return Check("migrations", OK, "{} revisions, head {}, tables {}"
                 .format(len(files), found.head, ", ".join(found.tables)))


def _package_folder(module):
    import importlib
    return os.path.dirname(importlib.import_module(module).__file__)


def _fixtures(provider):
    from mast import plugins
    from mast.testsuite import fixtures
    tests = plugins.manifests()[provider].tests
    if not tests:
        return Check("fixtures", WARN, "the manifest names no tests",
                     "name the package of the tests in Manifest.tests")
    import importlib
    folder = _package_folder(tests)
    # The values that the tests know to be fake (canaries)
    allowed = getattr(importlib.import_module(tests),
                      "KNOWN_FAKE_SECRETS", ())
    found = fixtures.scan(folder, allowed)
    if found:
        return Check("fixtures", FAIL, "; ".join(
            "{}:{}: {}".format(f.path, f.line, f.what) for f in found[:5]),
            "replace each with a fake value, or name a known fake one in "
            "KNOWN_FAKE_SECRETS of the package of the tests")
    return Check("fixtures", OK, "no password, key or token in {}".format(
        os.path.basename(folder)))


def _surface(provider):
    entry = _entry_point(provider)
    package = entry.value.partition(":")[0].partition(".")[0]
    found = imports_of(_package_folder(package))
    private = {module: where for module, where in found.items()
               if not is_public(module)}
    if private:
        return Check("public surface", WARN, "{} modules that are not "
                     "public: {}".format(len(private), ", ".join(
                         sorted(private))),
            "these may change in any release of MAST: use the modules of "
            "`mast plugins check --public`, or ask for one to be added")
    return Check("public surface", OK, "{} modules of MAST, all "
                 "public".format(len(found)))


def _access(provider):
    from mast.jobs import registry
    commands = registry.commands(provider)
    missing = sorted(c.name for c in commands if c.access is None)
    if missing:
        return Check(
            "access", WARN, "{} of {} commands declare no access: {}{}".format(
                len(missing), len(commands), ", ".join(missing[:5]),
                ", ..." if len(missing) > 5 else ""),
            "give each command access=\"read\", \"sensitive\", \"change\" "
            "or \"privileged\" in its decorator: until then a command that "
            "reads is sensitive and one that changes is change, and the "
            "managed roles of MAST grant it that way")
    return Check("access", OK, "{} commands, each with its access".format(
        len(commands)))


def run_checks(provider):
    """
    _function_: `mast.plugin_dev.run_checks(provider)`

    The `Check`s of the installed plugin `provider`, in the MAST home of
    this process.
    """
    found = [_load(provider)]
    if found[0].result == FAIL:
        return found
    for check in (_manifest_alone, _core_requirement, _migrations,
                  _access, _fixtures, _surface):
        try:
            found.append(check(provider))
        except Exception as exc:
            found.append(Check(check.__name__.strip("_").replace("_", " "),
                               FAIL, "{}: {}".format(type(exc).__name__,
                                                     exc)))
    return found


# The command line
# ================

def _report(results):
    """The checks as text: a line for each, with what it found, and what
    to do under it."""
    import textwrap
    lines = []
    for provider, checks in results.items():
        lines.append("mast plugins check {}".format(provider))
        for check in checks:
            lines.append("  {:<8} {}: {}".format(
                check["result"], check["name"], check["detail"]))
            if check["fix"] and check["result"] != OK:
                lines += textwrap.wrap(
                    "What to do: " + check["fix"], width=76,
                    initial_indent=" " * 11, subsequent_indent=" " * 11)
        failed = sum(c["result"] == FAIL for c in checks)
        warned = sum(c["result"] == WARN for c in checks)
        lines.append("  {} failed, {} warnings.".format(failed, warned))
    return "\n".join(lines)


def _plugins_installed():
    from importlib.metadata import entry_points
    return sorted(entry.name for entry in entry_points(group=_group()))


def in_temporary_home(providers, describe=False):
    """
    _function_: `mast.plugin_dev.in_temporary_home(providers,
    describe=False)`

    Run the checks of `providers` in a MAST home made in a temporary
    folder, in a new process, and remove the home. Return `{provider:
    [check as dict]}`, or with `describe`, `{"checks": that, "describe":
    {provider: what it gives}}` (see `describe`). Raises `RuntimeError`
    if the checks could not run.
    """
    folder = tempfile.mkdtemp(prefix="mast-plugins-check-")
    try:
        home = os.path.join(folder, "mast_home")
        from mast import setup
        setup.install(home, record=False)
        for name in ("etc/local", "tmp", "var/log"):
            os.makedirs(os.path.join(home, *name.split("/")), exist_ok=True)
        env = dict(os.environ, MAST_HOME=home)
        env.pop("MAST_TOKEN", None)
        env.pop("MAST_TOKEN_FILE", None)
        done = subprocess.run(
            [sys.executable, "-m", "mast.plugin_dev"]
            + (["--describe"] if describe else []) + list(providers),
            cwd=home, env=env, capture_output=True, text=True, timeout=900)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    if done.returncode:
        raise RuntimeError("the checks could not run:\n" +
                           done.stderr.strip()[-2000:])
    return json.loads(done.stdout.strip().splitlines()[-1])


def describe(provider):
    """
    _function_: `mast.plugin_dev.describe(provider)`

    What the loaded plugin `provider` gives an installation, for a
    person who decides whether to install it: its kinds, its commands
    (and whether each changes its targets), its groups and their rules,
    and its tables. Call it in a MAST home.
    """
    from mast import plugins
    from mast.jobs import registry
    manifest = plugins.manifests()[provider]
    try:
        commands = registry.commands(provider)
    except Exception:
        commands = []
    migrations = manifest.migrations
    return {
        "provider": provider,
        "title": manifest.title,
        "version": manifest.version,
        "api": manifest.api,
        "core": manifest.core,
        "kinds": [{"name": kind.name, "title": kind.title,
                   "extends": kind.extends} for kind in manifest.kinds],
        "commands": [{"id": command.id, "path": command.path,
                      "effect": command.effect,
                      "access": command.access_level,
                      "targets": list(command.targets or ())}
                     for command in commands],
        "groups": [{"name": group.name, "description": group.description,
                    "rules": [dict(rule) for rule in group.rules]}
                   for group in manifest.groups],
        "tables": list(migrations.tables) if migrations else [],
        "migrations_head": migrations.head if migrations else None,
        "pages": len(manifest.pages or ()),
    }


def check_parser():
    """The options of `mast plugins check`."""
    parser = argparse.ArgumentParser(
        prog="mast plugins check",
        description="Check an installed plugin as its CI would: it loads, "
        "its manifest imports nothing else of it, Manifest.core is its "
        "requirement of mcindi-mast, its migrations (head, downgrades, "
        "tables), its fixtures hold no secret, and the modules of MAST "
        "that it imports are public. It runs in a temporary MAST home "
        "and exits with 1 if a check fails.")
    parser.add_argument("provider", nargs="*", help="The plugins "
                        "(their providers). Without one, each installed "
                        "plugin but those of MAST itself (datapower, "
                        "linux).")
    parser.add_argument("--public", action="store_true",
                        help="List the public modules of MAST and exit.")
    parser.add_argument("--json", action="store_true",
                        help="Write the checks as JSON.")
    return parser


def check_program(argv):
    """
    _function_: `mast.plugin_dev.check_program(argv)`

    `mast plugins check [PROVIDER ...]`. It needs no MAST home.
    """
    args = check_parser().parse_args(argv)
    if args.public:
        print("\n".join(sorted(PUBLIC)))
        return 0
    installed = _plugins_installed()
    if args.provider:
        providers = list(args.provider)
        missing = [name for name in providers if name not in installed]
        if missing:
            print("mast plugins check: the plugin {} is not installed "
                  "(installed: {}). Run pip install -e . in its "
                  "folder.".format(", ".join(missing), ", ".join(installed)
                                   or "none"), file=sys.stderr)
            return 1
    else:
        providers = [name for name in installed
                     if name not in ("datapower", "linux")]
        if not providers:
            print("mast plugins check: no plugin to check. Give its "
                  "provider, or install it first.", file=sys.stderr)
            return 1
    try:
        results = in_temporary_home(providers)
    except RuntimeError as exc:
        print("mast plugins check: {}".format(exc), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(_report(results))
    failed = any(c["result"] == FAIL for checks in results.values()
                 for c in checks)
    return 1 if failed else 0


# mast plugins new
# ================

_TEMPLATES = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "plugin_dev_templates")


def _files(package, provider, table, tables):
    """(template, path) of each file of a new plugin; a template of None
    is an empty file."""
    files = [
        ("pyproject.toml.tmpl", "pyproject.toml"),
        ("README.md.tmpl", "README.md"),
        ("gitignore.tmpl", ".gitignore"),
        ("tests.yml.tmpl", ".github/workflows/tests.yml"),
        ("release.yml.tmpl", ".github/workflows/release.yml"),
        ("conftest.py.tmpl", "conftest.py"),
        ("package_init.py.tmpl", package + "/__init__.py"),
        ("plugin.py.tmpl", package + "/plugin.py"),
        ("commands.py.tmpl", package + "/commands.py"),
        ("tests_init.py.tmpl", package + "/tests/__init__.py"),
        (None, package + "/tests/unit/__init__.py"),
        ("test_plugin.py.tmpl", "{}/tests/unit/test_{}.py".format(
            package, provider)),
    ]
    if tables:
        files += [
            ("models.py.tmpl", package + "/models.py"),
            (None, package + "/migrations/__init__.py"),
            ("env.py.tmpl", package + "/migrations/env.py"),
            (None, package + "/migrations/versions/__init__.py"),
            ("0001_revision.py.tmpl",
             "{}/migrations/versions/0001_{}.py".format(package, table)),
        ]
    return files


_TABLES_TEST = '''
    def test_its_tables(self):
        from datetime import datetime, timezone
        from mast.jobs import db
        from {package}.models import Reading
        target = self.register_target("dev1", "{provider}")
        with db.session() as session:
            session.add(Reading(target_id=target.id, name="version",
                                read_at=datetime.now(timezone.utc),
                                value="1.0"))
        with db.session(write=False) as session:
            self.assertEqual(session.query(Reading).count(), 1)
'''


def _mast_version():
    from importlib.metadata import PackageNotFoundError, version
    try:
        return version("mcindi-mast")
    except PackageNotFoundError:
        from mast import __version__
        return __version__


def make_plugin(provider, folder, tables=False):
    """
    _function_: `mast.plugin_dev.make_plugin(provider, folder,
    tables=False)`

    Make a new plugin `provider` in `folder` (which must not exist), and
    return the paths of its files. With `tables`, it has a table and its
    migration. Raises `ValueError` for a name that a plugin cannot have.
    """
    from string import Template
    from packaging.version import Version
    from mast import roots
    # The provider, and the name of its kind of target: both rules
    if not re.match(r"^[a-z][a-z0-9]{0,30}$", provider or "") or \
            provider in roots.RESERVED:
        raise ValueError(
            "{!r} cannot be the name of a plugin: lower-case letters and "
            "digits, starting with a letter, and not a root of mast "
            "({})".format(provider, ", ".join(sorted(roots.RESERVED))))
    if os.path.exists(folder):
        raise ValueError("{} exists already".format(folder))
    mast_version = _mast_version()
    parsed = Version(mast_version)
    package = "mast_" + provider
    table = provider + "_readings"
    values = {
        "provider": provider,
        "package": package,
        "distribution": "mast-" + provider,
        "distribution_file": "mast_" + provider,
        "title": provider.title(),
        "core": ">={},<{}".format(mast_version, parsed.major + 1),
        "mast_version": mast_version,
        "table": table,
        "tables_import": ", Migrations" if tables else "",
        "tables_manifest": (
            '\n    migrations=Migrations(\n        "{}:migrations", '
            'tables=("{}",), head="0001"),'.format(package, table)
            if tables else ""),
        "tables_test": _TABLES_TEST.format(package=package,
                                           provider=provider)
        if tables else "",
    }
    made = []
    for template, path in _files(package, provider, table, tables):
        target = os.path.join(folder, *path.split("/"))
        os.makedirs(os.path.dirname(target), exist_ok=True)
        text = ""
        if template is not None:
            with open(os.path.join(_TEMPLATES, template),
                      encoding="utf-8") as source:
                text = Template(source.read()).substitute(values)
        with open(target, "w", encoding="utf-8") as out:
            out.write(text)
        made.append(path)
    return made


def new_parser():
    """The options of `mast plugins new`."""
    parser = argparse.ArgumentParser(
        prog="mast plugins new",
        description="Make ./mast-PROVIDER, a new plugin of MAST that "
        "passes its own tests and `mast plugins check` at once: its "
        "manifest (a kind of target, the groups PROVIDER-reader and "
        "PROVIDER-operator), a command that reads (list-targets), its "
        "tests with mast.testing, and a CI workflow. It needs no MAST "
        "home and no network.")
    parser.add_argument("provider", help="The name of the plugin: its "
                        "commands are mast PROVIDER ..., and its kind of "
                        "target is PROVIDER. Lower-case letters and "
                        "digits.")
    parser.add_argument("--tables", action="store_true",
                        help="Add a table of its own, its model and its "
                        "first migration.")
    parser.add_argument("--directory", default=".",
                        help="Where to make mast-PROVIDER (here).")
    return parser


def new_program(argv):
    """
    _function_: `mast.plugin_dev.new_program(argv)`

    `mast plugins new PROVIDER [--tables]`. It needs no MAST home.
    """
    args = new_parser().parse_args(argv)
    folder = os.path.join(os.path.abspath(args.directory),
                          "mast-" + args.provider)
    try:
        made = make_plugin(args.provider, folder, tables=args.tables)
    except ValueError as exc:
        print("mast plugins new: {}".format(exc), file=sys.stderr)
        return 1
    print("Made {} ({} files). Next:\n\n"
          "    cd {}\n"
          "    pip install -e \".[dev]\"\n"
          "    mast plugins check {}\n"
          "    python -m pytest\n\n"
          "Then see README.md, and \"Develop a plugin\" in the Plugin "
          "Author's Guide.".format(folder, len(made), folder,
                                   args.provider))
    return 0


def _main(argv):
    """In the temporary home: the checks of each plugin, as JSON, and
    with --describe what each gives."""
    from mast import home
    home.enter(os.environ["MAST_HOME"])
    providers = [name for name in argv if name != "--describe"]
    checks = {provider: [asdict(c) for c in run_checks(provider)]
              for provider in providers}
    if "--describe" in argv:
        from mast import plugins
        print(json.dumps({"checks": checks, "describe": {
            provider: describe(provider) for provider in providers
            if provider in plugins.manifests()}}))
    else:
        print(json.dumps(checks))


if __name__ == "__main__":
    _main(sys.argv[1:])
