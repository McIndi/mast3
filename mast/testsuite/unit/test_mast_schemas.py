# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests for the lifecycles of the tables (mast.jobs.schemas, step 7
of docs/design/mast-4.0.md): the version table of each owner, a new
database, the database of a development build that is taken over, one of
MAST 3.x that is refused, explicit upgrades, the tables of a plugin
(new, outdated, removed, reinstalled, purged), the fence around the
tables of core, and mast jobs upgrade-db, downgrade-db and purge-tables.

The plugins `widgets` and `rogue` are the migrations in schema_fixture.
"""
import contextlib
import io
from unittest import mock

from sqlalchemy import Column, MetaData, String, Table, inspect, text

from mast import plugins, registry
from mast.jobs import db, schemas
from mast.jobs.cli import jobs_cli
from mast.plugins import Migrations
from mast.testsuite.unit.test_mast_jobs import (
    PostgresMixin, SqliteCase, known)

FIXTURE = "mast.testsuite.unit.schema_fixture:"
WIDGETS = Migrations(FIXTURE + "widgets", tables=("test_widgets",),
                     head="0002", core="0001")
ROGUE = Migrations(FIXTURE + "rogue", tables=("test_rogue",),
                   head="0001", core="0001")


# The first revision of a plugin that needs the core of its manifest
# (Migrations.core); the default is its head. DataPower's 0003 needs
# core's 0008, and its 0004 comes after it.
NEEDS_CORE = {"datapower": "0003"}


def undo_roles(target=None):
    """What a test needs of the way back across revision 0018, which MAST
    does not go (it refuses): the tables as revision 0017 has them, with
    no data of the roles. The test makes the groups and sets that it
    needs."""
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from mast.jobs.models import UTCDateTime
    target = target if target is not None else db.engine()
    if schemas.revisions(target).get(schemas.CORE) != "0018":
        return
    with target.begin() as connection:
        ops = Operations(MigrationContext.configure(connection))
        managed = [row[0] for row in connection.execute(sa.text(
            "SELECT id FROM permission_sets WHERE managed"))]
        for set_id in managed:
            connection.execute(sa.text(
                "DELETE FROM group_permission_sets WHERE set_id = :i"),
                {"i": set_id})
            connection.execute(sa.text(
                "DELETE FROM permission_sets WHERE id = :i"), {"i": set_id})
        ops.create_table(
            "plugin_groups",
            sa.Column("name", sa.String(64), primary_key=True),
            sa.Column("provider", sa.String(64), nullable=False),
            sa.Column("made_at", UTCDateTime, nullable=False),
            sa.Column("description", sa.Text(), nullable=True),
            sa.Column("kept_by_admin", sa.Boolean(), nullable=False,
                      server_default=sa.false()))
        with ops.batch_alter_table("group_permission_sets") as batch:
            batch.drop_column("providers")
            batch.drop_column("scope")
        with ops.batch_alter_table("permission_sets") as batch:
            batch.drop_column("managed")
        # After the columns: a batch on SQLite copies the tables, and
        # drops the links with the old ones
        # The sets of core as the revisions before the roles made them,
        # each on the group of its name (and the viewer on the auditor)
        import importlib.util
        import os
        from datetime import datetime, timezone
        here = os.path.join(os.path.dirname(os.path.abspath(
            schemas.__file__)), "migrations", "versions")

        def earlier(name):
            spec = importlib.util.spec_from_file_location(
                "mast_core_" + name, os.path.join(here, name + ".py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        seed = earlier("0001_core").SEED
        old = {name: (seed[name][0], seed[name][1])
               for name in ("viewer", "operator", "admin")}
        auditor = earlier("0011_auditor")
        old["auditor"] = (auditor.DESCRIPTION, auditor.RULES)
        now = datetime.now(timezone.utc)
        for name, (description, rules) in old.items():
            if connection.execute(sa.text(
                    "SELECT id FROM permission_sets WHERE name = :n"),
                    {"n": name}).scalar() is None:
                connection.execute(sa.text(
                    "INSERT INTO permission_sets (name, description, rules, "
                    "updated_by, updated_at) VALUES (:n, :d, :r, 'mast', "
                    ":t)").bindparams(sa.bindparam("r", type_=sa.JSON)),
                    {"n": name, "d": description, "r": rules, "t": now})
            for group, wanted in ((name, name), ("auditor", "viewer")):
                if name != wanted or (group != name and name != "viewer"):
                    continue
                ids = [connection.execute(sa.text(
                    "SELECT id FROM {} WHERE name = :n".format(table)),
                    {"n": value}).scalar()
                    for table, value in (("user_groups", group),
                                         ("permission_sets", name))]
                if None in ids or connection.execute(sa.text(
                        "SELECT 1 FROM group_permission_sets WHERE "
                        "group_id = :g AND set_id = :s"),
                        {"g": ids[0], "s": ids[1]}).first():
                    continue
                connection.execute(sa.text(
                    "INSERT INTO group_permission_sets (group_id, set_id) "
                    "VALUES (:g, :s)"), {"g": ids[0], "s": ids[1]})
        connection.execute(sa.text(
            "UPDATE {} SET version_num = '0017'".format(
                schemas.version_table(schemas.CORE))))


def downgrade_core(revision, target=None):
    """Take core back to `revision`, after taking each plugin that needs a
    newer core back to the revision before the one that needs it. Across
    revision 0018 it is `undo_roles`."""
    undo_roles(target)
    for name, found in schemas.plugin_migrations().items():
        if int(found.core) > int(revision):
            first = NEEDS_CORE.get(name, found.head)
            db.downgrade("{:04d}".format(int(first) - 1), target,
                         owner=name)
    db.downgrade(revision, target)


class SchemaCase(SqliteCase):

    def setUp(self):
        super().setUp()
        self.addCleanup(plugins.reset)
        self.installed = dict(schemas.plugin_migrations())

    def install(self, **found):
        """Make the plugins `found` ({provider: Migrations}) installed,
        with DataPower, from now on (until the next install)."""
        plugins.reset()
        installed = dict(self.installed, **found)
        patcher = mock.patch.object(schemas, "plugin_migrations",
                                    lambda: dict(installed))
        patcher.start()
        self.addCleanup(patcher.stop)

    def reopen(self):
        """What a new program sees: it opens the database again."""
        db.configure(self.url)
        return db.engine()

    def plain(self):
        engine = db._create_engine(self.url)
        self.addCleanup(engine.dispose)
        return engine

    def tables(self):
        return set(inspect(self.plain()).get_table_names())

    def set_revision(self, owner, revision):
        with self.plain().begin() as connection:
            connection.execute(text("UPDATE {} SET version_num = :r".format(
                schemas.version_table(owner))), {"r": revision})

    def mast_jobs(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                jobs_cli.run(list(args))
                status = 0
            except SystemExit as exc:
                status = exc.code
        return status, out.getvalue(), err.getvalue()


    def legacy(self, revision):
        """Make the database one of the old scripts at `revision`: the
        tables of the baselines (which are those of 4007), under the
        version table of the old scripts."""
        db.engine()
        downgrade_core("0001")
        db.configure(None)
        with self.plain().begin() as connection:
            # The tables of the plugins that it did not have (all but
            # DataPower's, which it takes over). Dropped by SQLAlchemy,
            # which drops a table that has foreign keys to another first
            names = [name
                     for provider, found in schemas.plugin_migrations().items()
                     if provider not in schemas._TAKE_OVER
                     for name in found.tables]
            present = [name for name in names
                       if inspect(connection).has_table(name)]
            dropped = MetaData()
            # It reflects the tables they refer to too (targets), which
            # stay
            dropped.reflect(connection, only=present)
            dropped.drop_all(connection, tables=[
                dropped.tables[name] for name in present])
            for name in inspect(connection).get_table_names():
                if name.startswith("mast_schema_"):
                    connection.execute(text("DROP TABLE {}".format(name)))
            Table("alembic_version", MetaData(),
                  Column("version_num", String(32), primary_key=True)
                  ).create(connection)
            connection.execute(text(
                "INSERT INTO alembic_version VALUES (:r)"), {"r": revision})
        # Opened again only when it is used
        db.configure(self.url)


class TestANewDatabase(SchemaCase):

    def test_core_and_each_plugin_have_their_version_table(self):
        # Core, the conformance plugin, and any plugin that is installed
        installed = schemas.plugin_migrations()
        found = schemas.revisions(db.engine())
        self.assertEqual(found, dict(
            {name: m.head for name, m in installed.items()},
            core=schemas.CORE_HEAD))
        self.assertEqual(found["conformance"], "0001")
        self.assertIn("mast_schema_core", self.tables())
        self.assertIn("mast_schema_conformance", self.tables())
        self.assertNotIn("alembic_version", self.tables())
        self.assertEqual(schemas.owners(db.engine()), {
            name: sorted(m.tables) for name, m in installed.items()})
        self.assertEqual(db.revision(), db.HEAD)

    def test_the_seeded_roles(self):
        from mast import permissions
        self.assertEqual(
            {s.name for s in permissions.list_sets() if s.managed},
            {"mast-viewer", "mast-operator", "mast-privileged",
             "mast-auditor", "mast-admin"})
        self.assertEqual(permissions.get_group("admin").sets, ("mast-admin",))
        self.assertEqual(
            {g.name for g in permissions.list_groups()},
            {"viewer", "operator", "privileged", "auditor", "admin"})

    def test_a_new_home_has_what_an_upgraded_one_has(self):
        """Revision 0018 is the same for a new home and an old one: the
        tables of the plugin groups are gone, and the roles are bound."""
        db.engine()
        self.assertNotIn("plugin_groups", self.tables())
        columns = {c["name"] for c in inspect(self.plain()).get_columns(
            "group_permission_sets")}
        self.assertEqual(columns, {"group_id", "set_id", "scope",
                                   "providers"})
        self.assertIn("managed", {c["name"] for c in inspect(
            self.plain()).get_columns("permission_sets")})

    def test_the_heads_are_those_of_the_scripts(self):
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        def head(location):
            cfg = Config()
            cfg.set_main_option("script_location", location)
            return ScriptDirectory.from_config(cfg).get_current_head()

        self.assertEqual(head(schemas.CORE_LOCATION), schemas.CORE_HEAD)
        for name, found in schemas.plugin_migrations().items():
            with self.subTest(plugin=name):
                self.assertEqual(head(found.location), found.head)
        self.assertEqual(head(WIDGETS.location), WIDGETS.head)

    def test_the_plugin_declares_its_tables(self):
        from mast.testsuite.conformance.plugin import manifest
        import mast.testsuite.conformance.models  # noqa: F401
        from mast.jobs.models import Base
        self.assertEqual(
            set(manifest.migrations.tables),
            {t for t in Base.metadata.tables
             if t.startswith("conformance_")})
        self.assertFalse(set(manifest.migrations.tables) &
                         schemas.CORE_TABLES)


class TestANewDatabasePostgres(PostgresMixin, TestANewDatabase):
    pass


class TestOlderDatabases(SchemaCase):

    def test_upgrade_db_takes_it_over(self):
        self.legacy("4007")
        status, out, err = self.mast_jobs("upgrade-db", "--dry-run")
        self.assertIn("taken over by upgrade-db", out)
        status, out, err = self.mast_jobs("upgrade-db")
        self.assertEqual(status, 0, err)
        self.assertIn("legacy: 4007 -> taken over", out)
        self.assertIn("core: 0001 -> {}".format(schemas.CORE_HEAD), out)
        self.assertEqual(db.revision(), schemas.CORE_HEAD)

    def test_mast_3_and_older_builds_are_refused(self):
        for revision in ("0011", "0001", "4006"):
            with self.subTest(revision=revision):
                self.legacy(revision)
                with self.assertRaises(schemas.SchemaError) as caught:
                    self.reopen()
                self.assertIn("revision {}".format(revision),
                              str(caught.exception))
                self.assertIn("another", str(caught.exception))
                db.configure(None)
                from mast.testsuite.unit.test_mast_jobs import _erase
                _erase(self.url)

    def test_older_tables_of_core_wait_for_upgrade_db(self):
        known("dp1")
        db.configure(None)
        self.set_revision("core", "0000")
        with self.assertRaises(schemas.SchemaOutdated) as caught:
            self.reopen()
        self.assertIn("mast jobs upgrade-db", str(caught.exception))
        db.configure(None)
        # A program that only opens it changed nothing
        self.assertEqual(schemas.revisions(self.plain())["core"], "0000")

    def test_newer_tables_of_core_are_refused(self):
        db.engine()
        db.configure(None)
        self.set_revision("core", "{:04d}".format(
            int(schemas.CORE_HEAD) + 1))
        with self.assertRaises(schemas.SchemaError) as caught:
            self.reopen()
        self.assertIn("newer MAST", str(caught.exception))

    def test_tables_without_a_revision(self):
        db.engine()
        db.configure(None)
        with self.plain().begin() as connection:
            connection.execute(text("DROP TABLE mast_schema_core"))
        with self.assertRaises(schemas.SchemaError):
            self.reopen()


class TestOlderDatabasesPostgres(PostgresMixin, TestOlderDatabases):
    pass


class TestPluginTables(SchemaCase):

    def widget(self, name="w1"):
        known("dp1")
        with db.engine().begin() as connection:
            connection.execute(text(
                "INSERT INTO test_widgets (target_id, name) VALUES "
                "(:t, :n)"), {"t": registry.by_name("dp1").id, "n": name})

    def widgets(self):
        with self.plain().connect() as connection:
            return [row[0] for row in connection.execute(text(
                "SELECT name FROM test_widgets ORDER BY name"))]

    def test_a_new_plugin_gets_its_tables(self):
        db.engine()
        self.install(widgets=WIDGETS)
        self.reopen()
        self.assertEqual(schemas.revisions(db.engine())["widgets"], "0002")
        self.assertIn("test_widgets", self.tables())
        self.assertEqual(schemas.owners(db.engine())["widgets"],
                         ["test_widgets"])

    def test_outdated_tables_leave_the_plugin_out_until_upgrade_db(self):
        self.install(widgets=WIDGETS)
        self.widget()
        db.configure(None)
        self.set_revision("widgets", "0001")
        self.reopen()
        found = plugins.failure("widgets")
        self.assertEqual(found.problem, plugins.INCOMPATIBLE)
        self.assertIn("revision 0001", found.reason)
        self.assertIn("upgrade-db", found.fix)
        # Core goes on
        self.assertEqual(registry.by_name("dp1").name, "dp1")

    def test_upgrade_db(self):
        self.install(widgets=WIDGETS)
        db.engine()
        db.downgrade("0001", owner="widgets")
        self.assertNotIn("color", {c["name"] for c in inspect(
            self.plain()).get_columns("test_widgets")})
        status, out, err = self.mast_jobs("upgrade-db", "--dry-run")
        self.assertEqual(status, 0, err)
        self.assertIn("to upgrade", out)
        status, out, err = self.mast_jobs("upgrade-db")
        self.assertEqual(status, 0, err)
        self.assertIn("widgets: 0001 -> 0002", out)
        self.assertIn("color", {c["name"] for c in inspect(
            self.plain()).get_columns("test_widgets")})
        status, out, err = self.mast_jobs("upgrade-db")
        self.assertIn("up to date", out)

    def test_a_removed_plugin_keeps_its_tables_and_purge_drops_them(self):
        self.install(widgets=WIDGETS)
        self.widget("kept")
        # Uninstalled: core does not mind its tables
        self.install()
        self.reopen()
        self.assertEqual(registry.by_name("dp1").name, "dp1")
        self.assertEqual(schemas.revisions(db.engine())["widgets"], "0002")
        status, out, err = self.mast_jobs("upgrade-db", "--dry-run")
        self.assertIn("not installed", out)
        # Installed again: the same rows, nothing made again
        self.install(widgets=WIDGETS)
        self.reopen()
        self.assertEqual(self.widgets(), ["kept"])
        with self.assertRaises(schemas.SchemaError):
            schemas.purge(db.engine(), "widgets")
        self.install()
        self.reopen()
        status, out, err = self.mast_jobs("purge-tables", "-o", "widgets")
        self.assertIn("test_widgets", out)
        self.assertIn("test_widgets", self.tables())
        status, out, err = self.mast_jobs("purge-tables", "-o", "widgets",
                                          "-y")
        self.assertEqual(status, 0, err)
        self.assertNotIn("test_widgets", self.tables())
        self.assertNotIn("mast_schema_widgets", self.tables())
        self.assertNotIn("widgets", schemas.owners(db.engine()))
        # Nothing of core went with them
        self.assertIn("targets", self.tables())
        self.assertEqual(registry.by_name("dp1").name, "dp1")
        with self.assertRaises(schemas.SchemaError):
            schemas.purge(db.engine(), "core")

    def test_a_plugin_may_not_change_the_tables_of_core(self):
        db.engine()
        self.install(rogue=ROGUE)
        with self.assertRaises(schemas.SchemaError) as caught:
            self.reopen()
        self.assertIn("changed tables of core", str(caught.exception))
        db.configure(None)
        self.assertNotIn("rogue", {c["name"] for c in inspect(
            self.plain()).get_columns("users")})
        self.assertNotIn("test_rogue", self.tables())
        self.assertNotIn("mast_schema_rogue", self.tables())

    def test_a_plugin_that_needs_a_newer_core(self):
        db.engine()
        self.install(widgets=Migrations(WIDGETS.location, WIDGETS.tables,
                                        "0002", core="0099"))
        self.reopen()
        self.assertIn("revision 0099", plugins.failure("widgets").reason)
        self.assertNotIn("test_widgets", self.tables())

    def test_core_is_not_taken_below_what_a_plugin_needs(self):
        self.install(widgets=WIDGETS)
        db.engine()
        undo_roles()
        status, out, err = self.mast_jobs("downgrade-db", "-r", "0000", "-y")
        self.assertEqual(status, 1)
        self.assertIn("needs revision 0001 of the tables of core", err)

    def test_downgrade_db_of_a_plugin(self):
        self.install(widgets=WIDGETS)
        db.engine()
        status, out, err = self.mast_jobs("downgrade-db", "-o", "widgets",
                                          "-r", "0001")
        self.assertIn("With --yes", out)
        status, out, err = self.mast_jobs("downgrade-db", "-o", "widgets",
                                          "-r", "0001", "-y")
        self.assertEqual(status, 0, err)
        self.assertEqual(db.revision(owner="widgets"), "0001")


class TestPluginTablesPostgres(PostgresMixin, TestPluginTables):
    pass


class TestManifest(SchemaCase):

    def test_bad_migrations_leave_the_plugin_out(self):
        good = dict(location="x:y", tables=("t",), head="0001", core="0001")
        for change, words in (
                (dict(location="nowhere"), "package:directory"),
                (dict(tables=()), "tables"),
                (dict(tables=("Bad-Name",)), "tables"),
                (dict(tables=("mast_schema_x",)), "belongs to core"),
                (dict(head="1"), "four digits"),
                (dict(core="latest"), "four digits")):
            with self.subTest(change=change):
                manifest = mock.Mock(migrations=Migrations(
                    **dict(good, **change)))
                self.assertIn(words, plugins._migrations_problem(manifest))
        self.assertIsNone(plugins._migrations_problem(mock.Mock(
            migrations=Migrations(**good))))

    def test_a_retention_that_is_not_module_function(self):
        from dataclasses import replace
        from mast.testsuite.conformance.plugin import manifest
        entry = mock.Mock(name="conformance")
        entry.name = "conformance"
        problem = plugins._check(entry, replace(manifest, retention="nope"),
                                 "mcindi-mast")
        self.assertEqual(problem[0], plugins.INVALID)
        self.assertIn("module:function", problem[1])
