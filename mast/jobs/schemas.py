# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.jobs.schemas`

The lifecycles of the tables in the database of MAST (step 7 of
docs/design/mast-4.0.md).

Core owns its tables (`CORE_TABLES`), and each plugin owns the tables
that its manifest declares (`mast.plugins.Migrations`). Each owner has
its own Alembic scripts and its own version table, `mast_schema_core`,
`mast_schema_datapower`, ... Their revisions are four digits, and MAST
4.0 starts them at `0001` (a fresh baseline: the migrations of MAST 3.x
and of the development of 4.0 are gone).

* **Order.** Core is upgraded first, then each installed plugin whose
`core` revision this core has. Dependencies between owners are not in
Alembic's graphs.
* **Explicit.** A database that has no tables is made when it is first
opened, and so are the tables of a plugin that is new to it. Anything
else is upgraded only by `upgrade` (`mast jobs upgrade-db`): a program
that opens a database whose core tables are older raises
`SchemaOutdated`, and a plugin whose tables are older is left out
(`mast plugins list` says why) while core goes on.
* **Fences.** A migration of a plugin never changes the tables of core:
the tables of core are compared before and after it, and it is rolled
back if they differ. Autogenerate sees only the tables of the owner.
* **Removal.** The tables of a plugin that is uninstalled stay, with
their revision, and core does not mind them. Reinstalling the plugin
uses them again. `purge` (`mast jobs purge-tables`) drops them, for a
plugin that is not installed.
* **3.x.** A database of MAST 3.x is refused: MAST 4.0 starts with a new
database (the import of step 13). One of a 4.0 development build at the
last revision of the old scripts (`4007`) is taken over as it is.
"""
import re

from sqlalchemy import (
    Column, MetaData, String, Table, delete, inspect, insert, select)

__all__ = [
    "CORE", "CORE_HEAD", "CORE_TABLES", "SchemaError", "SchemaOutdated",
    "version_table", "revisions", "prepare", "upgrade", "downgrade",
    "purge", "run_env", "owners", "owned_tables", "plugin_migrations"]

CORE = "core"
# The newest revision of the tables of core, in mast/jobs/migrations
CORE_HEAD = "0018"
CORE_LOCATION = "mast.jobs:migrations"

# The tables of core
CORE_TABLES = frozenset((
    "jobs", "job_targets", "job_events", "job_results", "workers",
    "schedules", "deployment",
    "users", "api_tokens", "sso_group_maps",
    "targets", "target_extensions", "target_trust", "fleets",
    "fleet_members",
    "permission_sets", "user_groups", "group_permission_sets",
    "group_members",
    "credentials", "credential_bindings", "credential_uses", "audit_events",
    "audit_head", "audit_sinks",
    "crypto_snapshots", "crypto_exceptions",
    "crypto_findings", "crypto_probe_results",
    "crypto_assets", "crypto_certificates", "crypto_keys", "crypto_tls",
    "crypto_endpoints", "crypto_relations",
    "monitor_latest", "monitor_samples", "monitor_rollups",
    "monitor_settings", "backups",
    "mast_schema_tables",
))

# The modules of the models of core
CORE_MODELS = (
    "mast.jobs.models", "mast.auth.models", "mast.registry.models",
    "mast.permissions.models", "mast.audit.models",
    "mast.credentials.models",
    "mast.crypto.models", "mast.status.models", "mast.backups.models")

# The table that MAST 3.x and the development of 4.0 kept their revision
# in, and the one revision of it that is taken over
LEGACY_TABLE = "alembic_version"
TAKEN_OVER = "4007"
# What each owner of the database had when it was taken over
_TAKE_OVER = {CORE: "0001", "datapower": "0001"}
_TAKEN_TABLES = {"datapower": ("status_latest", "status_samples",
                               "status_rollups")}

_OWNER = re.compile(r"^[a-z][a-z0-9-]*$")


class SchemaError(RuntimeError):
    """The database cannot be used by this MAST. The message says what
    to do."""


class SchemaOutdated(SchemaError):
    """The tables of core are older than this MAST: `mast jobs
    upgrade-db` brings them up to date."""


def version_table(owner):
    """
    _function_: `mast.jobs.schemas.version_table(owner)`

    The name of the version table of `owner` (`core` or a provider):
    `mast_schema_core`, `mast_schema_datapower`.
    """
    if not _OWNER.match(owner or ""):
        raise ValueError("{!r} is not an owner of tables".format(owner))
    return "mast_schema_" + owner.replace("-", "_")


def _version_table(owner, metadata=None):
    return Table(version_table(owner), metadata or MetaData(),
                 Column("version_num", String(32), primary_key=True))


def _owners_table(metadata=None):
    return Table("mast_schema_tables", metadata or MetaData(),
                 Column("name", String(64), primary_key=True),
                 Column("owner", String(64), nullable=False))


def plugin_migrations():
    """
    _function_: `mast.jobs.schemas.plugin_migrations()`

    The `mast.plugins.Migrations` of each installed plugin that has
    tables, by provider.
    """
    from mast import plugins
    return {name: manifest.migrations
            for name, manifest in sorted(plugins.manifests().items())
            if manifest.migrations is not None}


def owned_tables(owner):
    """
    _function_: `mast.jobs.schemas.owned_tables(owner)`

    The names of the tables of `owner`: `CORE_TABLES`, or those of the
    manifest of the plugin. Raises `SchemaError` for a plugin that is
    not installed.
    """
    if owner == CORE:
        return CORE_TABLES
    found = plugin_migrations().get(owner)
    if found is None:
        raise SchemaError("The plugin {} is not installed, or has no "
                          "tables.".format(owner))
    return frozenset(found.tables)


def _location(owner):
    if owner == CORE:
        return CORE_LOCATION
    found = plugin_migrations().get(owner)
    if found is None:
        raise SchemaError("The plugin {} is not installed, or has no "
                          "tables.".format(owner))
    return found.location


def _head(owner):
    return CORE_HEAD if owner == CORE else plugin_migrations()[owner].head


def _number(revision):
    try:
        return int(revision)
    except (TypeError, ValueError):
        return None


def _revision(connection, owner, names=None):
    names = names if names is not None else set(
        inspect(connection).get_table_names())
    if version_table(owner) not in names:
        return None
    return connection.execute(
        select(_version_table(owner).c.version_num)).scalar()


def revisions(target):
    """
    _function_: `mast.jobs.schemas.revisions(target)`

    The revision of each owner of tables in the database of the engine
    `target`, by owner: core, each plugin whose version table is there
    (installed or not), and `"legacy"` for the table of MAST 3.x.
    """
    with target.connect() as connection:
        names = set(inspect(connection).get_table_names())
        found = {}
        for name in sorted(names):
            if name.startswith("mast_schema_") and name != "mast_schema_tables":
                owner = name[len("mast_schema_"):].replace("_", "-")
                found[owner] = _revision(connection, owner, names)
        if LEGACY_TABLE in names:
            found["legacy"] = connection.execute(
                select(Table(LEGACY_TABLE, MetaData(),
                             Column("version_num", String(32))).c
                       .version_num)).scalar()
        return found


def _legacy(connection, names):
    """Take over a database of a development build of 4.0 at the last
    revision of the old scripts, or raise `SchemaError`."""
    old = connection.execute(select(Table(
        LEGACY_TABLE, MetaData(), Column("version_num", String(32)))
        .c.version_num)).scalar()
    if old != TAKEN_OVER:
        raise SchemaError(
            "This database is from MAST 3.x or from an older development "
            "build of MAST 4.0 (revision {}). MAST 4.0 starts with a new "
            "database: give this MAST another one (url in [database] of "
            "jobs.conf, or move var/jobs/jobs.db away), and keep this one "
            "for MAST 3.x and its import. A database of a 4.0 development "
            "build must first be at revision {}.".format(old, TAKEN_OVER))
    metadata = MetaData()
    owners = _owners_table(metadata)
    for owner, revision in _TAKE_OVER.items():
        tables = _TAKEN_TABLES.get(owner, ())
        if owner != CORE and not set(tables) & names:
            continue
        table = _version_table(owner, metadata)
        table.create(connection)
        connection.execute(insert(table).values(version_num=revision))
    owners.create(connection)
    for owner, tables in _TAKEN_TABLES.items():
        for name in tables:
            if name in names:
                connection.execute(insert(owners).values(
                    name=name, owner=owner))
    connection.exec_driver_sql("DROP TABLE {}".format(LEGACY_TABLE))


def prepare(target):
    """
    _function_: `mast.jobs.schemas.prepare(target)`

    Check the database of the engine `target` before a program uses it
    (see the module): make a database that has no tables, take over one
    of a development build, make the tables of a plugin that is new to
    it, and raise `SchemaOutdated` or `SchemaError` if core cannot use
    it. A plugin whose tables are not at its head is left out.
    """
    from mast.jobs import db
    with target.connect() as connection:
        names = set(inspect(connection).get_table_names())
        core = _revision(connection, CORE, names)
        plugins = {owner: _revision(connection, owner, names)
                   for owner in plugin_migrations()}
    if core is None:
        if LEGACY_TABLE in names:
            with target.connect() as connection:
                with connection.begin():
                    db.lock_queue(connection)
                    names = set(inspect(connection).get_table_names())
                    if LEGACY_TABLE in names:
                        _legacy(connection, names)
            return prepare(target)
        if names & CORE_TABLES:
            raise SchemaError(
                "The database has tables of MAST ({}) but no revision of "
                "them (mast_schema_core). Give this MAST another "
                "database.".format(", ".join(sorted(names & CORE_TABLES)[:3])))
        upgrade(target)
        return None
    if core != CORE_HEAD:
        if _number(core) is not None and _number(core) < _number(CORE_HEAD):
            raise SchemaOutdated(
                "The tables of this MAST are at revision {}, and this MAST "
                "needs {}. Stop the other programs of MAST that use this "
                "database, then run: mast jobs upgrade-db".format(
                    core, CORE_HEAD))
        raise SchemaError(
            "The tables of MAST are at revision {}, which this MAST does "
            "not know: a newer MAST made them. Use that MAST, or take the "
            "database back with its mast jobs downgrade-db.".format(core))
    for owner, revision in plugins.items():
        found = plugin_migrations()[owner]
        if revision is None:
            if _compatible(owner, found):
                _migrate(target, owner, "upgrade", "head")
            continue
        if revision != found.head:
            _leave_out(owner, revision, found)
    return None


def _compatible(owner, found):
    """True if the plugin `owner` works with the tables of this core;
    otherwise it is left out."""
    if _number(found.core) <= _number(CORE_HEAD):
        return True
    from mast import plugins
    plugins.fail(owner, plugins.INCOMPATIBLE,
                 "its tables need revision {} of the tables of core, and "
                 "this MAST has {}".format(found.core, CORE_HEAD),
                 "Install a newer MAST, or a version of the plugin for "
                 "this one.")
    _forget_commands()
    return False


def _leave_out(owner, revision, found):
    from mast import plugins
    newer = _number(revision) is not None and \
        _number(revision) > _number(found.head)
    plugins.fail(
        owner, plugins.INCOMPATIBLE,
        "its tables are at revision {}, and this version of it needs {}"
        .format(revision, found.head),
        "Install the newer version of the plugin that made them."
        if newer else "Run mast jobs upgrade-db.")
    _forget_commands()


def _forget_commands():
    from mast.jobs import registry
    registry._invalidate()


def upgrade(target):
    """
    _function_: `mast.jobs.schemas.upgrade(target)`

    Bring the tables of the database of the engine `target` up to date:
    take over a database of a development build, then upgrade core,
    then each installed plugin that works with this core. Return
    `{owner: (before, after)}` for what changed (`"legacy"` for a
    database that was taken over). Several processes can
    call this at the same time. It records the package set of this MAST
    as the deployment's (`mast.jobs.deployment`).
    """
    from mast.jobs import db
    with target.connect() as connection:
        names = set(inspect(connection).get_table_names())
    taken = {}
    if LEGACY_TABLE in names and version_table(CORE) not in names:
        with target.connect() as connection:
            with connection.begin():
                db.lock_queue(connection)
                names = set(inspect(connection).get_table_names())
                if LEGACY_TABLE in names:
                    _legacy(connection, names)
                    taken["legacy"] = (TAKEN_OVER, "taken over")
    before = revisions(target)
    if before.get(CORE) != CORE_HEAD:
        _migrate(target, CORE, "upgrade", "head")
    for owner, found in plugin_migrations().items():
        if before.get(owner) != found.head and _compatible(owner, found):
            _migrate(target, owner, "upgrade", "head")
    after = revisions(target)
    # The packages of this MAST are those of the deployment now
    # (mast.jobs.deployment)
    from mast.jobs import deployment
    deployment.record(target)
    return dict(taken, **{owner: (before.get(owner), revision)
                          for owner, revision in after.items()
                          if before.get(owner) != revision})


def way_back_refused(current, revision):
    """The refusal (text) if core at revision `current` may not go back to
    `revision`, else `None`: the roles of revision 0018 have no way back."""
    there = _number(current or "")
    if there is not None and there >= 18 and (
            _number(revision) is None or _number(revision) < 18):
        return (
            "MAST does not go back across revision 0018 of core (the "
            "roles) in place: the upgrade took sets and links from "
            "groups, and nothing records them. Restore the database, the "
            "configuration (etc/local) and the packages of the older MAST "
            "from the backup that you made before the upgrade.")
    return None


def downgrade(target, revision, owner=CORE):
    """
    _function_: `mast.jobs.schemas.downgrade(target, revision,
    owner=CORE)`

    Take the tables of `owner` back to `revision`. The tables and
    columns of the newer revisions are dropped, with what they hold.
    Core is not taken below revision 0018, which made the roles: there is
    no way back in place, and this is refused before anything changes.
    Core is not taken below a revision that an installed plugin needs:
    `Migrations.core` is what the head of the plugin needs, so a plugin
    that is taken back below its head first no longer stops it.
    """
    if owner == CORE:
        current = revisions(target)
        refused = way_back_refused(current.get(CORE), revision)
        if refused:
            # Before anything changes, in core or in a plugin
            raise SchemaError(refused)
        for name, found in plugin_migrations().items():
            there = _number(current.get(name) or "")
            if there is not None and there < _number(found.head):
                continue
            if _number(revision) is None or \
                    _number(found.core) > _number(revision):
                raise SchemaError(
                    "The plugin {} needs revision {} of the tables of "
                    "core.".format(name, found.core))
    _migrate(target, owner, "downgrade", revision)


def purge(target, owner):
    """
    _function_: `mast.jobs.schemas.purge(target, owner)`

    Drop the tables of the plugin `owner`, which is not installed, and
    its revision. Return the names of the tables that were dropped.
    """
    from mast.jobs import db
    if owner == CORE:
        raise SchemaError("The tables of core are not purged.")
    if owner in plugin_migrations():
        raise SchemaError(
            "The plugin {} is installed: uninstall it first.".format(owner))
    with target.connect() as connection:
        with connection.begin():
            db.lock_queue(connection)
            names = set(inspect(connection).get_table_names())
            if version_table(owner) not in names:
                raise SchemaError(
                    "The database has no tables of {}.".format(owner))
            owners = _owners_table()
            tables = [row[0] for row in connection.execute(
                select(owners.c.name).where(owners.c.owner == owner))]
            metadata = MetaData()
            present = [name for name in tables
                       if name in names and name not in CORE_TABLES]
            if present:
                # Reflecting them also reflects the tables of core that
                # they refer to: only theirs are dropped
                metadata.reflect(connection, only=present)
                metadata.drop_all(connection, tables=[
                    metadata.tables[name] for name in present])
            connection.execute(delete(owners).where(owners.c.owner == owner))
            _version_table(owner).drop(connection)
    return sorted(present)


def _core_shape(connection):
    """What a plugin's migration must not change: the columns, keys and
    indexes of the tables of core."""
    found = inspect(connection)
    names = set(found.get_table_names()) & CORE_TABLES
    return {name: (
        [(c["name"], str(c["type"]), c["nullable"])
         for c in found.get_columns(name)],
        sorted(str(sorted(k.items())) for k in found.get_foreign_keys(name)),
        sorted(str(sorted(i.items())) for i in found.get_indexes(name)))
        for name in sorted(names)}


def _record_tables(connection, owner):
    owners = _owners_table()
    names = set(inspect(connection).get_table_names())
    connection.execute(delete(owners).where(owners.c.owner == owner))
    for name in sorted(owned_tables(owner)):
        if name in names:
            connection.execute(insert(owners).values(name=name, owner=owner))


def _migrate(target, owner, direction, revision):
    from alembic import command as alembic_command
    from alembic.config import Config
    from mast.jobs import db
    cfg = Config()
    cfg.set_main_option("script_location", _location(owner))
    cfg.attributes["owner"] = owner
    with target.connect() as connection:
        sqlite = connection.dialect.name == "sqlite"
        if sqlite:
            # SQLite changes a table that it cannot alter in place by
            # making a new one and dropping the old one. With foreign
            # keys on, dropping it would delete the rows of the tables
            # that refer to it (ON DELETE CASCADE). So the keys are off
            # during a migration, as the SQLite documentation says, and
            # checked after it. This can only be changed outside a
            # transaction.
            connection.connection.execute("PRAGMA foreign_keys=OFF")
        try:
            with connection.begin():
                # The migration reads the revision again, inside the lock
                db.lock_queue(connection)
                shape = None if owner == CORE else _core_shape(connection)
                cfg.attributes["connection"] = connection
                getattr(alembic_command, direction)(cfg, revision)
                if shape is not None:
                    if _core_shape(connection) != shape:
                        raise SchemaError(
                            "A migration of the plugin {} changed tables of "
                            "core; it was rolled back.".format(owner))
                    _record_tables(connection, owner)
                if sqlite:
                    broken = connection.exec_driver_sql(
                        "PRAGMA foreign_key_check").fetchall()
                    if broken:
                        raise SchemaError(
                            "The migration left rows whose foreign keys "
                            "point nowhere: {}".format(broken[:5]))
        finally:
            if sqlite:
                connection.connection.execute("PRAGMA foreign_keys=ON")


def owners(target):
    """
    _function_: `mast.jobs.schemas.owners(target)`

    The tables of the plugins in the database of `target`, by owner, as
    they were recorded when their migrations ran.
    """
    with target.connect() as connection:
        if "mast_schema_tables" not in inspect(connection).get_table_names():
            return {}
        owners = _owners_table()
        found = {}
        for name, owner in connection.execute(
                select(owners.c.name, owners.c.owner).order_by(
                    owners.c.owner, owners.c.name)):
            found.setdefault(owner, []).append(name)
        return found


def run_env(owner):
    """
    _function_: `mast.jobs.schemas.run_env(owner)`

    The body of the `env.py` of the Alembic scripts of `owner`: run the
    migrations with the connection that `_migrate` gives, in the version
    table of the owner, seeing only its tables.
    """
    import importlib
    from alembic import context
    from mast.jobs.models import Base
    for module in CORE_MODELS:
        importlib.import_module(module)
    if "mast_schema_tables" not in Base.metadata.tables:
        # Not a model: no code but this module uses it
        _owners_table(Base.metadata)
    tables = owned_tables(owner)

    def include_object(obj, name, type_, reflected, compare_to):
        if type_ == "table":
            return name in tables
        table = getattr(obj, "table", None)
        return table is None or table.name in tables

    context.configure(
        connection=context.config.attributes["connection"],
        target_metadata=Base.metadata,
        version_table=version_table(owner),
        include_object=include_object,
        # SQLite cannot alter most things in place
        render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()
