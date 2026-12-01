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
_module_: `mast.jobs.deployment`

The package set of a deployment (step 14 of docs/design/mast-4.0.md):
every program of MAST that uses one database (`mast web`, `mast worker`
and `mastd`) has the same core and the same plugin packages, in the
same versions.

`mast jobs upgrade-db` records the package set of the MAST that runs it
in the database (as does the program that makes a new database). A web
server or a worker whose package set is another refuses to start
(`PackageSetMismatch`), and says what differs; a worker that runs when
another set is recorded takes no more jobs and stops. To upgrade a
deployment: stop its programs, upgrade the packages of each, run
`mast jobs upgrade-db` once, and start them again.

The package set is `{distribution: version}`: `mcindi-mast`, and the
distribution of each plugin that is installed (an entry point of
`mast.plugins.GROUP`), whether it loads or not.
"""
import importlib.metadata
from datetime import datetime, timezone

from sqlalchemy import JSON, Column, Integer, MetaData, String, Table, select

__all__ = ["PackageSetMismatch", "package_set", "record", "recorded",
           "check", "differences"]

CORE_DISTRIBUTION = "mcindi-mast"

# The table, for the program that makes the database (before the models
# can be used) as for the others. Its model is mast.jobs.models.Deployment.
_table = Table(
    "deployment", MetaData(),
    Column("id", Integer, primary_key=True),
    Column("packages", JSON),
    Column("recorded_at", String(32)))
# The one row
_ROW = 1


class PackageSetMismatch(RuntimeError):
    """This program has other packages than the deployment."""


def _name(distribution):
    return distribution.metadata["Name"].lower().replace("_", "-")


def package_set():
    """
    _function_: `mast.jobs.deployment.package_set()`

    The package set of this program: `{distribution: version}`.
    """
    from mast import __version__, plugins
    found = {CORE_DISTRIBUTION: __version__}
    for entry_point in importlib.metadata.entry_points(group=plugins.GROUP):
        distribution = getattr(entry_point, "dist", None)
        if distribution is not None:
            found[_name(distribution)] = distribution.version
    return found


def record(target, packages=None):
    """
    _function_: `mast.jobs.deployment.record(target, packages=None)`

    Record `packages` (by default, this program's `package_set`) as the
    package set of the deployment, in the database of the engine
    `target`.
    """
    packages = package_set() if packages is None else dict(packages)
    at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    # Imported here: mast.jobs.db imports the schemas, which import this
    from mast.jobs import db
    with target.begin() as connection:
        # Several programs can make or upgrade the database at the same
        # time: one of them inserts the row, the others then update it
        db.lock_queue(connection)
        found = connection.execute(
            select(_table.c.id).where(_table.c.id == _ROW)).first()
        values = {"packages": packages, "recorded_at": at}
        if found is None:
            connection.execute(_table.insert().values(id=_ROW, **values))
        else:
            connection.execute(_table.update().where(
                _table.c.id == _ROW).values(**values))
    return packages


def recorded(target):
    """
    _function_: `mast.jobs.deployment.recorded(target)`

    `(packages, recorded_at)` of the deployment, or `(None, None)` if
    none is recorded.
    """
    with target.connect() as connection:
        row = connection.execute(select(
            _table.c.packages, _table.c.recorded_at).where(
                _table.c.id == _ROW)).first()
    return (None, None) if row is None else (dict(row[0] or {}), row[1])


def differences(mine, theirs):
    """The lines that say how the package set `mine` differs from
    `theirs` (the deployment's)."""
    lines = []
    for name in sorted(set(mine) | set(theirs)):
        here, there = mine.get(name), theirs.get(name)
        if here == there:
            continue
        lines.append("{}: {} here, {} in the deployment".format(
            name, here or "not installed", there or "not installed"))
    return lines


def check(target=None):
    """
    _function_: `mast.jobs.deployment.check(target=None)`

    Raise `PackageSetMismatch` if this program's package set is not the
    deployment's, in the database of the engine `target` (the job
    database by default). A database that has no record yet (made
    before MAST recorded it) gets this program's.
    """
    if target is None:
        from mast.jobs import db
        target = db.engine()
    mine = package_set()
    theirs, at = recorded(target)
    if theirs is None:
        record(target, mine)
        return
    lines = differences(mine, theirs)
    if lines:
        raise PackageSetMismatch(
            "This program of MAST has other packages than the programs of "
            "its deployment (recorded by mast jobs upgrade-db at {}):\n  {}\n"
            "Every web server, worker and mastd that uses this database "
            "needs the same packages. Install the same versions here; or, "
            "to upgrade the deployment, stop its programs, upgrade each "
            "one, run mast jobs upgrade-db once and start them "
            "again.".format(at, "\n  ".join(lines)))
