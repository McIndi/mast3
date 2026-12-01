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
The package set of a deployment (`mast.jobs.deployment`, step 14 of
docs/design/mast-4.0.md): `mast jobs upgrade-db` records it, and a web
server or a worker with other packages refuses to start.
"""
import contextlib
import importlib.metadata
import io
import unittest

from sqlalchemy import delete

from mast import __version__
from mast.jobs import db, deployment, queue
from mast.jobs.cli import jobs_cli
from mast.jobs.models import Deployment
from mast.jobs.worker import Worker
from mast.testsuite.unit.test_mast_jobs import SqliteCase


def _other(**changes):
    """This MAST's package set, with `changes` ({name: version, or None
    for not installed})."""
    found = deployment.package_set()
    for name, version in changes.items():
        if version is None:
            found.pop(name, None)
        else:
            found[name] = version
    return found


class TestPackageSet(SqliteCase):

    def test_core_and_the_installed_plugins(self):
        found = deployment.package_set()
        self.assertEqual(found["mcindi-mast"], __version__)
        for entry_point in importlib.metadata.entry_points(
                group="mast_plugin"):
            if entry_point.dist is not None:
                self.assertIn(entry_point.dist.name.lower().replace("_", "-"),
                              found)

    def test_a_new_database_records_it(self):
        packages, at = deployment.recorded(db.engine())
        self.assertEqual(packages, deployment.package_set())
        self.assertTrue(at)
        deployment.check()

    def test_an_older_database_gets_the_first_one(self):
        with db.session() as session:
            session.execute(delete(Deployment))
        self.assertEqual(deployment.recorded(db.engine()), (None, None))
        deployment.check()
        self.assertEqual(deployment.recorded(db.engine())[0],
                         deployment.package_set())

    def test_other_packages_are_refused(self):
        deployment.record(db.engine(), _other(**{
            "mcindi-mast": "4.0.1", "mcindi-mast-example": "1.0.0"}))
        with self.assertRaises(deployment.PackageSetMismatch) as caught:
            deployment.check()
        message = str(caught.exception)
        self.assertIn("mcindi-mast: {} here, 4.0.1 in the deployment".format(
            __version__), message)
        self.assertIn("mcindi-mast-example: not installed here, 1.0.0 in "
                      "the deployment", message)
        self.assertIn("mast jobs upgrade-db", message)

    def test_upgrade_db_records_and_says_it(self):
        deployment.record(db.engine(), _other(**{"mcindi-mast": "4.0.1"}))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                jobs_cli.run(["upgrade-db"])
            except SystemExit as exc:
                self.assertFalse(exc.code, err.getvalue())
        self.assertIn("The packages of the deployment: ", out.getvalue())
        self.assertIn("mcindi-mast " + __version__, out.getvalue())
        deployment.check()

    def test_a_worker_does_not_start(self):
        deployment.record(db.engine(), _other(**{"mcindi-mast": "4.0.1"}))
        worker = Worker(drain=True, poll_seconds=0.01)
        with self.assertRaises(deployment.PackageSetMismatch):
            worker.run()
        self.assertEqual(queue.workers(), [])

    def test_a_running_worker_stops_taking_jobs(self):
        worker = Worker(drain=True, poll_seconds=0.01)
        worker._check_packages()
        self.assertFalse(worker.stopping)
        deployment.record(db.engine(), _other(**{"mcindi-mast": "4.0.1"}))
        worker._check_packages()
        self.assertTrue(worker.stopping)
        self.assertFalse(worker.aborted)

    def test_the_web_server_does_not_start(self):
        from mast.web import server
        server.check_packages()
        deployment.record(db.engine(), _other(**{"mcindi-mast": "4.0.1"}))
        with self.assertRaises(server.StartupError) as caught:
            server.check_packages()
        self.assertIn("4.0.1 in the deployment", str(caught.exception))

    def test_the_differences(self):
        self.assertEqual(deployment.differences(
            {"a": "1", "b": "2"}, {"a": "1", "b": "3", "c": "1"}), [
            "b: 2 here, 3 in the deployment",
            "c: not installed here, 1 in the deployment"])
        self.assertEqual(deployment.differences({"a": "1"}, {"a": "1"}), [])


if __name__ == "__main__":
    unittest.main()
