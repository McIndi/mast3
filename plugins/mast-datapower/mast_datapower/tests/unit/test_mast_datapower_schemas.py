# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
Unit tests of the tables of DataPower in the database of core (moved
from core's tests, step 14): its tables, and the database of a
development build (4007), whose DataPower tables core takes over.
"""
from mast import registry
from mast.jobs import db, schemas
from mast.testsuite.unit.test_mast_jobs import PostgresMixin, known
from mast.testsuite.unit.test_mast_schemas import SchemaCase


class TestTables(SchemaCase):

    def test_the_plugin_declares_its_tables(self):
        from mast_datapower.plugin import manifest
        import mast_datapower.crypto.models  # noqa: F401
        import mast_datapower.status.models  # noqa: F401
        from mast.jobs.models import Base
        self.assertEqual(
            set(manifest.migrations.tables),
            {t for t in Base.metadata.tables if t.startswith("status_")}
            | {"crypto_cert_cache"})
        self.assertFalse(set(manifest.migrations.tables) &
                         schemas.CORE_TABLES)

    def test_its_version_table(self):
        self.assertEqual(schemas.revisions(db.engine())["datapower"], "0002")
        self.assertEqual(schemas.owners(db.engine())["datapower"], [
            "crypto_cert_cache", "status_latest", "status_rollups",
            "status_samples"])


class TestOlderDatabases(SchemaCase):

    def test_a_development_build_at_4007_is_taken_over(self):
        known("dp1")
        self.legacy("4007")
        # Taken over at the baselines; core is newer than them
        with self.assertRaises(schemas.SchemaOutdated):
            self.reopen()
        plain = self.plain()
        self.assertEqual(schemas.revisions(plain),
                         {"core": "0001", "datapower": "0001"})
        self.assertNotIn("alembic_version", self.tables())
        self.assertEqual(schemas.owners(plain)["datapower"], [
            "status_latest", "status_rollups", "status_samples"])
        db.upgrade(plain)
        self.reopen()
        self.assertEqual(registry.by_name("dp1").name, "dp1")


class TestTablesPostgres(PostgresMixin, TestTables):
    pass


class TestOlderDatabasesPostgres(PostgresMixin, TestOlderDatabases):
    pass
