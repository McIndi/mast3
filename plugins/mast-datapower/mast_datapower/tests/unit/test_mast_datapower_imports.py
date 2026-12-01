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
Smoke tests of DataPower's modules: each imports (moved from core's
test_mast_imports, step 14).
"""
import unittest


class TestImports(unittest.TestCase):

    def test_import_mast_datapower_accounts(self):
        import mast_datapower.accounts as accounts
        self.assertTrue(hasattr(accounts, "__version__"))

    def test_import_mast_datapower_backups(self):
        import mast_datapower.backups as backups
        self.assertTrue(hasattr(backups, "__version__"))

    def test_import_mast_datapower_crypto(self):
        import mast_datapower.crypto as crypto
        self.assertTrue(hasattr(crypto, "__version__"))

    def test_import_mast_datapower_datapower(self):
        import mast_datapower.datapower as datapower
        self.assertTrue(hasattr(datapower, "__version__"))

    def test_import_mast_datapower_deployment(self):
        import mast_datapower.deployment as deployment
        self.assertTrue(hasattr(deployment, "__version__"))

    def test_import_mast_datapower_developer(self):
        import mast_datapower.developer as developer
        self.assertTrue(hasattr(developer, "__version__"))

    def test_import_mast_datapower_network(self):
        import mast_datapower.network as network
        self.assertTrue(hasattr(network, "__version__"))

    def test_import_mast_datapower_ssh(self):
        import mast_datapower.ssh as ssh
        self.assertTrue(hasattr(ssh, "__version__"))

    def test_import_mast_datapower_status(self):
        import mast_datapower.status as status
        self.assertTrue(hasattr(status, "__version__"))

    def test_import_mast_datapower_system(self):
        import mast_datapower.system as system
        self.assertTrue(hasattr(system, "__version__"))

    def test_import_mast_plugin_utils(self):
        import mast_datapower.plugin_utils as plugin_utils
        self.assertTrue(hasattr(plugin_utils, "__version__"))
