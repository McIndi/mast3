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
_module_: `mast.testsuite.conformance`

The conformance plugin: a small plugin of core's tests (provider
`conformance`, kind `device`), which uses every part of the plugin API
(`mast.plugins.Manifest`): commands that read and change, a kind with
attributes, endpoints, credentials and its tests, groups, a table with
its migration, retention, a rule pack, a collector of the crypto
inventory, the status of the Targets page and a file of the home.

Core's tests use it in place of a real plugin, so that they run with no
plugin installed. Its devices are not real: its commands talk to
nothing. Loaded only when `MAST_TEST_CONFORMANCE` is set, as the tests
do (`mast.plugins`); it is never installed.
"""
