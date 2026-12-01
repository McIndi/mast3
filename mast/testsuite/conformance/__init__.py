# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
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
