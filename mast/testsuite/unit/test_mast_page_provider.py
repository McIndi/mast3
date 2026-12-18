# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Unit tests for the pages of a plugin: a user sees them only with a role
for the plugin (`provider:NAME`, `mast.permissions.may_run_any`)."""
import unittest

from mast import permissions
from mast.jobs import auth
from mast.testing import PluginCase


def installed_plugins():
    """The plugins of the tests that are installed here."""
    import importlib.util
    return [name for name, module in (("conformance", "mast.conformance"),
            ("linux", "mast_linux"), ("datapower", "mast_datapower"))
            if name == "conformance" or importlib.util.find_spec(module)]


class TestProviderPages(PluginCase):

    def may(self, user, provider):
        return auth.may(user, "provider:" + provider)

    def test_a_viewer_of_one_plugin_sees_its_page_only(self):
        rita = self.as_user("rita", roles=["viewer"],
                            providers=["conformance"])
        self.assertTrue(self.may(rita, "conformance"))
        self.assertFalse(self.may(rita, "linux"))
        self.assertFalse(self.may(rita, "datapower"))

    def test_a_role_for_core_alone_gives_no_page_of_a_plugin(self):
        cora = self.as_user("cora", roles=["operator"], providers=[])
        self.assertFalse(self.may(cora, "conformance"))
        self.assertFalse(permissions.may_run_any("cora", "conformance"))

    def test_a_role_for_every_plugin_gives_every_page(self):
        vera = self.as_user("vera", roles=["viewer"])
        self.assertTrue(self.may(vera, "conformance"))
        self.assertTrue(self.may(vera, "conformance"))

    def test_the_admin_has_every_installed_plugin(self):
        ada = self.as_user("ada", roles=["admin"])
        for provider in installed_plugins():
            self.assertTrue(self.may(ada, provider), provider)
        self.assertFalse(self.may(ada, "nothing"))

    def test_the_auditor_reads_what_the_viewer_reads(self):
        aud = self.as_user("aud", roles=["auditor"])
        self.assertTrue(self.may(aud, "conformance"))

    def test_a_scope_does_not_hide_the_page(self):
        self.register_target("d1", "device")
        self.register_fleet("lab", "device", ["d1"])
        fiona = self.as_user("fiona", roles=["operator"],
                             providers=["conformance"],
                             scope={"fleets": ["lab"]})
        self.assertTrue(self.may(fiona, "conformance"))
        self.assertFalse(self.may(fiona, "linux"))

    def test_an_unknown_provider_is_refused_not_an_error(self):
        vera = self.as_user("vera", roles=["viewer"])
        with self.assertRaises(auth.Forbidden):
            auth.authorize(vera, "provider:nothing")


if __name__ == "__main__":
    unittest.main()
