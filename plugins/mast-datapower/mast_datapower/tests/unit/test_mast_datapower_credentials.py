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
Unit tests of DataPower with the stored credentials of core (moved from
core's tests, step 14): the rows of datapower.check-credentials, and the
choices of the web UI from the appliances with a stored credential.
"""
import unittest
from unittest import mock

from mast.jobs import registry as commands
from mast import jobs
from mast.cli import Table
from mast.credentials import store
from mast.testsuite.unit.test_mast_credentials import (
    PASSWORD, CredentialsApiCase)


class TestCheckCredentialsCommand(unittest.TestCase):
    """The rows of conformance.check-credentials, with a fake appliance."""

    def appliance(self, version="IDG.11.0.0.3", ping="OK", fail=None):
        from lxml import etree
        appliance = mock.Mock(hostname="dp1")
        xml = etree.fromstring(
            "<r><Version>{}</Version></r>".format(version) if version
            else "<r/>")
        if fail:
            appliance.get_status.side_effect = fail
        appliance.get_status.return_value = mock.Mock(xml=xml)
        appliance.do_action.return_value = mock.Mock(text=ping)
        return appliance

    def test_rows(self):
        from mast_datapower.system.system import _check_credentials
        self.assertEqual(_check_credentials(self.appliance()),
                         ["dp1", "yes", "IDG.11.0.0.3", "yes", ""])
        denied = "<dp:log-event level='error'>Permission Denied.</dp:log-event>"
        self.assertEqual(_check_credentials(self.appliance(ping=denied)),
                         ["dp1", "yes", "IDG.11.0.0.3", "no", ""])
        row = _check_credentials(self.appliance(version=None))
        self.assertEqual(row[1], "no")
        self.assertIn("change its password", row[4])
        row = _check_credentials(self.appliance(fail=OSError("refused")))
        self.assertEqual(row[1:4], ["no", "", ""])
        self.assertIn("refused", row[4])
        ping = self.appliance()
        _check_credentials(ping)
        ping.do_action.assert_called_once_with("Ping", RemoteHost="127.0.0.1")


class TestCredentialsApi(CredentialsApiCase):
    """The API of stored credentials, with DataPower's appliances."""

    kind = "datapower"

    def test_choices_from_the_appliances_with_a_stored_credential(self):
        from mast_datapower.system.system import OBJECTS_HEADER
        from mast_datapower.plugin_utils import choices
        self.login("admin")
        self.add()
        operator = self.app.test_client()
        self.login("operator", client=operator)
        command = commands.resolve(choices.LOOKUP_COMMAND)
        got = []

        def list_objects(params):
            got.append((params.ObjectClass, list(params.appliances),
                        list(params.credentials)))
            return Table(OBJECTS_HEADER, [["app", "no", "dp1"],
                                          ["default", "yes", "dp1"]])

        def ask(appliances, credential="ro"):
            return self.call("POST", "/choices/configured:Domain", {
                "appliances": appliances, "credential": credential},
                client=operator)

        with mock.patch.object(command, "fn", list_objects):
            answer = ask(["dp1"])
            self.assertEqual(answer.status_code, 200, answer.get_data())
            self.assertEqual(answer.get_json()["choices"], ["default"])
            # The queue checked the credential, the command got it, and
            # the use is recorded as a passive job of the operator
            self.assertEqual(got, [("Domain", ["dp1"],
                                    ["reader:" + PASSWORD])])
            job = jobs.get(answer.get_json()["job_id"])
            self.assertEqual((job.command, job.submitted_by, job.passive),
                             (choices.LOOKUP_COMMAND, "operator", True))
            self.assertEqual([use.job_id for use in store.uses("ro")],
                             [job.id])
            self.assertNotIn(PASSWORD, answer.get_data(as_text=True))
            # The refusals of the queue: an appliance that it is not
            # bound to, a credential that does not exist
            refused = ask(["dp3"])
            self.assertEqual(refused.status_code, 403)
            self.assertEqual(ask(["dp1"], credential="nothing").status_code, 403)
            self.assertEqual(len(got), 1)
        # A lookup that fails says why
        with mock.patch.object(command, "fn", side_effect=RuntimeError("down")):
            failed = ask(["dp1"])
        self.assertEqual(failed.status_code, 502)
        self.assertIn("down", failed.get_json()["error"])
        # A viewer may not ask
        viewer = self.app.test_client()
        self.login("viewer", client=viewer)
        self.assertEqual(self.call("POST", "/choices/configured:Domain", {
            "appliances": ["dp1"], "credential": "ro"}, client=viewer)
            .status_code, 403)
