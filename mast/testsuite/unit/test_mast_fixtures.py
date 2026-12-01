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
The fixtures of core's tests hold no secret (step 14 of
docs/design/mast-4.0.md), and the scan finds each kind of secret.
"""
import os
import tempfile
import unittest

from mast.testsuite import fixtures

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Each kind of secret that the scan finds, as a fixture could hold it.
# They are made here, so that this file holds none.
_KEY = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----"
PLANTED = {
    "key.pem": _KEY,
    "openssh": _KEY.replace("RSA", "OPENSSH"),
    "config.xml": "<CryptoKey><Password>hunter22</Password></CryptoKey>",
    "settings.conf": "[db]\npassword = hunter22\n",
    "api.json": '{"url": "https://mast:hunter22@example.test/"}',
    "request.txt": "POST /x HTTP/1.1\nAuthorization: Basic bWFzdDpodW50ZXIy\n",
    "token.txt": "mast_12_" + "A" * 43 + "\n",
}

# What looks like a secret by its name, and is none
HARMLESS = (
    "<DomainSettings><PasswordTreatment>masked</PasswordTreatment>"
    "</DomainSettings><CryptoKey><PasswordAlias>off</PasswordAlias>"
    "<Password>*****</Password></CryptoKey>\n"
    "echo \"mast:${MAST_PASSWORD}\" | chpasswd\n"
    "password = \n"
    "token: {token}\n"
    "ExpiredTokenCleanupInterval = 180\n")


class TestFixtures(unittest.TestCase):

    def test_the_fixtures_of_core_hold_no_secret(self):
        found = fixtures.scan(HERE)
        self.assertEqual(found, [], "\n".join(map(str, found)))

    def test_each_kind_of_secret_is_found(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, text in PLANTED.items():
                with open(os.path.join(folder, name), "w") as fp:
                    fp.write(text)
            # Python is the code of the tests, not a fixture
            with open(os.path.join(folder, "test_x.py"), "w") as fp:
                fp.write(PLANTED["settings.conf"])
            found = fixtures.scan(folder)
            self.assertEqual(sorted({f.path for f in found}),
                             sorted(PLANTED), "\n".join(map(str, found)))
            # A canary that a test gives is allowed
            self.assertNotIn("config.xml", {f.path for f in fixtures.scan(
                folder, allowed=["hunter22"])})

    def test_what_only_looks_like_a_secret(self):
        found = fixtures.scan_text(HARMLESS)
        self.assertEqual(found, [], "\n".join(map(str, found)))

    def test_a_finding_shows_only_the_start_of_the_secret(self):
        found = fixtures.scan_text("password = hunter22", "a.conf")
        self.assertEqual([(f.path, f.line) for f in found], [("a.conf", 1)])
        self.assertNotIn("hunter22", str(found[0]))


if __name__ == "__main__":
    unittest.main()
