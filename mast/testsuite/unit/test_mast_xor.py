# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""`mast.xor`: xordecode is the exact inverse of xorencode."""
import base64
import unittest
from itertools import cycle

from mast.xor import xordecode, xorencode


def _old_decode(string, key):
    """xordecode before 4.0.0-rc4, for the golden test."""
    data = base64.decodebytes(string.encode())
    return bytes(x ^ y for x, y in zip(data, cycle(key.encode()))).strip()


class TestXor(unittest.TestCase):

    def test_a_round_trip(self):
        for key in ("_", "a longer key", "ключ"):
            for text in ("admin:pässwörd", "user: pass ", " lead",
                         "admin:p🔑ss", "admin:S3cret!"):
                with self.subTest(key=key, text=text):
                    encoded = xorencode(text, key)
                    self.assertEqual(xordecode(encoded, key),
                                     text.encode("utf-8"))
                    # A line end after the value is no problem
                    self.assertEqual(xordecode(encoded + "\n", key),
                                     text.encode("utf-8"))

    def test_ascii_decodes_as_before(self):
        # What MAST stored before decodes to the same bytes
        for key in ("_", "secret-key"):
            for text in ("admin:S3cretPass!", "test_string", "u:p@ss w0rd"):
                with self.subTest(key=key, text=text):
                    encoded = xorencode(text, key)
                    self.assertEqual(xordecode(encoded, key),
                                     _old_decode(encoded, key))
        self.assertEqual(xordecode("KzosKwAsKy02MTg=", "_"), b"test_string")

    def test_a_value_that_is_not_utf8_is_a_value_error(self):
        with self.assertRaises(ValueError):
            xordecode(base64.b64encode(b"\xff\xfe").decode(), "_")


if __name__ == "__main__":
    unittest.main()
