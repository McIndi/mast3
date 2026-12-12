# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2024, McIndi Solutions, All rights reserved.
"""
_module_: `mast.xor`

This module provides two functions which help with the obfuscation
of credentials. __NOTE__ that this is only obfuscation as it will
default to using a key of a single `_` (underscore), so it will be
pretty easy to get at the plain-text. This is merely meant to prevent
accidental glances at the credentials. The two functions are:

1. `xorencode(string, key="_")`: Returns a base64 encoded and xored
string with key
2. `xordecode(string, key="_")`: Returns a base64 decoded and un-xored
string with key

Although, from a purely theoretical point of view, this can be used to
implement a "Mathematically Secure" encryption method as long it is used
with a [one-time pad](https://en.wikipedia.org/wiki/One-time_pad), but
in reality it is very difficult to use a one-time pad for computer
security.
"""
import os
import base64
from itertools import cycle
from mast import __version__
from mast.config import get_config_dict
from mast.util import _s

def xorencode(string, key=None):
    """
    _function_: `mast.xor.xorencode(string, key="_")`

    Return the base64 encoded XORed version of string. This is XORed with
    key which defaults to a single underscore.

    Usage:

        :::python
        >>> from mast.xor import xorencode, xordecode
        >>> s = "test_string"
        >>> enc = xorencode(s)
        >>> print s, enc
        test_string KzosKwAsKy02MTg=
        >>> dec = xordecode(enc)
        >>> print s, dec
        test_string test_string
    """
    if key is None:
        config = get_config_dict("xor.conf")
        key = config["global"].get("key")
    return base64.encodebytes(''.join(chr(ord(c) ^ ord(k)) for c, k in zip(string, cycle(key))).encode()).strip().decode()


def xordecode(string, key=None):
    """
    _function_: `mast.xor.xordecode(string, key="_")`

    Returns the base64 decoded, XORed version of string. This is XORed with
    key, which defaults to a single underscore

    Usage:

        :::python
        >>> from mast.xor import xorencode, xordecode
        >>> s = "test_string"
        >>> enc = xorencode(s)
        >>> print s, enc
        test_string KzosKwAsKy02MTg=
        >>> dec = xordecode(enc)
        >>> print s, dec
        test_string test_string
    """
    if key is None:
        config = get_config_dict("xor.conf")
        key = config["global"].get("key")
    # The exact inverse of xorencode: that XORs the characters, then
    # encodes them as UTF-8. Only the line end of the encoded value is
    # dropped; spaces in the decoded value are kept. For ASCII the bytes
    # are the same as before; a value with other characters never
    # decoded right before. A value that is not UTF-8 raises
    # UnicodeDecodeError, a ValueError
    data = base64.decodebytes(_s(string).strip("\r\n").encode())
    text = data.decode("utf-8")
    return "".join(chr(ord(c) ^ ord(k))
                   for c, k in zip(text, cycle(key))).encode("utf-8")
