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
_module_: `mast.testsuite.fixtures`

A scan of the fixtures of the tests for secrets (step 14 of
docs/design/mast-4.0.md): the replayed answers, configurations and
files of the tests come from synthetic or sanitized data, and hold no
password, private key, token or raw secret configuration.

`scan(folder, allowed=())` returns what it finds in the files of
`folder` that are not Python: each `Finding` names the file, the line
and what it looks like. A fixture may hold a secret on purpose, a
canary that a test checks is never kept or shown: the tests that scan
that folder give it in `allowed`. Core scans its own tests, and each
plugin scans its own (as `mast selftest` runs them, in each bundle).
"""
import os
import re
from typing import NamedTuple

__all__ = ["Finding", "scan", "scan_text"]


class Finding(NamedTuple):
    path: str
    line: int
    what: str
    value: str

    def __str__(self):
        return "{}:{}: {} ({}...)".format(self.path, self.line, self.what,
                                          self.value[:6])


# Values of a setting or an element named like a secret that hold none
_HARMLESS = {"", "masked", "off", "on", "none", "null", "true", "false",
             "*****", "********", "redacted", "<redacted>", "[redacted]"}

# (what, pattern): the group "value" is the secret. A value that starts
# with $ or { is a variable of a script or a template, not a secret.
_PATTERNS = (
    ("a private key",
     re.compile(r"(?P<value>-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----)")),
    ("a password or secret element",
     re.compile(r"<(?:[\w.-]+:)?[\w.-]*(?:Password|Passphrase|Secret|"
                r"SharedKey|Token)(?:\s[^>]*)?>(?P<value>[^<]+)</")),
    ("a password, secret or token setting",
     re.compile(r"(?im)^[ \t]*[\w.-]*(?:password|passwd|passphrase|"
                r"secret|token|api[_-]?key)[ \t]*[=:][ \t]*"
                r"(?P<value>[^\s#;]+)")),
    ("a password in a URL",
     re.compile(r"[a-z][\w+.-]*://[^/\s:@]+:(?P<value>[^/\s@]+)@")),
    ("an Authorization header",
     re.compile(r"(?im)^[ \t]*(?:proxy-)?authorization[ \t]*:[ \t]*"
                r"(?P<value>\S.*)$")),
    ("a token of MAST",
     re.compile(r"\b(?P<value>mast_[0-9a-f-]+_[A-Za-z0-9_-]{32,})")),
)

# What is not a fixture: the code of the tests (whose throwaway
# passwords are in plain sight) and what Python makes
_SKIPPED_SUFFIXES = (".py", ".pyc", ".pyo")
_SKIPPED_FOLDERS = {"__pycache__"}


def _harmless(value):
    value = value.strip().strip("'\"")
    return (value.lower() in _HARMLESS or value.startswith(("$", "{", "%"))
            or set(value) <= {"*", "x", "X"})


def scan_text(text, path="<text>", allowed=()):
    """The `Finding`s in `text`, but the values in `allowed`."""
    allowed = set(allowed)
    found = []
    for what, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            value = match.group("value").strip()
            if value in allowed or (what != "a private key"
                                    and _harmless(value)):
                continue
            line = text.count("\n", 0, match.start()) + 1
            found.append(Finding(path, line, what, value))
    return sorted(found)


def scan(folder, allowed=()):
    """
    _function_: `mast.testsuite.fixtures.scan(folder, allowed=())`

    Return the `Finding`s in the files of `folder` (and its folders)
    that are not Python, but the values in `allowed`. A file that is not
    text is read as Latin-1, so that a key in it is found too.
    """
    found = []
    for top, folders, files in os.walk(folder):
        folders[:] = sorted(f for f in folders if f not in _SKIPPED_FOLDERS)
        for name in sorted(files):
            if name.endswith(_SKIPPED_SUFFIXES):
                continue
            path = os.path.join(top, name)
            with open(path, "rb") as fp:
                data = fp.read()
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = data.decode("latin-1")
            found += scan_text(text, os.path.relpath(path, folder), allowed)
    return found
