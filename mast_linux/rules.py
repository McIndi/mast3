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
_module_: `mast_linux.rules`

The posture rules of the Linux plugin (`linux.`), named in its manifest
(`rule_packs`). They read the native record of a key file that the
collector keeps (`mast_linux.crypto`): whether the user of MAST could
read it.
"""
from mast.crypto.rules import Finding, rule

KINDS = ("linux",)


def _mode(text):
    try:
        return int(text, 8)
    except (TypeError, ValueError):
        return None


@rule("linux.key-file-exposed", "high", "Key file not kept to its owner",
      kinds=KINDS)
def key_file_exposed(view):
    """A private key file that others than its owner and its group can
    read or write (its mode), or that the user of MAST can read: a key
    that more people can read than need it."""
    for asset in view.active("private-key"):
        key = view.keys.get(asset.id)
        if key is None or key.location != "file":
            continue
        mode = _mode(key.mode)
        why = []
        if mode is not None and mode & 0o006:
            why.append("its mode {} lets every user {} it".format(
                key.mode, "read" if mode & 0o004 else "write"))
        if (asset.native or {}).get("readable"):
            why.append("the user that MAST logs in as can read it")
        if not why:
            continue
        yield Finding(
            asset=asset,
            message="The key file {} (owner {}, group {}): {}.".format(
                key.path or asset.name, key.owner or "?", key.group or "?",
                "; ".join(why)),
            remediation="Make it readable by its owner (and the group of "
                        "the service that uses it) only: chmod 0600 or "
                        "0640. MAST needs to read only the certificates.")
