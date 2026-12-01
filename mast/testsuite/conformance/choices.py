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
_module_: `mast.testsuite.conformance.choices`

The choice widgets of the conformance plugin (`Manifest.choices`):
`colour`, a fixed list, and `configured:Item`, the items that every
selected device has, asked of the devices with typed credentials
(`ask`) or by a job of `LOOKUP_COMMAND` with a stored credential.
"""
__all__ = ["is_choice", "choices", "ask", "LOOKUP_COMMAND",
           "lookup_params", "from_result", "COLOURS", "ITEM"]

COLOURS = ("red", "green", "blue")
ITEM = "configured:Item"
# Its table has the columns target, items (comma separated) and problem
LOOKUP_COMMAND = "conformance.list-items"


class UnknownWidget(ValueError):
    """The widget is not a choice of this plugin."""


def is_choice(widget):
    return widget in ("colour", ITEM)


def choices(widget):
    if widget == "colour":
        return list(COLOURS)
    if widget == ITEM:
        return []
    raise UnknownWidget(widget)


def ask(widget, appliances, credentials, timeout=30, check_hostname=True):
    """The items that every device of `appliances` has, asked with the
    typed `credentials`."""
    from mast.testsuite.conformance import commands
    if widget != ITEM:
        raise UnknownWidget(widget)
    params = commands.DeviceParams(
        appliances=list(appliances), credentials=list(credentials),
        timeout=timeout, no_check_hostname=not check_hostname)
    return from_result(commands.list_items(params).data())


def lookup_params(widget, appliances, credential, no_check_hostname=False,
                  timeout=30):
    if widget != ITEM:
        raise UnknownWidget(widget)
    return {"appliances": list(appliances), "credential": credential,
            "no_check_hostname": bool(no_check_hostname),
            "timeout": int(timeout)}


def from_result(data):
    """The items that every device has, from the data of a result of
    `LOOKUP_COMMAND`."""
    if not data or data.get("kind") != "table":
        return []
    common = None
    for row in data.get("rows", []):
        if row[2]:
            raise RuntimeError("{}: {}".format(row[0], row[2]))
        items = [i.strip() for i in row[1].split(",") if i.strip()]
        common = items if common is None else [
            i for i in common if i in items]
    return common or []
