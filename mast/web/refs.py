# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.refs`

Where each kind of thing that the web UI names has its page: a target,
a fleet, a job, a command, a credential, a schedule, a user, a group or
a permission set. The templates link a name with `ui.ref(kind, name)`
(`_components.html`) and the scripts with `ref(kind, name)`
(`static/js/components.js`); both take the addresses from here, so that
a name is a link on every page, and the same link.

A kind links only for a user who may open its page (`page` is the name
of a `mast.web.page.Page`): for anyone else the name is plain text.
"""
import json
from urllib.parse import quote

__all__ = ["REFS", "url", "visible", "as_json"]

# kind: (address, with {} for the name; the page that must be visible)
REFS = {
    "target": ("/targets/{}", "targets"),
    "fleet": ("/fleets/{}", "fleets"),
    "job": ("/jobs/{}", "jobs"),
    "command": ("/jobs?command={}", "jobs"),
    "credential": ("/admin/credentials?credentials.q={}", "admin"),
    "schedule": ("/admin/schedules?schedules.q={}", "admin"),
    "user": ("/admin/users?users.q={}", "admin"),
    "group": ("/admin/permissions?groups.q={}#groups", "admin"),
    "set": ("/admin/permissions?sets.q={}#sets", "admin"),
}


def visible(nav_pages):
    """
    _function_: `mast.web.refs.visible(nav_pages)`

    The addresses (`{kind: address}`) of the kinds whose page is in
    `nav_pages` (the pages that the user may see).
    """
    names = {page.name for page in nav_pages}
    return {kind: address for kind, (address, page) in REFS.items()
            if page in names}


def url(kind, name, nav_pages):
    """
    _function_: `mast.web.refs.url(kind, name, nav_pages)`

    The address of the page of `name`, a `kind` (a key of `REFS`), or
    None when the user may not open it (or there is no name).
    """
    address = visible(nav_pages).get(kind)
    if not address or not name:
        return None
    # The path of a target or a fleet, or the value of a query: no "/",
    # "?", "#" or "&" of a name may change what the address means
    return address.format(quote(str(name), safe=""))


def as_json(nav_pages):
    """
    _function_: `mast.web.refs.as_json(nav_pages)`

    `visible(nav_pages)` as JSON, for the scripts (a meta tag of
    base.html).
    """
    return json.dumps(visible(nav_pages), sort_keys=True)
