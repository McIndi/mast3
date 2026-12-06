# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.index_page`

The Linux index page (`/linux-index`): the views of the plugin
(`mast_linux.views`) for every Linux host that the user sees, or for the
hosts and fleets of `?targets=`. They are the same views as on the page
of each host and of each fleet; each lists every row first. Nothing logs
in to a host.
"""
import flask

from mast.web.page import Page
from mast_linux.views import VIEWS

__all__ = ["page"]

# The page is core's views_page.html, as for every plugin page of views
blueprint = flask.Blueprint("linux_index", __name__)

# A user who may see any view gets the page
_COMMANDS = tuple(sorted({view.requires for view in VIEWS}))

HELP = ("What MAST knows of each Linux host from the snapshots of its "
        "index: the users, groups, packages, services, ports and firewall, "
        "what the rules of the index find, and what changed. Nothing logs in "
        "to a host: the Snapshot age column says how old each snapshot is, "
        "and linux.collect-index (or a schedule) makes a new one.")

# The views of the old searches (?record=), by their name then
_RECORDS = {"packages": "packages", "users": "users", "groups": "groups",
            "services": "services", "ports": "ports",
            "findings": "findings", "changes": "changes"}


@blueprint.get("/linux-index")
def index_page():
    """
    _function_: `mast_linux.index_page.index_page()`

    The Linux index page: the views of the plugin for every host that the
    user sees, or for `?targets=` (hosts and fleets). `?view=packages`
    opens a view and `?q=` searches it; the address of the old searches
    (`?record=packages&q=openssl`) still works.

    Exposed at: `/linux-index` via GET
    """
    args = flask.request.args
    if "record" in args:
        wanted = {"view": _RECORDS.get(args.get("record"), "summary")}
        if args.get("q"):
            wanted["q"] = args.get("q")
        if args.getlist("targets"):
            wanted["targets"] = " ".join(args.getlist("targets"))
        return flask.redirect(flask.url_for("linux_index.index_page",
                                            **wanted))
    targets = [n for value in args.getlist("targets")
               for n in value.replace(",", " ").split()]
    return flask.render_template(
        "views_page.html", provider="linux", title="Linux index",
        help=HELP, targets=targets, path="/linux-index", kinds="linux")


page = Page(name="linux-index", title="Linux index", order=22,
            requires=_COMMANDS, blueprint=blueprint)
