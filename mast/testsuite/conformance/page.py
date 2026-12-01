# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.testsuite.conformance.page`

The page of the conformance plugin in the web UI (`Manifest.pages`):
`/devices`, for the users who may list the items of the devices.
"""
import flask

from mast.web.page import Page

__all__ = ["page"]

blueprint = flask.Blueprint("conformance_devices", __name__)


@blueprint.route("/devices")
def devices():
    return flask.Response("The devices of the conformance plugin\n",
                          mimetype="text/plain")


page = Page(name="devices", title="Devices", order=25,
            requires="conformance.list-items", blueprint=blueprint)
