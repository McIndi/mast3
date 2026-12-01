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
