# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.pages.status`

The Status page of the web UI (step 15d of `docs/design/mast-4.0.md`):
the health of every target whose status the user may read, by fleet,
with its values and a sparkline of the last day, and a page for each
target with the charts of its metrics, from an hour to 400 days, its
facts, and the panel of its plugin (`mast.plugins.Monitor.panel`).

Its script (`static/js/status.js`) reads `/api/v1/status` and
`/api/v1/status/<target>/history` (`mast.web.api`), which leave out the
targets whose status the user may not read; the page of such a target
is not found.
"""
import flask

from mast.logging import make_logger
from mast.web.page import Page

__all__ = ["page"]

blueprint = flask.Blueprint("status", __name__)


@blueprint.get("/status")
def status_page():
    """
    _function_: `mast.web.pages.status.status_page()`

    The Status page.

    Exposed at: `/status` via GET
    """
    return flask.render_template("status.html")


def _panel(target, monitor, detail):
    """The markup of the panel of the monitor for the target, or None.
    A panel that fails is logged and left out."""
    from markupsafe import Markup
    from mast import roots
    if not monitor.panel:
        return None
    try:
        found = roots.load(monitor.panel)(target, detail)
    except Exception:
        make_logger("gui").exception(
            "The status panel of {} could not be made".format(target.name))
        return None
    # Only markup that the plugin made safe; text is escaped
    return found if isinstance(found, Markup) else Markup.escape(found)


@blueprint.get("/status/<name>")
def target_page(name):
    """
    _function_: `mast.web.pages.status.target_page(name)`

    The status of one target, with its charts and the panel of its
    plugin. 404 for a target whose status the user may not read.

    Exposed at: `/status/<name>` via GET
    """
    from mast.jobs import auth as jobs_auth
    from mast.status import store
    from mast.web.api import _status_target, with_crypto
    from mast.web.auth import principal
    jobs_auth.authorize(principal(), "core.show-status")
    target = _status_target(name)
    if target is None:
        flask.abort(404)
    status = with_crypto(store.statuses({target.id}), principal())[0]
    _, monitor = store.monitor_for(target)
    return flask.render_template(
        "status_target.html", status=status,
        panel=_panel(target, monitor, status["detail"]))


page = Page(name="status", title="Status", order=7,
            requires="core.list-status", blueprint=blueprint)
