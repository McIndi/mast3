# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.docs`

The documentation of this installation (`mast.docs`), in the web UI:

* `GET /docs/`: the documents.
* `GET /docs/<name>.html`: one of them, with its table of contents.

Every user who is logged in may read it. It is not a
`mast.web.page.Page`, which needs a permission: the link is in the top
bar. A document is made when it is first asked for, and then kept: the
commands and the plugins do not change while the server runs.
"""
import flask
from markupsafe import Markup

from mast import __version__, docs

__all__ = ["blueprint"]

blueprint = flask.Blueprint("docs", __name__, url_prefix="/docs")


def _document(name):
    kept = flask.current_app.extensions.setdefault("mast-docs", {})
    if name not in kept:
        try:
            kept[name] = docs.render(name, flask.current_app)
        except docs.UnknownDocument:
            flask.abort(404)
    return kept[name]


@blueprint.get("/")
@blueprint.get("/index.html")
def index():
    """
    _function_: `mast.web.docs.index()`

    The documents, by group.

    Exposed at: `/docs/` via GET
    """
    return flask.render_template(
        "docs_index.html", groups=docs.groups(), version=__version__,
        body=Markup(_document("index").html))


@blueprint.get("/<name>.html")
def document(name):
    """
    _function_: `mast.web.docs.document(name)`

    One document.

    Exposed at: `/docs/<name>.html` via GET
    """
    found = _document(name)
    return flask.render_template(
        "docs.html", document=found, body=Markup(found.html),
        groups=docs.groups())
