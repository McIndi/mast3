# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.page`

The contract between the web UI and the parts of MAST that add pages to
it.

The pages of core are in `CORE_PAGES`. A plugin names its pages in its
manifest (`mast.plugins.Manifest.pages`), as `module:attribute` of a
`Page`:

    :::python
    manifest = Manifest(..., pages=("mast_datapower.status.page:page",))

A page of a plugin is loaded only if the plugin is used: a plugin that
was left out has no pages. If a page of a plugin cannot be loaded, or
takes the name of another page, the web UI leaves the whole plugin out,
with its commands, and the Plugins page of Admin says why.

The web UI registers the blueprint of each page, puts the page in its
navigation for the users that `requires` lets through
(`mast.jobs.auth.authorize`), and refuses (403) every request to the
blueprint from other users. The
blueprint has the templates, the static files and the routes of the
page, including its JSON routes under `/api/v1/<name>/...`.

**Writing a page.** Every page, of core or of a plugin, is made of the
same pieces, so that they all look and behave the same. A template
extends `base.html` (the top bar, the sidebar) and imports the macros
of `_components.html`:

    :::jinja
    {% extends "base.html" %}
    {% import "_components.html" as ui %}
    {% block content %}
    {% set help %}What the page is for; hidden until asked.{% endset %}
    {% call ui.page_header("Things", help=help) %}
        <button class="btn btn-sm btn-primary" data-bs-toggle="offcanvas"
                data-bs-target="#thing-editor">Add a thing</button>
    {% endcall %}
    {{ ui.alerts() }}
    {{ ui.table(["Name", "State", ""], body="data-thing-rows",
                name="things", filter=true) }}
    {% call ui.drawer("thing-editor", "Add a thing") %}<form>...</form>{% endcall %}
    {% endblock %}

* `page_header`: breadcrumbs, the title, what follows it (a badge),
the actions of the page (its call block) and its help.
* `alerts`: the error and the notice of the page's script
(`[data-error]`, `[data-notice]`), above everything.
* `table`: a table that sorts, filters (`filter`) and keeps both in the
URL (`name`); `dataTable()` of `components.js` makes the same from a
script.
* `drawer`: an editor or a panel beside the table; `reveal(node)` and
`conceal(node)` open and close it from a script.
* `section`, `card`, `stat`, `fact` (in a `<dl class="mast-facts">`),
`time`, `health`, `posture`, `auto_refresh`, `narrow_card`.

A script is a module that imports from `/static/js/api.js` (the JSON
API, `el()`, `time()`, `reveal()`, ...), which brings the custom
elements of `components.js`: `<mast-time>`, `<mast-table>`,
`<mast-refresh>`. The Content Security Policy allows no inline style
or script: styles go in a stylesheet of the blueprint, and use the
classes of `mast-web.css` and Bootstrap first.
"""
from dataclasses import dataclass, field

import flask

from mast.logging import make_logger

__all__ = [
    "Page", "load_pages", "CORE_PAGES",
    "bad_request", "json_object", "name_list", "string_list",
    "whole_number", "MAX_ROW_ID",
]

# The largest id that the job database can hold (SQLite and PostgreSQL
# store an id as a signed 64-bit integer).
MAX_ROW_ID = 2 ** 63 - 1

# The pages of core, `module:attribute` of each Page
CORE_PAGES = (
    "mast.web.pages.overview:page",
    "mast.web.pages.jobs:page",
    "mast.web.pages.targets:page",
    "mast.web.pages.fleets:page",
    "mast.web.pages.admin:page",
    "mast.crypto.page:page",
    "mast.terminal.page:page",
)


@dataclass
class Page(object):
    """
    _class_: `mast.web.page.Page`

    One page of the web UI.

    * `name`: A short name, which is also the start of its path
    (`/<name>`).
    * `title`: The name in the navigation.
    * `order`: Its place in the navigation; lower comes first.
    * `requires`: What a user must be allowed to see it: an action of
    `mast.jobs.auth.authorize`, such as a command id
    (`datapower.terminal`, `core.list-users`), `read` (the jobs) or
    `provider:NAME` (any command of the plugin NAME), or a tuple of
    them, of which any one is enough.
    * `blueprint`: The `flask.Blueprint` with its routes.
    * `nav`: Its sub-pages, as `(title, path)` pairs.
    * `own_checks`: The endpoints (`blueprint.function`) of the page
    that check what the user may do themselves, and so are not behind
    `requires`.
    * `provider`, `plugin`: The provider and the title of the plugin of
    the page (empty for a page of core). `load_pages` sets them; the
    sidebar groups the pages of each plugin under its title.
    """
    name: str
    title: str
    order: int
    requires: object
    blueprint: flask.Blueprint
    nav: tuple = field(default_factory=tuple)
    own_checks: tuple = field(default_factory=tuple)
    provider: str = ""
    plugin: str = ""

    def __post_init__(self):
        self.blueprint.before_request(_guard(self))

    def visible_to(self, principal):
        """Whether `principal` may see the page."""
        from mast.jobs import auth
        return principal is not None and any(
            auth.may(principal, action) for action in self.actions)

    @property
    def actions(self):
        """The actions of `requires`, as a tuple"""
        return (self.requires,) if isinstance(self.requires, str) \
            else tuple(self.requires)

    @property
    def path(self):
        return "/" + self.name


def _guard(page):
    """A before_request for the blueprint of `page`: only a user that
    `page.requires` lets through may use it. The login check of the
    app comes first. The static files of the page are for everyone, as
    those of the app are (`mast.web.auth.require_login`)."""
    def check():
        endpoint = flask.request.endpoint or ""
        if endpoint.endswith(".static") or endpoint in page.own_checks:
            return None
        if page.visible_to(flask.g.get("mast_principal")):
            return None
        if flask.request.path.startswith("/api/"):
            return flask.jsonify({"error": "This page needs {}.".format(
                " or ".join(page.actions))}), 403
        flask.abort(403, description="The page {} needs one of: {}.".format(
            page.title, ", ".join(page.actions)))
    return check


def bad_request(message):
    """
    _function_: `mast.web.page.bad_request(message)`

    End the request with 400 and the JSON `{"error": message}`.
    """
    flask.abort(flask.make_response(flask.jsonify({"error": message}), 400))


def json_object():
    """
    _function_: `mast.web.page.json_object()`

    Return the JSON object in the body of the request: `{}` when there
    is no body, and 400 (`bad_request`) when the body is anything else
    than a JSON object, so that a body of the wrong shape is refused
    rather than taken for an empty one.
    """
    request = flask.request
    body = request.get_json(silent=True)
    if isinstance(body, dict):
        return body
    if body is None and not request.get_data(cache=True).strip():
        return {}
    bad_request("The body must be a JSON object.")


def string_list(body, key):
    """
    _function_: `mast.web.page.string_list(body, key)`

    Return `body[key]` as a list of strings: `[]` when it is missing or
    null, and 400 when it is not a list of strings. (A string is not
    taken for a list: `"dp1"` would be `d`, `p` and `1`.)
    """
    value = body.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value):
        bad_request("{} must be a list of strings.".format(key))
    return list(value)


def name_list(body, key):
    """
    _function_: `mast.web.page.name_list(body, key)`

    `string_list`, with each name stripped and empty ones dropped.
    """
    return [item.strip() for item in string_list(body, key) if item.strip()]


def whole_number(value, what, default, minimum, maximum):
    """
    _function_: `mast.web.page.whole_number(value, what, default,
    minimum, maximum)`

    Return `value` (from a JSON body or a query string) as an int from
    `minimum` to `maximum`, `default` when it is missing, null or
    empty, and 400 when it is not a whole number in that range.
    """
    if value is None or value == "":
        return default
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        number = None
    else:
        try:
            number = int(value)
        except ValueError:
            number = None
    if number is None or not minimum <= number <= maximum:
        bad_request("{} is a whole number from {} to {}.".format(
            what, minimum, maximum))
    return number


class _NameTaken(ValueError):
    """A page of a plugin has the name of another page."""


def _load(target):
    """The `Page` that `target` (`module:attribute`) names. Raises."""
    # Imported here: mast.roots needs nothing, but the loading is the
    # same for the roots of the command line
    from mast import roots
    page = roots.load(target)
    if not isinstance(page, Page):
        page = page()
    if not isinstance(page, Page):
        raise TypeError("{} is not a mast.web.page.Page".format(target))
    actions = (page.requires,) if isinstance(page.requires, str) \
        else page.requires
    if not isinstance(actions, tuple) or not actions or not all(
            isinstance(action, str) and action for action in actions):
        raise ValueError("{}: requires {!r} is not an action".format(
            target, page.requires))
    return page


def load_pages():
    """
    _function_: `mast.web.page.load_pages()`

    Return the `Page`s of core and of each plugin that is used, by
    `order`. A page of core that does not load is logged and left out,
    so that one broken page does not stop the web UI. A plugin whose
    page does not load, or takes the name of another page, is left out
    whole (`mast.jobs.registry.leave_out`).
    """
    # Imported here: the registry needs the configuration of the home
    from mast import plugins
    from mast.jobs import registry
    logger = make_logger("gui")
    pages = {}
    for target in CORE_PAGES:
        try:
            page = _load(target)
        except Exception:
            logger.exception("The page {} of the web UI did not "
                             "load".format(target))
            continue
        pages[page.name] = page
    # Check the commands of every plugin first: a plugin with a fault
    # has no pages either
    registry.commands()
    for provider, manifest in sorted(plugins.manifests().items()):
        found = {}
        try:
            for target in manifest.pages:
                page = _load(target)
                if page.name in pages or page.name in found:
                    raise _NameTaken("the page {} takes the name {!r} of "
                                     "another page".format(target, page.name))
                page.provider = provider
                page.plugin = manifest.title or provider
                found[page.name] = page
        except Exception as exc:
            logger.exception("The pages of the plugin {} did not "
                             "load".format(provider))
            registry.leave_out(
                provider, plugins.CONFLICT if isinstance(exc, _NameTaken)
                else plugins.BROKEN,
                "its pages cannot be loaded: {}".format(exc))
            continue
        pages.update(found)
    return sorted(pages.values(), key=lambda page: (page.order, page.name))
