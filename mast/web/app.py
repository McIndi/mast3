# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.web.app`

The Flask application of the web UI.

`create_app()` makes it. Every page needs a login (see
`mast.web.auth`), and every request that can change something needs
the CSRF token of the session (see `mast.web.security`).

The pages are those of core (Jobs, Commands and Admin) and those that
the manifest of each plugin names (see `mast.web.page`). The JSON API
is `mast.web.api`, under `/api/v1`.
"""
import flask
from werkzeug.routing import IntegerConverter

from mast import audit
from mast.auth import users
from mast.jobs import auth as jobs_auth
from mast.config import get_configs_dict
from mast.logging import make_logger
from mast.web import api, auth, refs, security
# The routes of the credential store, on the blueprint of api
from mast.web import credentials as _credentials  # noqa: F401
from mast.web import permissions as _permissions  # noqa: F401
from mast.web import schedules as _schedules  # noqa: F401
from mast.web import onboarding as _onboarding  # noqa: F401
from mast.web.page import MAX_ROW_ID, load_pages

__all__ = ["create_app", "settings"]


def _flag(value, default=False):
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def settings(server_conf=None):
    """
    _function_: `mast.web.app.settings(server_conf=None)`

    Return the settings of the web UI from `server.conf` as a dict:
    `secure`, `host`, `port`, `hsts_max_age`, `idle_seconds` and
    `max_seconds`.

    Parameters:

    * `server_conf`: The parsed `server.conf`, as a dict of stanzas.
    The default is the merged `etc/default` and `etc/local` file.
    """
    conf = server_conf if server_conf is not None \
        else get_configs_dict()["server.conf"]
    server = conf.get("server", {})
    auth_conf = conf.get("auth", {}) if "auth" in conf else {}
    return {
        "server": server,
        "secure": _flag(server.get("secure"), True),
        "host": server.get("host") or "127.0.0.1",
        "port": int(server.get("port") or 5000),
        "hsts_max_age": int(server.get("hsts_max_age") or 31536000),
        "idle_seconds": int(float(
            auth_conf.get("idle_minutes") or auth.IDLE_SECONDS / 60) * 60),
        "max_seconds": int(float(
            auth_conf.get("max_hours") or auth.MAX_SECONDS / 3600) * 3600),
        "max_failures": int(auth_conf.get("max_failures_per_address")
                            or auth.MAX_FAILURES_PER_ADDRESS),
        "failure_window": int(float(
            auth_conf.get("failure_window_minutes")
            or auth.FAILURE_WINDOW / 60) * 60),
    }


def configure_session(app, values):
    """
    _function_: `mast.web.app.configure_session(app, values)`

    Give `app` the session settings of the web UI: the key, the cookie
    flags and the session limits.
    """
    app.secret_key = security.secret_key(values["server"])
    app.config.update(
        SESSION_COOKIE_NAME="session",
        SESSION_COOKIE_PATH="/",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=values["secure"],
        SESSION_COOKIE_SAMESITE="Lax",
        MAST_IDLE_SECONDS=values["idle_seconds"],
        MAST_MAX_SECONDS=values["max_seconds"],
        MAST_LOGIN_LIMIT=auth.FailureLimit(values["max_failures"],
                                           values["failure_window"]))


class _RowId(IntegerConverter):
    """`<int:...>` in a route: a larger number is no row, so the route
    does not match (404) instead of failing in the database (500)."""

    def __init__(self, url_map, fixed_digits=0, min=None, max=None,
                 signed=False):
        super().__init__(url_map, fixed_digits=fixed_digits, min=min,
                         max=MAX_ROW_ID if max is None else max,
                         signed=signed)


def _is_api():
    return flask.request.path.startswith(api.blueprint.url_prefix + "/")


def create_app(server_conf=None, pages=None):
    """
    _function_: `mast.web.app.create_app(server_conf=None, pages=None)`

    Make the Flask application of the web UI.

    Parameters:

    * `server_conf`: The parsed `server.conf`. The default is the one
    of the MAST home.
    * `pages`: The `mast.web.page.Page`s. The default is those of core
    and of the plugins (`mast.web.page.load_pages`).
    """
    values = settings(server_conf)
    app = flask.Flask(__name__)
    configure_session(app, values)
    app.config["MAST_SSO"] = auth.sso_settings()
    app.config["MAST_SECURE"] = values["secure"]
    app.config["MAST_HSTS_MAX_AGE"] = values["hsts_max_age"]
    # Before the blueprints, whose routes use it
    app.url_map.converters["int"] = _RowId
    app.register_blueprint(auth.blueprint)
    app.register_blueprint(api.blueprint)
    from mast.web import docs
    app.register_blueprint(docs.blueprint)
    pages = load_pages() if pages is None else list(pages)
    for page in pages:
        app.register_blueprint(page.blueprint)
    app.config["MAST_PAGES"] = pages

    @app.before_request
    def audit_actor():
        # The events of this request are of its user, from its address
        # (mast.audit). The user is known only after require_login
        flask.g.mast_audit = audit.begin(
            source="api" if _is_api() else "web",
            address=flask.request.remote_addr,
            resolve=lambda: flask.g.get("mast_principal") or "anonymous")

    @app.teardown_request
    def audit_actor_end(exc=None):
        token = flask.g.pop("mast_audit", None)
        if token is not None:
            try:
                audit.end(token)
            except ValueError:
                # Set in another context: nothing to undo here
                pass

    @app.before_request
    def log_access():
        request = flask.request
        make_logger("mast.web.access").info(
            "method: {}, url: {}, client: {}".format(
                request.method, request.path, request.remote_addr))

    app.before_request(auth.require_login(
        exempt=("auth.login", "auth.login_post", "auth.sso_start",
                "auth.sso_callback")))

    @app.before_request
    def check_csrf_token():
        # A request with a token carries no cookie of the web UI, so
        # another site cannot make a browser send it
        if security.csrf_ok() or flask.g.get("mast_by_token"):
            return None
        request = flask.request
        make_logger("gui").warning(
            "Refused {} {} from {}: no valid CSRF token".format(
                request.method, request.path, request.remote_addr))
        message = "This request has no valid CSRF token. Reload the " \
                  "page and try again."
        if _is_api():
            return api.error(400, message)
        return flask.Response(message + "\n", status=400,
                              mimetype="text/plain")

    @app.errorhandler(users.InvalidName)
    def invalid_name(exc):
        # A name in a URL or a body that no user can have
        if _is_api():
            return api.error(400, str(exc))
        return flask.Response(str(exc) + "\n", status=400,
                              mimetype="text/plain")

    # One error page in the layout of MAST for the HTML pages (the API
    # keeps its JSON errors): what happened, and a way back
    _ERRORS = {
        403: ("Not allowed", "You may not open this page."),
        404: ("Not found", "There is no such page, or nothing of that name "
                           "that you may see."),
        500: ("Something went wrong", "MAST could not show this page. The "
                                      "log of the web server has the "
                                      "detail."),
    }

    def error_page(code, detail=None):
        title, message = _ERRORS[code]
        if _is_api():
            return api.error(code, detail or message)
        try:
            body = flask.render_template("error.html", code=code,
                                         title=title, message=message,
                                         detail=detail)
        except Exception:
            make_logger("gui").exception("The error page failed")
            body = "{}: {}\n".format(title, message)
            return flask.Response(body, status=code, mimetype="text/plain")
        return body, code

    def _detail(exc):
        # The description of an abort(403, description=...), not the
        # default text of werkzeug
        description = getattr(exc, "description", None)
        default = type(exc).description if hasattr(type(exc),
                                                    "description") else None
        return description if description and description != default \
            else None

    @app.errorhandler(403)
    def forbidden(exc):
        return error_page(403, _detail(exc))

    @app.errorhandler(jobs_auth.Forbidden)
    def denied(exc):
        return error_page(403, str(exc) or None)

    @app.errorhandler(404)
    def not_found(exc):
        return error_page(404, _detail(exc))

    @app.errorhandler(500)
    def server_error(exc):
        return error_page(500)

    @app.after_request
    def security_headers(response):
        return security.add_security_headers(
            response, app.config["MAST_SECURE"],
            app.config["MAST_HSTS_MAX_AGE"])

    def visible_pages():
        # The pages of the user of this request, once a request
        if "mast_nav_pages" not in flask.g:
            who = flask.g.get("mast_principal")
            flask.g.mast_nav_pages = [
                page for page in pages if page.visible_to(who)]
        return flask.g.mast_nav_pages

    # ui.ref(kind, name) of _components.html: the page of a name, if the
    # user may open it (mast.web.refs). Globals, because a macro that
    # is imported does not see the context of the page.
    app.jinja_env.globals["ref_url"] = \
        lambda kind, name: refs.url(kind, name, visible_pages())
    app.jinja_env.globals["refs_json"] = \
        lambda: refs.as_json(visible_pages())

    # may("core.prune-jobs"): whether the user of the request may do an
    # action, so that a page shows only the controls that work for them
    def may(action):
        who = flask.g.get("mast_principal")
        return who is not None and jobs_auth.may(who, action)
    app.jinja_env.globals["may"] = may

    # command_groups(): the groups that let their members run commands,
    # for the note of a user who may run none (ui.no_commands)
    def command_groups():
        if "mast_command_groups" not in flask.g:
            from mast import permissions
            flask.g.mast_command_groups = permissions.command_groups()
        return flask.g.mast_command_groups
    app.jinja_env.globals["command_groups"] = command_groups

    # plugin_views(names, provider=None): the views of the plugins that
    # have rows for these targets and fleets (mast.web.views), for the
    # views macro
    def plugin_views(names=(), provider=None):
        from mast.web import views
        who = flask.g.get("mast_principal")
        if who is None:
            return []
        return views.applicable(who, list(names), provider)
    app.jinja_env.globals["plugin_views"] = plugin_views
    # fact_label("uptime_seconds") is "Uptime", fact_value(name, value)
    # its value as one reads it (mast.web.facts)
    from mast.web import facts
    app.jinja_env.globals["fact_label"] = facts.label
    app.jinja_env.globals["fact_value"] = facts.value
    # nav_sections(): the sidebar of the user, its links and the sections
    # of Admin and of each plugin (mast.web.nav)
    from mast.web import nav
    app.jinja_env.globals["nav_sections"] = \
        lambda: nav.sections(visible_pages(), flask.request.path)

    @app.context_processor
    def template_functions():
        who = flask.g.get("mast_principal")
        return {
            "csrf_token": security.csrf_token,
            "nav_pages": visible_pages(),
            "may_submit": who is not None and jobs_auth.may(who, "submit"),
        }

    @app.route("/")
    def index():
        """
        _function_: `mast.web.app.index()`

        The home page: the first page that the user may see.

        Exposed at: `/` via GET
        """
        user = flask.g.mast_user
        for page in pages:
            if page.visible_to(flask.g.mast_principal):
                return flask.redirect(page.path)
        return flask.render_template("home.html", user=user)

    return app
