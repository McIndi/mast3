# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.terminal.page`

The Terminal page of the web UI: the SSH shell of several targets at
once (`mast.terminal.sessions`), with the shell of their kind
(`mast.terminal.shell`). A terminal can change anything, so it follows
the rules for changes: a user needs `x` on the command of the shell
(`datapower.terminal`, `linux.terminal`) for its targets, and the page
is for the users who may run one of them. A user types a user name and
a password; one with a rule for stored credentials may also use a
stored credential of purpose `change`, on targets whose SSH host key is
pinned.

Its script (`static/terminal.js`) uses these routes:

* `GET /api/v1/terminal/sessions`: the user's open sessions (a reload
attaches to them again).
* `POST /api/v1/terminal/sessions` `{targets, credentials | credential,
options}`: open a session; each target connects in parallel.
* `GET /api/v1/terminal/sessions/<id>`: one session, with the
transcript of each target.
* `POST /api/v1/terminal/sessions/<id>/lines` `{line, targets}`: send a
line. `200` with every answer, or `202` when some target is still
running after 2 seconds; then `GET .../lines/<n>` (`?target=`).
* `POST /api/v1/terminal/sessions/<id>/interrupt` `{targets}`: Ctrl-C.
* `POST /api/v1/terminal/sessions/<id>/reconnect` `{target,
credentials}`.
* `GET /api/v1/terminal/sessions/<id>/transcript?target=`: a download.
* `DELETE /api/v1/terminal/sessions/<id>`: close it, and end its job.

A session of another user is answered as one that does not exist (404).
"""
import atexit

import flask

from mast.jobs.auth import Forbidden
from mast.web.page import Page, json_object

from .sessions import NoSuchSession, SessionManager, TooManySessions
from .shell import shells

__all__ = ["page", "MANAGER"]

MANAGER = SessionManager()
atexit.register(MANAGER.close_all)

blueprint = flask.Blueprint(
    "terminal_page", __name__, template_folder="templates",
    static_folder="static", static_url_path="/static/terminal")


def _user():
    return flask.g.mast_user


def _error(status, message):
    return flask.jsonify({"error": message}), status


def _names(value):
    if not isinstance(value, list):
        return []
    return [str(v).strip() for v in value if str(v).strip()]


def _credentials(value):
    """`["user:password"]` as typed: a password may start or end with
    a space."""
    if not isinstance(value, list):
        return []
    return [v for v in value if isinstance(v, str) and v]


@blueprint.get("/terminal")
def terminal_page():
    """
    _function_: `mast.terminal.page.terminal_page()`

    The Terminal page.

    Exposed at: `/terminal` via GET
    """
    from mast import plugins
    from mast.web.auth import principal
    who = principal()
    known = plugins.kinds()
    found = [{"kind": kind, "title": known[kind].title,
              "options": [vars(option) for option in shell.options]}
             for kind, shell in sorted(shells().items())
             if _may_run(who, shell.command)]
    return flask.render_template(
        "terminal.html", shells=found,
        may_store=_may_use_stored())


def _may_run(who, command):
    from mast.jobs import auth
    return auth.may(who, command)


def _may_use_stored():
    """Whether a rule of the user lets them use a stored credential, on
    some targets (each use is checked when the session opens)."""
    from mast import permissions
    return any(match.rule.path.startswith("mast/credentials/")
               and "x" in match.rule.allow and match.rule.scope
               for match in permissions.rules_of(_user().name))


@blueprint.get("/api/v1/terminal/sessions")
def sessions():
    """
    _function_: `mast.terminal.page.sessions()`

    The user's open sessions.

    Exposed at: `/api/v1/terminal/sessions` via GET
    """
    return flask.jsonify({"sessions": [
        s.json() for s in MANAGER.list(_user())]})


def _targets(names):
    """The registered targets that `names` stand for (a fleet stands
    for its targets)."""
    from mast import registry
    try:
        return registry.resolve(names)
    except registry.UnknownName as exc:
        raise ValueError(str(exc)) from None


def _shell(targets):
    """The `Shell` class of `targets`: the one of their kinds. Raises
    `ValueError` when one has none, or when they have different ones."""
    found = shells()
    by_shell = {}
    for target in targets:
        shell = found.get(target.kind)
        if shell is None:
            raise ValueError("A target of the kind {} has no terminal: "
                             "{}.".format(target.kind, target.name))
        by_shell.setdefault(shell, []).append(target.name)
    if len(by_shell) > 1:
        raise ValueError(
            "A session has targets of one kind; open one session for "
            "each: {}.".format("; ".join(", ".join(names)
                                         for names in by_shell.values())))
    return next(iter(by_shell))


def _check_stored(name, targets, who, command):
    """A `change` credential that `who` may use, bound to every
    target, and a pinned SSH host key on each: else `Forbidden`."""
    from mast.credentials import store
    credential = store.check_use(name, [t.name for t in targets], who,
                                 command=command, effect="change")
    if credential.purpose != store.CHANGE:
        raise Forbidden("The credential {} is not for changes (purpose "
                        "change).".format(name))
    unpinned = [t.name for t in targets if not _ssh_pinned(t)]
    if unpinned:
        raise Forbidden(
            "A stored credential is never sent over SSH to a target "
            "whose host key is not pinned: {}. Pin it in Admin → "
            "Targets.".format(", ".join(unpinned)))


@blueprint.post("/api/v1/terminal/sessions")
def open_session():
    """
    _function_: `mast.terminal.page.open_session()`

    Open a session: `{targets, credentials: ["user:password"] |
    credential: NAME, options: {name: value}}`. Returns the session,
    with each target's state (`connected`, `error`, `banner`).

    Exposed at: `/api/v1/terminal/sessions` via POST
    """
    from mast.web.auth import principal
    body = json_object()
    names = _names(body.get("targets"))
    if not names:
        return _error(422, "Add the targets to the target bar first.")
    try:
        targets = _targets(names)
        if not targets:
            return _error(422, "Add the targets to the target bar first.")
        shell = _shell(targets)
    except ValueError as exc:
        return _error(422, str(exc))
    most = MANAGER.settings.max_targets_per_session
    if len(targets) > most:
        return _error(422, "A session has at most {} targets "
                           "(max_targets_per_session in ssh.conf).".format(
                               most))
    credential = str(body.get("credential") or "").strip() or None
    credentials = _credentials(body.get("credentials"))
    options = _options(shell, body.get("options"))
    who = principal()
    if credential:
        try:
            _check_stored(credential, targets, who, shell.command)
        except Forbidden as exc:
            return _error(403, str(exc))
    else:
        if not credentials or any(":" not in c for c in credentials) \
                or len(credentials) not in (1, len(targets)):
            return _error(422, "Type a user name and a password in the "
                               "target bar, or choose a stored credential.")
    try:
        session = MANAGER.open(_user(), who, shell, targets,
                               credentials=credentials, credential=credential,
                               options=options)
    except TooManySessions as exc:
        return _error(429, str(exc))
    except Forbidden as exc:
        return _error(403, str(exc))
    return flask.jsonify(session.json()), 201


def _options(shell, value):
    """The values of the options of `shell` in `value` (a dict), as
    strings without line breaks: each is typed at a prompt."""
    value = value if isinstance(value, dict) else {}
    found = {}
    for option in shell.options:
        text = str(value.get(option.name) or "").strip()
        if not text or "\n" in text or "\r" in text:
            text = option.default
        found[option.name] = text
    return found


def _session(session_id):
    return MANAGER.get(session_id, _user())


@blueprint.errorhandler(NoSuchSession)
def _no_session(exc):
    return _error(404, "There is no such terminal session open.")


@blueprint.get("/api/v1/terminal/sessions/<session_id>")
def one_session(session_id):
    """
    _function_: `mast.terminal.page.one_session(session_id)`

    One session, with the transcript of each target, so that a
    reloaded page shows what it showed.

    Exposed at: `/api/v1/terminal/sessions/<session_id>` via GET
    """
    session = _session(session_id)
    answer = session.json()
    for pane in answer["targets"]:
        pane["transcript"] = session.transcript(pane["name"])
    return flask.jsonify(answer)


def _line_answer(line, target=None):
    answer = line.json(target)
    return flask.jsonify(answer), 200 if answer["finished"] else 202


@blueprint.post("/api/v1/terminal/sessions/<session_id>/lines")
def send_line(session_id):
    """
    _function_: `mast.terminal.page.send_line(session_id)`

    Send `{line, targets}` (all the connected targets if none).
    `200` with every answer, or `202` with those that are done after
    2 seconds; then ask `GET .../lines/<number>`.

    Exposed at: `/api/v1/terminal/sessions/<session_id>/lines` via POST
    """
    body = json_object()
    text = body.get("line")
    if not isinstance(text, str) or "\n" in text or "\r" in text:
        return _error(422, "Send one line.")
    names = body.get("targets")
    names = _names(names) if names is not None else None
    if names is not None and not names:
        return _error(422, "Choose the targets for the line.")
    try:
        line = MANAGER.send(session_id, _user(), text, names)
    except ValueError as exc:
        return _error(422, str(exc))
    return _line_answer(line)


@blueprint.get("/api/v1/terminal/sessions/<session_id>/lines/<int:number>")
def get_line(session_id, number):
    """
    _function_: `mast.terminal.page.get_line(session_id, number)`

    A line and the answers that came (`?target=` for one).

    Exposed at: `/api/v1/terminal/sessions/<session_id>/lines/<number>` via GET
    """
    target = flask.request.args.get("target") or None
    line = MANAGER.line(session_id, _user(), number, target)
    return _line_answer(line, target)


@blueprint.post("/api/v1/terminal/sessions/<session_id>/interrupt")
def interrupt(session_id):
    """
    _function_: `mast.terminal.page.interrupt(session_id)`

    Send Ctrl-C to `{targets}` (all) that are running a line.

    Exposed at: `/api/v1/terminal/sessions/<session_id>/interrupt` via POST
    """
    names = json_object().get("targets")
    sent = MANAGER.interrupt(session_id, _user(),
                             _names(names) if names is not None else None)
    return flask.jsonify({"interrupted": sent})


@blueprint.post("/api/v1/terminal/sessions/<session_id>/reconnect")
def reconnect(session_id):
    """
    _function_: `mast.terminal.page.reconnect(session_id)`

    Connect `{target}` again, with the stored credential of the
    session or with `credentials` (typed again).

    Exposed at: `/api/v1/terminal/sessions/<session_id>/reconnect` via POST
    """
    body = json_object()
    session = _session(session_id)
    name = str(body.get("target") or "")
    credentials = _credentials(body.get("credentials"))
    if not session.credential and (
            not credentials or any(":" not in c for c in credentials)):
        return _error(422, "Type the user name and the password again in "
                           "the target bar.")
    try:
        pane = MANAGER.reconnect(session_id, _user(), name,
                                 credentials=credentials[:1])
    except ValueError as exc:
        return _error(409, str(exc))
    answer = pane.json()
    answer["transcript"] = session.transcript(name)
    return flask.jsonify(answer)


@blueprint.get("/api/v1/terminal/sessions/<session_id>/transcript")
def transcript(session_id):
    """
    _function_: `mast.terminal.page.transcript(session_id)`

    The transcript of one target (`?target=`), or of all, as a
    text file. Secrets are `********` in it.

    Exposed at: `/api/v1/terminal/sessions/<session_id>/transcript` via GET
    """
    session = _session(session_id)
    target = flask.request.args.get("target") or None
    if target is not None and target not in session.panes:
        raise NoSuchSession(target)
    head = "# MAST terminal, job {}, opened {} by {}\n".format(
        session.job_id, session.opened_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
        session.user_name)
    name = "terminal-{}{}.txt".format(
        session.opened_at.strftime("%Y%m%d-%H%M%S"),
        "-" + "".join(c if c.isalnum() or c in "-_." else "_"
                      for c in target) if target else "")
    response = flask.make_response(head + session.transcript(target))
    response.headers["Content-Type"] = "text/plain; charset=utf-8"
    response.headers["Content-Disposition"] = \
        'attachment; filename="{}"'.format(name)
    return response


@blueprint.delete("/api/v1/terminal/sessions/<session_id>")
def close(session_id):
    """
    _function_: `mast.terminal.page.close(session_id)`

    Close the session: disconnect every target, and end its job with
    the transcript.

    Exposed at: `/api/v1/terminal/sessions/<session_id>` via DELETE
    """
    session = _session(session_id)
    MANAGER.close(session.id, _user())
    return flask.jsonify({"closed": session.id, "job_id": session.job_id})


def page():
    """The Terminal page: for the users who may run the command of one
    of the shells. In a home where no kind has a shell, it is for the
    admins (`core.list-users`), and says that there is none."""
    global _PAGE
    commands = tuple(sorted({shell.command for shell in shells().values()}))
    requires = commands or ("core.list-users",)
    # Made once: a Page adds its guard to the blueprint, which can be
    # changed only before the first app registers it. What it requires is
    # read again for each app, from the plugins that it has then
    if _PAGE is None:
        _PAGE = Page(name="terminal", title="Terminal", order=70,
                     requires=requires, blueprint=blueprint)
    _PAGE.requires = requires
    return _PAGE


_PAGE = None


def _ssh_pinned(target):
    """True if the SSH endpoint of the target has a pinned host key."""
    trust = target.trust_for("ssh")
    return trust is not None and bool(trust.pin)
