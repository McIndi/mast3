# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.cli.results`

What a command gives back, and how a command reports progress.

A command returns a `Result`. The command does not know who called
it: the command line prints the result as text, and the web GUI shows
it as HTML.

Most commands do not stop when one appliance refuses an action. They
do the action on the other appliances and show what happened on each
one. Such a result says how it went with `outcomes`, and the caller
reads `outcome`: `succeeded`, `partial` (some of it failed) or
`failed`. The command line turns this into its exit status and the
job queue into the status of the job.

A command reports progress with `say`. On the command line `say`
prints. The web GUI collects the messages with `captured`.

Code that is about to change something outside MAST calls
`checkpoint` first. Whoever runs the command can stop it there (see
`guarded`). The job queue stops a job in this way when the job was
cancelled, or when the worker lost it and another job can have the
appliances.
"""
import contextlib
import contextvars
import html
import re

__all__ = ["Result", "Text", "Table", "say", "captured", "listening",
           "is_listening", "strip_ansi",
           "checkpoint", "guarded", "uninterrupted", "stored_credential",
           "using_stored_credential", "stored_credential_name",
           "SSHIdentity", "stored_identity", "current_identity",
           "each_target", "tracking_targets", "TargetProgress",
           "SUCCEEDED", "PARTIAL", "FAILED"]

# The values of Result.outcome. The job queue uses the same words for
# the status of a job.
SUCCEEDED = "succeeded"
PARTIAL = "partial"
FAILED = "failed"

_sink = contextvars.ContextVar("mast_cli_sink", default=None)
_guard = contextvars.ContextVar("mast_cli_guard", default=None)
_stored = contextvars.ContextVar("mast_cli_stored_credential", default=False)
_identity = contextvars.ContextVar("mast_cli_identity", default=None)
_tracker = contextvars.ContextVar("mast_cli_target_tracker", default=None)

# The escape codes of a terminal: CSI (colors, cursor moves), OSC
# (titles) and the short two-character ones
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)"
                   r"|\x1b[@-Z\\-_]")


def strip_ansi(text):
    """
    _function_: `mast.cli.results.strip_ansi(text)`

    Return `text` without the escape codes of a terminal (colors,
    cursor moves, titles). The job queue stores text this way, because
    a web page shows the codes as text and does not render them.
    """
    return _ANSI.sub("", text) if text else text


def say(*parts):
    """
    _function_: `mast.cli.results.say(*parts)`

    Report progress to the user. The parts are joined with a space,
    as `print` does.
    """
    message = " ".join(str(part) for part in parts)
    sink = _sink.get()
    if sink is None:
        print(message)
    else:
        sink(message)


def is_listening():
    """
    _function_: `mast.cli.results.is_listening()`

    True if someone (the job queue, the web GUI) collects what the
    command says, in place of the command line.
    """
    return _sink.get() is not None


@contextlib.contextmanager
def listening(callback):
    """
    _function_: `mast.cli.results.listening(callback)`

    A context manager that gives each message from `say` to `callback`
    and does not print it. The job queue stores the messages this way.

        :::python
        with listening(store_message):
            result = command(params)
    """
    token = _sink.set(callback)
    try:
        yield
    finally:
        _sink.reset(token)


def checkpoint():
    """
    _function_: `mast.cli.results.checkpoint()`

    Say that the command is about to do its next step. Each request
    to an appliance calls this before it is sent. It does nothing
    unless the command runs inside `guarded`.
    """
    guard = _guard.get()
    if guard is not None:
        guard()


@contextlib.contextmanager
def guarded(callback):
    """
    _function_: `mast.cli.results.guarded(callback)`

    A context manager that calls `callback` at each `checkpoint` of
    the command. `callback` raises an exception to stop the command
    before its next step.
    """
    token = _guard.set(callback)
    try:
        yield
    finally:
        _guard.reset(token)


@contextlib.contextmanager
def uninterrupted():
    """
    _function_: `mast.cli.results.uninterrupted()`

    A context manager for a step that must end once it has started: an
    undo, or the cleanup after a change that is done. In it, `checkpoint`
    does nothing, and an exception that the callback of `listening`
    raises after a message (the cancel of a job) does not stop the step.
    It yields a list that gets the first such exception: raise it after
    the step if the command must still stop.
    """
    caught = []
    sink = _sink.get()

    def keep(message):
        try:
            sink(message)
        except BaseException as exc:
            if not caught:
                caught.append(exc)
    guard_token = _guard.set(None)
    sink_token = _sink.set(keep if sink is not None else None)
    try:
        yield caught
    finally:
        _sink.reset(sink_token)
        _guard.reset(guard_token)


@contextlib.contextmanager
def stored_credential(name=None):
    """
    _function_: `mast.cli.results.stored_credential(name=None)`

    A context manager in which the command runs with a stored
    credential (see `mast.jobs.runner`), whose name is `name`. The code
    that connects to an appliance then refuses every connection that
    does not check who the appliance is (see
    `mast.trust`).
    """
    token = _stored.set(name or True)
    try:
        yield
    finally:
        _stored.reset(token)


def using_stored_credential():
    """
    _function_: `mast.cli.results.using_stored_credential()`

    True inside `stored_credential`.
    """
    return bool(_stored.get())


def stored_credential_name():
    """
    _function_: `mast.cli.results.stored_credential_name()`

    The name of the stored credential of the job, inside
    `stored_credential(name)`; otherwise None. The command gets the
    user name and the password, not the name, in its parameters.
    """
    found = _stored.get()
    return found if isinstance(found, str) else None


class SSHIdentity(object):
    """
    _class_: `mast.cli.results.SSHIdentity(username, private_key,
    passphrase=None)`

    The SSH key of a stored credential, for a command whose job runs
    with it (see `stored_identity`). It is only in the memory of the
    worker; its `repr` shows no secret.
    """
    __slots__ = ("username", "private_key", "passphrase")

    def __init__(self, username, private_key, passphrase=None):
        self.username = username
        self.private_key = private_key
        self.passphrase = passphrase

    def __repr__(self):
        return "SSHIdentity({!r}, ...)".format(self.username)


@contextlib.contextmanager
def stored_identity(identity):
    """
    _function_: `mast.cli.results.stored_identity(identity)`

    A context manager in which the command of a job that runs with a
    stored SSH key (an `SSHIdentity`, or None) finds it with
    `current_identity`. The runner uses it: a key is never a parameter
    of a job, so it is never stored with the job, even encrypted.
    """
    token = _identity.set(identity)
    try:
        yield
    finally:
        _identity.reset(token)


def current_identity():
    """
    _function_: `mast.cli.results.current_identity()`

    The `SSHIdentity` of the stored credential of the job that runs
    now, or None (no stored credential, or one with a password).
    """
    return _identity.get()


@contextlib.contextmanager
def captured():
    """
    _function_: `mast.cli.results.captured()`

    A context manager that collects the messages from `say` in a list
    and does not print them.

        :::python
        with captured() as messages:
            result = command(params)
    """
    messages = []
    with listening(messages.append):
        yield messages


class Result(object):
    """
    _class_: `mast.cli.results.Result`

    The base class for what a command returns.

    * `text()`: The result for a terminal.
    * `html()`: The result for the web GUI.
    * `data()`: The result as JSON types, for the web UI to sort and
    filter, or None (the default) if it has no such form. A table is
    `{"kind": "table", "columns": [...], "rows": [[...], ...]}`, with
    a string in each cell. A result of several parts is
    `{"kind": "items", "items": [...]}`, where each item is a table or
    `{"kind": "text", "text": "..."}`.
    * `history`: The requests and responses that produced the result,
    for the web GUI's history download. May be empty.
    * `outcomes()`: A list with True or False for each thing that the
    command did (usually one action on one appliance): True if it
    worked. A result that does not know this returns an empty list.
    * `outcome`: `SUCCEEDED` if `outcomes()` has no False, `FAILED`
    if it has only False, otherwise `PARTIAL`.
    * `emit()`: Print the result. The command line calls this.
    """
    history = ""

    def outcomes(self):
        return []

    @property
    def outcome(self):
        outcomes = [bool(worked) for worked in self.outcomes()]
        if all(outcomes):
            return SUCCEEDED
        return PARTIAL if any(outcomes) else FAILED

    def text(self):
        return ""

    def html(self):
        return "<pre>{}</pre>".format(html.escape(self.text()))

    def data(self):
        return None

    def emit(self):
        text = self.text()
        if text:
            print(text)

    def __repr__(self):
        return "<{}>".format(type(self).__name__)


class Text(Result):
    """
    _class_: `mast.cli.results.Text(text, history="")`

    A result that is plain text.
    """
    def __init__(self, text, history=""):
        self._text = text
        self.history = history

    def text(self):
        return self._text


class Table(Result):
    """
    _class_: `mast.cli.results.Table(header, rows, history="")`

    A result that is a table. `header` is a sequence of column names
    and `rows` is a sequence of rows, each one a sequence of cells. A
    cell can have more than one line.
    """
    def __init__(self, header, rows, history=""):
        self.header = [str(cell) for cell in header]
        self.rows = [[str(cell) for cell in row] for row in rows]
        self.history = history

    def text(self):
        table = [self.header] + self.rows
        widths = [0] * max(len(row) for row in table)
        for row in table:
            for index, cell in enumerate(row):
                width = max(len(line) for line in cell.split("\n")) if cell else 0
                widths[index] = max(widths[index], width)
        lines = []
        for number, row in enumerate(table):
            cells = [cell.split("\n") for cell in row]
            for depth in range(max(len(cell) for cell in cells)):
                lines.append("  ".join(
                    (cell[depth] if depth < len(cell) else "").ljust(
                        widths[index])
                    for index, cell in enumerate(cells)).rstrip())
            if number == 0:
                lines.append("  ".join("-" * width for width in widths))
        return "\n".join(lines)

    def data(self):
        return {"kind": "table", "columns": list(self.header),
                "rows": [list(row) for row in self.rows]}

    def html(self):
        # The same markup as the results_table.html template.
        out = ['<table class="width-100">',
               '<tr class="results_table_header_row">']
        for cell in self.header:
            out.append('<td class="results_table_header_column">{}</td>'.format(
                html.escape(cell)))
        out.append("</tr>")
        for row in self.rows:
            out.append('<tr class="result_table_row">')
            for cell in row:
                out.append('<td class="result_table_cell">{}</td>'.format(
                    html.escape(cell).replace("\n", "<br />")))
            out.append("</tr>")
        out.append("</table>")
        return "\n".join(out)


# The outcome of each target
# ==========================

class TargetProgress(object):
    """
    _class_: `mast.cli.results.TargetProgress`

    How far a command got through its targets (`each_target`): the
    names of the `targets`, those that are `done`, and the one it was at
    (`current`), if any. When the command fails, `describe` says what
    happened to each target.
    """

    def __init__(self, targets):
        self.targets = list(targets)
        self.done = []
        self.current = None

    def describe(self, error):
        """What happened to each target, for a command that failed with
        `error` (text)."""
        parts = []
        if self.current is not None:
            parts.append("{} failed: {}".format(self.current, error))
        else:
            parts.append("It failed after its targets: {}".format(error))
        if self.done:
            parts.append("done on {}".format(", ".join(self.done)))
        rest = [t for t in self.targets
                if t not in self.done and t != self.current]
        if rest:
            parts.append("not attempted on {}".format(", ".join(rest)))
        return "; ".join(parts) + "."


class _Tracker(object):
    progress = None
    # How many each_target loops run now, one in the other
    depth = 0


@contextlib.contextmanager
def tracking_targets():
    """
    _function_: `mast.cli.results.tracking_targets()`

    Keep the progress of the targets of what runs in the block: it yields
    an object whose `progress` is the last `TargetProgress` that
    `each_target` made in it, or None. The runner of the jobs uses it to
    say what a command that failed did to each target.
    """
    tracker = _Tracker()
    token = _tracker.set(tracker)
    try:
        yield tracker
    finally:
        _tracker.reset(token)


def each_target(items, name=str):
    """
    _function_: `mast.cli.results.each_target(items, name=str)`

    Yield each of `items` (the targets of a command, in order), keeping
    which are done and which one the command is at, so that if it fails
    its job says what happened to each target: done, failed or not
    attempted (`tracking_targets`). `name` gives the name of an item.
    In a loop of another `each_target`, the outer loop's progress is
    the one that is kept.
    """
    items = list(items)
    progress = TargetProgress(name(item) for item in items)
    tracker = _tracker.get()
    # A loop in a loop (a command that runs other commands on each
    # target, as deploy does) keeps the progress of the outer one: that
    # is what the command did to each target
    outer = tracker is None or tracker.depth == 0
    if tracker is not None:
        if outer:
            tracker.progress = progress
        tracker.depth += 1
    try:
        for item, label in zip(items, progress.targets):
            progress.current = label
            yield item
            progress.done.append(label)
            progress.current = None
    finally:
        if tracker is not None:
            tracker.depth -= 1

