# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.jobs.transcript`

What a job sent to its targets and what came back: the History of the
page of a job (`GET /api/v1/jobs/<id>/history`).

A plugin calls `add()` for each exchange with a target (a SOMA request
and its response, a command with its input and output). The job runner
collects them while the command runs (`collecting()`) and makes the
history of the job from them (`history()`). Outside a job, `add()` does
nothing.

What is kept is redacted twice: here, of what looks like a secret in
any job (`mast.jobs.secrets.scrub_text`: passwords of SOMA, private keys,
password hashes, the contents of files), and by the runner, of the
secrets of the job (its secret parameters, its stored credential). A
part that the plugin knows to be secret (a password on the input of a
command, the contents of a file) is given as `hidden(...)`, and only its
size is kept.
"""
import contextlib
import contextvars
from datetime import datetime, timezone

__all__ = ["add", "hidden", "collecting", "history", "NOTHING",
           "MAX_PART"]

# The most characters of one part that are kept
MAX_PART = 64 * 1024

NOTHING = (
    "This job recorded no exchange with a target: it sent no SOMA request "
    "to a DataPower appliance and ran no command on a Linux host. (A job "
    "of core works in MAST itself, and a terminal session does not keep "
    "what was typed.)\n")

_entries = contextvars.ContextVar("mast_transcript", default=None)


class _Hidden(object):
    def __init__(self, text):
        self.text = text


def hidden(data, what, size=None):
    """
    _function_: `mast.jobs.transcript.hidden(data, what, size=None)`

    A part of an exchange that is not kept, only its size and `what` it
    is (`"the new password"`, `"the contents of the file"`). `size` is
    the size of data that was not kept in memory (written to a file).
    """
    if size is None:
        size = len(data) if data is not None else 0
    return _Hidden("({} bytes: {}, not kept)".format(size, what))


def _part(value, redact=None):
    if isinstance(value, _Hidden):
        return value.text
    if value is None:
        return "(none)"
    if isinstance(value, (bytes, bytearray)):
        if not value:
            return "(empty)"
        try:
            value = bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return "({} bytes of binary data, not kept)".format(len(value))
    value = str(value)
    if not value:
        return "(empty)"
    from mast.jobs.secrets import scrub_text as scrub
    value = scrub(value)
    # The secrets of the job before the cut, so that no part of one is
    # kept at the end
    if redact is not None:
        value = redact(value)
    if len(value) > MAX_PART:
        value = value[:MAX_PART] + "\n(... {} more characters, not " \
            "kept)".format(len(value) - MAX_PART)
    return value


def add(target, via, title, parts):
    """
    _function_: `mast.jobs.transcript.add(target, via, title, parts)`

    Keep one exchange with a target in the history of the running job.

    * `target`: The name of the target.
    * `via`: How (`SOMA`, `SSH`).
    * `title`: What was sent, in one line (the command that ran).
    * `parts`: `(label, value)` pairs: `("request", ...)`,
    `("stdin", ...)`, `("exit status", 0)`. A value is text, bytes (kept
    if it is text) or `hidden(...)`.
    """
    found = _entries.get()
    if found is None:
        return
    entries, redact = found
    lines = ["--- {} {} {} ({})".format(
        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        target, via,
        _part(title, redact).splitlines()[0][:300] if title else "")]
    for label, value in parts:
        text = _part(value, redact)
        if "\n" in text.rstrip("\n"):
            lines.append("{}:".format(label))
            lines.append(text.rstrip("\n"))
        else:
            lines.append("{}: {}".format(label, text.rstrip("\n")))
    entries.append("\n".join(lines) + "\n")


@contextlib.contextmanager
def collecting(redact=None):
    """
    _function_: `mast.jobs.transcript.collecting(redact=None)`

    A context manager in which `add()` keeps what it is given, in the
    list that it yields. `redact` (text to text), if given, is applied
    to each part before a long part is cut: the runner gives the
    secrets of the job.
    """
    entries = []
    token = _entries.set((entries, redact))
    try:
        yield entries
    finally:
        _entries.reset(token)


def history(entries, other=""):
    """
    _function_: `mast.jobs.transcript.history(entries, other="")`

    The history of a job: its exchanges with its targets (`entries`),
    then `other`, what the job said besides (the traceback of an error).
    Without either, `NOTHING`, so that the history is never empty.
    `other` is left out when the exchanges are there and it is the
    history that an older result gives of the same requests.
    """
    from mast.jobs.secrets import scrub_text as scrub
    recorded = "\n".join(entries)
    other = scrub(other or "")
    error = other.lstrip().startswith("Traceback")
    if recorded:
        if other and error:
            return recorded + "\nThe error that ended the job:\n" + other
        return recorded
    if other and error:
        return NOTHING + "\nThe error that ended the job:\n" + other
    return other or NOTHING
