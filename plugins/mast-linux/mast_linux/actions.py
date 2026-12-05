# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_linux.actions`

What the commands of the Linux plugin share: `for_each_host` logs in to
each host of a command and runs a function on it, and makes the table
of the result, with a row for each host. A read goes on after a host
that fails. A change stops there, as on DataPower (step 9b of
docs/design/mast-4.0.md): the hosts after it are not attempted.
"""
from mast.cli import Table, say
from mast.cli.results import each_target

import os

__all__ = ["Rows", "for_each_host", "problem_of", "lines_of", "OUT_DIR"]

# Where the commands write what they copy from a host (files, logs):
# under tmp/, which retention empties, as the other plugins
OUT_DIR = os.path.join("tmp", "linux")


class Rows(Table):
    """A table with one row for each host (or more); a row whose
    `problem` is not empty is a failure."""

    def outcomes(self):
        if "problem" not in self.header:
            return []
        index = list(self.header).index("problem")
        return [not row[index] for row in self.rows]


def problem_of(exc):
    """The problem of a row, from an exception: its first line, with its
    kind."""
    text = str(exc).splitlines()[0] if str(exc) else ""
    return "{}: {}".format(type(exc).__name__, text[:300]).rstrip(": ")


def lines_of(text):
    """The lines of `text` that are not empty."""
    return [line for line in text.splitlines() if line.strip()]


def for_each_host(params, verb, fn, header, change=False, refresh=None):
    """
    _function_: `mast_linux.actions.for_each_host(params, verb, fn,
    header, change=False, refresh=None)`

    Log in to each host of `params` (`LinuxParams`) and call
    `fn(host, target, login)`, where `login` is `(username, password,
    identity)`. It returns a row (the cells after the target's name) or
    a list of rows. Each row ends with its problem: empty, or what went
    wrong. `header` names the cells after "target" and before "problem".
    With `change`, the first host that fails stops the command, and the
    hosts after it are "not attempted". `refresh` names the parts of the
    host index that the change may have changed (`mast_linux.index`):
    they are collected again on each host that it changed.
    """
    from mast_linux import host as hosts
    from mast_linux.commands import _logins
    width = len(header)
    rows = []
    failed = None
    logins = _logins(params)
    for target, username, password, identity in each_target(
            logins, name=lambda item: item[0].name):
        if failed is not None:
            rows.append([target.name] + [""] * width +
                        ["not attempted: {} failed".format(failed)])
            continue
        say("{} {}".format(verb, target.name))
        try:
            with hosts.connect(target, username, password, identity,
                               warn=say) as host:
                found = fn(host, target, (username, password, identity))
                if refresh:
                    _refresh(host, target, refresh)
        except Exception as exc:
            rows.append([target.name] + [""] * width + [problem_of(exc)])
            if change:
                failed = target.name
            continue
        if found and isinstance(found[0], (list, tuple)):
            for row in found:
                rows.append([target.name] + _cells(row, width) + [""])
        else:
            rows.append([target.name] + _cells(found or [], width) + [""])
    return Rows(["target"] + list(header) + ["problem"], rows)


def _cells(row, width):
    row = ["" if cell is None else str(cell) for cell in row]
    return (row + [""] * width)[:width]


def _refresh(host, target, parts):
    """Collect again the parts of the index of `target` that a change
    touched. A failure is said, and the change still stands."""
    try:
        from mast_linux import index
        index.refresh(host, target, parts)
    except Exception as exc:
        say("{}: the index was not updated: {}".format(
            target.name, problem_of(exc)))
