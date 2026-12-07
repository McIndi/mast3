# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.audit.cli`

`mast audit`: read, export and check the audit trail.

* `list`: The events, the newest first, with filters for the time, the
user, the action, the object, the outcome and the source. A filter that
ends with `*` matches what starts with it (`-a 'core.user.*'`).
* `show`: One event, with its detail and its hashes.
* `export`: The events that match, the oldest first, as JSON lines or
CSV, to a file. The export is recorded.
* `verify`: Check the chain of the events.
* `destinations`: How far each destination of `audit.conf` (syslog,
webhooks) is, and its last error.
* `webhooks`: The URL and the secret of each webhook, to set up its
receiver. It needs the permission to change the configuration.

Their permissions are `mast/core/read-audit` (list), `show-audit`,
`verify-audit` and `export-audit`. The group `auditor` has them.
"""
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Literal

from mast import audit
from mast.cli import Cli, Option, Params, Table, Text
from mast.roots import CORE

__all__ = ["cli"]

cli = Cli(description="Read, export and check the audit trail of MAST.",
          provider=CORE, prog="mast audit", queued=False)


def _fail(message):
    print("mast audit: {}".format(message), file=sys.stderr)
    sys.exit(1)


def _time(text, name):
    """A date, a date and a time (UTC unless it says), or a number of
    days ago (`7d`) or hours ago (`12h`)."""
    if not text:
        return None
    text = text.strip()
    now = datetime.now(timezone.utc)
    if text[:-1].isdigit() and text[-1:] in ("d", "h"):
        amount = int(text[:-1])
        return now - (timedelta(days=amount) if text[-1] == "d"
                      else timedelta(hours=amount))
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        _fail("{} is a date, a date and a time, or an age such as 7d or "
              "12h: {!r}".format(name, text))
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


class Filters(Params):
    since: str = Option("", short="s", help="Only the events since this "
                        "date (and time, UTC), or this age: 7d, 12h.")
    until: str = Option("", short="U", help="Only the events before this "
                        "date (and time, UTC), or this age.")
    user: str = Option("", short="u", help="Only the events of this user "
                       "(or principal: schedule:NAME, mast).")
    action: str = Option("", short="a", help="Only this action, or with *, "
                         "the actions that start so: 'core.user.*'.")
    object: str = Option("", short="o", help="Only this object (user:bob, "
                         "target:dp1), or with * the objects that start so.")
    outcome: Literal["", "ok", "denied", "failed"] = Option(
        "", short="O", help="Only this outcome.")
    source: Literal["", "cli", "web", "api", "worker", "scheduler",
                    "system"] = Option("", short="S",
                                       help="Only this source.")

    def filters(self):
        return {"since": _time(self.since, "--since"),
                "until": _time(self.until, "--until"),
                "principal": self.user or None,
                "action": self.action or None,
                "object": self.object or None,
                "outcome": self.outcome or None,
                "source": self.source or None}


def _when(time):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC") if time else ""


def _detail(detail):
    return " ".join("{}={}".format(key, json.dumps(value, sort_keys=True)
                                   if isinstance(value, (dict, list))
                                   else value)
                    for key, value in sorted((detail or {}).items()))


class ListParams(Filters):
    limit: int = Option(100, short="n", help="How many events at most.")


@cli.command("list", effect="read", id="read-audit")
def list_events(params: ListParams):
    """List the events of the audit trail, the newest first."""
    found = audit.find(limit=params.limit, **params.filters())
    return Table(["id", "when", "who", "from", "action", "object",
                  "outcome", "detail"],
                 [(event.id, _when(event.at), event.principal,
                   event.source + (" " + event.address if event.address
                                   else ""),
                   event.action, event.object, event.outcome,
                   _detail(event.detail)) for event in found])


class ShowParams(Params):
    id: int = Option(..., short="i", help="The id of the event.")


@cli.command("show", effect="read", id="show-audit")
def show(params: ShowParams):
    """Show one event, with its detail and its hashes."""
    try:
        event = audit.get(params.id)
    except audit.UnknownEvent as exc:
        _fail(exc)
    return Text(json.dumps(event.json(), indent=2, sort_keys=True))


class ExportParams(Filters):
    format: Literal["jsonl", "csv"] = Option(
        "jsonl", short="f", help="JSON lines or CSV.")
    out: str = Option(..., help="The file to write. It must not exist.")


@cli.command("export", effect="read", id="export-audit")
def export(params: ExportParams):
    """Export the events that match, the oldest first, with their hashes,
    to a file that only its owner may read. The export is recorded."""
    path = os.path.abspath(params.out)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        _fail("{} exists already.".format(path))
    except OSError as exc:
        _fail("{} cannot be written: {}".format(path, exc))
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as out:
        count = audit.export(out, format=params.format, **params.filters())
    return Text("Exported {} events to {}.".format(count, path))


@cli.command("verify", effect="read", id="verify-audit")
def verify(params: Params):
    """Check the chain of the audit trail: no event was changed or
    removed, except by the retention (whose prune is recorded). Exits
    with 1 if the chain is broken."""
    found = audit.verify()
    if found.ok:
        return Text("The chain of the audit trail is whole: {} events "
                    "checked.".format(found.checked))
    _fail("The chain of the audit trail is broken{}: {}. {} events "
          "before it are whole.".format(
              " at the event {}".format(found.broken_at)
              if found.broken_at else "", found.reason, found.checked))


@cli.command("destinations", effect="read", id="audit-destinations")
def destinations(params: Params):
    """Show how far each destination of the audit trail (audit.conf:
    syslog, webhooks) is: the last event that it got, how many it has
    still to get, and its last error."""
    from mast.audit import sinks
    found = sinks.status()
    if not found:
        return Text("No destination is turned on in audit.conf: the trail "
                    "is only in the database.")
    return Table(["destination", "where", "last event", "behind", "sent",
                  "failures", "next try", "error"],
                 [(s.name, s.where, s.last_id, s.behind, _when(s.sent_at),
                   s.failures, _when(s.next_try_at), s.last_error or "")
                  for s in found])


@cli.command("webhooks", effect="read", id="audit-webhooks")
def webhooks(params: Params):
    """Show the URL and the secret of each webhook of audit.conf, to set
    up its receiver: it checks X-MAST-Signature, the HMAC-SHA256 of the
    body with the secret. A secret is made the first time that it is
    needed. Needs the permission to change the configuration
    (core.set-config)."""
    from mast.audit import sinks
    from mast.jobs.auth import Forbidden, authorize, cli_principal
    try:
        authorize(cli_principal(), "core.set-config")
    except Forbidden as exc:
        _fail(exc)
    rows = []
    for destination in sinks.destinations():
        if destination.kind != "webhook":
            continue
        name = destination.options["webhook"]
        try:
            key = sinks.secret(name).decode("ascii")
        except Exception as exc:
            key = "(cannot be read: {})".format(exc)
        rows.append((name, destination.where, key))
    if not rows:
        return Text("No webhook is turned on in audit.conf.")
    return Table(["webhook", "url", "secret"], rows)
