# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.audit`

The audit trail: who changed what, from where, and with which result
(Part A of docs/design/mast-4.1.md). This module is part of the public
surface of MAST: a plugin records a change that it makes outside a job
with `record()`.

* **Who.** The actor of the current context (`acting`) is set in three
places: the command line, the web request and the job runner. A
function that makes a change calls `record()` and does not need to know
who asked for it.
* **In one transaction.** Give `record()` the session of the change: if
the change is rolled back, so is the event. Without a session, the
event is written in a transaction of its own (a denial, a failed
login).
* **No secrets.** The detail of an event goes through
`mast.support.redact`, and a value whose name looks like a secret
(`password`, `secret`, `token`...) is replaced.
* **The chain.** Each event holds the hash of the event before it:
`hash = sha256(prev_hash + the event as canonical JSON)`. The writers
wait in turn on the one row of `audit_head`. `verify()` checks the
chain. A user who can write to the database can calculate the whole
chain again: the copy at a syslog server or a webhook, which has the
hashes too, is the witness from outside.

Actions are `core.AREA.VERB` for MAST itself (`core.user.add`) and
`PROVIDER.AREA.VERB` for a plugin (`acme.widget.reset`). Outcomes are
`ok`, `denied` and `failed`.
"""
import contextlib
import contextvars
import hashlib
import json
import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable

__all__ = ["Actor", "OUTCOMES", "SOURCES", "GENESIS", "InvalidEvent",
           "acting", "actor", "begin", "end", "record", "digest",
           "canonical", "verify", "Verification", "prune", "PRUNE",
           "Event", "find", "get", "export", "FORMATS", "UnknownEvent"]

OK, DENIED, FAILED = "ok", "denied", "failed"
OUTCOMES = (OK, DENIED, FAILED)
SOURCES = ("cli", "web", "api", "worker", "scheduler", "system")
# The prev_hash of the first event
GENESIS = "0" * 64
# The event of a prune: its detail has last_hash, the hash of the last
# event that it removed, which the oldest event that is kept follows
PRUNE = "core.audit.prune"

_ACTION = re.compile(r"^[a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$")
# The names of values that are never recorded
_SECRET_NAME = re.compile(
    r"(?i)(password|passwd|passphrase|secret|private[_-]?key|api[_-]?key"
    r"|cookie|token$|^authorization$|^auth$|^bearer$"
    r"|^session[_-]?(id|key|token)$)")
_REDACTED = "**REDACTED**"
# What is nested deeper than this is not examined, and not recorded
_DEPTH = 8
_TOO_DEEP = "**REDACTED: nested too deep**"


class UnknownEvent(LookupError):
    """There is no event with that id."""


class InvalidEvent(ValueError):
    """An event that `record()` refuses: an action that is not
    `core.` or of an installed plugin, or an outcome that is not
    known."""


@dataclass(frozen=True)
class Actor(object):
    """
    _class_: `mast.audit.Actor(principal=None, source="system",
    address=None, job=None, resolve=None)`

    Who acts in the current context. `principal` is a name (a user,
    `schedule:NAME`, `mast`). `resolve`, if given, is called to find the
    principal the first time that an event needs it: the command line
    knows its user only when a command asks for it.
    """
    principal: str = None
    source: str = "system"
    address: str = None
    job: str = None
    resolve: Callable = None

    def name(self):
        if self.principal:
            return self.principal
        # `settle` finds it, never this: the caller may hold the lock of
        # a transaction
        return "mast" if self.resolve is None else "unknown"


_actor = contextvars.ContextVar("mast_audit_actor", default=Actor())


# Whether the principal of the actor is being found now (settle)
_settling = contextvars.ContextVar("mast_audit_settling", default=False)


def settle():
    """
    _function_: `mast.audit.settle()`

    Find the principal of the actor of the context now, if it is found
    only when needed, and keep it. `mast.jobs.db.session` calls it before
    a transaction that writes: finding the user of the command line may
    write (the last use of a token), and on SQLite it would wait for the
    lock of the transaction that records the event. A failure is not
    kept: a later event (after `mast login`) tries again.
    """
    current = _actor.get()
    if current.principal or current.resolve is None or _settling.get():
        return
    token = _settling.set(True)
    try:
        name = _name(current.resolve())
    except Exception:
        return
    finally:
        _settling.reset(token)
    _actor.set(replace(current, principal=name, resolve=None))


def actor():
    """
    _function_: `mast.audit.actor()`

    Return the `Actor` of the current context.
    """
    return _actor.get()


@contextlib.contextmanager
def acting(principal=None, source=None, address=None, job=None,
           resolve=None):
    """
    _function_: `mast.audit.acting(principal=None, source=None,
    address=None, job=None, resolve=None)`

    A context manager: the events recorded inside it are of this actor.
    A value that is not given is kept from the actor outside.
    `principal` is a name or a `mast.jobs.auth.Principal`.
    """
    token = begin(principal, source, address, job, resolve)
    try:
        yield _actor.get()
    finally:
        _actor.reset(token)


def begin(principal=None, source=None, address=None, job=None,
          resolve=None):
    """
    _function_: `mast.audit.begin(...)`

    As `acting`, for a caller that cannot use a `with` block (a request
    of the web server). Return a token for `end(token)`.
    """
    if source is not None and source not in SOURCES:
        raise ValueError("{!r} is not a source of events".format(source))
    changes = {key: value for key, value in (
        ("principal", _name(principal) if principal is not None else None),
        ("source", source), ("address", address), ("job", job),
        ("resolve", resolve)) if value is not None}
    if "principal" in changes:
        changes.setdefault("resolve", None)
    return _actor.set(replace(_actor.get(), **changes))


def end(token):
    """
    _function_: `mast.audit.end(token)`

    End what `begin` started.
    """
    _actor.reset(token)


def _name(principal):
    return getattr(principal, "name", None) or str(principal)


def _now():
    return datetime.now(timezone.utc)


def _secret(key, item):
    """Whether `item`, the value of `key`, is a secret: by its name, or
    because the redactor finds a secret in `key=item` that it does not
    find in `item` alone (access_token, a session, an authorization)."""
    from mast.support import REDACTED, redact
    if item in (None, "", False):
        return False
    if _SECRET_NAME.search(key):
        return True
    if isinstance(item, str):
        return REDACTED in redact("{}={}".format(key, item)) \
            and REDACTED not in redact(item)
    return False


def _clean(value, depth=0):
    """`value` as JSON, with what looks like a secret taken out."""
    from mast.support import redact
    if depth > _DEPTH:
        return _TOO_DEEP
    if isinstance(value, dict):
        return {str(key): _REDACTED if _secret(str(key), item)
                else _clean(item, depth + 1)
                for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value, key=str) if isinstance(
            value, (set, frozenset)) else value
        return [_clean(item, depth + 1) for item in items]
    if isinstance(value, str):
        return redact(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    return redact(str(value))


def _iso(at):
    if isinstance(at, str):
        # An exported event: its time as _iso wrote it
        return at
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return at.astimezone(timezone.utc).isoformat()


def canonical(event):
    """
    _function_: `mast.audit.canonical(event)`

    The canonical JSON of an event (an `AuditEvent`, or a dict with
    its columns, such as an exported event), without its id and hashes: the keys sorted, no
    spaces, ASCII only.
    """
    get = event.get if isinstance(event, dict) else \
        (lambda key: getattr(event, key))
    return json.dumps({
        "at": _iso(get("at")), "principal": get("principal"),
        "source": get("source"), "address": get("address"),
        "action": get("action"), "object": get("object"),
        "outcome": get("outcome"), "detail": get("detail")},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(prev_hash, event):
    """
    _function_: `mast.audit.digest(prev_hash, event)`

    `sha256(prev_hash + canonical(event))`, in hex.
    """
    return hashlib.sha256(
        (prev_hash + canonical(event)).encode("ascii")).hexdigest()


def _check(action, outcome):
    if not isinstance(action, str) or len(action) > 64 or \
            not _ACTION.match(action):
        raise InvalidEvent(
            "{!r} is not an action of the audit trail: it is "
            "PROVIDER.AREA.VERB, in lower case".format(action))
    provider = action.split(".", 1)[0]
    if provider != "core":
        from mast import plugins
        if provider not in plugins.manifests():
            raise InvalidEvent(
                "the action {} must start with core. or with the name of "
                "an installed plugin".format(action))
    if outcome not in OUTCOMES:
        raise InvalidEvent("{!r} is not an outcome: {}".format(
            outcome, ", ".join(OUTCOMES)))


def _append(session, event):
    """Chain `event` after the newest event, and add it to `session`."""
    from sqlalchemy import select
    from mast.audit.models import AuditHead
    head = session.scalar(
        select(AuditHead).where(AuditHead.id == 1).with_for_update())
    if head is None:
        # A database made without the migrations (some tests)
        head = AuditHead(id=1, hash=GENESIS, event_id=None)
        session.add(head)
    event.prev_hash = head.hash
    event.hash = digest(head.hash, event)
    session.add(event)
    session.flush()
    head.hash, head.event_id = event.hash, event.id
    session.flush()
    return event


def record(action, object, outcome=OK, *, session=None, principal=None,
           **detail):
    """
    _function_: `mast.audit.record(action, object, outcome="ok", *,
    session=None, principal=None, **detail)`

    Record an event in the audit trail, and return its id.

    Parameters:

    * `action`: `core.AREA.VERB`, or for a plugin
    `PROVIDER.AREA.VERB` (`acme.widget.reset`). An action of a plugin
    that is not installed is refused (`InvalidEvent`).
    * `object`: What was changed: `KIND:NAME`, for example
    `target:dp1` or `user:alice`.
    * `outcome`: `ok`, `denied` or `failed`.
    * `session`: The session of the change, so that the event is in its
    transaction. Without it, the event has a transaction of its own.
    * `principal`: Who, if not the actor of the context (`acting`).
    * `detail`: What else to keep, as JSON. A secret is never kept.
    """
    from mast.audit.models import AuditEvent
    _check(action, outcome)
    if session is None:
        settle()
    # With a session, mast.jobs.db.session tried before its transaction.
    # To try again here (a saved token that this home does not know)
    # would wait for the lock of that same transaction, for each event
    who = actor()
    clean = _clean(dict(detail))
    if who.job and "job" not in clean:
        clean["job"] = who.job
    # As the database gives it back, so that the hash is the same
    clean = json.loads(json.dumps(clean, sort_keys=True))
    event = AuditEvent(
        at=_now(), principal=_name(principal) if principal is not None
        else who.name(), source=who.source, address=who.address,
        action=action, object=str(object)[:255], outcome=outcome,
        detail=clean)
    if session is not None:
        return _append(session, event).id
    from mast.jobs import db
    with db.session() as own:
        return _append(own, event).id


@dataclass(frozen=True)
class Verification(object):
    """
    _class_: `mast.audit.Verification`

    The result of `verify()`: `ok`, the number of events `checked`, the
    id of the first event that is wrong (`broken_at`) and why
    (`reason`).
    """
    ok: bool
    checked: int
    broken_at: int = None
    reason: str = None


def verify(batch=1000):
    """
    _function_: `mast.audit.verify(batch=1000)`

    Check the chain of the audit trail: each event has the hash of the
    one before it, its own hash is right, and the newest one is the
    head. The oldest event follows `GENESIS`, or, after a prune, the
    hash that the prune recorded (`core.audit.prune`). Return a
    `Verification`.
    """
    from sqlalchemy import select
    from mast.audit.models import AuditEvent, AuditHead
    from mast.jobs import db
    checked, last_id, prev = 0, 0, None
    with db.session(write=False) as session:
        # One snapshot for the events and the head: a writer or a prune
        # that commits meanwhile is not seen. SQLite has one already: a
        # read transaction of WAL keeps its snapshot
        if session.get_bind().dialect.name == "postgresql":
            session.connection(execution_options={
                "isolation_level": "REPEATABLE READ"})
        anchors = {(detail or {}).get("last_hash") for detail in
                   session.scalars(select(AuditEvent.detail).where(
                       AuditEvent.action == PRUNE))}
        while True:
            events = session.scalars(
                select(AuditEvent).where(AuditEvent.id > last_id)
                .order_by(AuditEvent.id).limit(batch)).all()
            if not events:
                break
            for event in events:
                if prev is None:
                    prev = event.prev_hash if event.prev_hash == GENESIS \
                        or event.prev_hash in anchors else GENESIS
                if event.prev_hash != prev:
                    return Verification(
                        False, checked, event.id,
                        "it does not follow the event before it: an event "
                        "was removed or changed")
                if digest(event.prev_hash, event) != event.hash:
                    return Verification(
                        False, checked, event.id,
                        "its hash is wrong: the event was changed")
                prev, last_id = event.hash, event.id
                checked += 1
        head = session.get(AuditHead, 1)
    if head is not None and head.hash != (prev or GENESIS) and \
            not (prev is None and head.hash in anchors | {GENESIS}):
        return Verification(False, checked, None,
                            "the newest events were removed")
    return Verification(True, checked)


def prune(cutoff, dry_run=False, batch=1000):
    """
    _function_: `mast.audit.prune(cutoff, dry_run=False, batch=1000)`

    Remove the events from before `cutoff` (a time with a zone), the
    oldest first, and return how many. Only a run of the oldest events
    is removed, so that the rest stay one chain. Each batch records
    `core.audit.prune`, in its transaction, with the hash of the last
    event that it removed (`last_hash`): `verify` starts from there.
    `mast.jobs.retention` calls it with `audit_events_days`.
    """
    from sqlalchemy import delete, func, select
    from mast.audit.models import AuditEvent
    from mast.jobs import db
    with db.session(write=False) as session:
        last = session.scalar(select(func.max(AuditEvent.id)).where(
            AuditEvent.at < cutoff))
        if last is None:
            return 0
        if dry_run:
            return session.scalar(select(func.count(AuditEvent.id)).where(
                AuditEvent.id <= last))
    counted, mine = 0, set()
    while True:
        with db.session() as session:
            # Never an event of this run: SQLite may give a new event
            # the id of one that was removed, when the table was emptied
            rows = session.execute(
                select(AuditEvent.id, AuditEvent.hash)
                .where(AuditEvent.id <= last, AuditEvent.id.not_in(mine))
                .order_by(AuditEvent.id).limit(batch)).all()
            if not rows:
                break
            session.execute(delete(AuditEvent).where(
                AuditEvent.id.in_([row.id for row in rows])))
            mine.add(record(PRUNE, "audit:events", session=session,
                            principal="mast", removed=len(rows),
                            last_id=rows[-1].id, last_hash=rows[-1].hash,
                            before=cutoff.isoformat()))
            counted += len(rows)
        if len(rows) < batch:
            break
    return counted


# Reading
# =======

FORMATS = ("jsonl", "csv")


@dataclass(frozen=True)
class Event(object):
    """
    _class_: `mast.audit.Event`

    One event of the audit trail, as it is read.
    """
    id: int
    at: datetime
    principal: str
    source: str
    address: str
    action: str
    object: str
    outcome: str
    detail: dict
    prev_hash: str
    hash: str

    def json(self):
        return {"id": self.id, "at": _iso(self.at),
                "principal": self.principal, "source": self.source,
                "address": self.address, "action": self.action,
                "object": self.object, "outcome": self.outcome,
                "detail": self.detail, "prev_hash": self.prev_hash,
                "hash": self.hash}


def _event(row):
    return Event(id=row.id, at=row.at, principal=row.principal,
                 source=row.source, address=row.address, action=row.action,
                 object=row.object, outcome=row.outcome,
                 detail=row.detail or {}, prev_hash=row.prev_hash,
                 hash=row.hash)


def _like(text):
    """A filter: `x*` matches what starts with x, else the whole value."""
    return text[:-1].replace("%", r"\%").replace("_", r"\_") + "%" \
        if text.endswith("*") else None


def _filters(since=None, until=None, principal=None, action=None,
             object=None, outcome=None, source=None):
    from mast.audit.models import AuditEvent
    where = []
    if since is not None:
        where.append(AuditEvent.at >= since)
    if until is not None:
        where.append(AuditEvent.at < until)
    for column, value in ((AuditEvent.principal, principal),
                          (AuditEvent.action, action),
                          (AuditEvent.object, object),
                          (AuditEvent.outcome, outcome),
                          (AuditEvent.source, source)):
        if not value:
            continue
        pattern = _like(value)
        where.append(column.like(pattern, escape="\\") if pattern
                     else column == value)
    return where


def find(since=None, until=None, principal=None, action=None, object=None,
         outcome=None, source=None, limit=200, before=None):
    """
    _function_: `mast.audit.find(since=None, until=None, principal=None,
    action=None, object=None, outcome=None, source=None, limit=200,
    before=None)`

    Return the events that match, the newest first, as `Event`s. A
    filter that ends with `*` matches what starts with it
    (`action="core.user.*"`). `since` and `until` are times with a
    zone. `before` is an id: only older events (the next page).
    """
    from sqlalchemy import select
    from mast.audit.models import AuditEvent
    from mast.jobs import db
    where = _filters(since, until, principal, action, object, outcome,
                     source)
    if before is not None:
        where.append(AuditEvent.id < before)
    with db.session(write=False) as session:
        return [_event(row) for row in session.scalars(
            select(AuditEvent).where(*where)
            .order_by(AuditEvent.id.desc()).limit(max(1, min(limit, 5000))))]


def get(event_id):
    """
    _function_: `mast.audit.get(event_id)`

    Return the `Event` with the id `event_id`. Raises `UnknownEvent`.
    """
    from mast.audit.models import AuditEvent
    from mast.jobs import db
    with db.session(write=False) as session:
        row = session.get(AuditEvent, int(event_id))
        if row is None:
            raise UnknownEvent("There is no event {}.".format(event_id))
        return _event(row)


_CSV = ("id", "at", "principal", "source", "address", "action", "object",
        "outcome", "detail", "prev_hash", "hash")


def export(out, format="jsonl", batch=1000, **filters):
    """
    _function_: `mast.audit.export(out, format="jsonl", batch=1000,
    **filters)`

    Write the events that match `filters` (as `find`) to the text
    stream `out`, the oldest first, as JSON lines or CSV, and record the
    export (`core.audit.export`). Each event has its hashes, so that a
    copy can be checked against the chain. Return how many.
    """
    import csv
    from sqlalchemy import select
    from mast.audit.models import AuditEvent
    from mast.jobs import db
    if format not in FORMATS:
        raise ValueError("The format of an export is {}.".format(
            " or ".join(FORMATS)))
    where = _filters(**filters)
    writer = None
    if format == "csv":
        writer = csv.writer(out)
        writer.writerow(_CSV)
    count, last = 0, 0
    with db.session(write=False) as session:
        while True:
            rows = session.scalars(
                select(AuditEvent).where(AuditEvent.id > last, *where)
                .order_by(AuditEvent.id).limit(batch)).all()
            if not rows:
                break
            for row in rows:
                data = _event(row).json()
                if writer is None:
                    out.write(json.dumps(data, sort_keys=True) + "\n")
                else:
                    data["detail"] = json.dumps(data["detail"],
                                                sort_keys=True)
                    writer.writerow([data[key] for key in _CSV])
                count += 1
            last = rows[-1].id
    record("core.audit.export", "audit:events", format=format, count=count,
           filters={key: value.isoformat() if isinstance(value, datetime)
                    else value for key, value in filters.items()
                    if value is not None})
    return count
