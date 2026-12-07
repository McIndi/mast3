# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.audit.sinks`

A copy of each event of the audit trail, sent to syslog and to webhooks
(A4 of docs/design/mast-4.1.md). `audit.conf` names the destinations.

* **Syslog**: RFC 5424 over UDP, TCP or TLS (RFC 5425), each event as
JSON in the message. TCP and TLS frame a message with its length (RFC
6587).
* **Webhooks**: an HTTPS POST of `{"events": [...]}`, signed with
HMAC-SHA256 of the body in the header `X-MAST-Signature`
(`sha256=HEX`). The secret of the webhook NAME is the file
`etc/local/audit-webhook-NAME.key`, made by `mast.keyfile` the first
time that it is needed; an admin can put a secret of their own there
first. The secret is never in a `.conf` file, so a support bundle
never has it.
* **Delivery**: each destination has a cursor in `audit_sinks`: the
last event that it got. The scheduler of a worker calls `deliver()`
each minute: it sends the events after the cursor, in their order, and
moves the cursor. A destination that fails is tried again later, with
a longer wait each time (30 seconds, then twice as long, up to
`max_backoff_seconds`). No event is lost while it is down, unless the
retention removes it first. A new destination gets every event that is
kept.
"""
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

__all__ = ["Destination", "Status", "destinations", "deliver", "status",
           "secret", "secret_path", "SinkError", "syslog_message",
           "sign"]

SYSLOG = "syslog"
WEBHOOK = "webhook."
_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_LOOPBACK = ("localhost", "127.0.0.1", "::1")
# How long a worker holds a destination while it sends
_HOLD = timedelta(minutes=5)
# How long one run may send, in seconds
_BUDGET = 50


class SinkError(Exception):
    """A destination is not configured right, or did not take the
    events. The message says why."""


@dataclass(frozen=True)
class Destination(object):
    """
    _class_: `mast.audit.sinks.Destination`

    A destination of `audit.conf`: `name` (`syslog`, `webhook.NAME`),
    `kind` (`syslog` or `webhook`), `where` (the host and port, or the
    URL) and its options.
    """
    name: str
    kind: str
    where: str
    options: dict


@dataclass(frozen=True)
class Status(object):
    """
    _class_: `mast.audit.sinks.Status`

    How far a destination is: the last event that it got (`last_id`),
    how many events it has still to get (`behind`), and its failures.
    """
    name: str
    kind: str
    where: str
    last_id: int
    behind: int
    sent_at: datetime = None
    failures: int = 0
    last_error: str = None
    next_try_at: datetime = None

    def json(self):
        def iso(value):
            return value.isoformat() if value else None
        return {"name": self.name, "kind": self.kind, "where": self.where,
                "last_id": self.last_id, "behind": self.behind,
                "sent_at": iso(self.sent_at), "failures": self.failures,
                "last_error": self.last_error,
                "next_try_at": iso(self.next_try_at)}


def _now():
    return datetime.now(timezone.utc)


def _conf():
    from mast.config import get_config
    return get_config("audit.conf")


def _option(config, section, option, default):
    try:
        return config.get(section, option).strip()
    except Exception:
        return default


def _true(text):
    return str(text).strip().lower() in ("1", "true", "yes", "on", "y", "t")


def _delivery():
    config = _conf()

    def number(option, default):
        try:
            return max(1, int(_option(config, "delivery", option,
                                      str(default))))
        except ValueError:
            return default
    return {"batch": min(number("batch", 100), 1000),
            "max_backoff": number("max_backoff_seconds", 3600),
            "timeout": number("timeout_seconds", 10)}


def destinations():
    """
    _function_: `mast.audit.sinks.destinations()`

    The destinations that `audit.conf` turns on, as `Destination`s.
    """
    config = _conf()
    found = []
    if config.has_section("syslog") and _true(
            _option(config, "syslog", "enabled", "false")):
        options = {key: _option(config, "syslog", key, default)
                   for key, default in (("host", "localhost"),
                                        ("port", "514"),
                                        ("protocol", "udp"),
                                        ("ca_file", ""),
                                        ("facility", "13"),
                                        ("app_name", "mast"))}
        found.append(Destination(
            SYSLOG, "syslog", "{}://{}:{}".format(
                options["protocol"], options["host"], options["port"]),
            options))
    for section in config.sections():
        if not section.startswith(WEBHOOK):
            continue
        if not _true(_option(config, section, "enabled", "true")):
            continue
        options = {"url": _option(config, section, "url", ""),
                   "ca_file": _option(config, section, "ca_file", ""),
                   "webhook": section[len(WEBHOOK):]}
        found.append(Destination(section, "webhook", options["url"],
                                 options))
    return found


def secret_path(name):
    """
    _function_: `mast.audit.sinks.secret_path(name)`

    The key file of the secret of the webhook `name`:
    `etc/local/audit-webhook-NAME.key`.
    """
    from mast.config import MAST_HOME
    if not _NAME.match(name or ""):
        raise SinkError("The name of a webhook has 1 to 64 lower-case "
                        "letters, digits, _ and -: {!r}".format(name))
    return os.path.join(MAST_HOME, "etc", "local",
                        "audit-webhook-{}.key".format(name))


def secret(name):
    """
    _function_: `mast.audit.sinks.secret(name)`

    The secret of the webhook `name` (bytes), made the first time that
    it is needed (`mast.keyfile.read_or_create`, readable only by its
    owner).
    """
    from mast import keyfile
    return keyfile.read_or_create(secret_path(name))


def sign(key, body):
    """
    _function_: `mast.audit.sinks.sign(key, body)`

    The value of `X-MAST-Signature` for `body` (bytes):
    `sha256=` and the HMAC-SHA256 of the body with `key`, in hex. A
    receiver calculates it again and compares (in constant time).
    """
    return "sha256=" + hmac.new(key, body, hashlib.sha256).hexdigest()


def syslog_message(event, facility=13, app_name="mast", hostname=None):
    """
    _function_: `mast.audit.sinks.syslog_message(event, facility=13,
    app_name="mast", hostname=None)`

    The RFC 5424 message (bytes) of an event (a dict of
    `mast.audit.Event.json()`): severity notice for a denied or failed
    event, else info; MSGID the action; the event as JSON.
    """
    severity = 6 if event.get("outcome") == "ok" else 5
    try:
        facility = min(max(int(facility), 0), 23)
    except (TypeError, ValueError):
        facility = 13

    def field(text, size):
        text = re.sub(r"[^\x21-\x7e]", "_", str(text or "-"))[:size]
        return text or "-"
    at = event["at"].replace("+00:00", "Z")
    header = "<{}>1 {} {} {} {} {} -".format(
        facility * 8 + severity, at,
        field(hostname or socket.gethostname(), 255), field(app_name, 48),
        os.getpid(), field(event.get("action"), 32))
    return (header + " " + json.dumps(event, sort_keys=True,
                                      separators=(",", ":"))).encode("utf-8")


def _send_syslog(destination, events, timeout):
    options = destination.options
    host = options["host"]
    try:
        port = int(options["port"])
    except ValueError:
        raise SinkError("The port of syslog is a number: {!r}".format(
            options["port"]))
    protocol = options["protocol"].lower()
    if protocol not in ("udp", "tcp", "tls"):
        raise SinkError("The protocol of syslog is udp, tcp or tls: "
                        "{!r}".format(protocol))
    messages = [syslog_message(event, options["facility"],
                               options["app_name"]) for event in events]
    if protocol == "udp":
        with socket.socket(socket.AF_INET6 if ":" in host
                           else socket.AF_INET, socket.SOCK_DGRAM) as udp:
            for message in messages:
                udp.sendto(message, (host, port))
        return
    connection = socket.create_connection((host, port), timeout=timeout)
    try:
        if protocol == "tls":
            context = ssl.create_default_context(
                cafile=options["ca_file"] or None)
            connection = context.wrap_socket(connection,
                                             server_hostname=host)
        for message in messages:
            connection.sendall(str(len(message)).encode("ascii") + b" " +
                               message)
    finally:
        connection.close()


def _send_webhook(destination, events, timeout):
    import requests
    from urllib.parse import urlsplit
    url = destination.options["url"]
    parts = urlsplit(url)
    if parts.scheme != "https" and not (
            parts.scheme == "http" and parts.hostname in _LOOPBACK):
        raise SinkError("The url of a webhook is https:// (http:// only to "
                        "this host): {!r}".format(url))
    key = secret(destination.options["webhook"])
    body = json.dumps({"events": events}, sort_keys=True).encode("utf-8")
    # A redirect is a failure: requests would follow it as a GET,
    # without the events, and past the check of the scheme
    response = requests.post(
        url, data=body, timeout=timeout, allow_redirects=False,
        verify=destination.options["ca_file"] or True,
        headers={"Content-Type": "application/json",
                 "X-MAST-Signature": sign(key, body),
                 "User-Agent": "MAST audit"})
    if 300 <= response.status_code < 400:
        raise SinkError("The webhook answered {} (a redirect to {}): give "
                        "the final URL in audit.conf".format(
                            response.status_code,
                            response.headers.get("Location", "?")[:200]))
    if not 200 <= response.status_code < 300:
        raise SinkError("The webhook answered {} {}".format(
            response.status_code, (response.reason or "")[:100]))


_SENDERS = {"syslog": _send_syslog, "webhook": _send_webhook}


def _claim(name, now):
    """Hold the destination `name` for this worker, if nobody holds it
    and it is time to try it. Return its cursor, or None."""
    from sqlalchemy import or_, select, update
    from sqlalchemy.exc import IntegrityError
    from mast.audit.models import AuditSink
    from mast.jobs import db
    try:
        with db.session() as session:
            if session.get(AuditSink, name) is None:
                session.add(AuditSink(name=name, last_id=0, failures=0))
    except IntegrityError:
        pass
    with db.session() as session:
        held = session.execute(
            update(AuditSink).where(
                AuditSink.name == name,
                or_(AuditSink.locked_until.is_(None),
                    AuditSink.locked_until < now),
                or_(AuditSink.next_try_at.is_(None),
                    AuditSink.next_try_at <= now))
            .values(locked_until=now + _HOLD)).rowcount
        if not held:
            return None
        return session.scalar(select(AuditSink.last_id).where(
            AuditSink.name == name))


def _release(name, **values):
    from sqlalchemy import update
    from mast.audit.models import AuditSink
    from mast.jobs import db
    with db.session() as session:
        session.execute(update(AuditSink).where(AuditSink.name == name)
                        .values(locked_until=None, **values))


def _advance(name, **values):
    """Store the progress of the destination `name`, and hold it for
    longer."""
    from sqlalchemy import update
    from mast.audit.models import AuditSink
    from mast.jobs import db
    with db.session() as session:
        session.execute(update(AuditSink).where(AuditSink.name == name)
                        .values(locked_until=_now() + _HOLD, **values))


def _events(after, batch):
    from sqlalchemy import select
    from mast import audit
    from mast.audit.models import AuditEvent
    from mast.jobs import db
    with db.session(write=False) as session:
        return [audit._event(row).json() for row in session.scalars(
            select(AuditEvent).where(AuditEvent.id > after)
            .order_by(AuditEvent.id).limit(batch))]


def _send_to(destination, settings, now, budget):
    """Send the events after the cursor of `destination`. Return how
    many it took."""
    cursor = _claim(destination.name, now)
    if cursor is None:
        return 0
    sent, started = 0, time.monotonic()
    try:
        while time.monotonic() - started < budget:
            events = _events(cursor, settings["batch"])
            if not events:
                break
            _SENDERS[destination.kind](destination, events,
                                       settings["timeout"])
            cursor = events[-1]["id"]
            sent += len(events)
            # Move the cursor, and keep holding the destination: another
            # worker must not send from an older cursor meanwhile
            _advance(destination.name, last_id=cursor, sent_at=_now(),
                     failures=0, last_error=None, next_try_at=None)
            if len(events) < settings["batch"]:
                break
    except Exception as exc:
        _failed(destination, settings, exc)
        return sent
    _release(destination.name)
    return sent


def _failed(destination, settings, exc):
    from sqlalchemy import select
    from mast.audit.models import AuditSink
    from mast.jobs import db
    from mast.logging import make_logger
    with db.session(write=False) as session:
        failures = (session.scalar(select(AuditSink.failures).where(
            AuditSink.name == destination.name)) or 0) + 1
    wait = min(30 * 2 ** min(failures - 1, 20), settings["max_backoff"])
    text = "{}: {}".format(type(exc).__name__, exc)[:500]
    _release(destination.name, failures=failures, last_error=text,
             next_try_at=_now() + timedelta(seconds=wait))
    make_logger("mast.audit").warning(
        "The audit trail could not be sent to {} ({}); it is tried again "
        "in {} seconds".format(destination.name, text, wait))


def deliver(now=None, budget=_BUDGET):
    """
    _function_: `mast.audit.sinks.deliver(now=None, budget=50)`

    Send the new events to each destination that is due, and return
    `{name: how many}`. The scheduler of a worker calls it each minute.
    Several workers may call it at once: each destination is held by one.
    """
    settings = _delivery()
    sent = {}
    for destination in destinations():
        sent[destination.name] = _send_to(destination, settings,
                                          now or _now(), budget)
    return sent


def status():
    """
    _function_: `mast.audit.sinks.status()`

    The `Status` of each destination that `audit.conf` turns on.
    """
    from sqlalchemy import func, select
    from mast.audit.models import AuditEvent, AuditSink
    from mast.jobs import db
    found = []
    with db.session(write=False) as session:
        for destination in destinations():
            row = session.get(AuditSink, destination.name)
            last_id = row.last_id if row else 0
            behind = session.scalar(select(func.count(AuditEvent.id)).where(
                AuditEvent.id > last_id))
            found.append(Status(
                name=destination.name, kind=destination.kind,
                where=destination.where, last_id=last_id, behind=behind,
                sent_at=row.sent_at if row else None,
                failures=row.failures if row else 0,
                last_error=row.last_error if row else None,
                next_try_at=row.next_try_at if row else None))
    return found
