# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.crypto.posture`

The posture of the targets: the findings of the rules
(`mast.crypto.rules`, and the rule packs of the plugins) and the
exceptions that accept some of them.

* `evaluate(snapshot_id)` runs the snapshot rules on a snapshot and
stores the findings. `mast crypto inventory` does it for each snapshot
it keeps; `mast crypto posture` does it again on demand.
* An exception (`add_exception`) accepts the findings of one rule on
the objects whose name matches a pattern, on one appliance or domain
or on all, until it expires. It needs a reason and an expiry date.
When one is added or removed, the findings of the newest snapshots
are matched again. An exception that has expired no longer applies,
and its findings count again.
* `self_check_findings()` runs the MAST self-checks now.
* `score()` and `summary()` give the posture score of each appliance:
100 minus the weight of each finding that no exception covers
(`[score]` of `crypto.conf`), and never below 0.
"""
import fnmatch
from datetime import date, datetime, time, timedelta, timezone

from pydantic import field_validator
from sqlalchemy import delete, func, select, update

from mast.cli import Option, Params, Table, say
from mast.plugins import COLLECT_CRYPTO
from mast.logging import make_logger

from mast.crypto.cli import section as cli
from mast.crypto.models import CryptoException, CryptoFinding, CryptoSnapshot
from mast.crypto.models import CryptoAsset, CryptoCertificate
from mast.crypto.rules import (RULES, SEVERITIES, Setup, View, qualified, self_checks,
                    settings, snapshot_rules)

__all__ = ["evaluate", "latest_snapshots", "findings_of", "self_check_findings",
           "score", "counts", "summary", "add_exception", "remove_exception",
           "list_exceptions", "expiry_of", "reapply", "ExceptionError",
           "MANAGE", "REMOVE"]

# What adding an exception needs (mast.jobs.auth.authorize); removing one
# needs REMOVE
MANAGE = "core.crypto-exception-add"
REMOVE = "core.crypto-exception-remove"


class ExceptionError(ValueError):
    """An exception that cannot be added or removed: the message says
    why."""


def _now():
    return datetime.now(timezone.utc)


def _aware(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _iso(value):
    value = _aware(value)
    return value.isoformat() if isinstance(value, datetime) else value


# Matching
# ========

def _matches(exception, rule_id, appliance, domain, name, subject, now):
    if exception.rule_id != rule_id or _aware(exception.expires_at) <= now:
        return False
    if exception.appliance and exception.appliance != appliance:
        return False
    if exception.domain and exception.domain != domain:
        return False
    pattern = exception.object_pattern or "*"
    return fnmatch.fnmatchcase(name or "", pattern) or \
        fnmatch.fnmatchcase(subject or "", pattern)


def _exception_for(exceptions, rule_id, appliance, domain, name, subject, now):
    for exception in exceptions:
        if _matches(exception, rule_id, appliance, domain, name, subject, now):
            return exception
    return None


def _active_exceptions(session, now):
    return list(session.scalars(
        select(CryptoException).where(CryptoException.expires_at > now)
        .order_by(CryptoException.id)))


# The snapshot rules
# ==================

def evaluate(snapshot_id, now=None, settings_=None):
    """
    _function_: `mast.crypto.posture.evaluate(snapshot_id,
    now=None, settings_=None)`

    Run the snapshot rules on the snapshot `snapshot_id` and store what
    they find in place of what they found before. A snapshot that
    failed has no findings. A rule that raises is logged and left out,
    so that one broken rule does not hide the others. Returns the
    number of findings.
    """
    from mast.jobs import db
    now = now or _now()
    settings_ = settings_ or settings()
    view = View.load(snapshot_id, settings_)
    if view is None:
        raise ValueError("there is no snapshot {}".format(snapshot_id))
    found = []
    if view.snapshot.ok:
        for item in snapshot_rules(settings_, view.kind):
            try:
                found += item.run(view)
            except Exception:
                make_logger("mast.crypto").exception(
                    "The posture rule {} failed on snapshot {}".format(
                        item.id, snapshot_id))
    with db.session() as session:
        session.execute(delete(CryptoFinding).where(
            CryptoFinding.snapshot_id == snapshot_id))
        exceptions = _active_exceptions(session, now)
        for finding in found:
            exception = _exception_for(
                exceptions, finding.rule_id, finding.appliance,
                finding.domain, finding.name, finding.subject, now)
            session.add(CryptoFinding(
                snapshot_id=snapshot_id, rule_id=finding.rule_id,
                severity=finding.severity,
                asset_id=getattr(finding.asset, "id", None),
                subject=finding.subject[:800], message=finding.message,
                remediation=finding.remediation,
                exception_id=exception.id if exception else None))
    return len(found)


def latest_snapshots(session, target_ids=None, ok=True):
    """`{target_id: snapshot_id}`: the newest snapshot of each
    appliance (that worked, if `ok`)."""
    query = select(CryptoSnapshot.target_id, func.max(CryptoSnapshot.id))
    if ok:
        query = query.where(CryptoSnapshot.ok.is_(True))
    if target_ids is not None:
        query = query.where(CryptoSnapshot.target_id.in_(target_ids))
    return {target_id: snapshot_id for target_id, snapshot_id in
            session.execute(query.group_by(CryptoSnapshot.target_id))}


def reapply(now=None):
    """
    _function_: `mast.crypto.posture.reapply(now=None)`

    Match the findings of the newest snapshot of each appliance against
    the exceptions again, after one was added or removed. Returns the
    number of findings that an exception covers.
    """
    from mast import registry
    from mast.jobs import db
    now = now or _now()
    names = {a.id: a.name for a in registry.list_targets()}
    covered = 0
    with db.session() as session:
        exceptions = _active_exceptions(session, now)
        latest = latest_snapshots(session)
        rows = session.execute(
            select(CryptoFinding, CryptoSnapshot.target_id,
                   CryptoAsset.scope, CryptoAsset.name)
            .join(CryptoSnapshot, CryptoSnapshot.id == CryptoFinding.snapshot_id)
            .outerjoin(CryptoAsset, CryptoAsset.id == CryptoFinding.asset_id)
            .where(CryptoFinding.snapshot_id.in_(list(latest.values()) or [0])))
        for finding, target_id, domain, name in rows:
            domain, name = _domain_name(finding, domain, name)
            exception = _exception_for(
                exceptions, finding.rule_id, names.get(target_id), domain,
                name, finding.subject, now)
            finding.exception_id = exception.id if exception else None
            covered += exception is not None
    return covered


def _domain_name(finding, domain, name):
    """The domain and name that exceptions match: those of the object,
    or for a file the parts of `domain/cert:///name`."""
    if domain is None and "/" in finding.subject:
        domain, name = finding.subject.split("/", 1)
    return domain, name or finding.subject


# Reading the findings
# ====================

def _finding_json(rule_id, severity, subject, message, remediation,
                  exception, now, **more):
    item = RULES.get(rule_id)
    found = {
        "rule_id": rule_id, "title": item.title if item else rule_id,
        "pack": item.pack if item else "", "severity": severity,
        "subject": subject, "message": message, "remediation": remediation,
        "exception": None}
    if exception is not None and _aware(exception.expires_at) > now:
        found["exception"] = _exception_json(exception, now)
    found.update(more)
    return found


def findings_of(snapshot_ids, now=None):
    """
    _function_: `mast.crypto.posture.findings_of(snapshot_ids,
    now=None)`

    The stored findings of the snapshots `snapshot_ids`, as dicts, with
    the exception that covers each one (if it has not expired since),
    the appliance, and the object.
    """
    from mast import registry
    from mast.jobs import db
    from .rules import _load
    _load()
    now = now or _now()
    names = {a.id: a.name for a in registry.list_targets()}
    found = []
    with db.session(write=False) as session:
        rows = session.execute(
            select(CryptoFinding, CryptoSnapshot.target_id,
                   CryptoAsset, CryptoException)
            .join(CryptoSnapshot, CryptoSnapshot.id == CryptoFinding.snapshot_id)
            .outerjoin(CryptoAsset, CryptoAsset.id == CryptoFinding.asset_id)
            .outerjoin(CryptoException,
                       CryptoException.id == CryptoFinding.exception_id)
            .where(CryptoFinding.snapshot_id.in_(list(snapshot_ids) or [0]))
            .order_by(CryptoFinding.id))
        for finding, target_id, asset, exception in rows:
            domain, name = _domain_name(finding, getattr(asset, "scope", None),
                                        getattr(asset, "name", None))
            found.append(_finding_json(
                finding.rule_id, finding.severity, finding.subject,
                finding.message, finding.remediation, exception, now,
                id=finding.id, snapshot_id=finding.snapshot_id,
                appliance=names.get(target_id, ""), domain=domain,
                name=name, asset_id=finding.asset_id,
                object_class=getattr(asset, "native_class", None)))
    return found


def self_check_findings(now=None, setup=None):
    """
    _function_: `mast.crypto.posture.self_check_findings(
    now=None, setup=None)`

    The findings of the MAST self-checks now, as dicts like those of
    `findings_of` (with no `id`): they are not stored.
    """
    from mast.jobs import db
    now = now or _now()
    setup = setup or Setup.load(now)
    found = []
    with db.session(write=False) as session:
        exceptions = _active_exceptions(session, now)
    for item in self_checks(setup.settings):
        try:
            results = item.run(setup)
        except Exception:
            make_logger("mast.crypto").exception(
                "The self-check {} failed".format(item.id))
            continue
        for finding in results:
            exception = _exception_for(
                exceptions, finding.rule_id, finding.appliance, None,
                finding.name, finding.subject, now)
            found.append(_finding_json(
                finding.rule_id, finding.severity, finding.subject,
                finding.message, finding.remediation, exception, now,
                id=None, snapshot_id=None, appliance=finding.appliance or "",
                domain=None, name=finding.name, asset_id=None,
                object_class=None))
    return found


def score(findings, settings_=None):
    """
    _function_: `mast.crypto.posture.score(findings,
    settings_=None)`

    The posture score of these findings (dicts): 100 minus the weight
    of each one that no exception covers, never below 0.
    """
    settings_ = settings_ or settings()
    lost = sum(settings_.weight(f["severity"]) for f in findings
               if not f.get("exception"))
    return max(0, 100 - lost)


def counts(findings):
    """The findings that no exception covers, by severity, and how many
    an exception covers."""
    found = {severity: 0 for severity in SEVERITIES}
    found["excepted"] = 0
    for finding in findings:
        if finding.get("exception"):
            found["excepted"] += 1
        else:
            found[finding["severity"]] = found.get(finding["severity"], 0) + 1
    return found


def summary(now=None):
    """
    _function_: `mast.crypto.posture.summary(now=None)`

    The posture of each appliance from its newest snapshot that worked,
    for the Appliances page and the Crypto page: `{target_id:
    {snapshot_id, collected_at, score, counts, nearest_expiry}}`. The
    self-checks of an appliance count in its score. An appliance with
    no snapshot is not in it.
    """
    from mast import registry
    from mast.jobs import db
    now = now or _now()
    settings_ = settings()
    by_name = {t.name: t.id for t in registry.list_targets()}
    with db.session(write=False) as session:
        latest = latest_snapshots(session)
        when = {snapshot_id: collected for snapshot_id, collected in
                session.execute(
                    select(CryptoSnapshot.id, CryptoSnapshot.collected_at)
                    .where(CryptoSnapshot.id.in_(
                        list(latest.values()) or [0])))}
        nearest = {}
        for snapshot_id, domain, name, asset_id, not_after in session.execute(
                select(CryptoCertificate.snapshot_id, CryptoAsset.scope,
                       CryptoAsset.name, CryptoAsset.id,
                       CryptoCertificate.not_after)
                .join(CryptoAsset,
                      CryptoAsset.id == CryptoCertificate.asset_id)
                .where(CryptoCertificate.snapshot_id.in_(
                    list(latest.values()) or [0]))
                .where(CryptoAsset.state != "disabled")
                .where(CryptoCertificate.not_after.is_not(None))):
            current = nearest.get(snapshot_id)
            if current is None or _aware(not_after) < current[3]:
                nearest[snapshot_id] = (domain, name, asset_id,
                                        _aware(not_after))
    findings = findings_of(latest.values(), now)
    checks = [f for f in self_check_findings(now) if f["appliance"]]
    found = {}
    for target_id, snapshot_id in latest.items():
        mine = [f for f in findings if f["snapshot_id"] == snapshot_id]
        mine += [f for f in checks if by_name.get(f["appliance"]) == target_id]
        expiry = nearest.get(snapshot_id)
        found[target_id] = {
            "snapshot_id": snapshot_id,
            "collected_at": _iso(when.get(snapshot_id)),
            "score": score(mine, settings_), "counts": counts(mine),
            "nearest_expiry": None if expiry is None else {
                "domain": expiry[0], "name": expiry[1],
                "asset_id": expiry[2], "not_after": _iso(expiry[3])}}
    return found


# Exceptions
# ==========

def _exception_json(exception, now=None):
    now = now or _now()
    return {
        "id": exception.id, "rule_id": exception.rule_id,
        "appliance": exception.appliance, "domain": exception.domain,
        "object_pattern": exception.object_pattern, "reason": exception.reason,
        "expires_at": _iso(exception.expires_at),
        "expired": _aware(exception.expires_at) <= now,
        "created_by": exception.created_by,
        "created_at": _iso(exception.created_at)}


def expiry_of(text, now=None):
    """
    _function_: `mast.crypto.posture.expiry_of(text, now=None)`

    The end of an exception from text: a date (`2027-03-31`, the end of
    that day in UTC), a time with a zone, or a number of days (`90d`).
    """
    now = now or _now()
    if isinstance(text, datetime):
        return _aware(text)
    text = str(text or "").strip()
    if not text:
        raise ExceptionError("an exception needs an expiry date")
    if text.endswith("d") and text[:-1].isdigit():
        return now + timedelta(days=int(text[:-1]))
    try:
        if len(text) == 10:
            day = date.fromisoformat(text)
            return datetime.combine(day, time(23, 59, 59), timezone.utc)
        value = datetime.fromisoformat(text)
    except ValueError:
        raise ExceptionError(
            "the expiry is a date (2027-03-31) or a number of days (90d), "
            "not {!r}".format(text))
    if value.tzinfo is None:
        raise ExceptionError("give the expiry with its time zone, or as a "
                             "date")
    return value


def add_exception(rule_id, object_pattern, reason, expires, principal,
                  appliance=None, domain=None, now=None):
    """
    _function_: `mast.crypto.posture.add_exception(rule_id,
    object_pattern, reason, expires, principal, appliance=None,
    domain=None, now=None)`

    Accept the findings of the rule `rule_id` on the objects whose name
    matches `object_pattern` (a shell pattern: `*`, `lab-*`), on
    `appliance` and in `domain` if given, until `expires` (see
    `expiry_of`). `principal` needs `core.crypto-exception-add`.
    Returns the exception as a dict. Raises `ExceptionError`.
    """
    from mast.jobs import db
    from mast.jobs.auth import authorize
    from .rules import _load
    authorize(principal, MANAGE)
    _load()
    now = now or _now()
    rule_id = qualified(str(rule_id or ""))
    if rule_id not in RULES:
        raise ExceptionError("there is no rule {!r}; mast crypto rules lists "
                             "them".format(rule_id))
    object_pattern = str(object_pattern or "").strip()
    if not object_pattern or len(object_pattern) > 255:
        raise ExceptionError("give the name of the object, or a pattern of "
                             "names (up to 255 characters)")
    reason = str(reason or "").strip()
    if len(reason) < 10:
        raise ExceptionError("give the reason for the exception (at least 10 "
                             "characters), for those who read it later")
    expires_at = expiry_of(expires, now)
    longest = settings().get("exceptions", "max_days")
    if expires_at <= now:
        raise ExceptionError("the expiry must be in the future")
    if expires_at > now + timedelta(days=longest, hours=24):
        raise ExceptionError("an exception may last at most {} days "
                             "([exceptions] max_days of crypto.conf)"
                             .format(longest))
    appliance = str(appliance or "").strip() or None
    domain = str(domain or "").strip() or None
    if appliance:
        from mast import registry
        if registry.by_name(appliance) is None:
            raise ExceptionError("there is no appliance {}".format(appliance))
    with db.session() as session:
        row = CryptoException(
            rule_id=rule_id, appliance=appliance, domain=domain,
            object_pattern=object_pattern, reason=reason,
            expires_at=expires_at, created_by=principal.name, created_at=now)
        session.add(row)
        session.flush()
        found = _exception_json(row, now)
    reapply(now)
    make_logger("mast.crypto").info(
        "{} added the posture exception {} for {} on {}".format(
            principal.name, found["id"], rule_id, object_pattern))
    return found


def remove_exception(exception_id, principal, now=None):
    """
    _function_: `mast.crypto.posture.remove_exception(
    exception_id, principal, now=None)`

    Remove an exception: its findings count again. `principal` needs
    `core.crypto-exception-remove`.
    """
    from mast.jobs import db
    from mast.jobs.auth import authorize
    authorize(principal, REMOVE)
    with db.session() as session:
        row = session.get(CryptoException, exception_id)
        if row is None:
            raise ExceptionError("there is no exception {}".format(exception_id))
        session.execute(update(CryptoFinding)
                        .where(CryptoFinding.exception_id == exception_id)
                        .values(exception_id=None))
        session.delete(row)
    reapply(now)
    make_logger("mast.crypto").info("{} removed the posture exception {}"
                                    .format(principal.name, exception_id))


def list_exceptions(now=None):
    """
    _function_: `mast.crypto.posture.list_exceptions(now=None)`

    Every exception, the newest first, as dicts (with `expired`).
    """
    from mast.jobs import db
    now = now or _now()
    with db.session(write=False) as session:
        return [_exception_json(row, now) for row in session.scalars(
            select(CryptoException).order_by(CryptoException.id.desc()))]


# The commands
# ============

def _principal():
    """Who runs this command: the execution identity of its job, or
    MAST itself outside a job."""
    from mast.jobs import queue
    from mast.jobs.auth import SYSTEM, job_principal
    from mast.jobs.runner import current_job
    job = current_job()
    if not job:
        return SYSTEM
    info = queue.get(job)
    return job_principal(info.submitted_by, info.run_as)


# A user reads the crypto data of a target with r on this path for it
INVENTORY_PATH = "mast/core/crypto-inventory"


def readable_targets(principal):
    """
    _function_: `mast.crypto.posture.readable_targets(principal)`

    The ids of the targets whose crypto data (snapshots, assets,
    findings, probes) `principal` may read: `r` on
    `mast/core/crypto-inventory` for the target. None for every target
    (MAST itself).
    """
    if principal is None or getattr(principal, "system", False):
        return None
    from mast import permissions, registry
    user = principal.acts_for
    rules = permissions.rules_of(user)
    found = set()
    for target in registry.list_targets():
        try:
            if permissions.decide(user, "r", INVENTORY_PATH, target.name,
                                  rules).allowed:
                found.add(target.id)
        except permissions.InvalidRule:
            pass
    return found


def _findings_table(findings):
    order = {s: n for n, s in enumerate(SEVERITIES)}
    rows = sorted(findings, key=lambda f: (
        bool(f["exception"]), order.get(f["severity"], 9), f["appliance"],
        f["rule_id"], f["subject"]))
    return [[f["appliance"], f["severity"], f["rule_id"], f["subject"],
             f["message"], "exception {}".format(f["exception"]["id"])
             if f["exception"] else ""] for f in rows]


class Posture(Params):
    snapshot: int | None = Option(
        None, short="s", help="The id of the snapshot. Without it, the "
                              "newest snapshot of each appliance.")
    appliances: list[str] = Option(
        default_factory=list, short="a", target=True,
        help="Only the newest snapshots of these appliances.")


@cli.command("posture", effect="read", needs=(COLLECT_CRYPTO,),
             id="crypto-posture", group="posture",
             exclusive=False)
def posture(params: Posture):
    """Run the posture rules again on the crypto inventory, and show the
findings and the MAST self-checks. Without --snapshot, the newest snapshot
of each appliance (or of the appliances given). Run it after changing
etc/local/crypto.conf; adding or removing an exception needs no run."""
    from mast import registry
    from mast.jobs import db
    if params.snapshot is not None and params.appliances:
        raise ValueError("give either a snapshot or appliances, not both")
    principal = _principal()
    allowed = readable_targets(principal)
    if params.snapshot is not None:
        with db.session(write=False) as session:
            found = session.get(CryptoSnapshot, params.snapshot)
            # One of a target out of the scope of the user is not there
            if found is None or (allowed is not None
                                 and found.target_id not in allowed):
                raise ValueError("there is no snapshot {}".format(
                    params.snapshot))
        ids = [params.snapshot]
    else:
        # Without appliances: those whose crypto data the user may read
        wanted = None if allowed is None else sorted(allowed)
        if params.appliances:
            wanted = []
            for name in params.appliances:
                record = registry.by_name(name)
                # One out of the scope of the user is not there either
                if record is None or (allowed is not None
                                      and record.id not in allowed):
                    raise ValueError("there is no appliance {}".format(name))
                wanted.append(record.id)
        with db.session(write=False) as session:
            ids = sorted(latest_snapshots(session, wanted).values())
    if not ids:
        raise ValueError("there is no snapshot yet: run mast crypto inventory "
                         "first")
    for snapshot_id in ids:
        say("Snapshot {}: {} findings".format(snapshot_id,
                                              evaluate(snapshot_id)))
    findings = findings_of(ids)
    if params.snapshot is None:
        findings += self_check_findings()
    return Table(("Appliance", "Severity", "Rule", "Object", "Finding",
                  "Exception"), _findings_table(findings))


@cli.command("rules", effect="read", id="crypto-rules", group="posture",
             exclusive=False)
def list_rules(params: Params):
    """List the posture rules: their id, pack, severity, and whether
they are on. The cnsa pack is off unless etc/local/crypto.conf turns it
on ([packs] disabled)."""
    from .rules import _load
    _load()
    current = settings()
    return Table(("Rule", "Pack", "Severity", "Title", "On", "What it finds"),
                 [[r.id, r.pack, r.severity, r.title,
                   "yes" if current.enabled(r) else "no", r.doc]
                  for r in RULES.values()])


class AddException(Params):
    rule: str = Option(..., short="r", help="The id of the rule "
                                            "(mast crypto rules).")
    pattern: str = Option(
        ..., short="p", help="The name of the object (or file, appliance, "
                             "credential), or a shell pattern: lab-*")
    reason: str = Option(..., short="R", help="Why the finding is accepted.")
    expires: str = Option(
        ..., short="e", help="When the exception ends: a date (2027-03-31) "
                             "or a number of days (90d).")
    appliance: str | None = Option(
        None, short="a", target=True,
        help="Only on this appliance. The default is every appliance.")
    domain: str | None = Option(
        None, short="d", help="Only in this domain. The default is every "
                              "domain.")


@cli.command("exception-add", effect="change", needs=(COLLECT_CRYPTO,),
             id="crypto-exception-add", group="exceptions",
             exclusive=False)
def exception_add(params: AddException):
    """Accept the findings of a posture rule on some objects until a date,
for a reason. They stay on the Crypto page, marked with the exception,
and no longer lower the score. Admins only."""
    try:
        found = add_exception(params.rule, params.pattern, params.reason,
                              params.expires, _principal(),
                              appliance=params.appliance, domain=params.domain)
    except ExceptionError as exc:
        raise ValueError(str(exc))
    return _exceptions_table([found])


class RemoveException(Params):
    id: int = Option(..., short="i", help="The id of the exception "
                                          "(mast crypto exceptions).")

    @field_validator("id")
    @classmethod
    def _positive(cls, value):
        if value < 1:
            raise ValueError("must be 1 or more")
        return value


@cli.command("exception-remove", effect="change",
             id="crypto-exception-remove", group="exceptions",
             exclusive=False)
def exception_remove(params: RemoveException):
    """Remove an exception of the posture rules: its findings count again.
Admins only."""
    try:
        remove_exception(params.id, _principal())
    except ExceptionError as exc:
        raise ValueError(str(exc))
    say("Removed the exception {}".format(params.id))
    return _exceptions_table(list_exceptions())


def _exceptions_table(rows):
    return Table(("Id", "Rule", "Appliance", "Domain", "Pattern", "Expires",
                  "Expired", "Reason", "By"),
                 [[str(e["id"]), e["rule_id"], e["appliance"] or "(all)",
                   e["domain"] or "(all)", e["object_pattern"], e["expires_at"],
                   "yes" if e["expired"] else "no", e["reason"],
                   e["created_by"]] for e in rows])


@cli.command("exceptions", effect="read", id="crypto-exceptions",
             group="exceptions",
             exclusive=False)
def exceptions(params: Params):
    """List the exceptions of the posture rules, the newest first, with
those that have expired."""
    return _exceptions_table(list_exceptions())
