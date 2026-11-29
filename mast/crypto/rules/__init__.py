# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# MAST is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License version 3
# as published by the Free Software Foundation.
#
# MAST is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with MAST.  If not, see <https://www.gnu.org/licenses/>.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.crypto.rules`

The posture rules of the crypto inventory. A rule is a function that
looks at something and yields `Finding`s. There are two kinds:

* A **snapshot rule** (`@rule`) looks at one snapshot of one target (a
`View`). Its findings are computed when the snapshot is kept, and
stored with it (`crypto_findings`).
* A **MAST self-check** (`@check`) looks at the setup of MAST itself
(the registry and the stored credentials, a `Setup`). It is computed
each time it is shown, because it is about MAST now.

A rule id is qualified by its provider: `core.cert-expired`,
`datapower.not-saved`. A **core rule** (`core.`, in `mast.crypto.rules`)
reads only the normalized records of a snapshot (`View.assets` and
their details), so it runs on every kind of target. A **product rule**
lives in its plugin, in a module that its manifest names
(`rule_packs`), declares the kinds that it applies to, and may read the
native records. A plugin can also give its own remediation of a core
rule for its kinds (`@advice`).

A fact that is not known (`None`) is never judged as bad: the rule
leaves the asset out, and `core.facts-missing` says once for each asset
which facts are missing and why.

Each rule has a severity, a title and a pack: `baseline`, `mast` (the
self-checks), `pqc` and `cnsa` (off by default). The thresholds are in
`etc/default/crypto.conf`; `etc/local/crypto.conf` overrides them, its
`[rules] disabled` turns rules off, and its `[packs] disabled` turns
packs off. The ids of MAST 4.0 before step 8b (`cert-expired`) are read
as their qualified ids (`ALIASES`).
"""
import importlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

__all__ = ["Finding", "Rule", "View", "Setup", "Settings", "rule", "check",
           "advice", "RULES", "ALIASES", "SEVERITIES", "PACKS", "settings",
           "snapshot_rules", "self_checks", "qualified", "load"]

# From the worst
SEVERITIES = ("critical", "high", "medium", "low", "info")
PACKS = ("baseline", "mast", "pqc", "cnsa")
# The packs that are off unless crypto.conf says otherwise
DEFAULT_DISABLED_PACKS = frozenset(("cnsa",))

# id -> Rule, in the order the rules were registered
RULES = {}
# (rule id, kind) -> function(view, finding) -> remediation or None
ADVICE = {}

# The ids before they were qualified (step 8b)
ALIASES = {
    "cert-expired": "core.cert-expired",
    "cert-expiring": "core.cert-expiring",
    "tls-old-protocol": "core.tls-old-protocol",
    "tls13-off": "core.tls13-off",
    "weak-rsa-key": "core.weak-rsa-key",
    "weak-signature": "core.weak-signature",
    "self-signed-production": "core.self-signed-production",
    "disabled-in-use": "core.disabled-in-use",
    "pqc-no-hybrid": "core.pqc-no-hybrid",
    "pqc-tls13-off": "core.pqc-tls13-off",
    "pqc-only": "core.pqc-only",
    "pqc-pure-mlkem": "core.pqc-pure-mlkem",
    "pqc-classical-certificate": "core.pqc-classical-certificate",
    "cnsa-key-exchange": "core.cnsa-key-exchange",
    "cnsa-signature": "core.cnsa-signature",
    "mast-tls-none": "core.mast-tls-none",
    "mast-collect-can-write": "core.mast-collect-can-write",
    "mast-collect-untested": "core.mast-collect-untested",
    "mast-credential-unused": "core.mast-credential-unused",
    "plaintext-password": "datapower.plaintext-password",
    "plaintext-password-unused": "datapower.plaintext-password-unused",
    "unused-file": "datapower.unused-file",
    "not-saved": "datapower.not-saved",
    "pqc-profile-down": "datapower.pqc-profile-down",
    "pqc-preview-names": "datapower.pqc-preview-names",
    "pqc-firmware": "datapower.pqc-firmware",
    "pqc-probe-mismatch": "datapower.pqc-probe-mismatch",
    "pqc-legacy-profile": "datapower.pqc-legacy-profile",
}

# An id from before step 8b whose findings two rules now give: turning
# it off in crypto.conf turns off both
_SPLIT = {"tls-old-protocol": ("core.tls-old-protocol",
                               "datapower.tls-old-protocol")}

# The modules of the core rules
_CORE_PACKS = ("mast.crypto.rules.baseline", "mast.crypto.rules.pqc",
               "mast.crypto.rules.cnsa", "mast.crypto.rules.selfcheck",
               "mast.crypto.rules.facts")


def qualified(rule_id):
    """
    _function_: `mast.crypto.rules.qualified(rule_id)`

    The qualified id of `rule_id`: itself, or the qualified id of an id
    from before step 8b.
    """
    rule_id = (rule_id or "").strip()
    return ALIASES.get(rule_id, rule_id)


@dataclass
class Finding(object):
    """
    _class_: `mast.crypto.rules.Finding`

    One finding. A rule gives `message` and `remediation`, and either an
    `asset` (a `CryptoAsset` of the snapshot), an `obj` (a native object
    of the older DataPower tables, until step 8c) or a `subject` (text:
    a file, an appliance, a credential). `severity` is the rule's,
    unless the rule gives another. `domain` (the scope), `name` and
    `appliance` are what exceptions match; they come from the asset or
    the object if there is one.
    """
    message: str
    remediation: str
    obj: object = None
    asset: object = None
    subject: str = ""
    severity: str | None = None
    domain: str | None = None
    name: str | None = None
    appliance: str | None = None
    rule_id: str = ""


def _subject(scope, what, name):
    return "{}/{}/{}".format(scope, what, name)


@dataclass
class Rule(object):
    id: str
    severity: str
    title: str
    pack: str
    kind: str
    function: object
    doc: str = ""
    # The kinds of target it applies to; None: every kind
    kinds: tuple = None
    # The facts of an asset that it judges (core.facts-missing says
    # when one of them is not known)
    needs: tuple = ()

    @property
    def provider(self):
        return self.id.split(".", 1)[0]

    def applies(self, kind):
        return self.kinds is None or (kind or "datapower") in self.kinds

    def run(self, target):
        found = []
        kind = getattr(target, "kind", None)
        for finding in self.function(target) or ():
            finding.rule_id = self.id
            finding.severity = finding.severity or self.severity
            if finding.asset is not None:
                asset = finding.asset
                finding.domain = finding.domain or asset.scope
                finding.name = finding.name or asset.name
                finding.subject = finding.subject or _subject(
                    asset.scope, asset.native_class or asset.role, asset.name)
            elif finding.obj is not None:
                finding.domain = finding.domain or finding.obj.domain
                finding.name = finding.name or finding.obj.name
                finding.subject = finding.subject or _subject(
                    finding.obj.domain, finding.obj.class_, finding.obj.name)
            if not finding.name:
                finding.name = finding.subject
            if isinstance(target, View):
                finding.appliance = finding.appliance or target.appliance_name
                advise = ADVICE.get((self.id, kind or "datapower"))
                if advise is not None:
                    # It may change the finding, return a remediation, or
                    # return False: the finding does not apply to this
                    # product
                    text = advise(target, finding)
                    if text is False:
                        continue
                    finding.remediation = text or finding.remediation
            found.append(finding)
        return found


def _register(kind, id, severity, title, pack, kinds, needs=()):
    if "." not in id:
        raise ValueError("{}: a rule id is provider.name".format(id))
    if severity not in SEVERITIES:
        raise ValueError("{}: severity {!r}".format(id, severity))
    if pack not in PACKS:
        raise ValueError("{}: pack {!r}".format(id, pack))
    if kinds is not None and (isinstance(kinds, str) or not kinds):
        raise ValueError("{}: kinds is a tuple of kinds, or None".format(id))

    def decorate(function):
        if id in RULES:
            raise ValueError("two rules {}".format(id))
        doc = " ".join((function.__doc__ or "").split())
        RULES[id] = Rule(id, severity, title, pack, kind, function, doc,
                         tuple(kinds) if kinds is not None else None,
                         tuple(needs))
        return function
    return decorate


def rule(id, severity, title, pack="baseline", kinds=None, needs=()):
    """
    _function_: `mast.crypto.rules.rule(id, severity, title,
    pack="baseline", kinds=None, needs=())`

    Register a snapshot rule: a function of a `View` that yields
    `Finding`s. A product rule names the `kinds` it applies to. `needs`
    are the facts of an asset that it judges (`certificate`,
    `protocols`, `groups`...), as `facts_missing` names them.
    """
    return _register("snapshot", id, severity, title, pack, kinds, needs)


def check(id, severity, title):
    """
    _function_: `mast.crypto.rules.check(id, severity, title)`

    Register a MAST self-check: a function of a `Setup` that yields
    `Finding`s.
    """
    return _register("mast", id, severity, title, "mast", None)


def advice(rule_id, kinds):
    """
    _function_: `mast.crypto.rules.advice(rule_id, kinds)`

    Register the advice of a plugin for the findings of the rule
    `rule_id` on targets of `kinds`: a function of `(view, finding)`
    that returns the remediation, None to keep the rule's, or False when
    the finding does not apply to the product (TLS 1.3 off on a firmware
    that does not have it). It may also add to the message.
    """
    def decorate(function):
        for kind in kinds:
            ADVICE[(rule_id, kind)] = function
        return function
    return decorate


# The settings
# ============

_DEFAULTS = {
    ("expiry", "high_days"): 30,
    ("expiry", "medium_days"): 60,
    ("expiry", "low_days"): 90,
    ("keys", "rsa_min_bits"): 2048,
    ("credentials", "unused_days"): 180,
    ("exceptions", "max_days"): 365,
    ("score", "critical"): 40,
    ("score", "high"): 15,
    ("score", "medium"): 5,
    ("score", "low"): 1,
    ("score", "info"): 0,
    # NIST IR 8547: RSA and elliptic-curve signatures of 112-bit
    # security (RSA under 3072 bits) are deprecated after
    # deprecated_year, and all of them are disallowed after
    # disallowed_year. A finding grows in severity as the year comes
    # nearer: low within 2 * lead_years, medium within lead_years, high
    # after it.
    ("pqc", "deprecated_year"): 2030,
    ("pqc", "disallowed_year"): 2035,
    ("pqc", "lead_years"): 2,
    # A probe of a port is compared with a snapshot if it is at most
    # this many days older than the snapshot (or newer)
    ("pqc", "probe_max_age_days"): 8,
    # CNSA 2.0 (NSA): web servers and cloud services prefer it from
    # prefer_year, and use it only from exclusive_year
    ("cnsa", "prefer_year"): 2025,
    ("cnsa", "exclusive_year"): 2033,
}


@dataclass
class Settings(object):
    """
    _class_: `mast.crypto.rules.Settings`

    The thresholds of the rules, from `crypto.conf`, with the defaults
    of `_DEFAULTS` for what it does not say. `disabled` has qualified
    ids.
    """
    values: dict = field(default_factory=lambda: dict(_DEFAULTS))
    disabled: frozenset = frozenset()
    disabled_packs: frozenset = DEFAULT_DISABLED_PACKS

    def enabled(self, rule):
        return rule.id not in self.disabled and \
            rule.pack not in self.disabled_packs

    def get(self, section, option):
        return self.values[(section, option)]

    def weight(self, severity):
        return self.values.get(("score", severity), 0)


def settings():
    """
    _function_: `mast.crypto.rules.settings()`

    The `Settings` of `etc/default/crypto.conf` and
    `etc/local/crypto.conf`. A value that is not a whole number of 0 or
    more is ignored (the default stays) and logged.
    """
    from mast.config import get_config
    from mast.logging import make_logger
    config = get_config("crypto.conf")
    values = dict(_DEFAULTS)
    for (section, option), default in _DEFAULTS.items():
        if not config.has_option(section, option):
            continue
        text = config.get(section, option, raw=True).strip()
        try:
            number = int(text)
            if number < 0:
                raise ValueError(text)
        except ValueError:
            make_logger("mast.crypto").warning(
                "crypto.conf: [{}] {} = {!r} is not a whole number; using "
                "{}".format(section, option, text, default))
            continue
        values[(section, option)] = number
    disabled = frozenset()
    if config.has_option("rules", "disabled"):
        disabled = frozenset(
            rule_id for part in
            config.get("rules", "disabled", raw=True).split(",")
            if part.strip()
            for rule_id in _SPLIT.get(part.strip(), (qualified(part),)))
    packs = DEFAULT_DISABLED_PACKS
    if config.has_option("packs", "disabled"):
        packs = frozenset(
            part.strip() for part in
            config.get("packs", "disabled", raw=True).split(",")
            if part.strip())
    return Settings(values, disabled, packs)


_loaded = set()


def load():
    """
    _function_: `mast.crypto.rules.load()`

    Import the rules: those of core, and the `rule_packs` of each plugin
    that can be used. A rule of a plugin whose id does not start with
    its provider is refused (`ValueError`).
    """
    from mast import plugins
    packs = [("core", name) for name in _CORE_PACKS]
    for provider, manifest in sorted(plugins.manifests().items()):
        packs += [(provider, name) for name in manifest.rule_packs]
    for provider, name in packs:
        if name in _loaded:
            continue
        before = set(RULES)
        importlib.import_module(name)
        _loaded.add(name)
        for rule_id in set(RULES) - before:
            if RULES[rule_id].provider != provider:
                del RULES[rule_id]
                raise ValueError(
                    "The rule {} of {} does not start with {}.".format(
                        rule_id, name, provider))


# Before step 8b
_load = load


def snapshot_rules(settings, kind=None):
    """The snapshot rules that are on, and apply to `kind` (any kind if
    None)."""
    load()
    return [r for r in RULES.values()
            if r.kind == "snapshot" and settings.enabled(r)
            and (kind is None or r.applies(kind))]


def self_checks(settings):
    load()
    return [r for r in RULES.values()
            if r.kind == "mast" and settings.enabled(r)]


# What the rules look at
# ======================

class View(object):
    """
    _class_: `mast.crypto.rules.View`

    One snapshot, read from the database, for the snapshot rules:

    * `snapshot`: the `CryptoSnapshot`; `now` is when it was collected,
    `kind` the kind of its target (`datapower` for a snapshot from
    before step 8a), `firmware` (DataPower's).
    * `appliance_name`, `production` (the target is in a fleet marked
    production).
    * The normalized records, which the core rules read: `assets` (by
    id), `certificates`, `keys`, `tls` and `endpoints` (by the id of
    their asset), `links_from[id]` and `links_to[id]` (`(other_id,
    type)` of the relations).
    * The native records of DataPower, which only its rules read, until
    step 8c: `objects` (by id), `by_key` (by `(domain, class, name)`),
    `certs` (by the id of their object), `files`, `uses[id]` and
    `used_by[id]` (`(other_id, via)` of the edges).
    * `settings`: the `Settings`.
    * `unread_domains`: the scopes that could not be read, so what is
    in them is not known.
    * `probes`: the ports of the newest probe of the target (dicts with
    `host`, `port`, `probed_at` and the `result` of the probe), if it is
    at most `[pqc] probe_max_age_days` older than the snapshot.
    """

    def __init__(self, snapshot, objects=(), certs=(), files=(), edges=(),
                 appliance_name="", production=False, settings=None,
                 probes=None, assets=(), certificates=(), keys=(), tls=(),
                 endpoints=(), relations=()):
        self.snapshot = snapshot
        self.kind = getattr(snapshot, "kind", None) or "datapower"
        self.firmware = snapshot.firmware
        self.probes = list(probes or [])
        self.now = snapshot.collected_at
        if self.now is not None and self.now.tzinfo is None:
            self.now = self.now.replace(tzinfo=timezone.utc)
        self.appliance_name = appliance_name
        self.production = production
        self.settings = settings or Settings()
        # The normalized records
        self.assets = {a.id: a for a in assets}
        self.certificates = {c.asset_id: c for c in certificates}
        self.keys = {k.asset_id: k for k in keys}
        self.tls = {t.asset_id: t for t in tls}
        self.endpoints = {e.asset_id: e for e in endpoints}
        self.links_from = {}
        self.links_to = {}
        for relation in relations:
            self.links_from.setdefault(relation.source_id, []).append(
                (relation.target_id, relation.type))
            self.links_to.setdefault(relation.target_id, []).append(
                (relation.source_id, relation.type))
        # The native records of DataPower
        self.objects = {o.id: o for o in objects}
        self.by_key = {(o.domain, o.class_, o.name): o for o in objects}
        self.certs = {c.object_id: c for c in certs}
        self.files = list(files)
        self.uses = {}
        self.used_by = {}
        for edge in edges:
            self.uses.setdefault(edge.from_object_id, []).append(
                (edge.to_object_id, edge.via))
            self.used_by.setdefault(edge.to_object_id, []).append(
                (edge.from_object_id, edge.via))
        # A problem of a whole scope (a domain that could not be read)
        self.unread_domains = {
            p["scope"] for p in (snapshot.problems or [])
            if p.get("scope") and not p.get("object")}

    @classmethod
    def load(cls, snapshot_id, settings=None):
        """The `View` of the snapshot `snapshot_id` (None if there is
        none)."""
        from sqlalchemy import func, select

        from mast import registry
        from mast.crypto.models import (
            CryptoAsset, CryptoCertificate, CryptoEndpoint, CryptoKeyDetails,
            CryptoRelation, CryptoTLS)
        from mast.datapower.crypto.models import (
            CryptoCert, CryptoEdge, CryptoFile, CryptoObject,
            CryptoProbeResult, CryptoSnapshot)
        from mast.jobs import db
        with db.session(write=False) as session:
            snapshot = session.get(CryptoSnapshot, snapshot_id)
            if snapshot is None:
                return None

            def rows(model):
                return list(session.scalars(
                    select(model).where(model.snapshot_id == snapshot_id)))
            found = {name: rows(model) for name, model in (
                ("objects", CryptoObject), ("certs", CryptoCert),
                ("files", CryptoFile), ("edges", CryptoEdge),
                ("assets", CryptoAsset), ("certificates", CryptoCertificate),
                ("keys", CryptoKeyDetails), ("tls", CryptoTLS),
                ("endpoints", CryptoEndpoint),
                ("relations", CryptoRelation))}
            target_id = snapshot.appliance_id
            probes = {}
            oldest = _aware(snapshot.collected_at) - timedelta(
                days=(settings or Settings()).get("pqc", "probe_max_age_days"))
            newest = session.scalar(
                select(func.max(CryptoProbeResult.probed_at))
                .where(CryptoProbeResult.appliance_id == target_id))
            if newest is not None and _aware(newest) >= oldest:
                # The newest run of the probe of the target
                for row in session.scalars(
                        select(CryptoProbeResult)
                        .where(CryptoProbeResult.appliance_id == target_id)
                        .where(CryptoProbeResult.probed_at == newest)
                        .order_by(CryptoProbeResult.id)):
                    probes[(row.host, row.port)] = {
                        "host": row.host, "port": row.port,
                        "probed_at": _aware(row.probed_at),
                        "result": row.result or {}}
        name, production = "", False
        for target in registry.list_targets():
            if target.id == target_id:
                name = target.name
                production = _in_production(target)
                break
        return cls(snapshot, appliance_name=name, production=production,
                   settings=settings, probes=list(probes.values()), **found)

    # The normalized records

    def active(self, *roles):
        """The assets of `roles` (all if none) that are not disabled."""
        return [a for a in self.assets.values()
                if a.state != "disabled" and (not roles or a.role in roles)]

    def linked_to(self, asset, type=None):
        """The assets linked to `asset` (by a relation of `type`, if
        given)."""
        return [self.assets[i] for i, t in self.links_to.get(asset.id, ())
                if i in self.assets and (type is None or t == type)]

    def linked_from(self, asset, type=None):
        """The assets that `asset` is linked to."""
        return [self.assets[i] for i, t in self.links_from.get(asset.id, ())
                if i in self.assets and (type is None or t == type)]

    def label(self, asset):
        return "{} {}".format(asset.native_class or asset.role, asset.name)

    def describe_users(self, item, limit=3):
        """The assets (or, for a native object, the objects) that use
        `item`, in words."""
        if hasattr(item, "role"):
            users = sorted({self.label(u) for u in self.linked_to(item)})
        else:
            users = sorted({"{} {}".format(u.class_, u.name)
                            for u in self.users(item)})
        if not users:
            return "nothing in the configuration refers to it"
        text = ", ".join(users[:limit])
        if len(users) > limit:
            text += " and {} more".format(len(users) - limit)
        return "used by " + text

    def presented(self):
        """The ids of the certificates that an identity presents."""
        return {item.id for identity in self.active("identity")
                for item in self.linked_from(identity, "presents")
                if item.role == "certificate"}

    def asset_of(self, obj):
        """The asset of a native object of DataPower, or None."""
        if not hasattr(self, "_by_native"):
            self._by_native = {(a.scope, a.native_class, a.name): a
                               for a in self.assets.values()}
        return self._by_native.get((obj.domain, obj.class_, obj.name))

    def object_of(self, asset):
        """The native object of DataPower of an asset, or None."""
        return self.by_key.get((asset.scope, asset.native_class, asset.name))

    # The native records of DataPower

    def crypto(self, *classes):
        """The crypto and TLS objects (those with `attrs`) of `classes`
        (all if none) that are enabled and in the running
        configuration."""
        return [o for o in self.objects.values()
                if o.attrs is not None and o.running
                and o.admin_state != "disabled"
                and (not classes or o.class_ in classes)]

    def users(self, obj, via=None):
        """The objects that refer to `obj` (through `via`, if given)."""
        return [self.objects[i] for i, v in self.used_by.get(obj.id, ())
                if i in self.objects and (via is None or v == via)]


def _aware(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _in_production(target):
    from mast import registry
    production = {e.name for e in registry.fleet_list() if e.production}
    return any(name in production for name in target.fleets)


@dataclass
class Setup(object):
    """
    _class_: `mast.crypto.rules.Setup`

    The setup of MAST, for the self-checks: the registered
    `appliances`, the stored `credentials` (without secrets), `now` and
    the `settings`.
    """
    appliances: list
    credentials: list
    now: datetime
    settings: Settings

    @classmethod
    def load(cls, now=None, settings_=None):
        from mast import registry
        from mast.credentials import store
        return cls(registry.list_targets("datapower"),
                   store.list_credentials(),
                   now or datetime.now(timezone.utc), settings_ or settings())
