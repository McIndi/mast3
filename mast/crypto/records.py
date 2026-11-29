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
_module_: `mast.crypto.records`

What a collector of the crypto inventory returns: a `Collected`, the
normalized records of one target that core, its rules and its exporter
understand, whatever the kind of the target
(`docs/design/mast-4.0-crypto.md`). Core's writer
(`mast.crypto.writer`) checks it and keeps it as one snapshot; a
collector never writes the tables itself.

* An `Asset` is one thing, with a `role` (`ROLES`). It is named within
the collected records by its `key`, which only has to be unique in one
`Collected`. Its native record (`native_class`, `native`) is kept as it
is: the plugin's own rules and pages read it, core does not. `native`
must not hold a secret.
* The details of an asset, one model for each role that has them:
`Certificate`, `Key`, `TLS` and `Endpoint`, each with the `asset` key.
* A `Relation` links two assets with a type (`RELATIONS`).
* A `Problem` is what could not be read: a `scope` (a DataPower domain,
a directory of a Linux host), the object if there is one, and why.

A fact that is not known is `None`, and the asset says which facts are
missing and why (`facts_missing`: `{fact: reason}`, a reason of
`MISSING`), so that a rule can tell "no" from "not known".
"""
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

__all__ = ["ROLES", "RELATIONS", "STATES", "MISSING", "SOURCES",
           "COMPLETE", "PARTIAL", "FAILED", "Asset", "Certificate", "Key",
           "TLS", "Endpoint", "Relation", "Problem", "Collected",
           "DETAILS"]

# What an asset is
ROLES = ("certificate", "private-key", "secret-key", "identity",
         "trust-store", "password", "tls-server", "tls-client", "listener",
         "service", "file")

# How two assets are linked: a listener uses a profile, a profile
# presents an identity and trusts a trust store, an identity presents
# its certificate and contains its key and CA certificates, a trust
# store contains certificates, a certificate signs another, a
# certificate or a key is stored in a file, a service uses a file
RELATIONS = ("uses", "presents", "trusts", "contains", "signs", "stored-in")

STATES = ("enabled", "disabled", "up", "down", "unknown")

# Why a fact is not known. `not collected` is on purpose: it raises no
# finding (it only shows in the snapshot)
MISSING = ("unsupported", "unavailable", "not collected")

# Where a fact comes from
SOURCES = ("configured", "observed")

# How complete a snapshot is. One that is not complete is never shown
# as a clean posture.
COMPLETE, PARTIAL, FAILED = "complete", "partial", "failed"

# The model of the details of each role that has them
DETAILS = {"certificate": "certificates", "private-key": "keys",
           "secret-key": "keys", "tls-server": "tls", "tls-client": "tls",
           "listener": "endpoints"}


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Asset(_Record):
    """
    _class_: `mast.crypto.records.Asset`

    One thing of the inventory: `key` (unique in its `Collected`),
    `role` (`ROLES`), `scope` (a DataPower domain, or `""`), `name`,
    `state` (`STATES`) and the reason of a state that is not `up` or
    `enabled`, `facts_missing`, and its native record.
    """
    key: str = Field(min_length=1, max_length=800)
    role: str
    scope: str = Field(default="", max_length=128)
    name: str = Field(min_length=1, max_length=512)
    state: str = "unknown"
    state_reason: str | None = None
    facts_missing: dict[str, str] = Field(default_factory=dict)
    native_class: str | None = Field(default=None, max_length=128)
    native: dict | None = None

    @model_validator(mode="after")
    def _known(self):
        if self.role not in ROLES:
            raise ValueError("{!r} is not a role: one of {}".format(
                self.role, ", ".join(ROLES)))
        if self.state not in STATES:
            raise ValueError("{!r} is not a state: one of {}".format(
                self.state, ", ".join(STATES)))
        for fact, reason in self.facts_missing.items():
            if reason not in MISSING:
                raise ValueError(
                    "{!r} is not a reason why {} is missing: one of {}".format(
                        reason, fact, ", ".join(MISSING)))
        return self


class Certificate(_Record):
    """
    _class_: `mast.crypto.records.Certificate`

    A parsed certificate (an asset of the role `certificate`).
    """
    asset: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    subject: str | None = None
    issuer: str | None = None
    serial: str | None = Field(default=None, max_length=128)
    sig_alg: str | None = Field(default=None, max_length=64)
    key_alg: str | None = Field(default=None, max_length=64)
    key_bits: int | None = None
    curve: str | None = Field(default=None, max_length=64)
    not_before: datetime | None = None
    not_after: datetime | None = None
    sans: list[str] | None = None
    self_signed: bool | None = None


class Key(_Record):
    """
    _class_: `mast.crypto.records.Key`

    A key (`private-key` or `secret-key`): its algorithm and size or
    curve when they are known, where it lives (`file`, `hsm`,
    `unknown`), and the certificate (an asset key) whose public key it
    is, if known. A key file that is not read (a Linux host) has its
    `path`, `owner`, `group`, `mode` (octal text, `0600`) and `size`,
    which a rule judges without the contents.
    """
    asset: str
    algorithm: str | None = Field(default=None, max_length=64)
    bits: int | None = None
    curve: str | None = Field(default=None, max_length=64)
    location: str = "unknown"
    certificate: str | None = None
    path: str | None = Field(default=None, max_length=1024)
    owner: str | None = Field(default=None, max_length=128)
    group: str | None = Field(default=None, max_length=128)
    mode: str | None = Field(default=None, pattern=r"^[0-7]{3,4}$")
    size: int | None = None

    @model_validator(mode="after")
    def _location(self):
        if self.location not in ("file", "hsm", "unknown"):
            raise ValueError("{!r} is not where a key lives: file, hsm or "
                             "unknown".format(self.location))
        return self


class TLS(_Record):
    """
    _class_: `mast.crypto.records.TLS`

    What a `tls-server` or `tls-client` can negotiate: the protocol
    versions (`TLSv1.2`, `TLSv1.3`), the cipher suites (IANA names),
    the key-exchange groups, the signature algorithms, and whether the
    peer is authenticated. `None` is not known. The product's
    interpretation (DataPower's firmware and `KEMAlgs`) is done by the
    collector. `source` says where the facts come from (`SOURCES`).
    """
    asset: str
    protocols: list[str] | None = None
    ciphers: list[str] | None = None
    groups: list[str] | None = None
    signature_algorithms: list[str] | None = None
    peer_authenticated: bool | None = None
    source: str = "configured"

    @model_validator(mode="after")
    def _source(self):
        if self.source not in SOURCES:
            raise ValueError("{!r} is not a source: one of {}".format(
                self.source, ", ".join(SOURCES)))
        return self


class Endpoint(_Record):
    """
    _class_: `mast.crypto.records.Endpoint`

    Where a `listener` listens: `address` (`0.0.0.0` for every one),
    `port`, and the `tls-server` (an asset key) that it uses, if any.
    """
    asset: str
    address: str | None = Field(default=None, max_length=255)
    port: int | None = Field(default=None, ge=0, le=65535)
    tls: str | None = None


class Relation(_Record):
    """
    _class_: `mast.crypto.records.Relation`

    `source` is linked to `target` (both asset keys) by `type`
    (`RELATIONS`). `via` is the native element that links them
    (DataPower's `Idcred`), if any.
    """
    source: str
    target: str
    type: str
    via: str | None = Field(default=None, max_length=128)

    @model_validator(mode="after")
    def _type(self):
        if self.type not in RELATIONS:
            raise ValueError("{!r} is not a relation: one of {}".format(
                self.type, ", ".join(RELATIONS)))
        return self


class Problem(_Record):
    """
    _class_: `mast.crypto.records.Problem`

    What could not be read: its `scope`, the object if any, and why.
    """
    scope: str = ""
    object: str | None = None
    reason: str


class Collected(_Record):
    """
    _class_: `mast.crypto.records.Collected`

    What a collector read on one target. `kind` is the kind of the
    target, `collector` is `provider.name` (`datapower.config`) and
    `collector_version` the version of its plugin. `facts` are facts of
    the target itself (DataPower's firmware), for the snapshot.

    Checked when it is made: the asset keys are unique, every detail,
    endpoint and relation names an asset that is there, and a detail
    belongs to an asset of its role.
    """
    kind: str = Field(min_length=1, max_length=64)
    collector: str = Field(pattern=r"^[a-z][a-z0-9-]*\.[a-z][a-z0-9-]*$")
    collector_version: str | None = Field(default=None, max_length=64)
    started_at: datetime | None = None
    collected_at: datetime | None = None
    facts: dict = Field(default_factory=dict)
    assets: list[Asset] = Field(default_factory=list)
    certificates: list[Certificate] = Field(default_factory=list)
    keys: list[Key] = Field(default_factory=list)
    tls: list[TLS] = Field(default_factory=list)
    endpoints: list[Endpoint] = Field(default_factory=list)
    relations: list[Relation] = Field(default_factory=list)
    problems: list[Problem] = Field(default_factory=list)

    @model_validator(mode="after")
    def _consistent(self):
        roles = {}
        for asset in self.assets:
            if asset.key in roles:
                raise ValueError("Two assets have the key {!r}".format(
                    asset.key))
            roles[asset.key] = asset.role
        for name in ("certificates", "keys", "tls", "endpoints"):
            seen = set()
            for detail in getattr(self, name):
                role = roles.get(detail.asset)
                if role is None:
                    raise ValueError("{} names the asset {!r}, which is "
                                     "not there".format(name, detail.asset))
                if DETAILS.get(role) != name:
                    raise ValueError(
                        "The asset {!r} is a {}; it has no {}".format(
                            detail.asset, role, name))
                if detail.asset in seen:
                    raise ValueError("The asset {!r} has two {}".format(
                        detail.asset, name))
                seen.add(detail.asset)
        for key in self.keys:
            if key.certificate is not None and \
                    roles.get(key.certificate) != "certificate":
                raise ValueError("The key {!r} names {!r}, which is not a "
                                 "certificate".format(key.asset,
                                                      key.certificate))
        for endpoint in self.endpoints:
            if endpoint.tls is not None and \
                    roles.get(endpoint.tls) != "tls-server":
                raise ValueError("The listener {!r} uses {!r}, which is not "
                                 "a tls-server".format(endpoint.asset,
                                                       endpoint.tls))
        for relation in self.relations:
            for end in (relation.source, relation.target):
                if end not in roles:
                    raise ValueError(
                        "A relation names the asset {!r}, which is not "
                        "there".format(end))
        return self

    def completeness(self):
        """`complete`, or `partial` if something could not be read."""
        return PARTIAL if self.problems else COMPLETE
