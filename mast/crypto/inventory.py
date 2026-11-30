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
_module_: `mast.crypto.inventory`

`mast crypto inventory`: read the cryptography of the targets, one
snapshot of each target at each run.

Each plugin declares its collectors in its manifest
(`mast.plugins.Collector`). The inventory is a parent job: for each
target it starts one child job, the command of the collector of the
target's kind (`datapower.collect-crypto`), under the identity of the
parent. The child reads the target and keeps a snapshot with core's
writer (`mast.crypto.writer`), which also runs the rules. A target whose
kind has no collector is reported, not left out.
"""
from pydantic import field_validator, model_validator
from sqlalchemy import func, select

from mast.cli import Option, Params, Table, say
from mast.plugins import COLLECT_CRYPTO
from mast.cli.results import stored_credential_name

from mast.crypto.cli import section as cli

__all__ = ["Inventory", "inventory", "collector_of", "child_params"]


class Inventory(Params):
    """
    _class_: `mast.crypto.inventory.Inventory`

    The options of `mast crypto inventory`. A collector takes those
    that it can use (`mast.plugins.Collector.params`).
    """
    targets: list[str] = Option(
        default_factory=list, short="a", widget="appliances", target=True,
        help="The registered targets and fleets to read. The default is "
             "every registered target that has a collector.")
    credentials: list[str] = Option(
        default_factory=list, short="c", widget="credentials", secret=True,
        help="username:password: one for all the targets, or one for each "
             "name, in their order (the members of a fleet share that of "
             "the fleet).")
    credential: str | None = Option(
        None, widget="stored_credential",
        help="The name of a stored credential, in place of --credentials. "
             "Run the inventory each day with a credential for collecting.")
    no_check_hostname: bool = Option(
        False, short="n",
        help="Turn off the checks of the TLS certificates of the targets, "
             "where the collector uses TLS. Not with a stored credential.")
    timeout: int = Option(
        60, short="t", help="The seconds to wait for one request.")
    scopes: list[str] = Option(
        default_factory=list, short="d",
        help="The scopes to read (the domains of DataPower). The default "
             "is every scope.")
    workers: int = Option(
        4, short="w", help="How many targets to read at the same time.")
    request_delay: float = Option(
        0.1, help="The seconds to wait between two requests to one target.")

    @model_validator(mode="before")
    @classmethod
    def _names(cls, data):
        """`appliances` and `domains` are the names of 3.x and of the
        first schedules of 4.0. With no targets: every registered target
        that has a collector."""
        if not isinstance(data, dict):
            return data
        data = dict(data)
        for old, new in (("appliances", "targets"), ("domains", "scopes")):
            if old in data:
                value = data.pop(old)
                if not data.get(new):
                    data[new] = value
        if not data.get("targets"):
            from mast import registry
            found = [t.name for t in registry.list_targets()
                     if collector_of(t) is not None]
            if not found:
                raise ValueError("there is no registered target that a "
                                 "collector can read; give the targets")
            data["targets"] = found
        return data

    @field_validator("workers")
    @classmethod
    def _at_least_one(cls, value):
        if value < 1:
            raise ValueError("must be 1 or more")
        return value

    @model_validator(mode="after")
    def _one_kind_of_credentials(self):
        if self.credential and self.credentials:
            raise ValueError("give either credentials or a stored "
                             "credential (credential), not both")
        if self.credential and self.no_check_hostname:
            raise ValueError("a stored credential is sent only to a target "
                             "whose certificate is checked; "
                             "no_check_hostname cannot be used with it")
        return self


def collector_of(target):
    """
    _function_: `mast.crypto.inventory.collector_of(target)`

    Return `(provider, mast.plugins.Collector)` of the collector of the
    `mast.registry.Target` `target`, or None: that of an extension of
    the target first, the last one added first, then that of its base
    kind.
    """
    from mast import plugins, registry
    base = set(plugins.lineage(target.kind))
    every = plugins.collectors()
    # An extension's own collector, or that of a kind between it and
    # the base kind: every extension before the base kind's collector
    for kind in reversed(registry.kinds_of(target)[1:]):
        for name in plugins.lineage(kind):
            if name in base:
                break
            for provider, collector in every:
                if name in collector.kinds:
                    return provider, collector
    return plugins.collector_of(target.kind)


def child_params(collector, target, options):
    """
    _function_: `mast.crypto.inventory.child_params(collector, target,
    options)`

    The parameters of the command of `collector` for the target named
    `target`. `options` are those of the inventory as a dict, with the
    `credentials` of this target only. A stored credential goes by its
    name, so that the child is checked as the parent was.
    """
    if collector.params:
        from mast import roots
        return roots.load(collector.params)(target, options)
    found = {"targets": [target]}
    if options.get("credential"):
        found["credential"] = options["credential"]
    else:
        found["credentials"] = list(options.get("credentials") or [])
    return found


def _options(params, credentials):
    found = params.model_dump()
    found["credentials"] = list(credentials)
    name = params.credential or stored_credential_name()
    if name:
        found["credential"] = name
        found["credentials"] = []
    return found


def _resolved(params):
    """The targets that `params.targets` stand for, in order and without
    repeats, as `(Target, credentials)`. A fleet stands for its members,
    which share the credentials given for it."""
    from mast import registry
    names = list(params.targets)
    credentials = list(params.credentials)
    paired = len(credentials) > 1 and len(credentials) == len(names)
    found, seen = [], set()
    for index, name in enumerate(names):
        for target in registry.resolve([name]):
            if target.name in seen:
                continue
            seen.add(target.name)
            found.append((target,
                          [credentials[index]] if paired else credentials))
    return found


def _snapshot(session, target, job_id, after):
    """The snapshot that the child kept: by its job, or else (no job)
    the newest of the target after the id `after`."""
    from mast.crypto.models import CryptoSnapshot
    query = select(CryptoSnapshot).where(
        CryptoSnapshot.target_id == target.id)
    if job_id is not None:
        query = query.where(CryptoSnapshot.job_id == job_id)
    else:
        query = query.where(CryptoSnapshot.id > after)
    return session.scalars(query.order_by(CryptoSnapshot.id.desc())).first()


def _last_id(target):
    from mast.crypto.models import CryptoSnapshot
    from mast.jobs import db
    with db.session(write=False) as session:
        return session.scalar(select(func.max(CryptoSnapshot.id)).where(
            CryptoSnapshot.target_id == target.id)) or 0


def _row(target, collector, status, job_id, error, after=0):
    """A row of the table: what the child kept."""
    from mast.crypto.models import CryptoAsset, CryptoFinding
    from mast.jobs import db
    with db.session(write=False) as session:
        snapshot = _snapshot(session, target, job_id, after)
        if snapshot is None:
            return [target.name, target.kind, collector.name, status,
                    job_id or "", "", "", "", "", error or ""]
        assets = session.scalar(select(func.count()).where(
            CryptoAsset.snapshot_id == snapshot.id))
        findings = session.scalar(select(func.count()).where(
            CryptoFinding.snapshot_id == snapshot.id))
        return [target.name, target.kind, collector.name, status,
                job_id or "", str(snapshot.id), snapshot.completeness or "",
                str(assets), str(findings),
                error or (snapshot.error or "")]


@cli.command("inventory", effect="read", needs=(COLLECT_CRYPTO,),
             id="crypto-inventory", group="inventory",
             exclusive=False, passive=True)
def inventory(params: Inventory):
    """Read the crypto inventory of the targets: their certificates,
keys, TLS profiles and listeners, and what uses them. No password or
key is kept. Each target is a child job, run by the collector of its
kind; a target whose kind has none is reported. With no targets, every
registered target that has a collector. Run it each day with a stored
credential for collecting."""
    from mast.jobs import queue, registry as commands
    from mast.jobs.runner import current_job, run_children
    rows, oks, children = [], [], []
    for target, credentials in _resolved(params):
        found = collector_of(target)
        if found is None:
            rows.append([target.name, target.kind, "", "no collector", "",
                         "", "", "", "",
                         "No installed plugin collects the crypto "
                         "inventory of a {} target".format(target.kind)])
            oks.append(False)
            continue
        _, collector = found
        children.append((len(rows), target, collector, child_params(
            collector, target.name, _options(params, credentials))))
        rows.append(None)
        oks.append(None)
    say("Reading {} target(s)".format(len(children)))
    if current_job() is None:
        # Not a job (a test, a script): read the targets here
        for index, target, collector, child in children:
            after = _last_id(target)
            error = None
            try:
                result = commands.resolve(collector.command).fn(**child)
                ok = all(result.outcomes()) if hasattr(
                    result, "outcomes") else True
            except Exception as exc:
                ok, error = False, str(exc).splitlines()[0][:200]
            rows[index] = _row(target, collector,
                               "succeeded" if ok else "failed", None, error,
                               after)
            oks[index] = ok
        return _Inventoried(rows, oks)
    by_command = {}
    for item in children:
        by_command.setdefault(item[2].command, []).append(item)
    for command, items in by_command.items():
        ids = run_children(command, [item[3] for item in items],
                           workers=params.workers)
        for (index, target, collector, _), child in zip(items, ids):
            info = queue.get(child)
            rows[index] = _row(
                target, collector, info.status, child,
                info.error.splitlines()[0][:200] if info.error else None)
            oks[index] = info.status == "succeeded"
    return _Inventoried(rows, oks)


class _Inventoried(Table):
    HEADER = ("Target", "Kind", "Collector", "Status", "Job", "Snapshot",
              "Completeness", "Assets", "Findings", "Error")

    def __init__(self, rows, oks):
        super().__init__(self.HEADER, rows)
        self._oks = oks

    def outcomes(self):
        return list(self._oks)
