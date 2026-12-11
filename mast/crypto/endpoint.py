# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.crypto.endpoint`

Core's collector of the crypto inventory for an `endpoint` target (a
TCP or TLS port that belongs to no plugin): `mast crypto
collect-endpoint`. It needs no credential. It connects to the port of
the target as a TLS client and keeps, as one snapshot:

* the listener and its TLS server, with the protocols (TLS 1.0 to 1.3)
and the key-exchange groups (the hybrid PQC groups, and the classical
ones) that the server accepts, offered one by one as in `mast crypto
probe`; the cipher suites are not collected (one handshake shows only
the one that it negotiates);
* each certificate that the server sends, with the server presenting
the first and each one signing the one before it.

It also keeps the probe of the port (as `mast crypto probe` does), and
then runs the posture rules, so that the findings show at once. A port
that does not answer, or that speaks no TLS, is a snapshot that failed
with the reason.
"""
from datetime import datetime, timezone

from pydantic import field_validator

from mast.cli import Option, Params, Table, say

from mast.crypto.cli import section as cli

__all__ = ["collect", "collect_endpoint", "child_params", "COLLECTOR"]

COLLECTOR = "core.tls-endpoint"
_PROTOCOLS = ("TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")
_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
           "MLKEM768", "classical")


def _now():
    return datetime.now(timezone.utc)


def child_params(target, options):
    """
    _function_: `mast.crypto.endpoint.child_params(target, options)`

    The parameters of `core.crypto-collect-endpoint` for the target named
    `target` of an inventory with the options `options`: no credential.
    """
    timeout = options.get("timeout") or 10
    return {"targets": [target], "timeout": min(int(timeout), 30)}


def _accepted(offers, names):
    """The names that the server accepted, or None if one of them could
    not be tried (then the list would say less than it seems)."""
    if any(offers.get(name) is None for name in names):
        return None
    return [name for name in names if offers.get(name)]


def collect(target, timeout=10):
    """
    _function_: `mast.crypto.endpoint.collect(target, timeout=10)`

    Read the TLS of the `endpoint` target `target` (a
    `mast.registry.Target`) and return `(collected, probe)`: what was
    read as a `mast.crypto.records.Collected` dict, and the result of
    `mast.crypto.probe.probe_port`. Raises `ValueError` for a target
    without a port, `OSError` for a port that does not answer and
    `ssl.SSLError` for one that speaks no TLS that a client accepts.
    """
    from mast.crypto.certificates import parse
    from mast.crypto.probe import check_endpoint, handshake, probe_port
    from mast import __version__
    host = target.address
    try:
        port = int(target.attr("port"))
    except (TypeError, ValueError):
        raise ValueError("{} has no port".format(target.name))
    # Its name may resolve to another address now: checked again, and
    # the connections go to the addresses that were checked
    addresses = check_endpoint(host, port)
    started = _now()
    answer = handshake(host, port, timeout=timeout, address=addresses)
    probe = probe_port(host, port, timeout=timeout, address=addresses)
    offers = probe.get("offers") or {}
    label = "{}:{}".format(host, port)
    native = {"host": host, "port": port}
    listener, server = "listener:" + label, "tls:" + label
    protocols = _accepted(offers, _PROTOCOLS)
    groups = _accepted(offers, _GROUPS)
    missing = {"ciphers": "not collected"}
    if protocols is None:
        missing["protocols"] = "unavailable"
    if groups is None:
        missing["groups"] = "unavailable"
    assets = [
        {"key": listener, "role": "listener", "scope": "", "name": label,
         "state": "up", "native_class": "tls-listener", "native": native},
        {"key": server, "role": "tls-server", "scope": "", "name": label,
         "state": "up", "facts_missing": missing,
         "native_class": "tls-server", "native": dict(native, negotiated={
             "protocol": answer.get("protocol"),
             "cipher": answer.get("cipher"),
             "group": answer.get("group")}, notes=probe.get("notes") or {})}]
    certificates, relations, problems = [], [
        {"source": listener, "target": server, "type": "uses"}], []
    previous = None
    for index, der in enumerate(answer.get("chain") or []):
        try:
            facts = parse(der)
        except Exception as exc:
            problems.append({"scope": "", "object": label, "reason": (
                "certificate {} of the chain cannot be read: {}".format(
                    index + 1, exc))[:500]})
            continue
        key = "cert:{}:{}".format(index, facts["sha256"])
        assets.append({
            "key": key, "role": "certificate", "scope": "",
            "name": facts.get("subject") or facts["sha256"][:16],
            "state": "enabled", "native_class": "observed",
            "native": {"seen_on": label, "position": index + 1}})
        certificates.append(dict({k: facts.get(k) for k in (
            "sha256", "subject", "issuer", "serial", "sig_alg", "key_alg",
            "key_bits", "curve", "not_before", "not_after", "sans",
            "self_signed")}, asset=key))
        if previous is None:
            relations.append({"source": server, "target": key,
                              "type": "presents"})
        else:
            relations.append({"source": key, "target": previous,
                              "type": "signs"})
        previous = key
    collected = {
        "kind": "endpoint", "collector": COLLECTOR,
        "collector_version": __version__,
        "started_at": started, "collected_at": _now(),
        "facts": {"method": "tls", "python": probe.get("python"),
                  "openssl": probe.get("openssl")},
        "assets": assets, "certificates": certificates, "keys": [],
        "tls": [{"asset": server, "protocols": protocols, "groups": groups,
                 "source": "observed"}],
        "endpoints": [{"asset": listener, "address": host, "port": port,
                       "tls": server}],
        "relations": relations, "problems": problems}
    return collected, probe


class CollectEndpoint(Params):
    targets: list[str] = Option(
        default_factory=list, short="a", target=True,
        help="The registered endpoint targets (or fleets of them) to read. "
             "The default is every endpoint target that you may read, as "
             "they are when it runs (a daily schedule reads one added "
             "later too).")
    timeout: int = Option(10, help="The seconds to wait for each handshake.")

    @field_validator("timeout")
    @classmethod
    def _at_least_one(cls, value):
        if value < 1:
            raise ValueError("must be 1 or more")
        return value


def _allowed_endpoints(job_id):
    """Every endpoint target, for a job that names none: those on which
    the principal of the job may run this command. The job was checked
    with no target, which a rule scoped to one target allows too."""
    from mast import registry
    found = [t for t in registry.list_targets() if t.kind == "endpoint"]
    if job_id is None:
        return found
    from mast.jobs import queue
    from mast.jobs.auth import job_principal, may
    info = queue.get(job_id)
    who = job_principal(info.submitted_by, info.run_as)
    allowed = [t for t in found
               if may(who, "submit", command="core.crypto-collect-endpoint",
                      targets=[t.name])]
    if len(allowed) < len(found):
        say("{} of the {} endpoint targets are left out: {} may not read "
            "them.".format(len(found) - len(allowed), len(found), who.name))
    return allowed


@cli.command("collect-endpoint", effect="read", targets=("endpoint",),
             id="crypto-collect-endpoint", group="inventory",
             exclusive=False, passive=True)
def collect_endpoint(params: CollectEndpoint):
    """Read the crypto inventory of endpoint targets as a TLS client and
keep it as a snapshot: the protocols and the key-exchange groups (the
hybrid PQC groups too) that the port accepts, and the certificates that
it sends. Needs no credential. mast crypto inventory runs this for each
endpoint target. The group checks need Python 3.15."""
    from mast import registry
    from mast.crypto import writer
    from mast.crypto.posture import evaluate
    from mast.crypto.probe import save
    from mast.jobs.runner import current_job
    job_id = current_job()
    rows = []
    found = registry.resolve(params.targets) if params.targets else \
        _allowed_endpoints(job_id)
    if not found:
        say("There is no endpoint target to read.")
    for target in found:
        if target.kind != "endpoint":
            rows.append([target.name, "", "", "", "",
                         "not an endpoint target ({})".format(target.kind)])
            continue
        say("Reading the TLS of {}".format(target.name))
        collected, probe, error = None, None, None
        try:
            collected, probe = collect(target, params.timeout)
        except Exception as exc:
            error = "{}: {}".format(type(exc).__name__, exc).splitlines()[0]
            error = error[:300]
        snapshot = writer.write(target.id, collected, job_id=job_id,
                                error=error, kind="endpoint",
                                collector=COLLECTOR, at=_now())
        findings = ""
        if error is None:
            save(target.id, snapshot, target.address,
                 int(target.attr("port")), probe, _now(), job_id=job_id)
            try:
                findings = str(evaluate(snapshot))
            except Exception as exc:
                say("Could not run the posture rules: {}".format(exc))
        rows.append([target.name, str(snapshot),
                     str(len((collected or {}).get("assets", []))),
                     str(len((collected or {}).get("problems", []))),
                     findings, error or ""])
    return _Rows(rows)


class _Rows(Table):
    HEADER = ("target", "snapshot", "assets", "problems", "findings",
              "problem")

    def __init__(self, rows):
        super().__init__(self.HEADER, rows)
        self._oks = [not row[5] for row in rows]

    def outcomes(self):
        return list(self._oks)
