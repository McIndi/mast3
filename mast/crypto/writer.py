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
_module_: `mast.crypto.writer`

Core's snapshot writer: it keeps what a collector read on one target
(a `mast.crypto.records.Collected`) as one snapshot, in one transaction,
and sets how complete it is. A collector never writes the tables.
"""
from datetime import datetime, timezone

from mast.crypto.records import COMPLETE, FAILED, PARTIAL, Collected

__all__ = ["write"]


def _now():
    return datetime.now(timezone.utc)


def write(target_id, collected, job_id=None, error=None, kind=None,
          collector=None, at=None, also=None):
    """
    _function_: `mast.crypto.writer.write(target_id, collected,
    job_id=None, error=None, kind=None, collector=None, at=None,
    also=None)`

    Keep one snapshot of the target `target_id` and return its id.
    `collected` is a `Collected` (or a dict of one, which is checked
    here), or `None` if the collection failed with `error`; `kind` and
    `collector` then name what failed. `at` is when it was collected,
    if `collected` does not say (default: now). The snapshot is `failed` with an
    error, `partial` if something could not be read, else `complete`.

    `also`, if given, is called with `(session, snapshot_id, ids)`
    (`ids`: the row of each asset by its key) in the same transaction,
    so that the DataPower collector can keep its older records with the
    snapshot until step 8c.
    """
    from mast.datapower.crypto.models import CryptoSnapshot
    from mast.jobs import db
    from mast.crypto.models import (
        CryptoAsset, CryptoCertificate, CryptoEndpoint, CryptoKeyDetails,
        CryptoRelation, CryptoTLS)
    if collected is not None and not isinstance(collected, Collected):
        collected = Collected.model_validate(collected)
    if collected is None and error is None:
        raise ValueError("A snapshot needs what was collected or an error")
    now = at or _now()
    with db.session() as session:
        if collected is None:
            snapshot = CryptoSnapshot(
                appliance_id=target_id, job_id=job_id, collected_at=now,
                ok=False, error=error, kind=kind, collector=collector,
                completeness=FAILED)
            session.add(snapshot)
            session.flush()
            if also is not None:
                also(session, snapshot.id, {})
            return snapshot.id
        facts = dict(collected.facts)
        snapshot = CryptoSnapshot(
            appliance_id=target_id, job_id=job_id,
            collected_at=collected.collected_at or now,
            started_at=collected.started_at,
            firmware=facts.get("firmware"), spec_file=facts.get("spec_file"),
            method=facts.get("method"), ok=error is None, error=error,
            problems=[p.model_dump() for p in collected.problems] or None,
            kind=collected.kind, collector=collected.collector,
            collector_version=collected.collector_version,
            completeness=FAILED if error is not None else (
                PARTIAL if collected.problems else COMPLETE),
            facts=facts or None)
        session.add(snapshot)
        session.flush()
        ids = {}
        for asset in collected.assets:
            row = CryptoAsset(
                snapshot_id=snapshot.id, role=asset.role, scope=asset.scope,
                name=asset.name, state=asset.state,
                state_reason=asset.state_reason,
                facts_missing=asset.facts_missing or None,
                native_class=asset.native_class, native=asset.native)
            session.add(row)
            session.flush()
            ids[asset.key] = row.id
        for item in collected.certificates:
            session.add(CryptoCertificate(
                snapshot_id=snapshot.id, asset_id=ids[item.asset],
                **item.model_dump(exclude={"asset"})))
        for item in collected.keys:
            values = item.model_dump(exclude={"asset", "certificate"})
            session.add(CryptoKeyDetails(
                snapshot_id=snapshot.id, asset_id=ids[item.asset],
                certificate_id=ids.get(item.certificate), **values))
        for item in collected.tls:
            session.add(CryptoTLS(
                snapshot_id=snapshot.id, asset_id=ids[item.asset],
                **item.model_dump(exclude={"asset"})))
        for item in collected.endpoints:
            session.add(CryptoEndpoint(
                snapshot_id=snapshot.id, asset_id=ids[item.asset],
                address=item.address, port=item.port,
                tls_id=ids.get(item.tls)))
        seen = set()
        for item in collected.relations:
            link = (item.source, item.target, item.type, item.via)
            if link in seen:
                continue
            seen.add(link)
            session.add(CryptoRelation(
                snapshot_id=snapshot.id, source_id=ids[item.source],
                target_id=ids[item.target], type=item.type, via=item.via))
        if also is not None:
            session.flush()
            also(session, snapshot.id, ids)
        return snapshot.id
