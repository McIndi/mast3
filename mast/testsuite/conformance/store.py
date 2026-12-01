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
_module_: `mast.testsuite.conformance.store`

The readings of the conformance plugin's devices: what `get-status`
keeps, the status of the Targets page (`summary`) and the retention of
its table (`prune`).
"""
from datetime import datetime, timezone

from sqlalchemy import delete, func, select

__all__ = ["keep", "summary", "prune", "RULE"]

# The rule of [retention] in jobs.conf that `prune` uses
RULE = "conformance_readings_days"


def keep(target, ok, summary, at=None):
    """Keep a reading of `target` (a `mast.registry.Target`)."""
    from mast.jobs import db
    from mast.testsuite.conformance.models import Reading
    with db.session() as session:
        session.add(Reading(
            device_id=target.id, ok=ok, summary=summary,
            collected_at=at or datetime.now(timezone.utc)))


def summary(targets):
    """`{name: {collected_at, ok, summary, error}}` of the newest reading
    of each of `targets` that has one."""
    from mast.jobs import db
    from mast.testsuite.conformance.models import Reading
    by_id = {t.id: t.name for t in targets}
    found = {}
    if not by_id:
        return found
    with db.session(write=False) as session:
        for row in session.scalars(select(Reading).where(
                Reading.device_id.in_(list(by_id)))
                .order_by(Reading.collected_at)):
            found[by_id[row.device_id]] = {
                "collected_at": row.collected_at, "ok": row.ok,
                "summary": row.summary or "",
                "error": None if row.ok else "status: " + (row.summary or "")}
    return found


def prune(now, dry_run, cutoff, batch):
    """Delete the readings older than the rule `RULE`."""
    from mast.jobs import db
    from mast.testsuite.conformance.models import Reading
    before = cutoff(RULE)
    if before is None:
        return {}
    where = Reading.collected_at < before
    with db.session() as session:
        count = session.scalar(select(func.count()).where(where)
                               .select_from(Reading))
        if not dry_run:
            session.execute(delete(Reading).where(where))
    return {RULE: count}
