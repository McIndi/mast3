# -*- coding: utf-8 -*-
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
_module_: `mast.datapower.status.retention`

What the retention of core (`mast.jobs.retention`) deletes of the tables
of the status of the appliances, the plugin's own: the samples of each
poll (`status_samples_days`) and the hourly and daily rollups
(`status_hourly_days`, `status_daily_days`), after the daily rollups
of the days that ended are made. The manifest names it
(`Manifest.retention`).
"""
from sqlalchemy import delete, func, select

from mast.jobs import db
from mast.datapower.status import store
from mast.datapower.status.models import DAY, HOUR, StatusRollup, StatusSample

__all__ = ["prune", "RULES"]

# The rules of [retention] in jobs.conf that this prunes
RULES = ("status_samples_days", "status_hourly_days", "status_daily_days")


def prune(now, dry_run, cutoff, batch):
    """
    _function_: `mast.datapower.status.retention.prune(now, dry_run,
    cutoff, batch)`

    Delete the old status, and return `{rule: how many}`. `cutoff(rule)`
    is the time before which a rule deletes, or None if it keeps for
    ever. With `dry_run`, only count. `batch` rows at most are deleted
    in one transaction.
    """
    counts = {}
    if not dry_run:
        store.roll_up_days(now)
    before = cutoff("status_samples_days")
    if before is not None:
        counted = 0
        while True:
            with db.session() as session:
                ids = list(session.scalars(
                    select(StatusSample.id)
                    .where(StatusSample.collected_at < before)
                    .order_by(StatusSample.id).limit(batch)
                    .offset(counted if dry_run else 0)))
                if ids and not dry_run:
                    session.execute(delete(StatusSample).where(
                        StatusSample.id.in_(ids)))
                counted += len(ids)
            if len(ids) < batch:
                break
        counts["status_samples_days"] = counted
    # There are few rollups (24 an appliance a day): one statement
    for rule, period in (("status_hourly_days", HOUR),
                         ("status_daily_days", DAY)):
        before = cutoff(rule)
        if before is None:
            continue
        where = (StatusRollup.period == period, StatusRollup.start < before)
        with db.session() as session:
            if dry_run:
                counts[rule] = session.scalar(
                    select(func.count()).select_from(StatusRollup)
                    .where(*where))
            else:
                counts[rule] = session.execute(
                    delete(StatusRollup).where(*where)).rowcount
    return counts
