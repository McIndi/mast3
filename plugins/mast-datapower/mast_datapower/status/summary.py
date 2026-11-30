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
_module_: `mast_datapower.status.summary`

The status of the appliances in a few words, for the Targets page of
core (`mast.plugins.Manifest.status`): from the latest poll of
`mast datapower collect-status` (`status_latest`).
"""
from sqlalchemy import select

__all__ = ["summary"]


def summary(targets):
    """
    _function_: `mast_datapower.status.summary.summary(targets)`

    `{name: {collected_at, ok, summary, error}}` for each of `targets`
    (registered appliances) that was polled.
    """
    from mast.jobs import db

    from .models import StatusLatest
    by_id = {t.id: t.name for t in targets}
    found = {}
    if not by_id:
        return found
    with db.session(write=False) as session:
        for row in session.scalars(select(StatusLatest).where(
                StatusLatest.appliance_id.in_(list(by_id)))):
            parts = []
            if row.firmware:
                parts.append(row.firmware)
            if row.domains_total is not None:
                down = row.domains_down or 0
                parts.append("{} domain{}{}".format(
                    row.domains_total, "" if row.domains_total == 1 else "s",
                    ", {} down".format(down) if down else ""))
            if row.objects_down:
                parts.append("{} object{} down".format(
                    row.objects_down, "" if row.objects_down == 1 else "s"))
            if row.cpu_1m is not None:
                parts.append("CPU {:.0f}%".format(row.cpu_1m))
            found[by_id[row.appliance_id]] = {
                "collected_at": row.collected_at, "ok": row.ok,
                "summary": ", ".join(parts) or ("polled" if row.ok
                                                else "not reached"),
                "error": None if row.ok else (
                    "status: " + (row.error or "the poll failed"))}
    return found
