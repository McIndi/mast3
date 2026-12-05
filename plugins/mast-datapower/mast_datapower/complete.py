# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast_datapower.complete`

The names that the web UI offers as one types in a field about
appliances (`mast.web.complete`), from the detail of the last status
poll of each appliance that the user may read (`mast.status`): its
domains (`datapower.domain`) and the objects that were down
(`datapower.object`). Nothing logs in to an appliance; a field that
asks the appliances themselves (`configured:Domain`) still does, and
offers these while it cannot.
"""

__all__ = ["SOURCES"]


def _details(who, targets):
    from mast.status import readable_targets
    from mast.status import store
    readable = readable_targets(who)
    wanted = None if targets is None else {t.name for t in targets}
    return [row["detail"] or {} for row in store.statuses(
                readable=readable, kind="datapower")
            if wanted is None or row["target"] in wanted]


def domains(who, query, targets):
    return [d.get("name") for detail in _details(who, targets)
            for d in detail.get("domains") or []]


def objects(who, query, targets):
    return [o.get("name") for detail in _details(who, targets)
            for o in detail.get("objects_down") or []]


SOURCES = {"domain": domains, "object": objects}
