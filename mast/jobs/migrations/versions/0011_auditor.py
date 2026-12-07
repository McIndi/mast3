# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""Core revision 0011 (A3 of docs/design/mast-4.1.md): the group
`auditor`, with the permission sets `viewer` and `auditor`. An auditor
reads, exports and checks the audit trail (`mast audit`), reads every
job, and lists the users, groups, permission sets, credentials, tokens
and configuration, without being an admin.

A set or a group that is already called `auditor` is left alone. The
downgrade removes the set and the group if nobody changed the set."""
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

from mast.jobs.models import UTCDateTime

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None

NAME = "auditor"
DESCRIPTION = ("Read, export and check the audit trail; read every job; and "
               "list the users, groups, permission sets, credentials, tokens "
               "and configuration. With viewer, an auditor reads MAST "
               "without being an admin.")
RULES = [{"path": "mast/core/" + name, "allow": ["r", "x"]}
         for name in ("read-audit", "show-audit", "verify-audit",
                      "export-audit")] + [
    {"path": "mast/core/read-all-jobs", "allow": ["r"]}] + [
    {"path": "mast/core/" + name, "allow": ["x"]}
    for name in ("list-users", "list-tokens", "list-groups", "show-group",
                 "list-permission-sets", "show-permission-set",
                 "check-permission", "show-effective-permissions",
                 "list-credentials", "show-credential",
                 "list-credential-uses", "credential-audit", "list-config")]

_sets = sa.table("permission_sets", sa.column("id", sa.Integer),
                 sa.column("name", sa.String),
                 sa.column("description", sa.Text),
                 sa.column("rules", sa.JSON),
                 sa.column("updated_by", sa.String),
                 sa.column("updated_at", UTCDateTime))
_groups = sa.table("user_groups", sa.column("id", sa.Integer),
                   sa.column("name", sa.String),
                   sa.column("description", sa.Text))
_links = sa.table("group_permission_sets", sa.column("group_id", sa.Integer),
                  sa.column("set_id", sa.Integer))


def _id(connection, table, name):
    return connection.execute(sa.select(table.c.id).where(
        table.c.name == name)).scalar()


def upgrade():
    connection = op.get_bind()
    if _id(connection, _sets, NAME) is not None or \
            _id(connection, _groups, NAME) is not None:
        print("There is already a permission set or a group called auditor: "
              "it is left as it is. Give your auditors the rules of "
              "mast/core/read-audit and export-audit yourself.")
        return
    connection.execute(_sets.insert().values(
        name=NAME, description=DESCRIPTION, rules=RULES, updated_by="mast",
        updated_at=datetime.now(timezone.utc)))
    connection.execute(_groups.insert().values(name=NAME,
                                               description=DESCRIPTION))
    group = _id(connection, _groups, NAME)
    for name in ("viewer", NAME):
        found = _id(connection, _sets, name)
        if found is not None:
            connection.execute(_links.insert().values(group_id=group,
                                                      set_id=found))


def downgrade():
    connection = op.get_bind()
    found = connection.execute(sa.select(
        _sets.c.id, _sets.c.updated_by).where(_sets.c.name == NAME)).first()
    if found is None or found.updated_by != "mast":
        return
    group = _id(connection, _groups, NAME)
    if group is not None:
        connection.execute(_links.delete().where(_links.c.group_id == group))
        connection.execute(sa.table(
            "group_members", sa.column("group_id", sa.Integer)).delete()
            .where(sa.column("group_id") == group))
        connection.execute(_groups.delete().where(_groups.c.id == group))
    connection.execute(_links.delete().where(_links.c.set_id == found.id))
    connection.execute(_sets.delete().where(_sets.c.id == found.id))
