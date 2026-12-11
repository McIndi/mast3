# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.backups`

The backups that MAST keeps, so that they can be found and restored.

A backup command of a plugin calls `record()` for each file that it
writes. The page of a target lists them (Backups), each with Download
and Restore: Restore opens the `restore` task of the kind
(`mast.plugins.Task`) with the backup chosen on the server.

A backup holds secrets (keys, configuration). A user sees one only if
they may run the command that took it on its target.
"""
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select

from mast.config import MAST_HOME
from mast.jobs import db
from mast.logging import make_logger

__all__ = ["Backup", "UnknownBackup", "record", "list_for", "of_job", "get",
           "restore_task", "restore_values", "TOKEN_PREFIX"]

# The value of an upload option that names a kept backup, in place of the
# token of an upload (`backup:12`)
TOKEN_PREFIX = "backup:"


class UnknownBackup(LookupError):
    """There is no such backup, its file is gone, or the user may not
    see it."""


@dataclass(frozen=True)
class Backup(object):
    """
    _class_: `mast.backups.Backup`

    A backup that MAST keeps. `path` is absolute. `values` are what its
    restore command needs besides the file.
    """
    id: int
    target: str
    command: str
    job_id: str | None
    path: str
    size: int
    taken_at: datetime
    label: str = ""
    values: dict = field(default_factory=dict)

    @property
    def name(self):
        return os.path.basename(self.path)

    def json(self):
        return {"id": self.id, "target": self.target,
                "command": self.command, "job": self.job_id,
                "name": self.name, "size": self.size,
                "taken_at": self.taken_at.isoformat(), "label": self.label,
                "values": dict(self.values)}


def _now():
    return datetime.now(timezone.utc)


def _stored(path):
    path = os.path.realpath(path)
    home = os.path.realpath(MAST_HOME)
    if path.startswith(home + os.sep):
        return os.path.relpath(path, home)
    return path


def _absolute(path):
    return path if os.path.isabs(path) else os.path.join(MAST_HOME, path)


def record(target, path, command, label="", values=None):
    """
    _function_: `mast.backups.record(target, path, command, label="",
    values=None)`

    Keep a backup that a command wrote, and return its id (None if it
    could not be kept: the backup itself is not lost, and the reason is
    logged).

    Parameters:

    * `target`: The name of the target that it is of.
    * `path`: The file that the command wrote.
    * `command`: The id of the command that took it
    (`datapower.normal-backup`).
    * `label`: What it holds, for people (`domains default, mydomain`).
    * `values`: The values of the options of the `restore` task of the
    kind that restoring it needs, besides the file
    (`{"Domain": "mydomain"}`). The Restore button fills them in.

    In a job, the backup is of that job.
    """
    from mast import audit, registry
    from mast.backups.models import BackupRecord
    try:
        found = registry.get(target)
        size = os.path.getsize(path)
        with db.session() as session:
            row = BackupRecord(
                target_id=found.id, target=found.name, command=command,
                job_id=audit.actor().job, path=_stored(path), size=size,
                taken_at=_now(), label=label or "",
                values=dict(values or {}))
            session.add(row)
            session.flush()
            return row.id
    except Exception as exc:
        make_logger("mast.backups").warning(
            "The backup {} of {} is not kept in the list of backups: "
            "{!r}".format(path, target, exc))
        return None


def _view(row, name):
    return Backup(id=row.id, target=name, command=row.command,
                  job_id=row.job_id, path=_absolute(row.path),
                  size=row.size, taken_at=row.taken_at, label=row.label,
                  values=dict(row.values or {}))


def _may_see(user, backup):
    if user is None:
        return True
    from mast import permissions
    try:
        return all(d.allowed for d in permissions.check_command(
            user, backup.command, [backup.target]))
    except Exception:
        return False


def list_for(target, user=None):
    """
    _function_: `mast.backups.list_for(target, user=None)`

    Return the backups of the target called `target` whose file is still
    there, the newest first. With `user`, only those that the user may
    see (they may run the command that took it on the target).
    """
    from mast import registry
    from mast.backups.models import BackupRecord
    found = registry.by_name(target)
    if found is None:
        return []
    with db.session(write=False) as session:
        rows = list(session.scalars(
            select(BackupRecord).where(BackupRecord.target_id == found.id)
            .order_by(BackupRecord.taken_at.desc(), BackupRecord.id.desc())))
    backups = [_view(row, found.name) for row in rows]
    return [b for b in backups
            if os.path.isfile(b.path) and _may_see(user, b)]


def of_job(job_id, user=None):
    """
    _function_: `mast.backups.of_job(job_id, user=None)`

    Return the backups that the job `job_id` took whose target and file
    are still there, as `list_for` does.
    """
    from mast import registry
    from mast.backups.models import BackupRecord
    with db.session(write=False) as session:
        rows = list(session.scalars(
            select(BackupRecord).where(BackupRecord.job_id == job_id)
            .order_by(BackupRecord.id)))
    found = []
    for row in rows:
        target = registry.by_id(row.target_id)
        if target is not None:
            found.append(_view(row, target.name))
    return [b for b in found
            if os.path.isfile(b.path) and _may_see(user, b)]


def get(backup_id, user=None):
    """
    _function_: `mast.backups.get(backup_id, user=None)`

    Return the backup with the id `backup_id`. Raises `UnknownBackup` if
    there is none, its target or its file is gone, or `user` (when given)
    may not see it.
    """
    from mast import registry
    from mast.backups.models import BackupRecord
    try:
        backup_id = int(backup_id)
    except (TypeError, ValueError):
        raise UnknownBackup(backup_id) from None
    with db.session(write=False) as session:
        row = session.get(BackupRecord, backup_id)
        if row is None:
            raise UnknownBackup(backup_id)
        found = registry.by_id(row.target_id)
        if found is None:
            raise UnknownBackup(backup_id)
        backup = _view(row, found.name)
    if not os.path.isfile(backup.path) or not _may_see(user, backup):
        raise UnknownBackup(backup_id)
    return backup


def restore_task(target):
    """
    _function_: `mast.backups.restore_task(target)`

    Return the `restore` task (`mast.plugins.Task`) of the kind of the
    target called `target`, or None.
    """
    from mast import plugins, registry
    found = registry.by_name(target)
    if found is None:
        return None
    tasks = plugins.tasks_of(found.kind, "restore")
    return tasks[0] if tasks else None


def restore_values(backup, task):
    """
    _function_: `mast.backups.restore_values(backup, task)`

    Return the values of the form of the command of `task` that restore
    `backup`: the backup in its upload option (`backup:ID`), the values
    that the backup asks for, and the params of the task.
    """
    from mast.cli import params as cli_params
    from mast.cli.widgets import UPLOAD
    from mast.jobs import registry as commands
    command = commands.resolve(task.command)
    names = {spec.name: spec for spec in cli_params.options(command.model)}
    values = {name: value for name, value in task.values().items()
              if name in names}
    for name, value in backup.values.items():
        if name not in names:
            continue
        # A backup kept when the option took one value (a domain) fills
        # in the list that it takes now, and the other way around
        if names[name].kind == "list" and not isinstance(value, list):
            value = [value]
        elif names[name].kind != "list" and isinstance(value, list):
            if len(value) != 1:
                continue
            value = value[0]
        values[name] = value
    for name, spec in names.items():
        if spec.widget == UPLOAD:
            values[name] = TOKEN_PREFIX + str(backup.id)
            break
    return values
