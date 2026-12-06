# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.config.cli`

`mast config`: list and change the configuration of MAST, in the files
of etc/default and etc/local and in the database (see
`mast.config.settings`). The commands run here, not in the queue: the
files are those of this host.
"""
import functools
import sys

from mast.cli import Cli, Option, Params, Table, Text
from mast.config import settings
from mast.logging import make_logger
from mast.roots import CORE

__all__ = ["cli", "list_config", "set_config", "unset_config"]

cli = Cli(description="The configuration of MAST: the files of etc/default "
                      "and etc/local, and the settings in the database.",
          provider=CORE, prog="mast config", queued=False)

RESTART = ("A change to a file takes effect when MAST next reads it: "
           "restart mastd (and any mast worker) to be sure. A change in the "
           "database takes effect at once.")


def _reported(function):
    """A refusal or a mistake is said on standard error, with exit
    status 1, and not as a traceback."""
    @functools.wraps(function)
    def run(params):
        from mast.jobs.auth import Forbidden
        try:
            return function(params)
        except (ValueError, Forbidden) as exc:
            print("mast config: {}".format(exc), file=sys.stderr)
            sys.exit(1)
    return run


def _who():
    from mast.jobs.auth import cli_principal
    return cli_principal()


def _log(message):
    try:
        name = _who().name
    except Exception:
        name = "?"
    make_logger("mast.config").info("{} (by {} on the command line)".format(
        message, name))


class EntryTable(Table):
    HEADER = ("File", "Section", "Option", "Value", "Default", "Source")

    def __init__(self, found, notes=()):
        super().__init__(self.HEADER, [
            (e.file, e.section, e.option, e.value or "",
             "" if e.default is None else e.default or "", e.source)
            for e in found])
        self.entries = [e.json() for e in found]
        self.notes = list(notes)

    def data(self):
        found = super().data()
        found["entries"] = self.entries
        found["notes"] = self.notes
        return found

    def text(self):
        found = super().text()
        return found + "".join("\n" + note for note in self.notes)


class ListConfig(Params):
    file: str | None = Option(
        None, short="f", help="Only this file (jobs or jobs.conf), or "
                              "database for the settings in the database.")
    section: str | None = Option(None, short="s", help="Only this section.")
    changed: bool = Option(False, help="Only the options that etc/local "
                                       "sets, and the database.")
    explain: bool = Option(False, short="x", help="Also what each option "
                                                  "does, from the comments "
                                                  "of the default file.")


@cli.command("list", effect="read", id="list-config", group="config",
             targets=())
@_reported
def list_config(params: ListConfig):
    """Show the options of the configuration files of this home, with
their values, their defaults, and where each value comes from
(default, local, local only), and the settings in the database (the
polling of each fleet). The value of a secret option is not shown."""
    found = []
    if params.file != settings.DATABASE:
        found += settings.entries(params.file, params.section)
    if params.file in (None, settings.DATABASE):
        found += [e for e in settings.database_entries()
                  if params.section in (None, e.section)]
    if params.changed:
        found = [e for e in found if e.source != "default"]
    if not found:
        return Text("No option is set." if params.changed
                    else "No option was found.")
    if params.explain:
        return Table(("File", "Section", "Option", "Value", "What it does"),
                     [(e.file, e.section, e.option, e.value or "", e.help)
                      for e in found])
    return EntryTable(found)


class SetConfig(Params):
    file: str = Option(short="f", help="The file (jobs or jobs.conf), or "
                                       "database.")
    section: str = Option(short="s", help="The section, such as worker. In "
                                          "the database: monitoring FLEET.")
    option: str = Option(short="o", help="The option, such as concurrency.")
    value: str = Option(short="v", help="The new value.")
    new: bool = Option(False, help="Add an option that the default file "
                                   "does not have.")


def _fleet(section):
    prefix = "monitoring "
    if not section.startswith(prefix) or not section[len(prefix):].strip():
        raise ValueError("The sections of the database are monitoring "
                         "FLEET (mast config list -f database).")
    return section[len(prefix):].strip()


@cli.command("set", effect="change", id="set-config", group="config",
             targets=())
@_reported
def set_config(params: SetConfig):
    """Set an option of a configuration file in etc/local, which
overrides etc/default option by option; the comments of the local file
stay. The value must be of the kind of the default (a whole number,
true or false). In the database (-f database), set the polling of a
fleet: every_minutes, enabled or credential, which needs w on
mast/core/manage-monitoring for it. A change to a file takes effect
when MAST next reads it: restart mastd."""
    if params.file == settings.DATABASE:
        found = settings.set_database(_fleet(params.section), params.option,
                                      params.value, _who())
    else:
        found = settings.set_option(params.file, params.section,
                                    params.option, params.value,
                                    new=params.new)
    _log("Set {} [{}] {} = {}".format(found.file, found.section,
                                       found.option, found.value))
    return EntryTable([found], notes=(RESTART,))


class UnsetConfig(Params):
    file: str = Option(short="f", help="The file (jobs or jobs.conf).")
    section: str = Option(short="s", help="The section.")
    option: str = Option(short="o", help="The option.")


@cli.command("unset", effect="change", id="unset-config", group="config",
             targets=())
@_reported
def unset_config(params: UnsetConfig):
    """Remove an option from etc/local, so that its default is used
again. A section left with no options is removed too. A change takes
effect when MAST next reads the file: restart mastd."""
    if params.file == settings.DATABASE:
        raise ValueError("The settings in the database have no default: "
                         "set them, or stop polling the fleet with mast "
                         "monitoring remove.")
    found = settings.unset_option(params.file, params.section, params.option)
    _log("Unset {} [{}] {}".format(settings.file_name(params.file),
                                    params.section, params.option))
    if found is None:
        return Text("Removed {} from [{}]; it has no default. {}".format(
            params.option, params.section, RESTART))
    return EntryTable([found], notes=(RESTART,))
