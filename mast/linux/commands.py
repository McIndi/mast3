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
_module_: `mast.linux.commands`

The commands of `mast linux` (see `mast.linux`).
"""
from mast import registry
from mast.cli import Cli, Option, Params, Table, say
from mast.cli.results import current_identity
from mast.linux import host as hosts
from mast.linux import status

__all__ = ["cli", "LinuxParams", "get_status", "check_credentials"]

cli = Cli(
    description="Linux hosts: their status and the test of a credential, "
                "over SSH, with fixed operations.",
    provider="linux", targets=("linux",), prog="mast linux")


class LinuxParams(Params):
    """
    _class_: `mast.linux.commands.LinuxParams`

    The hosts of a command, and how it logs in to them.
    """
    targets: list[str] = Option(
        default_factory=list, short="a", widget="appliances", target=True,
        help="The registered Linux hosts and fleets (see mast targets "
             "list).")
    credentials: list[str] = Option(
        default_factory=list, short="c", widget="credentials", secret=True,
        help="username:password: one for all the hosts, or one for every "
             "host, in their order.")
    credential: str | None = Option(
        None, widget="stored_credential",
        help="The name of a stored credential, with a password or an SSH "
             "key, in place of --credentials. It is sent only to a host "
             "whose host key is pinned.")


class _Rows(Table):
    """A table with one row for each host; a host whose `problem` is not
    empty is a failure."""

    def __init__(self, header, rows):
        super().__init__(header, rows)

    def outcomes(self):
        problem = list(self.header).index("problem")
        return [not row[problem] for row in self.rows]


def _logins(params):
    """`(target, username, password, identity)` for each host."""
    found = registry.resolve(list(params.targets))
    identity = current_identity()
    if not found:
        raise ValueError("Give the Linux hosts (--targets).")
    if identity is not None:
        return [(t, identity.username, None, identity) for t in found]
    given = list(params.credentials)
    if len(given) not in (1, len(found)):
        raise ValueError("Give one username:password for all the hosts, or "
                         "one for each host.")
    logins = []
    for n, target in enumerate(found):
        username, sep, password = given[0 if len(given) == 1 else n] \
            .partition(":")
        if not sep:
            raise ValueError("A credential is username:password.")
        logins.append((target, username, password, None))
    return logins


def _problem(exc):
    text = str(exc).splitlines()[0] if str(exc) else ""
    return "{}: {}".format(type(exc).__name__, text[:200]).rstrip(": ")


def _status_of(host):
    release = status.os_release(host.run("os-release"))
    kernel = host.run("kernel").strip()
    up = status.uptime(host.run("uptime"))
    load = status.loadavg(host.run("loadavg"))
    total, available = status.meminfo(host.run("meminfo"))
    memory = ""
    if total and available is not None:
        memory = "{:.0f}% of {:.1f} GiB used".format(
            100.0 * (total - available) / total, total / 1048576.0)
    return [release.get("PRETTY_NAME") or release.get("NAME") or "",
            kernel, status.describe_uptime(up),
            " ".join("{:.2f}".format(v) for v in load) if load else "",
            memory]


@cli.command("get-status", effect="read", exclusive=False)
def get_status(params: LinuxParams):
    """The status of each host: its OS (/etc/os-release), its kernel,
    how long it has run, its load averages and its memory. A host that
    cannot be read is a failure (exit status 1)."""
    rows = []
    for target, username, password, identity in _logins(params):
        say("Reading the status of {}".format(target.name))
        try:
            with hosts.connect(target, username, password, identity,
                               warn=say) as host:
                rows.append([target.name] + _status_of(host) + [""])
        except Exception as exc:
            rows.append([target.name, "", "", "", "", "", _problem(exc)])
    return _Rows(("target", "os", "kernel", "uptime", "load", "memory",
                  "problem"), rows)


@cli.command("check-credentials", effect="read", exclusive=False)
def check_credentials(params: LinuxParams):
    """Whether the credential logs in to each host over SSH. It runs
    nothing that changes the host, so whether the user could change it
    is not known. mast credentials test runs this for a stored
    credential."""
    rows = []
    for target, username, password, identity in _logins(params):
        say("Checking the credential on {}".format(target.name))
        try:
            with hosts.connect(target, username, password, identity,
                               warn=say) as host:
                release = status.os_release(host.run("os-release"))
                host.run("true")
            rows.append([target.name, "yes", "unknown",
                         release.get("PRETTY_NAME") or "", ""])
        except Exception as exc:
            rows.append([target.name, "no", "unknown", "", _problem(exc)])
    return _Rows(("target", "works", "can change", "firmware", "problem"),
                 rows)
