# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.testsuite.conformance.commands`

The commands of the conformance plugin (`mast conformance`). A device
is not real: a credential works if its password is `right`, and a
device whose name starts with `bad` fails.
"""
import os
import time
from datetime import datetime, timezone

from pydantic import model_validator

from mast import backups, registry
from mast.cli import Cli, Option, Params, Table, Text, checkpoint, say

__all__ = ["cli", "DeviceParams", "CredentialChecks", "PASSWORD",
           "GREETING", "BACKUPS_DIR"]

# The password that works on every device
PASSWORD = "right"
# What greet says
GREETING = "hello"
# Where backup writes, which retention never empties (as DataPower's)
BACKUPS_DIR = os.path.join("var", "backups")

cli = Cli(description="The devices of the conformance tests of core.",
          provider="conformance", targets=("device", "host"),
          prog="mast conformance")


class DeviceParams(Params):
    """The devices of a command, and how it logs in to them."""
    appliances: list[str] = Option(
        default_factory=list, short="a", widget="appliances", target=True,
        help="The registered devices and fleets.")
    credentials: list[str] = Option(
        default_factory=list, short="c", widget="credentials", secret=True,
        help="username:password: one for all the devices, or one for each.")
    credential: str | None = Option(
        None, widget="stored_credential",
        help="The name of a stored credential.")
    timeout: int = Option(120, short="t", help="The seconds to wait.")
    no_check_hostname: bool = Option(
        False, short="n", help="Do not check the certificates.")

    @model_validator(mode="after")
    def _one_kind_of_credentials(self):
        if self.credential and self.credentials:
            raise ValueError(
                "give either credentials or a stored credential "
                "(credential), not both")
        if self.credential and self.no_check_hostname:
            raise ValueError(
                "a stored credential is sent only to a device whose "
                "certificate is checked; no_check_hostname cannot be "
                "used with it")
        return self


class ItemParams(DeviceParams):
    item: str = Option("", help="The name of the item.")


class _Rows(Table):
    """One row per device; a device whose `problem` is set failed."""

    def outcomes(self):
        problem = list(self.header).index("problem")
        return [not row[problem] for row in self.rows]


def _devices(params):
    found = registry.resolve(list(params.appliances))
    if not found:
        raise ValueError("Give the devices (--appliances).")
    given = list(params.credentials)
    if given and len(given) not in (1, len(found)):
        raise ValueError("Give one credential, or one for each device.")
    logins = []
    for n, target in enumerate(found):
        password = None
        if given:
            password = given[0 if len(given) == 1 else n].partition(":")[2]
        logins.append((target, password))
    return logins


def _problem(target, password):
    if target.name.startswith("bad"):
        return "the device said no"
    if password is not None and password != PASSWORD:
        return "the password is wrong"
    return ""


@cli.command("list-items", effect="read", access="read", exclusive=False)
def list_items(params: DeviceParams):
    """The items of each device."""
    rows = []
    for target, password in _devices(params):
        say("Listing the items of {}".format(target.name))
        problem = _problem(target, password)
        rows.append([target.name, "" if problem else "one, two", problem])
    return _Rows(("target", "items", "problem"), rows)


@cli.command("get-status", category="status", effect="read", access="read",
             exclusive=False)
def get_status(params: DeviceParams):
    """The status of each device, which is kept for the Targets page."""
    from mast.testsuite.conformance import store
    rows = []
    for target, password in _devices(params):
        problem = _problem(target, password)
        store.keep(target, not problem, problem or "up")
        rows.append([target.name, "" if problem else "up", problem])
    return _Rows(("target", "status", "problem"), rows)


class CredentialChecks(Table):
    """The result of check-credentials: one row for each device, with
    the columns that mast.credentials reads."""

    def __init__(self, rows):
        super().__init__(
            ["appliance", "works", "firmware", "can change", "problem"],
            rows)

    def outcomes(self):
        return [row[1] == "yes" for row in self.rows]


@cli.command("check-credentials", effect="read", access="read", exclusive=False)
def check_credentials(params: DeviceParams):
    """Whether the credential logs in to each device."""
    rows = []
    for target, password in _devices(params):
        problem = _problem(target, password)
        rows.append([target.name, "no" if problem else "yes",
                     "" if problem else "1.0", "no" if problem else "yes",
                     problem])
    return CredentialChecks(rows)


@cli.command("test-connectivity", effect="read", access="read", exclusive=False)
def test_connectivity(params: DeviceParams):
    """Whether each device answers on its management API and on SSH: a
    column of yes or no for each, as DataPower's (no column works)."""
    rows = []
    for target, password in _devices(params):
        problem = _problem(target, password)
        rows.append([target.name, "yes", "1.0", "no" if problem else "yes",
                     "SSH: " + problem if problem else ""])
    return _Rows(("appliance", "api", "firmware", "ssh", "problem"), rows)


@cli.command("add-item", effect="change", access="change")
def add_item(params: ItemParams):
    """Add an item to each device (it changes nothing)."""
    for target, password in _devices(params):
        problem = _problem(target, password)
        if problem:
            raise RuntimeError("{}: {}".format(target.name, problem))
        say("Added {} to {}".format(params.item, target.name))
    return Text("Added {}".format(params.item))


class HoldParams(DeviceParams):
    seconds: float = Option(0.2, help="How long to hold each device.")
    log: str = Option("", help="A file to which to add a line when the "
                               "job starts and ends with each device.")


def _mark(log, what, job, device):
    if log:
        # One write of a line opened for appending: lines of processes
        # that write at the same time do not mix
        line = "{} {} {} {!r}\n".format(what, job, device, time.time())
        fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode())
        finally:
            os.close(fd)


@cli.command("hold", effect="change", access="change")
def hold(params: HoldParams):
    """Hold each device for a while, one after the other, and write in
    `log` when (for the chaos tests: mast/testsuite/chaos)."""
    from mast.jobs.runner import current_job
    job = current_job()
    for target, password in _devices(params):
        problem = _problem(target, password)
        if problem:
            raise RuntimeError("{}: {}".format(target.name, problem))
        # As a command does before each request to a device
        checkpoint()
        _mark(params.log, "start", job, target.name)
        say("Holding {}".format(target.name))
        time.sleep(params.seconds)
        _mark(params.log, "end", job, target.name)
    return Text("Held")


@cli.command("collect-crypto", effect="read", access="read", group="inventory",
             exclusive=False, passive=True)
def collect_crypto(params: DeviceParams):
    """Keep a snapshot of the crypto inventory of each device: one
    certificate."""
    from mast.crypto import writer
    from mast.jobs.runner import current_job
    rows = []
    for target, password in _devices(params):
        problem = _problem(target, password)
        at = datetime.now(timezone.utc)
        snapshot = writer.write(
            target.id, None if problem else {
                "kind": target.kind, "collector": "conformance.config",
                "collected_at": at},
            job_id=current_job(), error=problem or None, kind=target.kind,
            collector="conformance.config", at=at)
        rows.append([target.name, str(snapshot), problem])
    return _Rows(("target", "snapshot", "problem"), rows)


class Nothing(Params):
    pass


@cli.command("greet", effect="read", access="read", targets=())
def greet(params: Nothing):
    """Say hello: a command of no target, which talks to nothing."""
    return Text(GREETING)


class Words(Params):
    words: str = Option("", short="s", help="What to say back.")


@cli.command("echo", effect="read", access="read", targets=(), queued=False)
def echo(params: Words):
    """Say the words back, in this process: it is never a job."""
    return Text(params.words)


class Backup(DeviceParams):
    out_dir: str = Option(BACKUPS_DIR, widget="out_dir",
                          help="Where to write the backups.")


@cli.command("backup", effect="read", access="sensitive")
def backup(params: Backup):
    """Write a backup of each device to out_dir (a file of one line)."""
    os.makedirs(params.out_dir, exist_ok=True)
    rows = []
    for target, password in _devices(params):
        problem = _problem(target, password)
        if not problem:
            path = os.path.join(params.out_dir, target.name + ".txt")
            with open(path, "w") as fout:
                fout.write("the backup of {}\n".format(target.name))
            backups.record(target.name, path, "conformance.backup",
                           label="one line")
        rows.append([target.name, problem])
    return _Rows(("target", "problem"), rows)


class PutFile(DeviceParams):
    file_in: str = Option(short="f", widget="upload",
                          help="The file to put on the devices.")


@cli.command("put-file", effect="change", access="change")
def put_file(params: PutFile):
    """Put an uploaded file on each device (it changes nothing)."""
    for target, password in _devices(params):
        say("Put {} on {}".format(os.path.basename(params.file_in),
                                  target.name))
    return Text("done")


class Terminal(Params):
    targets: list[str] = Option(
        default_factory=list, short="a", widget="appliances", target=True,
        help="The devices or hosts of the session.")
    credential: str | None = Option(
        None, widget="stored_credential",
        help="The stored credential of the session, if it has one.")


@cli.command("terminal", effect="change", access="privileged", exclusive=False, passive=True,
             internal=True)
def terminal(params: Terminal):
    """A session of the Terminal page on devices or hosts. The web
server records it; it cannot be run as a command."""
    raise RuntimeError("conformance.terminal is the record of a session "
                       "of the Terminal page; only the web server runs it.")
