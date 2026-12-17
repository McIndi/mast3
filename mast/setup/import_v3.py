# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.setup.import_v3`

The one-time import of a MAST 3.x installation into a new 4.0 home (step
13 of docs/design/mast-4.0.md): `mast setup import-v3 SOURCE` shows what
it would import (a rehearsal, the default), and with `--apply` imports
it into the home of this MAST, which must be new.

The source is the home of a 3.x installation, of one of two ages:

* a released one (3.15.2.1 and older): its appliances and environments
are in `hosts.conf`, `environments.conf` and `appliances.conf` of
`etc/local`. Its database has only jobs (revision `0001`), or there is
none (3.14 and older). It has no users, stored credentials or schedules;
* one made from the branch `version_3`, whose database has all of them
(revision `0011`).

Another revision is refused. The source is only read, so it is not
changed, and it stays the way back: stop 4.0
and start 3.x again.

What is imported, if the source has it:

* the users, with their passwords (the same hashes) and their groups:
a 3.x role becomes the 4.0 group of the same name (an admin has every
command of every plugin, a viewer those that only read), and an operator
is also in `datapower-operator`, which the import makes if it is not
there: the roles `mast-operator` and `mast-privileged`, for the plugin
datapower;
* the appliances, as targets of the kind `datapower`, with their ports,
SOMA settings, and the trust of SOMA (its mode, its CA bundle, its pin)
and the pinned host key of SSH;
* the settings of `[global]` in its `etc/local/appliances.conf`, as the
settings of each appliance that has none of its own;
* the environments, as fleets, with their production flag;
* the appliances that were polled, as the fleet `datapower-polled`
(`POLLED_FLEET`), whose polling an admin sets up (`mast monitoring set`);
* the stored credentials, with their purpose and bindings: each password
is decrypted with the keys of the source and stored again with the keys
of this MAST, in memory only;
* the schedules of the commands that 4.0 has, as disabled drafts that run
as their 3.x author (or the user who imports): an admin reviews each one
and enables it, which checks its rights again. The schedules of commands
that 4.0 does not have (`mast.v3.REMOVED`) are reported, not imported.

Not imported: the jobs (history, and those that wait or run), the
inventories, findings and exceptions of the crypto inventory, the status
samples, and the audit events. They stay in the 3.x installation. The
tasks of `etc/crontab` are not imported either: they are shell commands,
often with a password. The report names the 4.0 command of each, and
never shows the rest of its line.
"""
import configparser
import contextlib
import os
import re
import shutil
import tempfile
import urllib.parse
from dataclasses import dataclass, field

__all__ = ["REVISION", "RELEASED", "ImportRefused", "Plan", "read", "plan", "apply"]

# The revision of the 3.x database that has everything (Q6)
REVISION = "0011"
# That of the released 3.x, which has only jobs. The rest is in files
RELEASED = "0001"
# The DataPower group that has the commands of each 3.x role: the groups
# viewer and admin have them already (mast.permissions.roles)
_PLUGIN_GROUPS = {"operator": "datapower-operator"}


# What the import reads of a 3.x database
_TABLES = ("users", "appliances", "environments", "environment_members",
           "credentials", "credential_bindings", "schedules", "jobs")


class ImportRefused(RuntimeError):
    """The source cannot be imported, or not into this home."""


@dataclass
class Plan(object):
    """
    _class_: `mast.setup.import_v3.Plan`

    What an import would do: for each kind of thing, `(name, what)`
    pairs, where `what` says how it is imported or why not.
    """
    source: str
    # None: the source has no database
    revision: str | None
    users: list = field(default_factory=list)
    targets: list = field(default_factory=list)
    fleets: list = field(default_factory=list)
    credentials: list = field(default_factory=list)
    schedules: list = field(default_factory=list)
    unsupported: list = field(default_factory=list)
    left: list = field(default_factory=list)

    def json(self):
        return {k: getattr(self, k) for k in (
            "source", "revision", "users", "targets", "fleets",
            "credentials", "schedules", "unsupported", "left")}


def _config(source):
    """The `[database] url` and the key file of credentials of a 3.x
    home: its etc/default/jobs.conf, then etc/local/jobs.conf."""
    found = configparser.ConfigParser(interpolation=None)
    found.read([os.path.join(source, "etc", "default", "jobs.conf"),
                os.path.join(source, "etc", "local", "jobs.conf")])
    url = os.environ.get("MAST_V3_DB_URL") or found.get(
        "database", "url", fallback="sqlite:///var/jobs/jobs.db")
    key_file = found.get("credentials", "key_file",
                         fallback="etc/local/credentials.key")
    if not os.path.isabs(key_file):
        key_file = os.path.join(source, key_file)
    return url, key_file


@contextlib.contextmanager
def _engine(source, url):
    """An engine on the source database that cannot write it (for another
    database than SQLite, use a user that may only read).

    SQLite makes the files `-wal` and `-shm` next to a database, also if
    it is opened read-only. They would belong to who imports, and 3.x
    might then not write its database. So it is opened as a file that
    does not change (`immutable`), which makes none. That does not read
    the changes in a `-wal` that 3.x left: then a copy is read."""
    from sqlalchemy import create_engine
    with contextlib.ExitStack() as stack:
        path = _sqlite(source, url)
        if path is not None:
            if not os.path.exists(path):
                raise ImportRefused("There is no database at {}.".format(
                    path))
            mode = "mode=ro&immutable=1"
            wal = path + "-wal"
            if os.path.exists(wal) and os.path.getsize(wal):
                # Only the user who imports can read it
                folder = stack.enter_context(tempfile.TemporaryDirectory(
                    prefix="mast-import-"))
                copy = os.path.join(folder, "jobs.db")
                shutil.copyfile(path, copy)
                shutil.copyfile(wal, copy + "-wal")
                path, mode = copy, "mode=rw"
            url = "sqlite:///file:{}?{}&uri=true".format(
                urllib.parse.quote(path), mode)
        engine = create_engine(url)
        stack.callback(engine.dispose)
        yield engine


def _sqlite(source, url):
    """The path of the SQLite database of `url`, or None for another."""
    prefix = "sqlite:///"
    return os.path.join(source, url[len(prefix):]) \
        if url.startswith(prefix) else None


def _no_database(source, url):
    """Whether `source` is a released 3.x home that never had a database:
    it has the files that only those have, and no SQLite database."""
    path = _sqlite(source, url)
    return path is not None and not os.path.exists(path) \
        and os.path.isfile(os.path.join(source, "etc", "default",
                                        "hosts.conf"))


def _local(source, name):
    return os.path.join(source, "etc", "local", name)


def _from_files(source):
    """The rows `appliances`, `environments` and `environment_members` of
    the files of a released 3.x home, as the database of `REVISION` would
    have them. 3.x let an environment and an appliance have one name, and
    then took the environment; here the appliance gets another name."""
    from mast.registry import files
    try:
        found, environments = files.plan(
            *(_local(source, name) for name in (
                "hosts.conf", "environments.conf", "appliances.conf")))
    except (configparser.Error, UnicodeDecodeError) as exc:
        raise ImportRefused("The files of {} cannot be read: {}".format(
            os.path.join(source, "etc", "local"), exc))
    rows = {"appliances": [], "environments": [], "environment_members": []}
    ids, taken = {}, set(found) | set(environments)
    for number, (name, entry) in enumerate(found.items(), 1):
        ids[name] = number
        new, count = name, 0
        while new in environments or (new != name and new in taken):
            count += 1
            new = "{}-{}".format(name, count)
        taken.add(new)
        rows["appliances"].append(dict(
            entry, id=number, name=new, tls_mode="ca", poll=False,
            notes="" if new == name else "{} in MAST 3.x, which also had an "
            "environment {}".format(name, name)))
    for number, (name, members) in enumerate(environments.items(), 1):
        rows["environments"].append({
            "id": number, "name": name, "description": "",
            "production": False})
        rows["environment_members"] += [
            {"environment_id": number, "appliance_id": ids[member],
             "position": position}
            for position, member in enumerate(members)]
    return rows


def _add_global(source, rows):
    """Give the appliances the settings of `[global]` that the source
    changed (in etc/local), where they have none of their own."""
    from mast.registry import files
    try:
        config = files._read(_local(source, "appliances.conf"))
    except (configparser.Error, UnicodeDecodeError) as exc:
        raise ImportRefused("{} cannot be read: {}".format(
            _local(source, "appliances.conf"), exc))
    if config.has_section("global"):
        for key, value in files._settings(config["global"]).items():
            for row in rows["appliances"]:
                if row.get(key) is None:
                    row[key] = value


def _refused(rows):
    """`[(name, why)]` of the appliances and environments that 4.0 would
    refuse, which are taken out of `rows`."""
    from mast import plugins, registry
    from mast.registry import files
    if rows["appliances"] and files.KIND not in plugins.kinds():
        raise ImportRefused(
            "The source has DataPower appliances, and this MAST does not "
            "have the DataPower plugin. Install mcindi-mast-datapower "
            "first.")
    refused, gone = [], set()
    for row in rows["appliances"]:
        try:
            registry._check_name(row["name"])
            registry._check_address(row["address"])
            registry.check_attributes(files.KIND, _attributes(row))
        except registry.RegistryError as exc:
            refused.append((row["name"], "the appliance is not imported: "
                            "{}".format(exc)))
            gone.add(row["id"])
    rows["appliances"] = [r for r in rows["appliances"]
                          if r["id"] not in gone]
    for row in rows["environments"]:
        try:
            registry._check_name(row["name"])
        except registry.RegistryError as exc:
            refused.append((row["name"], "the environment is not imported: "
                            "{}".format(exc)))
    names = {name for name, why in refused if "environment is" in why}
    rows["environments"] = [r for r in rows["environments"]
                            if r["name"] not in names]
    rows["environment_members"] = [r for r in rows["environment_members"]
                                   if r["appliance_id"] not in gone]
    return refused


def _attributes(row):
    """The attributes of the target of a 3.x appliance."""
    from mast.registry import files
    return {k: row[k] for k in files.SETTINGS if row.get(k) is not None}


# A command of a launcher of 3.x: ./mast-backups normal-backup ...
_LAUNCHED = re.compile(
    r"(?:^|[\s/\\;&|\"'])mast-([a-z]+)(?:\.bat)?[\"']?\s+([a-z][a-z0-9-]*)")


def _crontab(source):
    """`[(line, what to do)]` of the tasks of `etc/crontab`. Their text is
    not in it, as it often has a password."""
    from mast import v3
    path = os.path.join(source, "etc", "crontab")
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = handle.read().splitlines()
    found = []
    for number, line in enumerate(lines, 1):
        if not line.strip() or line.strip().startswith("#"):
            continue
        match = _LAUNCHED.search(line)
        old = match and "{}.{}".format(*match.groups())
        if old and v3.removed(old):
            what = v3.removed(old)
        elif old and v3.command(old):
            what = "mast-{} {} is {} in 4.0: add it with mast schedules " \
                   "add and a stored credential".format(
                       match.group(1), match.group(2), v3.command(old))
        else:
            what = "not a command that the import knows: if you still need " \
                   "it, put it in etc/crontab of the new home"
        found.append(("etc/crontab, line {}".format(number), what))
    return found


def read(source):
    """
    _function_: `mast.setup.import_v3.read(source)`

    The rows of the 3.x installation at `source` (its home) that the
    import uses, as `{table: [dict]}`, its key file, and the revision of
    its database (None if it has none). A released 3.x has its appliances
    and environments in files: their rows are the same. Raises
    `ImportRefused` for a source that is not a 3.x home at `REVISION` or
    `RELEASED`.
    """
    from sqlalchemy import inspect, text
    source = os.path.abspath(source)
    if not os.path.isfile(os.path.join(source, "etc", "default",
                                       "server.conf")):
        raise ImportRefused("{} is not the home of a MAST installation."
                            .format(source))
    url, key_file = _config(source)
    if _no_database(source, url):
        rows = dict({table: [] for table in _TABLES}, **_from_files(source))
        _add_global(source, rows)
        return rows, key_file, None
    with _engine(source, url) as engine, engine.connect() as connection:
        names = set(inspect(connection).get_table_names())
        if "alembic_version" not in names:
            raise ImportRefused(
                "The database of {} has no revision of MAST 3.x "
                "(alembic_version).".format(source))
        revision = connection.execute(text(
            "SELECT version_num FROM alembic_version")).scalar()
        if revision not in (REVISION, RELEASED):
            raise ImportRefused(
                "The database of {} is at the revision {}; the import "
                "reads the revisions {} (the released 3.x) and {} (the "
                "newest of the branch version_3). Upgrade that "
                "installation to the newest of its branch first.".format(
                    source, revision, RELEASED, REVISION))
        rows = {}
        for table in _TABLES:
            rows[table] = [dict(r._mapping) for r in connection.execute(
                text("SELECT * FROM {}".format(table)))] \
                if table in names else []
    if revision == RELEASED:
        rows.update(_from_files(source))
    _add_global(source, rows)
    return rows, key_file, revision


def _source_keys(key_file):
    """The keys of the credentials of the source: read, never made (a
    key provider would make a missing file, and change the source)."""
    from mast import keyfile
    if not os.path.isfile(key_file):
        raise ImportRefused("The source has stored credentials, but no key "
                            "file to decrypt them ({}).".format(key_file))
    try:
        return keyfile.read_keys(key_file)
    except Exception as exc:
        raise ImportRefused("The keys of the stored credentials of the "
                            "source cannot be read ({}): {}".format(
                                key_file, exc))


def _decrypt(keys, row):
    """The password of a 3.x credential: its token is the JSON
    `{"v": 1, "id", "username", "password"}`, encrypted with the keys of
    the source, and is refused (as 3.x refuses it) if it is not that of
    this row. Raises ValueError."""
    import json
    from cryptography.fernet import Fernet, MultiFernet
    token = row["token"]
    plain = json.loads(MultiFernet([Fernet(k) for k in keys]).decrypt(
        token.encode("ascii") if isinstance(token, str) else token))
    if not isinstance(plain, dict) or plain.get("v") != 1 \
            or plain.get("id") != row["id"] \
            or plain.get("username") != row["username"] \
            or not isinstance(plain.get("password"), str):
        raise ValueError("the secret belongs to another credential")
    return plain["password"]


def _schedule(row):
    """`(4.0 command id, params, None)` of a 3.x schedule, or `(None,
    None, why not)`."""
    from mast import v3
    command = row["command"]
    if v3.removed(command):
        return None, None, v3.removed(command)
    new = v3.command(command)
    if new is None:
        return None, None, "4.0 has no command {}".format(command)
    params = row.get("params") or {}
    if isinstance(params, (str, bytes)):
        # SQLite gives a JSON column to raw SQL as its text
        import json
        params = json.loads(params)
    params = dict(params)
    for old, renamed in (v3.PARAMETERS.get(command) or {}).items():
        if old in params:
            params[renamed] = params.pop(old)
    return new, params, None


def _missing(cmd, params, known, credentials):
    """Why a schedule's targets or credential would not be there after
    the import (they are not in the source), or None."""
    from mast.cli import params as cli_params
    for spec in cli_params.options(cmd.model):
        value = params.get(spec.name)
        if spec.target and value:
            names = [value] if isinstance(value, str) else list(value)
            gone = [n for n in names if n not in known]
            if gone:
                return "its targets {} are not appliances or environments " \
                       "of the source".format(", ".join(gone))
    if params.get("credential") and params["credential"] not in credentials:
        return "its stored credential {} is not in the source".format(
            params["credential"])
    return None


POLLED_FLEET = "datapower-polled"


def _polled(rows):
    """The names of the appliances that 3.x polled."""
    return [r["name"] for r in rows["appliances"] if r.get("poll")]


def _polled_fleet(rows):
    """The name of the fleet of the polled appliances: one that no
    environment has."""
    taken = {r["name"] for r in rows["environments"]}
    name, number = POLLED_FLEET, 1
    while name in taken:
        number += 1
        name = "{}-{}".format(POLLED_FLEET, number)
    return name


def plan(source):
    """
    _function_: `mast.setup.import_v3.plan(source)`

    What `apply` would import from the 3.x home `source`, as a `Plan`. It
    changes nothing. Raises `ImportRefused`.
    """
    return _plan(source)[0]


def _spec_file(row):
    """What to do about the spec file of an appliance, if this home does
    not have it."""
    from mast.config import MAST_HOME
    path = row.get("soma_spec_file")
    if not path or os.path.isfile(os.path.join(MAST_HOME, path)):
        return ""
    return ", its spec file {} is not in this home: copy it there".format(
        path)


def _datapower_operators():
    """Make the group `datapower-operator` (the roles `mast-operator` and
    `mast-privileged` for the plugin datapower), unless it is there."""
    from mast import permissions
    name = _PLUGIN_GROUPS["operator"]
    if name in {g.name for g in permissions.list_groups()}:
        return
    permissions.add_group(
        name, "Run every DataPower command, also those that change the "
        "appliances and open a shell, on every appliance.")
    for role in ("mast-operator", "mast-privileged"):
        permissions.grant(name, role, providers=["datapower"])


def _plan(source):
    """`(Plan, rows, key file)` of the source: what `plan` gives, and the
    rows that 4.0 takes, which `apply` imports."""
    rows, key_file, revision = read(source)
    found = Plan(source=os.path.abspath(source), revision=revision)
    found.unsupported += _refused(rows)
    for row in rows["users"]:
        groups = [row["role"]] + ([_PLUGIN_GROUPS[row["role"]]]
                                  if row["role"] in _PLUGIN_GROUPS else [])
        found.users.append((row["name"], "groups {}{}".format(
            ", ".join(groups), ", disabled" if row["disabled"] else "")))
    for row in rows["appliances"]:
        trust = row["tls_mode"] + (", pinned" if row.get("pin_sha256")
                                   else "")
        found.targets.append((row["name"], "datapower at {}, SOMA {}{}{}{}"
                              .format(row["address"], trust,
                                      ", SSH host key pinned"
                                      if row.get("ssh_host_key") else "",
                                      ", polled" if row["poll"] else "",
                                      _spec_file(row))))
    members = {}
    for row in rows["environment_members"]:
        members.setdefault(row["environment_id"], []).append(row)
    by_id = {r["id"]: r["name"] for r in rows["appliances"]}
    for row in rows["environments"]:
        names = [by_id[m["appliance_id"]] for m in sorted(
            members.get(row["id"], []), key=lambda m: m["position"])]
        found.fleets.append((row["name"], "{} member(s){}".format(
            len(names), ", production" if row["production"] else "")))
    polled = _polled(rows)
    if polled:
        found.fleets.append((_polled_fleet(rows), "{} member(s), the "
                             "appliances that were polled".format(
                                 len(polled))))
    keys = _source_keys(key_file) if rows["credentials"] else []
    for row in rows["credentials"]:
        try:
            _decrypt(keys, row)
            what = "{} for {}, password readable".format(
                row["username"], row["purpose"])
        except Exception:
            what = "NOT importable: its password cannot be decrypted " \
                   "with the keys of the source, or is another's"
        found.credentials.append((row["name"], what))
    from mast.jobs import registry as commands, schedules
    known = {r["name"] for r in rows["appliances"]} | {
        r["name"] for r in rows["environments"]}
    credentials = {r["name"] for r in rows["credentials"]}
    for row in rows["schedules"]:
        command, params, why = _schedule(row)
        if command is not None:
            # What apply would refuse, but for the rights of its user,
            # which are reviewed when it is enabled
            try:
                schedules.validate(command, params)
                why = _missing(commands.resolve(command), params, known,
                               credentials)
            except Exception as exc:
                why = "4.0 refuses it: {}".format(
                    str(exc).splitlines()[0][:200])
            if why:
                command = None
        if command is None:
            found.unsupported.append((row["name"], why))
        else:
            found.schedules.append((row["name"], "{} at '{}', disabled "
                                    "until reviewed".format(
                                        command, row["cron"])))
    found.unsupported += _crontab(found.source)
    waiting = [r for r in rows["jobs"]
               if r.get("status") in ("queued", "running")]
    found.left = [
        ("jobs", "{} job(s), {} waiting or running".format(
            len(rows["jobs"]), len(waiting)))]
    if revision == REVISION:
        found.left += [
            ("crypto inventory", "snapshots, findings and exceptions"),
            ("status", "samples and rollups")]
    return found, rows, key_file


def _fresh(rows):
    """Raise `ImportRefused` unless this home has no targets, fleets,
    credentials or schedules, and no users if the source has some (a
    released 3.x has none, so the first admin may be there already)."""
    from mast import registry
    from mast.auth import users
    from mast.credentials import store
    from mast.jobs import schedules
    found = [(what, n) for what, n in (
        ("targets", len(registry.list_targets())),
        ("fleets", len(registry.fleet_list())),
        ("stored credentials", len(store.list_credentials())),
        ("schedules", len(schedules.list_schedules())),
        ("users", len(users.list_users()) if rows["users"] else 0)) if n]
    if found:
        raise ImportRefused(
            "The import makes a new 4.0 installation: this home has {} "
            "already. Make a new home (mast setup install PATH) and import "
            "into it.".format(", ".join("{} {}".format(n, what)
                                        for what, n in found)))


def apply(source, principal=None):
    """
    _function_: `mast.setup.import_v3.apply(source, principal=None)`

    Import the 3.x home `source` into the home of this MAST, which must
    be new. Return the `Plan` of what was done. `principal` (default:
    MAST itself) adds the schedules, which run as their 3.x author if
    that user was imported. Raises `ImportRefused`.
    """
    from mast import permissions, registry
    from mast.auth import users
    from mast.credentials import store
    from mast.jobs import schedules
    from mast.jobs.auth import SYSTEM
    principal = principal or SYSTEM
    done, rows, key_file = _plan(source)
    _fresh(rows)
    permissions.sync_roles()
    if any(row["role"] in _PLUGIN_GROUPS for row in rows["users"]):
        _datapower_operators()
    known_groups = {g.name for g in permissions.list_groups()}
    for row in rows["users"]:
        groups = [g for g in (row["role"], _PLUGIN_GROUPS.get(row["role"]))
                  if g and g in known_groups]
        users.add_hashed(row["name"], row["password_hash"], groups,
                         disabled=row["disabled"],
                         must_change=row["must_change"])
    for row in rows["appliances"]:
        registry.add(row["name"], "datapower", row["address"],
                     attributes=_attributes(row),
                     notes=row.get("notes") or "")
        if row["tls_mode"] in registry.TLS_MODES and row["tls_mode"] != "pin":
            registry.set_trust(row["name"], "soma", row["tls_mode"],
                               ca_bundle=row.get("ca_bundle"))
        if row.get("pin_sha256"):
            registry.pin(row["name"], "soma", row["pin_sha256"],
                         "import of 3.x")
        if row.get("ssh_host_key"):
            registry.pin(row["name"], "ssh", row["ssh_host_key"],
                         "import of 3.x")
    members = {}
    for row in rows["environment_members"]:
        members.setdefault(row["environment_id"], []).append(row)
    by_id = {r["id"]: r["name"] for r in rows["appliances"]}
    for row in rows["environments"]:
        names = [by_id[m["appliance_id"]] for m in sorted(
            members.get(row["id"], []), key=lambda m: m["position"])]
        registry.fleet_add(row["name"], "datapower",
                           description=row.get("description") or "",
                           production=bool(row["production"]),
                           members=names)
    polled = _polled(rows)
    if polled:
        registry.fleet_add(_polled_fleet(rows), "datapower",
                           description="The appliances that 3.x polled",
                           members=polled)
    environments = {r["id"]: r["name"] for r in rows["environments"]}
    bindings = {}
    for row in rows["credential_bindings"]:
        name = by_id.get(row.get("appliance_id")) \
            or environments.get(row.get("environment_id"))
        if name:
            bindings.setdefault(row["credential_id"], []).append(name)
    keys = _source_keys(key_file) if rows["credentials"] else []
    for row in rows["credentials"]:
        try:
            password = _decrypt(keys, row)
        except Exception:
            continue
        store.create(row["name"], row["username"], password,
                     purpose=row["purpose"],
                     bindings=bindings.get(row["id"], []),
                     principal=principal,
                     description=row.get("description") or "")
        del password
    imported_users = {r["name"] for r in rows["users"]}
    for row in rows["schedules"]:
        command, params, why = _schedule(row)
        if command is None:
            continue
        author = row.get("created_by")
        try:
            schedules.add(row["name"], command, params, row["cron"],
                          principal=principal,
                          description=row.get("description") or "",
                          enabled=False, draft=True,
                          run_as=author if author in imported_users
                          else None)
        except Exception as exc:
            done.schedules = [s for s in done.schedules
                              if s[0] != row["name"]]
            done.unsupported.append((row["name"], "not imported: {}".format(
                str(exc).splitlines()[0][:200])))
    return done
