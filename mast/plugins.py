# -*- coding: utf-8 -*-
# This file is part of McIndi's Automated Solutions Tool (MAST).
#
# SPDX-License-Identifier: BUSL-1.1
# MAST is licensed under the Business Source License 1.1. The LICENSE
# file of its distribution has the terms and the Additional Use Grant.
#
# Copyright 2015-2026, McIndi Solutions, All rights reserved.
"""
_module_: `mast.plugins`

The plugins of MAST, and plugin API 1.

A plugin is a Python distribution with one entry point in the group
`mast_plugin`. Its name is the provider, and its value is a `Manifest`
in a module that imports nothing else of the plugin:

    :::toml
    [project.entry-points.mast_plugin]
    datapower = "mast_datapower.plugin:manifest"

The manifest says which plugin API and which versions of MAST the
plugin is made for, and which kinds of target it gives (`Kind`). Core
reads it without importing the code of the plugin.

Kinds of target
---------------

A target has one base kind (`linux`, `datapower`) and any number of
extensions. An extension is a kind that extends another kind, which may
be of another plugin: `django` extends `linux`, `apic-gateway` extends
`datapower`. A target that is `linux` + `django` + `postgres` is still a
Linux host: every command that accepts `linux` accepts it, and the
commands that accept `django` accept it too. An extension inherits the
capabilities of the kind that it extends, and adds its own.

A capability (`collect-crypto`, `test-credentials`) says what MAST can
do with a target of a kind. A command of core asks for capabilities
instead of naming kinds (`mast.cli.Command.needs`), so that it works with
every kind that a plugin gives, and with the kinds of plugins that are
installed later. Two plugins never give the same kind. A plugin whose
kind extends a kind that no installed plugin gives is left out until
that plugin is installed.

The commands of the plugin are in the `mast.cli.Cli` that
`Manifest.commands` names. Core imports it only when a command of the
plugin is used. All the commands of a plugin are `mast PROVIDER NAME`
on the command line, with the id `PROVIDER.NAME`. Each command declares
its effect, its kinds of target, and its target and secret parameters
(see `mast.cli.Command`). The command registry checks them all before
it registers any (`mast.jobs.registry`).

A plugin that cannot be used is left out whole, with none of its
commands, and the rest of MAST works without it. `mast plugins list`
and the Plugins page of the web UI show why, and what to do (a
`Failure`).

This module imports nothing that needs a MAST home, so that `mast
--help` works before there is one.
"""
import importlib.metadata
import os
import re
from dataclasses import dataclass, field
from typing import Callable

__all__ = ["View", "Action", "Table", "views", "actions",
           "Manifest", "Kind", "SetTemplate", "Collector", "Monitor", "Metric",
           "Migrations", "Failure", "GROUP", "API", "APIS",
           "CORE_KINDS", "CORE_COLLECTORS", "COLLECT_CRYPTO", "COLLECT_STATUS",
           "TEST_CREDENTIALS", "ROLLUPS", "monitors", "monitor_of",
           "BROKEN", "INCOMPATIBLE", "CONFLICT", "INVALID", "MISSING",
           "manifests", "failures", "failure", "distribution", "fail",
           "kinds", "provider_of", "lineage", "capabilities", "accepting",
           "base_of", "scope_of", "collectors", "collector_of", "choice_modules", "status_functions", "schema", "endpoints_of", "schema_version", "is_name",
           "credential_types", "credential_test", "connectivity_test",
           "Task", "TASK_ROLES", "tasks_of",
           "CREDENTIAL_TYPES",
           "Attribute", "Endpoint", "ATTRIBUTE_TYPES", "PROTOCOLS", "reset"]

# The group of the entry points of the plugins
GROUP = "mast_plugin"

# The plugin API of this MAST, and every API that it can load
API = 1
APIS = frozenset({1})

# The capabilities that core asks for
# Its crypto inventory can be read (mast crypto inventory)
COLLECT_CRYPTO = "collect-crypto"
# A stored credential can be tested on it (mast credentials test)
TEST_CREDENTIALS = "test-credentials"
# Its status can be polled (mast status, see mast.status)
COLLECT_STATUS = "collect-status"

# How a metric is summed up for an hour and a day (Metric.rollup)
ROLLUPS = ("avg", "min", "max", "last")

# Why a plugin was left out (Failure.problem)
# Its manifest or its commands cannot be imported
BROKEN = "broken"
# It is made for another plugin API or another version of MAST
INCOMPATIBLE = "incompatible"
# It takes a name that core or another plugin has
CONFLICT = "conflict"
# Its manifest or one of its commands breaks the rules of the API
INVALID = "invalid"
# It needs a kind of target that no installed plugin gives
MISSING = "missing"


# The types of an attribute of a kind (Attribute.type)
ATTRIBUTE_TYPES = ("str", "text", "int", "port", "bool")
# The protocols of an endpoint (Endpoint.protocol): TLS, whose
# certificate is checked, and SSH, whose host key is checked
PROTOCOLS = ("tls", "ssh")
# The types of a stored credential (Kind.credential_types): a user name
# and a password, or a user name and an SSH private key
CREDENTIAL_TYPES = ("password", "ssh-key")


@dataclass(frozen=True)
class Attribute(object):
    """
    _class_: `mast.plugins.Attribute(name, type="str", default=None,
    help="", choices=(), required=False, validate=None)`

    One setting of a target of a kind, such as the port of its XML
    management interface. Core keeps and checks the values
    (`mast.registry`); the plugin uses them. A secret is never an
    attribute: it is in a stored credential.

    * `name`: A lower-case name with underscores (`soma_port`).
    * `type`: One of `ATTRIBUTE_TYPES`: `str` (one line), `text`,
    `int`, `port` (1 to 65535) or `bool`.
    * `default`: The value when none is set. None means that the plugin
    decides (DataPower: the `[global]` of `appliances.conf`).
    * `help`: What it is, for the help and the web UI.
    * `choices`: The values that it may have, or `()` for any.
    * `required`: True if a target cannot be added without it.
    * `validate`: An optional function of the converted value. Raise
    `ValueError` with an explanation to refuse the value. Core names
    the attribute in the error and calls the function only on writes
    that set a value.
    """
    name: str
    type: str = "str"
    default: object = None
    help: str = ""
    choices: tuple = field(default=())
    required: bool = False
    validate: Callable[[object], None] | None = None


@dataclass(frozen=True)
class Endpoint(object):
    """
    _class_: `mast.plugins.Endpoint(name, protocol, port, title="")`

    A port of a target that MAST connects to, at the address of the
    target. Core keeps how its identity is checked (its trust: a
    certificate authority, a pinned certificate or host key), shows a
    new pin before it is saved, and asks for a review of a pin when the
    address of the target or the port changes.

    * `name`: A lower-case name (`soma`, `ssh`), unique in the kind.
    * `protocol`: `tls` or `ssh` (see `PROTOCOLS`).
    * `port`: The attribute of the kind that holds the port.
    * `title`: Its name for people (`XML management interface`).
    """
    name: str
    protocol: str
    port: str
    title: str = ""


@dataclass(frozen=True)
class Kind(object):
    """
    _class_: `mast.plugins.Kind(name, title, extends=None,
    capabilities=(), attributes=(), endpoints=(), version=1,
    credential_types=(), credential_test=None, scope="scope",
    connectivity_test=None, terminal=None, tasks=())`

    A kind of target that a plugin gives.

    * `name`: A lower-case name, with hyphens (`apic-gateway`). No two
    plugins give one name.
    * `title`: Its name for people (`IBM DataPower appliance`).
    * `extends`: None for a base kind. For an extension, the kind that
    it extends, of this plugin or another one.
    * `capabilities`: What MAST can do with a target of this kind,
    besides what the kind that it extends can. See `COLLECT_CRYPTO` and
    `TEST_CREDENTIALS`.
    * `attributes`: Its `Attribute`s. An extension has its own and those
    of the extensions between it and its base kind, never one with the
    name of an inherited attribute; the base kind's attributes stay
    with the base kind.
    * `endpoints`: Its `Endpoint`s, whose ports are its attributes.
    * `version`: The version of its attributes. A target records the
    version that its values were checked against.
    * `credential_types`: The types of stored credential that its
    commands take (see `CREDENTIAL_TYPES`), besides those of the kind
    that it extends. A credential can be bound to and used on a target
    only if one of its kinds takes its type.
    * `credential_test`: The id of the command that tests a stored
    credential on a target of this kind (`mast credentials test`), if
    the kind extends no kind that has one. Its result is a table with
    the columns `works` and `can change` (`yes` or `no`), and `target`
    (or `appliance`), `firmware` and `problem`. A kind with the
    capability `test-credentials` has one.
    * `scope`: What the scope of an asset of its crypto inventory is
    called (`domain` for DataPower), for the exports
    (`mast:domain`). An extension has the scope of its base kind.
    * `connectivity_test`: The id of the command that the Test button of
    the target bar of the web UI runs on its targets, if not its
    `credential_test`: one that takes the credentials of the bar and
    returns a table with a row for each target (`target` or
    `appliance`, and `works`, or columns of `yes` and `no`, `firmware`
    and `problem`).
    * `terminal`: `module:attribute` of the `mast.terminal.shell.Shell`
    of its targets on the Terminal page of the web UI, if they have
    one. An extension without one has that of the kind that it extends.
    * `tasks`: Its `Task`s: the commands that the wizard Add a target
    of the web UI runs once (`setup`) or schedules for the fleet of the
    target (`index`, `backup`). An extension without a task of a role
    has those of the nearest kind that it extends.
    """
    name: str
    title: str
    extends: str = None
    capabilities: tuple = field(default=())
    attributes: tuple = field(default=())
    endpoints: tuple = field(default=())
    version: int = 1
    credential_types: tuple = field(default=())
    credential_test: str = None
    scope: str = "scope"
    connectivity_test: str = None
    terminal: str = None
    tasks: tuple = field(default=())


# The roles of a Task
TASK_ROLES = ("setup", "index", "backup", "restore")


@dataclass(frozen=True)
class Task(object):
    """
    _class_: `mast.plugins.Task(role, command, title="", params=())`

    A command that MAST runs on the targets of a kind to set them up and
    keep them: the wizard Add a target of the web UI runs a `setup` task
    once on a new target, and offers to schedule the `index` and
    `backup` tasks for its fleet (and to run them once).

    * `role`: One of `TASK_ROLES`. `setup`: prepares a target for MAST,
    once, with a login that may change it (`linux.install-helper`).
    `index`: collects what MAST keeps of a target to show and search it
    (`linux.collect-index`). `backup`: backs it up; MAST keeps the
    backups with the job (`linux.backup`), and the command calls
    `mast.backups.record` for each file, so that the target's page lists
    it. `restore`: puts back a backup that `mast.backups.record` kept
    (`linux.restore`); its upload option gets the backup, and the
    values that the backup recorded fill its other options. The page of
    a target offers Restore on each backup; the wizard does not run it.
    * `command`: The id of the command (`provider.name`). It takes the
    targets, and a stored credential (`--credential`) or, for `setup`,
    `username:password` (`--credentials`). A `setup` command may take
    `--user`: the user that MAST logs in as later (that of the stored
    credential).
    * `title`: Its name for people, for a kind with more than one task
    of the role (`Back up every domain`). The default is the command.
    * `params`: The other parameters that it needs, the same for every
    target, as `(name, value)` pairs: `(("Domain", ("all-domains",)),)`.
    A tuple is given as a list.

    A kind may have more than one task of a role: the wizard offers each.
    """
    role: str
    command: str
    title: str = ""
    params: tuple = field(default=())

    def values(self):
        """
        _method_: `mast.plugins.Task.values(self)`

        Its `params` as a dict, with each tuple as a list.
        """
        return {name: list(value) if isinstance(value, tuple) else value
                for name, value in self.params}


# The kinds of target of core itself, which no plugin may give: a TCP or
# TLS port that belongs to no plugin
CORE_KINDS = (Kind(
    "endpoint", "A TCP or TLS port",
    capabilities=(COLLECT_CRYPTO,),
    attributes=(Attribute("port", "port", required=True,
                          help="The port to connect to."),),
    endpoints=(Endpoint("tls", "tls", "port", "The TLS port"),)),)


@dataclass(frozen=True)
class Collector(object):
    """
    _class_: `mast.plugins.Collector(name, kinds, command, params=None,
    ports=None, support=None)`

    A collector of the crypto inventory: what reads the cryptography of
    a target for `mast crypto inventory` (see `mast.crypto.inventory`).
    Its version is that of its plugin.

    * `name`: Its name, which each snapshot keeps (`datapower.config`).
    * `kinds`: The kinds of target that it reads; their extensions too.
    * `command`: The id of its command (`datapower.collect-crypto`),
    which reads one target and keeps a snapshot with core's writer
    (`mast.crypto.writer`). It runs as a child job of the inventory,
    so that the permissions of the plugin apply.
    * `params`: `module:function` that makes the parameters of the
    command for one target, or None. It is called with `(target,
    options)`: the name of the target and the options of the inventory
    (`mast.crypto.inventory.Inventory`, as a dict). The default is
    `{"targets": [target], ...}` with the credential options.
    * `ports`: `module:function` that lists the TLS ports of a target
    from one of its snapshots, for `mast crypto probe`, or None. It is
    called with `(target, snapshot_id)` and returns `[(host, port,
    what)]` (see `mast.crypto.probe.targets_of`). The default is each
    endpoint of a listener with a TLS server.
    * `support`: `module:function` that says what the software of a
    target can do for post-quantum key exchange, for the PQC readiness
    of the Crypto page, or None (not known). It is called with the
    `firmware` of the newest snapshot (None if not known) and returns
    `(level, text)`: a level of `mast.crypto.page.SUPPORT_LEVELS` and
    what it means for people.
    * `credential`: False if it reads a target without logging in (a
    TLS handshake): the inventory then needs no credential for it.
    """
    name: str
    kinds: tuple
    command: str
    params: str = None
    ports: str = None
    support: str = None
    credential: bool = True


# The collectors of core itself: the TLS of an endpoint, as a client
# sees it (mast.crypto.endpoint)
CORE_COLLECTORS = (Collector(
    "core.tls-endpoint", ("endpoint",), "core.crypto-collect-endpoint",
    params="mast.crypto.endpoint:child_params", credential=False),)


@dataclass(frozen=True)
class Metric(object):
    """
    _class_: `mast.plugins.Metric(name, title, unit="", rollup="avg",
    warn=None, critical=None, lower_is_worse=False)`

    A number that a `Monitor` reads from a target, which core keeps,
    charts and sums up (see `mast.status`).

    * `name`: Its name, lower case with `_` (`mem_used_pct`).
    * `title`: Its name for people (`Memory used`).
    * `unit`: Its unit, shown after the value (`%`, `MB`), or "".
    * `rollup`: How an hour and a day of it are summed up: `avg`, `min`,
    `max` or `last` (see `ROLLUPS`). Each rollup also keeps the
    minimum, the maximum and how many samples there were.
    * `warn`, `critical`: The default thresholds of its health, or None
    for none. A fleet may change them (`mast monitoring set`).
    * `lower_is_worse`: True if a value under the threshold is the
    problem (free space), not one over it.
    """
    name: str
    title: str
    unit: str = ""
    rollup: str = "avg"
    warn: float = None
    critical: float = None
    lower_is_worse: bool = False


@dataclass(frozen=True)
class Action(object):
    """
    _class_: `mast.plugins.Action(command, label, values=None, row=False,
    near=None, when=None)`

    A button next to the data of a `View` (or of a part of core's pages)
    that opens Run a command with `command` chosen, on the targets of
    the view, with `values` filled in. Core shows it only to a user who
    may run the command there.

    * `command`: The id of the command (`linux.allow-port`).
    * `label`: The text of the button (`Allow a port`).
    * `values`: The values of its options, by name. In an action of a
    row, `"{key}"` in a value is the value of the column `key` of the
    row (`{"service": "{name}"}`).
    * `row`: True for a button in each row, on the target of the row;
    False for one button over the table, on every target of the view.
    * `near`: For an action that is not in a view: the part of a page of
    core that it goes next to (`network.listening`, `network.routes`,
    `network.addresses`).
    * `when`: For an action of a row: `{key: (values...)}`, the row gets
    it only if the column `key` has one of the values (Unlock only on a
    locked user). None: every row.
    """
    command: str
    label: str
    values: dict = None
    row: bool = False
    near: str = None
    when: dict = None


@dataclass(frozen=True)
class View(object):
    """
    _class_: `mast.plugins.View(name, title, kinds, rows, requires,
    actions=(), help="", search=None)`

    A table of what MAST knows about some targets of a plugin's kinds,
    from its own database only (status detail, the plugin's tables):
    nothing logs in to a target. Core shows the same view for one target
    (its page), for the members of a fleet (the fleet's page) and for
    every target that the user sees (the plugin's page), so that the
    three agree; only the scope differs.

    * `name`, `title`: Its name (in addresses) and its title.
    * `kinds`: The kinds of target that it is about (their extensions
    too).
    * `rows`: `module:function`, called with `(targets, query)`: the
    `mast.registry.Target`s of the scope that the user may see and may
    run `requires` on, and the text of the search box (empty: every
    row). It returns a `Table`.
    * `requires`: What gives the view: a command id (a user sees the
    rows of a target only if they may run it on that target), or a
    capability and a permission path, `"r:mast/core/read-status"` (the
    view of what the status polls read).
    * `actions`: Its `Action`s.
    * `help`: What it shows, for the help of the page.
    * `search`: The help of a search of the plugin's own (a version
    test of a package), or None: the table is filtered as one types.
    * `complete`: The source of the names that its search box offers
    (`linux.package`, see `mast.web.complete`), or None.
    """
    name: str
    title: str
    kinds: tuple
    rows: str
    requires: str
    actions: tuple = field(default=())
    help: str = ""
    search: str = None
    complete: str = None


@dataclass(frozen=True)
class Table(object):
    """
    _class_: `mast.plugins.Table(columns, rows, notes=())`

    What a `View` returns. `columns`: `(key, title)` pairs; `rows`: a
    dict for each row, by key, with the key `target` (the name of its
    target) whether or not it is a column; `notes`: lines to show over
    the table (hosts with no index yet).
    """
    columns: tuple
    rows: list
    notes: tuple = field(default=())


@dataclass(frozen=True)
class Monitor(object):
    """
    _class_: `mast.plugins.Monitor(kinds, read, metrics=(), facts=(),
    panel=None)`

    How core reads the status of the targets of some kinds (see
    `mast.status`). The kinds have the capability `COLLECT_STATUS`.

    * `kinds`: The kinds of target that it reads; their extensions too.
    * `read`: `module:function` that reads one target. Core calls it
    with `(target, login, timeout, previous)`: the
    `mast.registry.Target`, a `mast.status.Login` (the stored
    credential of the poll, opened as for a job), the seconds that it
    may take, and the `detail` of the last poll (None if there was
    none). It returns a `mast.status.Reading`, and raises when the
    target cannot be read. It never writes to the database.
    * `metrics`: Its `Metric`s, which are charted and summed up.
    * `facts`: The names of the facts that it gives: text or numbers
    that are shown, not charted (firmware, OS, serial).
    * `panel`: `module:function` that makes the HTML of a part of the
    Status page for one target, from its `detail`, or None. It is
    called with `(target, detail)` and returns markup that is safe
    (`markupsafe.Markup`).
    """
    kinds: tuple
    read: str
    metrics: tuple = field(default=())
    facts: tuple = field(default=())
    panel: str = None

    def metric(self, name):
        """The `Metric` named `name`, or None."""
        for metric in self.metrics:
            if metric.name == name:
                return metric
        return None


@dataclass(frozen=True)
class SetTemplate(object):
    """
    _class_: `mast.plugins.SetTemplate(name, description, rules)`

    A template of a permission set that a plugin gives: rules over its
    own commands that an admin may want for a team (`mast permissions
    add-set --template NAME -n SET`). MAST copies it into a set of the
    admin's own, which the admin may change. Installing a plugin grants
    nothing: its commands go to the roles of MAST by their `access`
    (`mast.permissions.roles`), and a template adds only what the roles
    do not give, such as the file changes of a host and nothing more.

    * `name`: A lower-case name that starts with the provider and a
    hyphen (`linux-accounts`).
    * `description`: What a user of the set may do.
    * `rules`: Dicts `{"path", "allow", "deny", "scope"}`. A path is one
    of the plugin's own (`mast/PROVIDER/NAME`, which may end in `*`) or
    `mast/core/list-targets` and `mast/core/list-fleets` (so that the
    members see the targets), and a scope is None or `{"all": True}`: a
    plugin knows no target of an installation. The admin gives the
    scope of the copy (`--fleet`).
    """
    name: str
    description: str
    rules: tuple = field(default=())


@dataclass(frozen=True)
class Migrations(object):
    """
    _class_: `mast.plugins.Migrations(location, tables, head, core="0001")`

    The tables that a plugin keeps in the database of MAST, and their
    migrations (see `mast.jobs.schemas`).

    * `location`: `package:directory` of its Alembic scripts
    (`mast_datapower:migrations`). Its `env.py` calls
    `mast.jobs.schemas.run_env(PROVIDER)`.
    * `tables`: The names of the tables that it owns. Only these: a
    migration of a plugin never changes a table of core, and may refer
    to the documented tables of core (`targets.id`, ...) with foreign
    keys.
    * `head`: Its newest revision, a number such as `"0003"`, so that
    MAST checks the database without reading the scripts.
    * `core`: The oldest revision of the tables of core that its head
    works with. Core is not taken below it while the plugin is at its
    head (`mast.jobs.schemas.downgrade`).
    """
    location: str
    tables: tuple
    head: str
    core: str = "0001"


@dataclass(frozen=True)
class Manifest(object):
    """
    _class_: `mast.plugins.Manifest(provider, title, version, api, core,
    commands, kinds=(), pages=(), templates=())`

    What a plugin is, without its code.

    * `provider`: The name of the plugin, its root on the command line,
    and the first part of its ids and permission paths (`datapower`).
    * `title`: Its name for people (`IBM DataPower`).
    * `version`: Its version.
    * `api`: The plugin API that it is made for (`1`, see `API`).
    * `core`: The versions of MAST (the distribution `mcindi-mast`)
    that it works with, as a version specifier: `">=4.0,<5"`.
    * `commands`: `module:attribute` of its `mast.cli.Cli`, whose
    `provider` is `provider`.
    * `kinds`: The `Kind`s of target that it gives: base kinds, and
    extensions of its own kinds or of those of other plugins. Its
    commands may accept these and the kinds of other plugins.
    * `templates`: The `SetTemplate`s that it gives: rules of permission
    sets over its own commands, which an admin copies.
    * `pages`: `module:attribute` of each `mast.web.page.Page` that it
    adds to the web UI. The web UI loads them only while the plugin is
    used (see `mast.web.page`).
    * `migrations`: Its tables (`Migrations`), or None if it has none.
    * `retention`: `module:function` that deletes what is old in its
    tables, which the retention of core calls each day (see
    `mast.jobs.retention`), or None. It is called with `(now, dry_run,
    cutoff, batch)`, where `cutoff(rule)` is the time before which the
    rule `rule` of `[retention]` in `jobs.conf` deletes (None: kept for
    ever), and returns `{rule: how many}`.
    * `rule_packs`: the modules of its posture rules of the crypto
    inventory (`mast.crypto.rules`), imported when the rules are
    loaded. Their ids start with `provider.`.
    * `collectors`: its `Collector`s of the crypto inventory.
    * `monitors`: its `Monitor`s of the status of its kinds.
    * `status`: `module:function` that gives the status of its targets in
    a few words, for the Targets page of the web UI, or None. It is
    called with a list of `mast.registry.Target`s (of its kinds) and
    returns `{target name: {"collected_at": datetime or None, "ok": bool
    or None, "summary": text, "error": text or None}}`; a target that it
    has nothing on is left out.
    * `tests`: the package of its tests, with the packages `unit` and
    `integration`, which `mast selftest` and the tests of a checkout run
    with those of core, or None.
    * `home`: the package whose folder `_home` has the files that the
    plugin gives a MAST home (`mast setup install`, see `mast.setup`):
    its configuration in `etc/default`, its data, its scripts. None if
    it gives none.
    * `choices`: the module that fills its widgets that are a choice from
    a list, for the web UI, or None. It has `is_choice(widget)`,
    `choices(widget)`, `ask(widget, targets, credentials, timeout,
    check_hostname)` (a choice that asks the targets, with typed
    credentials), `LOOKUP_COMMAND`, `lookup_params(widget, targets,
    credential, no_check_hostname, timeout)` (the same with a stored
    credential, as a job) and `from_result(data)`.
    * `completions`: `module:attribute` of a dict of name to function
    that gives the names the web UI offers as one types, from MAST's
    database only (see `mast.web.complete`), or None. Its sources are
    `provider.name`.
    * `views`: its `View`s, shown on the pages of its targets, of their
    fleets and on a page of their own.
    * `actions`: its `Action`s that go next to a part of core's pages
    (`Action(near="network.listening")`).
    """
    provider: str
    title: str
    version: str
    api: int
    core: str
    commands: str
    kinds: tuple = field(default=())
    pages: tuple = field(default=())
    templates: tuple = field(default=())
    migrations: Migrations = None
    retention: str = None
    rule_packs: tuple = field(default=())
    collectors: tuple = field(default=())
    monitors: tuple = field(default=())
    choices: str = None
    completions: str = None
    views: tuple = field(default=())
    actions: tuple = field(default=())
    status: str = None
    home: str = None
    tests: str = None


@dataclass(frozen=True)
class Failure(object):
    """
    _class_: `mast.plugins.Failure(name, distribution, problem, reason,
    fix)`

    A plugin that was left out.

    * `name`: The name of its entry point: its provider.
    * `distribution`: The Python distribution that installed it.
    * `problem`: `BROKEN`, `INCOMPATIBLE`, `CONFLICT`, `INVALID` or
    `MISSING`.
    * `reason`: What is wrong.
    * `fix`: What to do about it.
    """
    name: str
    distribution: str
    problem: str
    reason: str
    fix: str


_state = None


def _distribution(entry_point):
    dist = getattr(entry_point, "dist", None)
    return dist.name if dist is not None else ""


def _core_version():
    # Imported here: mast imports nothing heavy, but keep this module
    # cheap to import
    from mast import __version__
    return __version__


def _named(distribution, name):
    """How a fix names the distribution of a plugin."""
    return distribution or "the plugin {}".format(name)


def _fix(problem, distribution, name):
    """The usual fix for a failure of `problem`."""
    who = _named(distribution, name)
    if problem == BROKEN:
        return "Reinstall {}, or uninstall it.".format(who)
    if problem == INVALID:
        return ("Report this to the authors of {}, and install a version "
                "without the fault or uninstall it.".format(who))
    if problem == INCOMPATIBLE:
        return ("Install a version of {} for MAST {} (plugin API {}), "
                "or uninstall it.".format(who, _core_version(), API))
    return "Uninstall {}.".format(who)


def _lower_name(value):
    return isinstance(value, str) and value.isidentifier() and \
        value == value.lower()


_NAME = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")


def is_name(value):
    """
    _function_: `mast.plugins.is_name(value)`

    True if `value` can be the name of a kind or a capability: lower
    case, digits and single hyphens, such as `apic-gateway`.
    """
    return isinstance(value, str) and bool(_NAME.match(value))


def _kinds_problem(manifest):
    """What is wrong with the kinds of a manifest by themselves, or
    None."""
    if isinstance(manifest.kinds, (str, Kind)) or not all(
            isinstance(kind, Kind) for kind in manifest.kinds):
        return "its kinds {!r} are not a tuple of mast.plugins.Kind".format(
            manifest.kinds)
    names = [kind.name for kind in manifest.kinds]
    for kind in manifest.kinds:
        if not is_name(kind.name):
            return "the kind {!r} is not a lower-case name".format(kind.name)
        if kind.extends is not None and not is_name(kind.extends):
            return "the kind {} extends {!r}, which is not a name".format(
                kind.name, kind.extends)
        if isinstance(kind.capabilities, str) or not all(
                is_name(c) for c in kind.capabilities):
            return "the capabilities {!r} of the kind {} are not a tuple " \
                   "of names".format(kind.capabilities, kind.name)
        if not is_name(kind.scope):
            return "the scope {!r} of the kind {} is not a lower-case " \
                   "name".format(kind.scope, kind.name)
        problem = _schema_problem(kind)
        if problem:
            return problem
    if len(names) != len(set(names)):
        return "it gives one kind twice"
    return None


_ATTRIBUTE_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
_LAST = re.compile(r"^[A-Za-z0-9_.:@\[\]-]*\*?$")


_LISTING = ("mast/core/list-targets", "mast/core/list-fleets")


def _templates_problem(manifest):
    """What is wrong with the templates of a manifest, or None."""
    if isinstance(manifest.templates, (str, SetTemplate)) or not all(
            isinstance(item, SetTemplate) for item in manifest.templates):
        return "its templates are not a tuple of mast.plugins.SetTemplate"
    names = [item.name for item in manifest.templates]
    if len(names) != len(set(names)):
        return "it defines one template twice"
    prefix = manifest.provider + "-"
    own = "mast/{}/".format(manifest.provider)
    for item in manifest.templates:
        if not is_name(item.name) or not item.name.startswith(prefix):
            return "the template {!r} is not a lower-case name that starts " \
                   "with {}".format(item.name, prefix)
        if isinstance(item.rules, (str, dict)) or not item.rules:
            return "the template {} has no rules".format(item.name)
        for rule in item.rules:
            if not isinstance(rule, dict) or \
                    set(rule) - {"path", "allow", "deny", "scope"}:
                return "a rule of the template {} is not {{path, allow, " \
                       "deny, scope}}".format(item.name)
            path = rule.get("path")
            if path not in _LISTING and (
                    not isinstance(path, str) or not path.startswith(own)
                    or not _LAST.match(path[len(own):]) or path == own):
                return "the template {} has the path {!r}, which is not " \
                       "one of the plugin's own ({}NAME) or of the lists " \
                       "of targets and fleets".format(item.name, path, own)
            given = list(rule.get("allow") or []) + \
                list(rule.get("deny") or [])
            if not given or any(c not in ("r", "w", "x") for c in given):
                return "a rule of the template {} allows or denies " \
                       "something other than r, w and x".format(item.name)
            if rule.get("scope") not in (None, {"all": True}):
                return "a rule of the template {} has a scope other than " \
                       "all targets: a plugin knows no target".format(
                           item.name)
    return None


_REVISION = re.compile(r"^[0-9]{4}$")
_TABLE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def _migrations_problem(manifest):
    """What is wrong with the tables of a manifest, or None."""
    found = manifest.migrations
    if found is None:
        return None
    if not isinstance(found, Migrations):
        return "its migrations are not a mast.plugins.Migrations"
    if not isinstance(found.location, str) or ":" not in found.location:
        return "the location of its migrations {!r} is not " \
               "package:directory".format(found.location)
    if isinstance(found.tables, str) or not found.tables or not all(
            isinstance(t, str) and _TABLE.match(t) for t in found.tables):
        return "its tables {!r} are not a tuple of lower-case table " \
               "names".format(found.tables)
    if any(t.startswith("mast_schema_") for t in found.tables):
        return "a table that starts with mast_schema_ belongs to core"
    for name in ("head", "core"):
        if not isinstance(getattr(found, name), str) or \
                not _REVISION.match(getattr(found, name)):
            return "the {} revision {!r} of its migrations is not four " \
                   "digits".format(name, getattr(found, name))
    return None


def _schema_problem(kind):
    """What is wrong with the attributes and endpoints of one kind by
    themselves, or None."""
    if isinstance(kind.attributes, (str, Attribute)) or not all(
            isinstance(a, Attribute) for a in kind.attributes):
        return "the attributes of the kind {} are not a tuple of " \
               "mast.plugins.Attribute".format(kind.name)
    if isinstance(kind.endpoints, (str, Endpoint)) or not all(
            isinstance(e, Endpoint) for e in kind.endpoints):
        return "the endpoints of the kind {} are not a tuple of " \
               "mast.plugins.Endpoint".format(kind.name)
    if isinstance(kind.credential_types, str) or not all(
            t in CREDENTIAL_TYPES for t in kind.credential_types):
        return "the credential types {!r} of the kind {} are not a tuple " \
               "of {}".format(kind.credential_types, kind.name,
                              ", ".join(CREDENTIAL_TYPES))
    if kind.credential_test is not None and (
            not isinstance(kind.credential_test, str)
            or kind.credential_test.count(".") != 1):
        return "the credential test {!r} of the kind {} is not the id of " \
               "a command".format(kind.credential_test, kind.name)
    if kind.connectivity_test is not None and (
            not isinstance(kind.connectivity_test, str)
            or kind.connectivity_test.count(".") != 1):
        return "the connectivity test {!r} of the kind {} is not the id " \
               "of a command".format(kind.connectivity_test, kind.name)
    if isinstance(kind.tasks, (str, Task)) or not all(
            isinstance(task, Task) for task in kind.tasks):
        return "the tasks of the kind {} are not a tuple of " \
               "mast.plugins.Task".format(kind.name)
    seen_tasks = set()
    for task in kind.tasks:
        if task.role not in TASK_ROLES:
            return "a task of the kind {} has the role {!r}, not one of " \
                   "{}".format(kind.name, task.role, ", ".join(TASK_ROLES))
        if not isinstance(task.command, str) or task.command.count(".") != 1:
            return "the task {!r} of the kind {} is not the id of a " \
                   "command".format(task.command, kind.name)
        if (task.role, task.command) in seen_tasks:
            return "the kind {} has the {} task {} twice".format(
                kind.name, task.role, task.command)
        seen_tasks.add((task.role, task.command))
        if isinstance(task.params, (str, dict)) or not all(
                isinstance(pair, tuple) and len(pair) == 2
                and isinstance(pair[0], str) for pair in task.params):
            return "the params of the task {} of the kind {} are not a " \
                   "tuple of (name, value) pairs".format(task.command,
                                                         kind.name)
    if not isinstance(kind.version, int) or kind.version < 1:
        return "the version of the kind {} is not a number from 1".format(
            kind.name)
    seen = set()
    for attribute in kind.attributes:
        if not isinstance(attribute.name, str) or \
                not _ATTRIBUTE_NAME.match(attribute.name):
            return "the attribute {!r} of the kind {} is not a lower-case " \
                   "name".format(attribute.name, kind.name)
        if attribute.name in seen:
            return "the kind {} has the attribute {} twice".format(
                kind.name, attribute.name)
        seen.add(attribute.name)
        if attribute.type not in ATTRIBUTE_TYPES:
            return "the attribute {} of the kind {} has the type {!r}, " \
                   "not one of {}".format(attribute.name, kind.name,
                                          attribute.type,
                                          ", ".join(ATTRIBUTE_TYPES))
        if attribute.validate is not None and not callable(attribute.validate):
            return "the validator for {} of the kind {} must be callable".format(
                attribute.name, kind.name)
    names = set()
    for endpoint in kind.endpoints:
        if not is_name(endpoint.name) or endpoint.name in names:
            return "the endpoint {!r} of the kind {} is not a name, or it " \
                   "has it twice".format(endpoint.name, kind.name)
        names.add(endpoint.name)
        if endpoint.protocol not in PROTOCOLS:
            return "the endpoint {} of the kind {} has the protocol {!r}, " \
                   "not one of {}".format(endpoint.name, kind.name,
                                          endpoint.protocol,
                                          ", ".join(PROTOCOLS))
    return None


def _check(entry_point, manifest, distribution):
    """
    Return `(kind, reason, fix)` to leave the plugin out, or None.
    """
    # Imported here: packaging and mast.roots are only needed now
    from packaging.specifiers import InvalidSpecifier, SpecifierSet
    from packaging.version import Version
    from mast import roots
    who = _named(distribution, entry_point.name)
    if not isinstance(manifest, Manifest):
        return (BROKEN, "{} is not a mast.plugins.Manifest".format(
            entry_point.value), None)
    if manifest.provider != entry_point.name:
        return (INVALID, "its manifest names the provider {!r}, its entry "
                "point {!r}".format(manifest.provider, entry_point.name),
                None)
    if not _lower_name(manifest.provider):
        return (INVALID, "the provider {!r} is not a lower-case "
                "name".format(manifest.provider), None)
    if manifest.provider in roots.RESERVED:
        return (CONFLICT, "the provider {!r} is a name of core".format(
            manifest.provider), "Uninstall {}.".format(who))
    if manifest.api not in APIS:
        return (INCOMPATIBLE, "it is made for plugin API {!r}, and this "
                "MAST has plugin API {}".format(manifest.api, API), None)
    try:
        supported = SpecifierSet(manifest.core)
    except (InvalidSpecifier, TypeError):
        return (INVALID, "its core versions {!r} are not a version "
                "specifier".format(manifest.core), None)
    version = _core_version()
    if not supported.contains(Version(version), prereleases=True):
        return (INCOMPATIBLE, "it needs MAST {}, and this is MAST "
                "{}".format(manifest.core, version),
                "Install a version of {} for MAST {}, or a MAST {}.".format(
                    who, version, manifest.core))
    problem = _kinds_problem(manifest) or _templates_problem(manifest) or \
        _migrations_problem(manifest)
    if problem:
        return (INVALID, problem, None)
    if manifest.retention is not None and (
            not isinstance(manifest.retention, str)
            or ":" not in manifest.retention):
        return (INVALID, "its retention {!r} is not module:function".format(
            manifest.retention), None)
    if isinstance(manifest.rule_packs, str) or not all(
            isinstance(module, str) and module and ":" not in module
            for module in manifest.rule_packs):
        return (INVALID, "its rule_packs {!r} are not a tuple of "
                "modules".format(manifest.rule_packs), None)
    problem = _collectors_problem(manifest) or _monitors_problem(manifest)
    if problem:
        return (INVALID, problem, None)
    if manifest.tests is not None and (
            not isinstance(manifest.tests, str) or not manifest.tests
            or ":" in manifest.tests):
        return (INVALID, "its tests {!r} are not a package".format(
            manifest.tests), None)
    if manifest.home is not None and (
            not isinstance(manifest.home, str) or not manifest.home
            or ":" in manifest.home):
        return (INVALID, "its home {!r} is not a package".format(
            manifest.home), None)
    if manifest.status is not None and (
            not isinstance(manifest.status, str) or ":" not in manifest.status):
        return (INVALID, "its status {!r} is not module:function".format(
            manifest.status), None)
    if manifest.choices is not None and (
            not isinstance(manifest.choices, str) or not manifest.choices
            or ":" in manifest.choices):
        return (INVALID, "its choices {!r} are not a module".format(
            manifest.choices), None)
    if isinstance(manifest.pages, str) or not all(
            isinstance(page, str) and ":" in page for page in manifest.pages):
        return (INVALID, "its pages {!r} are not a tuple of "
                "module:attribute".format(manifest.pages), None)
    core = {kind.name for kind in CORE_KINDS}
    for kind in manifest.kinds:
        if kind.name in core:
            return (CONFLICT, "the kind {!r} is a kind of core".format(
                kind.name), "Uninstall {}.".format(who))
    return None


def _collectors_problem(manifest):
    """What is wrong with the collectors of `manifest`, or None. Their
    kinds may be those of other plugins, so that a plugin can collect
    an extension of a kind; whether they exist is known only when every
    plugin is loaded (`collector_of`)."""
    if isinstance(manifest.collectors, (str, Collector)):
        return "its collectors {!r} are not a tuple of Collectors".format(
            manifest.collectors)
    names = set()
    for collector in manifest.collectors:
        if not isinstance(collector, Collector):
            return "its collector {!r} is not a Collector".format(collector)
        if not isinstance(collector.name, str) or \
                not collector.name.startswith(manifest.provider + "."):
            return "the name of its collector {!r} does not start with " \
                "{!r}".format(collector.name, manifest.provider + ".")
        if collector.name in names:
            return "it has two collectors named {!r}".format(collector.name)
        names.add(collector.name)
        if isinstance(collector.kinds, str) or not collector.kinds or \
                not all(isinstance(k, str) and k for k in collector.kinds):
            return "the kinds {!r} of its collector {!r} are not a tuple " \
                "of kinds".format(collector.kinds, collector.name)
        if not isinstance(collector.command, str) or \
                not collector.command.startswith(manifest.provider + "."):
            return "the command {!r} of its collector {!r} is not one of " \
                "its commands".format(collector.command, collector.name)
        for field_ in ("params", "ports", "support"):
            value = getattr(collector, field_)
            if value is not None and (
                    not isinstance(value, str) or ":" not in value):
                return "the {} {!r} of its collector {!r} are not " \
                    "module:function".format(field_, value, collector.name)
    return None


_METRIC_NAME = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def _monitors_problem(manifest):
    """What is wrong with the monitors of `manifest`, or None."""
    if isinstance(manifest.monitors, (str, Monitor)):
        return "its monitors {!r} are not a tuple of Monitors".format(
            manifest.monitors)
    kinds = set()
    for monitor in manifest.monitors:
        if not isinstance(monitor, Monitor):
            return "its monitor {!r} is not a Monitor".format(monitor)
        if isinstance(monitor.kinds, str) or not monitor.kinds or \
                not all(isinstance(k, str) and k for k in monitor.kinds):
            return "the kinds {!r} of a monitor are not a tuple of " \
                "kinds".format(monitor.kinds)
        if kinds & set(monitor.kinds):
            return "two of its monitors read the kind {!r}".format(
                sorted(kinds & set(monitor.kinds))[0])
        kinds |= set(monitor.kinds)
        for field_ in ("read", "panel"):
            value = getattr(monitor, field_)
            if (value is not None or field_ == "read") and (
                    not isinstance(value, str) or ":" not in value):
                return "the {} {!r} of a monitor is not " \
                    "module:function".format(field_, value)
        if isinstance(monitor.metrics, (str, Metric)) or \
                isinstance(monitor.facts, str):
            return "the metrics and facts of a monitor are tuples"
        names = set()
        for metric in monitor.metrics:
            if not isinstance(metric, Metric):
                return "its metric {!r} is not a Metric".format(metric)
            if not isinstance(metric.name, str) or \
                    not _METRIC_NAME.match(metric.name):
                return "the metric name {!r} is not lower case with " \
                    "_".format(metric.name)
            if metric.name in names:
                return "a monitor has two metrics named {!r}".format(
                    metric.name)
            names.add(metric.name)
            if metric.rollup not in ROLLUPS:
                return "the rollup {!r} of the metric {!r} is not one of " \
                    "{}".format(metric.rollup, metric.name, ", ".join(ROLLUPS))
            for limit in (metric.warn, metric.critical):
                if limit is not None and (
                        isinstance(limit, bool)
                        or not isinstance(limit, (int, float))):
                    return "the thresholds of the metric {!r} are not " \
                        "numbers".format(metric.name)
        for fact in monitor.facts:
            if not isinstance(fact, str) or not _METRIC_NAME.match(fact):
                return "the fact name {!r} is not lower case with " \
                    "_".format(fact)
    return None


def _resolve_kinds(found, failed):
    """
    Leave out the plugins whose kinds cannot be used, until all that
    are left can: a kind that two plugins give, an extension of a kind
    that no plugin gives (also one of a plugin that was left out), and
    extensions that extend each other in a circle.
    """
    changed = True
    while changed:
        changed = False
        givers = {}
        for name, (manifest, _) in found.items():
            for kind in manifest.kinds:
                givers.setdefault(kind.name, []).append(name)
        # A kind that two plugins give belongs to neither: which one is
        # installed first does not decide
        for kind, names in sorted(givers.items()):
            if len(names) < 2:
                continue
            who = [_named(found[n][1], n) for n in names]
            for name in names:
                failed.append(Failure(
                    name, found.pop(name)[1], CONFLICT,
                    "the kind {!r} is given by {}".format(kind, " and ".join(
                        "the plugin " + n for n in sorted(names))),
                    "Uninstall all but one of {}.".format(", ".join(who))))
            changed = True
        if changed:
            continue
        parents = {kind.name: kind.extends for kind in CORE_KINDS}
        for manifest, _ in found.values():
            for kind in manifest.kinds:
                parents[kind.name] = kind.extends
        for name in sorted(found):
            manifest, distribution = found[name]
            for kind in manifest.kinds:
                missing = _missing_ancestor(kind.name, parents)
                if missing is None:
                    continue
                found.pop(name)
                if missing is _CIRCLE:
                    failed.append(Failure(
                        name, distribution, INVALID,
                        "its kind {} extends itself through other "
                        "kinds".format(kind.name),
                        _fix(INVALID, distribution, name)))
                else:
                    failed.append(Failure(
                        name, distribution, MISSING,
                        "its kind {} extends the kind {!r}, which no "
                        "installed plugin gives".format(kind.name, missing),
                        "Install the plugin that gives the kind {!r}, or "
                        "uninstall {}.".format(
                            missing, _named(distribution, name))))
                changed = True
                break
        if changed:
            continue
        # The attributes and endpoints across the kinds that an
        # extension extends
        known = {kind.name: kind for kind in CORE_KINDS}
        for manifest, _ in found.values():
            for kind in manifest.kinds:
                known[kind.name] = kind
        for name in sorted(found):
            manifest, distribution = found[name]
            for kind in manifest.kinds:
                problem = _inherited_problem(kind, known)
                if problem is None:
                    continue
                found.pop(name)
                failed.append(Failure(name, distribution, INVALID, problem,
                                      _fix(INVALID, distribution, name)))
                changed = True
                break


def _chain(name, known):
    """[name, the kind that it extends, ...] up to the base kind."""
    chain = []
    while name is not None and name in known and name not in chain:
        chain.append(name)
        name = known[name].extends
    return chain


def _inherited_problem(kind, known):
    """What is wrong with `kind` against the kinds that it extends."""
    chain = _chain(kind.name, known)
    inherited = set()
    for ancestor in chain[1:]:
        inherited.update(a.name for a in known[ancestor].attributes)
    for attribute in kind.attributes:
        if attribute.name in inherited:
            return "the kind {} redefines the attribute {} of a kind that " \
                   "it extends".format(kind.name, attribute.name)
    entry = chain[:-1] if len(chain) > 1 else chain
    ports = {a.name for k in entry for a in known[k].attributes}
    endpoints = [e.name for k in entry for e in known[k].endpoints]
    if len(endpoints) != len(set(endpoints)):
        return "the kind {} has an endpoint with the name of an endpoint " \
               "of a kind that it extends".format(kind.name)
    if TEST_CREDENTIALS in kind.capabilities and not any(
            known[k].credential_test for k in chain):
        return "the kind {} can test credentials, and names no command " \
               "that does it (credential_test)".format(kind.name)
    for endpoint in kind.endpoints:
        if endpoint.port not in ports:
            return "the port of the endpoint {} of the kind {} is {!r}, " \
                   "which is not one of its attributes".format(
                       endpoint.name, kind.name, endpoint.port)
    return None


_CIRCLE = object()


def _missing_ancestor(name, parents):
    """The first ancestor of the kind `name` that is not known, `_CIRCLE`
    for a circle, or None."""
    seen = set()
    while name is not None:
        if name in seen:
            return _CIRCLE
        seen.add(name)
        if name not in parents:
            return name
        name = parents[name]
    return None


# Set (to anything) to load the conformance plugin of core's tests,
# mast.testsuite.conformance, as though it were installed: the tests of
# core set it for themselves and for the processes that they start. It
# names nothing to load: only that plugin, which comes with core.
CONFORMANCE = "MAST_TEST_CONFORMANCE"


def _entry_points():
    """The entry points of the installed plugins, and the conformance
    plugin's if `CONFORMANCE` is set."""
    found = list(importlib.metadata.entry_points(group=GROUP))
    if os.environ.get(CONFORMANCE) and not any(
            ep.name == "conformance" for ep in found):
        found.append(importlib.metadata.EntryPoint(
            "conformance", "mast.testsuite.conformance.plugin:manifest",
            GROUP))
    return found


def _load():
    found, failed = {}, []

    def leave_out(entry_point, distribution, problem, reason, fix=None):
        failed.append(Failure(
            entry_point.name, distribution, problem, reason,
            fix or _fix(problem, distribution, entry_point.name)))

    entry_points = sorted(
        _entry_points(),
        key=lambda ep: (ep.name, _distribution(ep)))
    for entry_point in entry_points:
        distribution = _distribution(entry_point)
        if entry_point.name in found:
            other = found[entry_point.name][1]
            leave_out(entry_point, distribution, CONFLICT,
                      "the provider {!r} is already given by {}".format(
                          entry_point.name, other),
                      "Uninstall {} or {}.".format(
                          _named(distribution, entry_point.name), other))
            continue
        try:
            manifest = entry_point.load()
        except Exception as exc:
            leave_out(entry_point, distribution, BROKEN,
                      "its manifest cannot be loaded: {}".format(exc))
            continue
        problem = _check(entry_point, manifest, distribution)
        if problem:
            leave_out(entry_point, distribution, *problem)
            continue
        found[manifest.provider] = (manifest, distribution)
    _resolve_kinds(found, failed)
    return found, failed


def _loaded():
    global _state
    if _state is None:
        _state = _load()
    return _state


def manifests():
    """
    _function_: `mast.plugins.manifests()`

    Return the `Manifest` of each plugin that can be used, by provider.
    """
    return {name: value[0] for name, value in _loaded()[0].items()}


def distribution(name):
    """
    _function_: `mast.plugins.distribution(name)`

    Return the name of the distribution that installed the plugin
    `name`, or `""`.
    """
    found, failed = _loaded()
    if name in found:
        return found[name][1]
    for item in failed:
        if item.name == name:
            return item.distribution
    return ""


def failures():
    """
    _function_: `mast.plugins.failures()`

    Return the `Failure`s: the plugins that were left out. The command
    registry adds a plugin whose commands cannot be loaded, or break the
    rules of the API.
    """
    return list(_loaded()[1])


def failure(name):
    """
    _function_: `mast.plugins.failure(name)`

    Return the `Failure` of the plugin `name`, or None.
    """
    for item in failures():
        if item.name == name:
            return item
    return None


def fail(name, problem, reason, fix=None):
    """
    _function_: `mast.plugins.fail(name, problem, reason, fix=None)`

    Leave the plugin `name` out from now on, for `reason`. The default
    `fix` is the usual one for `problem`. A plugin whose kind extends a
    kind of `name` is left out too.
    """
    found, failed = _loaded()
    dist = distribution(name)
    found.pop(name, None)
    failed.append(Failure(name, dist, problem, reason,
                          fix or _fix(problem, dist, name)))
    _resolve_kinds(found, failed)


def kinds():
    """
    _function_: `mast.plugins.kinds()`

    Return every `Kind` that can be used, by name: those of core and
    those of the plugins that are used.
    """
    found = {kind.name: kind for kind in CORE_KINDS}
    for manifest, _ in _loaded()[0].values():
        for kind in manifest.kinds:
            found[kind.name] = kind
    return found


def provider_of(kind):
    """
    _function_: `mast.plugins.provider_of(kind)`

    Return the provider that gives the kind `kind` (`core` for a kind of
    core), or None.
    """
    if kind in {k.name for k in CORE_KINDS}:
        return "core"
    for name, (manifest, _) in _loaded()[0].items():
        if kind in {k.name for k in manifest.kinds}:
            return name
    return None


def lineage(kind):
    """
    _function_: `mast.plugins.lineage(kind)`

    Return `[kind, the kind that it extends, ...]` up to its base kind,
    or `[]` for a kind that cannot be used.
    """
    known = kinds()
    chain = []
    while kind is not None and kind in known and kind not in chain:
        chain.append(kind)
        kind = known[kind].extends
    return chain


def capabilities(kind):
    """
    _function_: `mast.plugins.capabilities(kind)`

    Return the capabilities of the kind `kind`: its own and those of
    every kind that it extends.
    """
    known = kinds()
    found = set()
    for name in lineage(kind):
        found.update(known[name].capabilities)
    return frozenset(found)


def base_of(kind):
    """
    _function_: `mast.plugins.base_of(kind)`

    Return the base kind of the kind `kind` (itself for a base kind), or
    None for a kind that cannot be used.
    """
    chain = lineage(kind)
    return chain[-1] if chain else None


def scope_of(kind):
    """
    _function_: `mast.plugins.scope_of(kind)`

    Return what the scope of an asset of a target of `kind` is called
    (`Kind.scope` of its base kind): `scope` for a kind that cannot be
    used.
    """
    base = base_of(kind)
    return kinds()[base].scope if base else "scope"


def collectors():
    """
    _function_: `mast.plugins.collectors()`

    Return every `Collector` of core (`CORE_COLLECTORS`) and of the
    plugins that are used, with the provider that gives it, as
    `[(provider, collector)]`: core's first, then in the order of the
    providers.
    """
    from mast.roots import CORE
    return [(CORE, collector) for collector in CORE_COLLECTORS] + [
        (name, collector)
        for name, (manifest, _) in sorted(_loaded()[0].items())
        for collector in manifest.collectors]


def status_functions():
    """
    _function_: `mast.plugins.status_functions()`

    The status functions of the plugins that are used (`Manifest.status`),
    as `[(provider, module:function)]`.
    """
    return [(name, manifest.status)
            for name, (manifest, _) in sorted(_loaded()[0].items())
            if manifest.status]


def views():
    """
    _function_: `mast.plugins.views()`

    Every `View` of the plugins that are used, with the provider that
    gives it, as `[(provider, view)]` in the order of the providers.
    """
    return [(name, view)
            for name, (manifest, _) in sorted(_loaded()[0].items())
            for view in manifest.views]


def actions():
    """
    _function_: `mast.plugins.actions()`

    Every `Action` of the plugins that goes next to a part of core's
    pages, with its provider, as `[(provider, action)]`.
    """
    return [(name, action)
            for name, (manifest, _) in sorted(_loaded()[0].items())
            for action in manifest.actions]


def monitors():
    """
    _function_: `mast.plugins.monitors()`

    Return every `Monitor` of the plugins that are used, with the
    provider that gives it, as `[(provider, monitor)]` in the order of
    the providers.
    """
    return [(name, monitor)
            for name, (manifest, _) in sorted(_loaded()[0].items())
            for monitor in manifest.monitors]


def monitor_of(kind):
    """
    _function_: `mast.plugins.monitor_of(kind)`

    Return `(provider, Monitor)` of the monitor that reads the targets
    of the kind `kind`, or None: that of the nearest kind, as for
    `collector_of`.
    """
    found = monitors()
    for name in lineage(kind):
        for provider, monitor in found:
            if name in monitor.kinds:
                return provider, monitor
    return None


def choice_modules():
    """
    _function_: `mast.plugins.choice_modules()`

    The names of the choices modules of the plugins that are used
    (`Manifest.choices`), as `[(provider, module)]`.
    """
    return [(name, manifest.choices)
            for name, (manifest, _) in sorted(_loaded()[0].items())
            if manifest.choices]


def collector_of(kind):
    """
    _function_: `mast.plugins.collector_of(kind)`

    Return `(provider, Collector)` of the collector that reads the
    targets of the kind `kind`, or None. The collector of the nearest
    kind wins: one for an extension, before one for the kind that it
    extends. Two collectors for one kind: the first provider's.
    """
    found = collectors()
    for name in lineage(kind):
        for provider, collector in found:
            if name in collector.kinds:
                return provider, collector
    return None


def entry_kinds(kind):
    """The kinds whose attributes and endpoints an entry of `kind` has:
    itself for a base kind; for an extension, itself and the extensions
    between it and its base kind."""
    chain = lineage(kind)
    return chain[:-1] if len(chain) > 1 else chain


def schema(kind):
    """
    _function_: `mast.plugins.schema(kind)`

    Return the `Attribute`s, by name, that a base kind has, or that an
    extension of a target holds: its own and those of the extensions
    between it and its base kind.
    """
    known = kinds()
    return {attribute.name: attribute for name in entry_kinds(kind)
            for attribute in known[name].attributes}


def endpoints_of(kind):
    """
    _function_: `mast.plugins.endpoints_of(kind)`

    Return the `Endpoint`s, by name, of a base kind or of an extension
    of a target, as `schema` returns its attributes.
    """
    known = kinds()
    return {endpoint.name: endpoint for name in entry_kinds(kind)
            for endpoint in known[name].endpoints}


def credential_types(kind):
    """
    _function_: `mast.plugins.credential_types(kind)`

    Return the types of stored credential that a target of `kind`
    takes: those of the kind and of every kind that it extends.
    """
    known = kinds()
    found = set()
    for name in lineage(kind):
        found.update(known[name].credential_types)
    return frozenset(found)


def credential_test(kind):
    """
    _function_: `mast.plugins.credential_test(kind)`

    Return the id of the command that tests a stored credential on a
    target of `kind`: that of the kind, or of the nearest kind that it
    extends; None if there is none.
    """
    known = kinds()
    for name in lineage(kind):
        if known[name].credential_test:
            return known[name].credential_test
    return None


def connectivity_test(kind):
    """
    _function_: `mast.plugins.connectivity_test(kind)`

    Return the id of the command that tests whether MAST can log in to a
    target of `kind` (the Test button of the target bar): the
    `connectivity_test` of the nearest kind of its lineage that has one,
    else its `credential_test`; None if there is neither.
    """
    known = kinds()
    for name in lineage(kind):
        if known[name].connectivity_test:
            return known[name].connectivity_test
    return credential_test(kind)


def tasks_of(kind, role):
    """
    _function_: `mast.plugins.tasks_of(kind, role)`

    Return the `Task`s of `role` (one of `TASK_ROLES`) of the targets of
    `kind`: those of the kind, or of the nearest kind that it extends
    that has some; `[]` if none has.
    """
    known = kinds()
    for name in lineage(kind):
        found = [t for t in known[name].tasks if t.role == role]
        if found:
            return found
    return []


def schema_version(kind):
    """
    _function_: `mast.plugins.schema_version(kind)`

    Return the version of the attributes of `kind`, or None.
    """
    found = kinds().get(kind)
    return None if found is None else found.version


def accepting(targets=(), needs=()):
    """
    _function_: `mast.plugins.accepting(targets=(), needs=())`

    Return the names of the kinds, sorted, that a command which accepts
    the kinds `targets` and needs the capabilities `needs` takes (see
    `mast.cli.Command`): the kinds in `targets` and every kind that
    extends one of them, that have every capability in `needs`.
    """
    if not targets and not needs:
        return []
    found = []
    for name in kinds():
        chain = lineage(name)
        if targets and not set(targets) & set(chain):
            continue
        if not set(needs) <= capabilities(name):
            continue
        found.append(name)
    return sorted(found)


def reset():
    """
    _function_: `mast.plugins.reset()`

    Look for the plugins again on the next call (for the tests).
    """
    global _state
    _state = None
