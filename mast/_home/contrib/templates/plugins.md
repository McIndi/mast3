[Back to index](./index.html)

<h1>MAST Version {0}</h1>
<h2>Plugin Author's Guide</h2>

[TOC]

# Introduction

A plugin gives MAST a new kind of target and the commands for it. The
DataPower and Linux plugins are plugins like any other: core knows
nothing of them. This guide is for the author of a new plugin. It says
how to package one, what core does with it, and how to test it. The
[Contributor's Guide](./contributing.html) ("How MAST is put together"
and "Plugin API 1") has every field of the manifest in detail.

A plugin can:

* give kinds of target (`linux`, `datapower`), with their attributes,
  their endpoints and the types of credential that they take, or extend
  a kind of another plugin;
* give commands, which run as jobs in the queue, with the permissions,
  the schedules, the stored credentials and the web form that every
  command has;
* give each command an access, which decides the role of MAST that has
  it, and give templates of permission sets;
* keep tables of its own in the database, with their migrations and
  their retention;
* collect the crypto inventory of its targets for `mast crypto
  inventory`, and give posture rules;
* show the status of its targets on the Targets page, add pages to the
  web UI, and give files to the MAST home.

A plugin cannot change the tables of core, give a kind or a command
that core or another plugin has, or run a command without a job: core
checks each of these and leaves out a plugin that breaks one.

# Develop a plugin

Start with `mast plugins new`. It needs no MAST home and no network:

    :::text
    mast plugins new acme --tables
    cd mast-acme
    python -m venv .venv && . .venv/bin/activate
    pip install -e ".[dev]"
    mast plugins check acme
    python -m pytest

It makes `./mast-acme`, a plugin that passes its own tests and `mast
plugins check` at once:

| File | What it is |
|---|---|
| `pyproject.toml` | The distribution `mast-acme`, its entry point, and the range of `mcindi-mast` of the MAST that made it |
| `mast_acme/plugin.py` | The manifest: the kind `acme`, and `tests` |
| `mast_acme/commands.py` | A `Cli` with one command that reads, `list-targets` |
| `mast_acme/tests/unit/test_acme.py` | Its tests, with `mast.testing`: it loads, its command runs as a job and is in the audit trail, and a viewer may read but not change |
| `conftest.py` | Imports `mast.testing` first, so the tests make a MAST home of their own |
| `.github/workflows/tests.yml` | The check and the tests with the oldest and the newest MAST of its range |
| `.github/workflows/release.yml` | On a tag `vVERSION`: `mast plugins package`, attestations, and a release with every file |
| `README.md` | How to develop it |

`--tables` adds a table of its own: `models.py`, `migrations/env.py`,
the first migration, and `Migrations` in the manifest. There is no
`LICENSE` file: choose the license yourself (see Licensing).

A provider is lower-case letters and digits. It is also the name of the
kind, the root of the commands (`mast acme ...`) and the start of the
permission paths (`mast/acme/...`), of the templates and of the actions of
the audit trail (`acme.widget.reset`).

Then make it yours, a step at a time, and run `mast plugins check` and
the tests after each one:

1. Give the kind the attributes of a target, and its credential types
(see The manifest).
2. Write the commands (see Commands). Give each one its `access`
(`read`, `sensitive`, `change` or `privileged`), so that the right role
of MAST has it.
3. Add status monitoring, a terminal, the crypto inventory or pages if
you need them. The sections below show each one.

## mast plugins check

`mast plugins check [PROVIDER ...]` checks an installed plugin as its
CI would. It makes a MAST home in a temporary folder, checks there, and
removes it. It exits with 1 if a check fails:

* The plugin and its commands load.
* The module of the manifest imports nothing else of the plugin.
* `core` in the manifest is the requirement of `mcindi-mast` of the
distribution.
* The migrations: `head` is the newest revision, each revision has a
`downgrade()` that does something, the migrations make the tables of
`Migrations.tables` and no other, and a downgrade to base drops them.
* The fixtures of the tests hold no password, key or token. Name the
fake values that look like secrets in `KNOWN_FAKE_SECRETS` of the
package of the tests.
* Each module of MAST that the plugin imports is public. An import of
another module is a warning: it may change in any release.

`--json` writes the result for a program. `--public` lists the public
modules.

## mast plugins package

`mast plugins package [FOLDER]` makes a release of the plugin in FOLDER
(here), in `FOLDER/dist`. The plugin must be installed from FOLDER (`pip
install -e FOLDER`). It needs no MAST home:

1. It runs the checks of `mast plugins check`. If one fails, it builds
nothing.
2. It builds the wheel and the source distribution with `python -m
build` (in the `dev` extra of a new plugin), or with `uv build`.
3. It checks the wheel: every file of the package is in it, its entry
point names the manifest, and it needs `mcindi-mast` in the versions of
`core`. A file that `[tool.setuptools.package-data]` leaves out (a
template, a data file) fails here, not on the machine of a user.
4. It writes `NAME-VERSION.cdx.json`, the SBOM (CycloneDX 1.6) of the
wheel and of every package that it needs, as installed.
5. It writes `NAME-VERSION.plugin.json`: what the plugin gives an
installation (its kinds, its commands and which of them change their
targets, their access, its templates, its tables) and the results of the
checks. Give it to the admins who decide whether to install the plugin.
6. It writes `SHA256SUMS` of these files.

In a git checkout, the time of the last commit is the time of every
file (`SOURCE_DATE_EPOCH`), so that two builds of one commit give the
same bytes, and anyone can build it again to compare.

A new plugin has `.github/workflows/release.yml`: when you push a tag
`vVERSION`, it runs `mast plugins package`, attests where the files were
built and their SBOM, and publishes them as a release of the
repository. Check a file with `gh attestation verify FILE -R
OWNER/REPOSITORY`. It can also publish to PyPI (see the comments in
it).

## The public modules

A plugin made for 4.0 loads on every 4.x release (Plugin API 1). That
promise covers the modules that `mast plugins check --public` lists:
the modules that the DataPower and Linux plugins use, `mast.audit` and
`mast.testing`. MAST may change any other module in any release. If
your plugin needs another one, ask for it to be added.

# A plugin is a Python distribution

A plugin is a distribution (a wheel) with one entry point in the group
`mast_plugin`. Its name is the *provider*: the root of its commands
(`mast acme ...`) and of their permission paths (`mast/acme/...`). It
needs `mcindi-mast` in the versions of core that it works with:

    :::toml
    [project]
    name = "acme-mast-widgets"
    version = "1.0.0"
    requires-python = ">=3.13"
    dependencies = [
        # The same range as `core` in the manifest
        "mcindi-mast>=4.0,<5",
    ]

    [project.entry-points.mast_plugin]
    acme = "acme_mast.plugin:manifest"

The entry point names the manifest. The module of the manifest imports
nothing else of the plugin: MAST reads every manifest when it starts,
and imports the commands, pages and the rest only when it needs them.

# The manifest

    :::python
    from mast.plugins import Attribute, Endpoint, Kind, Manifest, SetTemplate

    WIDGET = Kind(
        "widget", "Acme widget",
        credential_types=("password",),
        attributes=(
            Attribute("api_port", "port", default=8443,
                      help="The port of the management API."),),
        endpoints=(Endpoint("api", "tls", "api_port", "Management API"),))

    manifest = Manifest(
        provider="acme", title="Acme widgets", version="1.0.0",
        api=1, core=">=4.0,<5",
        commands="acme_mast.commands:cli",
        kinds=(WIDGET,),
        templates=(
            SetTemplate("acme-resets", "Reset the widgets of a team.", (
                {"path": "mast/acme/reset", "allow": ["r", "w", "x"],
                 "scope": {"all": True}},)),
        ),
        tests="acme_mast.tests")

* `api` is the plugin API that the plugin is made for. This MAST has
  plugin API 1.
* `core` is a version specifier of the versions of MAST that the plugin
  works with. Give the whole major version (`>=4.0,<5`) unless you need
  something newer, and keep it the same as the requirement of
  `mcindi-mast` in `pyproject.toml`.
* `version` is the version of the plugin. A job records the version of
  the plugin that ran it.
* `monitors` lets MAST poll the status of your kinds (see "Status
  monitoring").
* `kinds`, `templates`, `migrations`, `retention`, `rule_packs`,
  `collectors`, `choices`, `status`, `pages`, `home` and `tests` are
  described in the Contributor's Guide.

`mast plugins list` shows each installed plugin, whether it loaded, and
if not, why and what to do. A plugin with one fault is left out whole:
none of its commands or pages can be used, and the rest of MAST works.

## Tasks

The wizard **Add a target** of the web UI adds a target, then sets up
what MAST needs to fully work with it: its identity, a stored
credential, a fleet, monitoring, the crypto inventory, and the tasks of
its kind. A `Task` names a command of your plugin and what it is for:

    :::python
    from mast.plugins import Kind, Task

    WIDGET = Kind(
        "widget", "Acme widget",
        # ...
        tasks=(
            Task("setup", "acme.install-agent"),
            Task("index", "acme.collect-index"),
            Task("backup", "acme.backup", "Back up the configuration",
                 params=(("scope", "config"),)),
            Task("backup", "acme.secure-backup", "Back up everything"),
            Task("restore", "acme.restore"),
        ))

* `role` is what the task is for. `setup` prepares a new target once,
  with a login that may change it, such as an agent or a helper to
  install; the wizard runs it with a user name and a password that it
  does not store. `index` collects what MAST keeps of a target to show
  and search it. `backup` backs it up. The wizard runs the `index`
  task once, and makes a schedule of the `index` and `backup` tasks for
  the fleet of the target, so that a target added to the fleet later is
  covered too. `restore` puts a backup back: the Backups tab of the page
  of a target offers it on each backup (see "Backups of a target"
  below); the wizard does not run it.
* `command` is the id of one of your commands. It takes the targets,
  and a stored credential (`--credential`), or `--credentials` for a
  `setup` task. A `setup` command may take `--user`: the user that MAST
  logs in as later, that of the stored credential.
* `title` names the task for people, when the kind has more than one
  task of a role. The wizard offers each.
* `params` are the other parameters of the command, the same for each
  target, as `(name, value)` pairs.

All of them are optional: a kind without a task of a role skips that
step. An extension without a task of a role has those of the kind that
it extends. A kind names a command once in each role. An `index` or
`backup` command must be one that a schedule can run: a job that reads
with a stored credential (`mast schedules add` checks the same). A
`restore` command takes the backup in an option with
`widget="upload"`.

## The history of a job

The History of a job is what it sent its targets and what came back.
Call `mast.jobs.transcript.add` for each exchange with a target:

    :::python
    from mast.jobs import transcript

    transcript.add(target.name, "HTTP", "GET /status",
                   [("request", request_text),
                    ("response", response_bytes),
                    ("token", transcript.hidden(token, "the API token"))])

A value is text, bytes (kept if they are text) or `hidden(data, what)`,
which keeps only its size and what it is: give that for a password or
the contents of a file. Core redacts what looks like a secret (password
elements and attributes, private keys, password hashes) and the secrets
of the job, and cuts a part at 64 KB. Outside a job, `add` does nothing.
A job without an exchange says so in its history.

## Backups of a target

A backup command calls `mast.backups.record` for each file that it
writes, so that the page of the target lists it, with Download and
Restore:

    :::python
    from mast import backups

    path = os.path.join(params.out_dir, "{}-{}.tar".format(target.name, stamp))
    # ... write the file ...
    backups.record(target.name, path, "acme.backup",
                   label="configuration",
                   values={"scope": "config"})

* `target` is the name of the target, `path` the file, and `command`
the id of the command that took it.
* `label` says what it holds, for people.
* `values` are the values of the options of your `restore` command that
putting this backup back needs, besides the file: Restore fills them in.
An option that the command does not have is left out.

In a job, the backup is of that job. `record` never fails your command:
a backup that cannot be listed (a target that is not registered) is
logged, and the file stays. Restore puts `backup:ID` in the upload
option of your `restore` command, and the command receives the path of
the file, as for an upload. A user sees a backup only if they may run
the command that took it on its target.

# Status monitoring

Core polls the status of the targets of the fleets that an admin chooses
(see "Monitoring" in the Operator's Guide), keeps their history, works
out their health and shows it on the command line, the API and the
Targets page. A plugin only says how to read one target and what its
metrics are, with a `Monitor` in its manifest:

    :::python
    from mast.plugins import COLLECT_STATUS, Kind, Metric, Monitor

    WIDGET = Kind("widget", "Acme widget",
                  capabilities=(COLLECT_STATUS,), ...)

    MONITOR = Monitor(
        kinds=("widget",),
        read="acme_mast.monitor:read",
        metrics=(
            Metric("cpu_pct", "CPU", unit="%", warn=80, critical=95),
            Metric("free_mb", "Free space", unit=" MB", rollup="min",
                   warn=500, critical=100, lower_is_worse=True),
            Metric("queue", "Queued messages", rollup="max"),
        ),
        facts=("version", "serial"),
        panel="acme_mast.monitor:panel")

    manifest = Manifest(..., kinds=(WIDGET,), monitors=(MONITOR,))

* `kinds`: the kinds that it reads. A kind that extends one of them is
  read by it too, unless it has a monitor of its own.
* `read`: `module:function`, called as `read(target, login, timeout,
  previous)` for each target. `target` is a `mast.registry.Target`;
  `login` a `mast.status.Login` with `username` and either `password`
  or `identity` (an SSH key), from the stored credential of the poll;
  `timeout` the seconds that each request may take; `previous` the
  `detail` of the last poll, or None. It returns a
  `mast.status.Reading(values, facts, detail)`, or raises when the
  target cannot be read: core records the target as unreachable and
  keeps its last values.
* `metrics`: the numbers that are kept with their history. Only these
  values are kept. `rollup` (`avg`, `min`, `max` or `last`) is the one
  of the hourly and daily rollups that the charts show. `warn` and
  `critical` are the default thresholds, which a fleet can change; with
  `lower_is_worse`, a value under the threshold is the problem.
* `facts`: text or numbers that are shown but have no history (the
  version, the serial number).
* `detail`: anything JSON that the plugin keeps for its panel and its
  next poll. It is kept for the last poll only.
* `panel`: `module:function`, called as `panel(target, detail)` for the
  page of the target. Return `markupsafe.Markup`;
  escape every value that comes from the target. A panel that fails is
  left out and logged.

`read` runs in a thread of the job of the poll, with the checks of a
stored credential, so it must not change the target. Keep the manifest
free of imports of the rest of the plugin: `read` and `panel` are
loaded only when they are needed. The monitors of the DataPower
(`mast_datapower.status.monitor`) and Linux (`mast_linux.monitor`)
plugins are examples.

# A terminal on its targets

The Terminal page of core opens an SSH shell on several targets at
once. To give it the targets of a kind, give the kind a shell: a
subclass of `mast.terminal.shell.Shell`, named by `Kind.terminal`
(`module:attribute`). An extension of a kind has the shell of the kind
that it extends, unless it gives its own. A session has the targets of
one shell.

    :::python
    import re
    from mast.terminal.shell import Shell, ShellOption

    class AcmeShell(Shell):
        # Its job records a session: an internal command of the plugin,
        # of effect change (see below). Who may run it may open a terminal
        command = "acme.terminal"
        targets_param = "targets"
        # Fields of the page that it takes, in self.options
        options = (ShellOption("partition", "Partition", "common"),)

        def connect(self, timeout):
            # Log in (self.login: username, password or identity), with
            # the pinned host key of the registry (mast.trust)
            self.client = ...
            self.channel = self.client.invoke_shell()
            return self.read(timeout)    # the banner and the prompt

        def finished(self, output):
            # Where an answer ends: the prompt
            return output.rstrip().endswith(">") or super().finished(output)

`Shell` sends the lines, reads the answers (until `finished`, or
`quiet_seconds` without output), sends Ctrl-C and closes. The page
keeps the passwords out of the job, the transcripts and the logs; a
shell must not log what it sends either. The command of the shell is an
internal one that raises when it is run (`internal=True, passive=True,
exclusive=False`), so that it is never offered or scheduled:

    :::python
    @cli.command("terminal", effect="change", access="privileged",
                 exclusive=False, passive=True, internal=True)
    def terminal(params: TerminalParams):
        """A session of the Terminal page on Acme devices."""
        raise RuntimeError("only the web server records it")

`mast_linux.terminal` is a short example; `mast_datapower.ssh.shell`
logs in to a CLI that asks for the user name itself.

# Commands

The commands are the commands of a `mast.cli.Cli` whose provider is the
plugin. Each one takes one parameter, a `mast.cli.Params` model, and
says what it does:

    :::python
    from mast import registry
    from mast.cli import Cli, Option, Params, Table

    cli = Cli(description="Acme widgets.", provider="acme",
              targets=("widget",), prog="mast acme")


    class WidgetParams(Params):
        appliances: list[str] = Option(
            default_factory=list, short="a", widget="appliances",
            target=True, help="The widgets and fleets.")
        credential: str | None = Option(
            None, widget="stored_credential",
            help="The name of a stored credential.")


    @cli.command("list-ports", effect="read", access="read",
                 exclusive=False)
    def list_ports(params: WidgetParams):
        """The ports of each widget."""
        rows = []
        for target in registry.resolve(list(params.appliances)):
            rows.append([target.name, target.attr("api_port")])
        return Table(("widget", "api port"), rows)

* `effect` is `read` or `change`. A command that writes to a target,
  even for a moment, changes. A user needs `x` on the path of a command
  (`mast/acme/list-ports`) for each target, and also `w` if it changes.
  Choose `read` only when it is true: permission sets and their
  wildcards rely on it. A stored credential for collecting runs only
  commands that read, and also commands with `own_login=True`: they
  change nothing but the login of that credential on its targets
  (`mast linux rotate-login-key`).
* `access` is `read`, `sensitive`, `change` or `privileged`, and decides
  which role of MAST has the command: the viewer has `read`; the
  operator also has `sensitive` (it reads, and may read secrets: files,
  logs, backups) and `change`; the role `mast-privileged` has
  `privileged` (a shell, or a step that gives MAST access to a host).
  The admin has all. A command that reads has the access `read` or
  `sensitive`, and a command that changes has `change` or
  `privileged`; `mast plugins check` warns about a command with no
  access. Choose `sensitive` when the output can hold a secret.
* `targets` names the kinds that a command accepts (a kind of another
  plugin too), or `needs` the capabilities of the targets. A parameter
  with `target=True` holds targets and fleets; core resolves fleets and
  refuses targets of another kind or that are not registered.
* A text option refuses control characters other than tab and line
  breaks. Give `single_line=True` to one that goes into a command line
  or a one-line field of a protocol, so that it refuses line breaks too.
* An option with `secret=True` (a password on the command line) is never
  stored in clear and never shown in a result. A stored credential is
  better: the user names it, and the worker gives the command the
  secret only after it checked that the user may use it on those
  targets.
* A command returns a `mast.cli.Result` (`Text`, `Table`, ...). A result
  that says which targets failed (`outcomes`) gives a job that fails on
  some targets the status `partial`.
* Every command runs as a job: on the command line, from the web UI,
  from the API and from a schedule. Its function is called by a worker,
  as the user that submitted it.

# The audit trail

The jobs of your commands are in the audit trail of MAST (`mast audit`)
without a line of your own: a job that changes, and a job that a person
submits, is recorded when it is submitted, cancelled and ended.

A change that your plugin makes outside a job, on a page of its own or
with an action, is yours to record, in the transaction of the change if
it writes to the database:

    :::python
    from mast import audit
    from mast.jobs import db

    with db.session() as session:
        widget.state = "reset"
        audit.record("acme.widget.reset", "widget:" + name,
                     session=session, reason=reason)

* The action starts with the name of your plugin: `record()` refuses
  one that does not start with `core.` or with the name of an installed
  plugin. Use `PROVIDER.AREA.VERB`, in lower case.
* The object is `KIND:NAME`. The outcome is `ok` (the default), `denied`
  or `failed`.
* Who and from where come from the context: the web request, the
  command line or the job. Do not pass a principal unless you know
  better.
* The detail is JSON. A value whose name looks like a secret is
  replaced, but do not give one: the trail is read by auditors and sent
  to other systems.

# Testing

Put the tests in the package, in `tests/unit` (and `tests/integration`
for those that need a real target), and name the package in
`Manifest.tests`. `python -m pytest` runs them in the folder of the
plugin. `mast selftest -u` runs them with the tests of core, in a copy
of the home, in every installation that has the plugin.

`mast.testing` is the test harness of MAST for plugins, and part of the
public modules:

    :::python
    from mast.testing import PluginCase, PostgresMixin, check_fixtures


    class TestWidgets(PluginCase):
        def test_a_reader_lists_and_may_not_reset(self):
            self.register_target("w1", "acme", "192.0.2.10", api_port=8443)
            reader = self.as_user("rita", roles=["viewer"])
            result, job = self.run_command("acme.list-targets",
                                           user=reader, appliances=["w1"])
            self.assertEqual(job.status, "succeeded", job.error)
            with self.assertRaises(self.Forbidden):
                self.run_command("acme.reset", user=reader,
                                 appliances=["w1"])
            self.assert_audited("core.job.submit", "job:" + job.id)


    class TestWidgetsPostgres(PostgresMixin, TestWidgets):
        pass

* `PluginCase` gives each test a database of its own (SQLite, made at
its first use with the tables of core and of the plugins at their
head), a folder (`self.tmp`), and a key for the stored credentials.
* `register_target(name, kind, address=None, **attributes)` and
`register_fleet(name, kind, members)` register targets and fleets. Use
an address that is reserved for documentation (192.0.2.x).
* `as_user(name, groups=(), roles=(), providers=None, scope=None)` adds
a user in the groups of core, and with the roles `viewer`, `operator`,
`privileged`, `auditor` or `admin`, for the plugins in `providers` (every
plugin by default) and the targets or fleets of `scope`, and returns it
for `run_command`.
* `run_command(id, user=None, **params)` runs a command as a job, as a
worker runs it: the permissions, the stored credential, the worker and
the result. It returns the result and the job, and raises `Forbidden`
if the user may not run it.
* `assert_audited(action, object=None, outcome=None, **detail)` fails
unless the audit trail has the event.
* `PostgresMixin` runs the same tests on the PostgreSQL database at
`MAST_TEST_JOBS_DB_URL` (its tables are dropped first), and skips them
if it is not set.
* `check_fixtures(folder, allowed=())` fails if a file holds what looks
like a real password, private key or token. `ssh_key()` makes a new
SSH key.
* Importing `mast.testing` with no MAST home makes one in a temporary
folder, so the tests never write to a home that is in use. Import it
first, in `conftest.py`.

The conformance plugin of core's tests, `mast/testsuite/conformance` in
the [repository](https://github.com/McIndi/mast3), uses every part of
the plugin API with devices that are not real. Read it as a complete
example.

Test your plugin with the oldest and the newest version of MAST that
`core` admits (the CI that `mast plugins new` makes does), and with the
oldest versions of your own dependencies.

# Versions and deployments

* A newer MAST of the same major version loads a plugin made for an
  older one, as long as `core` admits it. A plugin that needs a newer
  MAST is left out, and `mast plugins list` says which MAST it needs.
* A plugin whose tables are not at the revision that it needs is left
  out until `mast jobs upgrade-db` upgrades them. Never change a
  migration that was released: add a new one. Every migration has a
  downgrade.
* Every program of one deployment must have the same packages.
  Installing, upgrading or removing a plugin is an upgrade of the
  deployment: stop its programs, change the packages of each
  installation, run `mast jobs upgrade-db` once, and start them.
* When a plugin is uninstalled, its targets, jobs, results and tables
  stay, and are its own again when it is installed again.
  `mast jobs purge-tables -o PROVIDER` drops its tables for good.

# Before a release

* `mast plugins package` passes. It runs `mast plugins check` (the
  plugin loads, the imports of its manifest, `core` against
  `mcindi-mast`, the migrations and the fixtures), and checks the wheel.
* Read `NAME-VERSION.plugin.json`: the commands that change their
  targets, and the access of each command, are what you mean.
* The commands that change have `effect="change"` and the access
  `change`; a command that reads secrets has the access `sensitive`,
  and a shell has `privileged`. Only the others are in the viewer role.
* `mast permissions check` gives the expected answer for a user of each
  role.
* The tests pass with the oldest and the newest MAST of your range, and
  `mast selftest -u` passes in an installation with your plugin.

# Licensing

You choose the license of your plugin. MAST is licensed under the
Business Source License 1.1, and its Additional Use Grant lets you
write, use and distribute a plugin under the license of your choice: a
plugin does not take the license of MAST only because it uses the
interfaces that MAST gives to plugins. The users of your plugin still
need to be allowed to use MAST itself. See
[Licensing](./licensing.html).
