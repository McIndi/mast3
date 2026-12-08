[Back to index](./index.html)
<h1>MAST for IBM DataPower Version {0}</h1>
<h2>Release Notes</h2>

[TOC]

# MAST 4.1 (in development)

MAST 4.1 is built on 4.0: see the plan in `docs/design/mast-4.1.md`.

## New

* **The audit trail.** MAST records who changed what, from where, and
with which result: logins and failed logins, users, tokens, permissions,
targets and fleets, credentials, schedules, the configuration, every job
that changes or that a person submits, and every change that the
permissions refused. Each event holds the hash of the event before it.
`mast audit list`, `show`, `export` (JSON lines or CSV) and `verify`,
`GET /api/v1/audit`, and Admin → Audit. See "The audit trail" in the
Operator's Guide.
* **Syslog and webhooks.** `etc/local/audit.conf` sends a copy of each
event to syslog (RFC 5424 over UDP, TCP or TLS) and to webhooks (HTTPS,
signed with HMAC-SHA256), in order, and tries again while a destination
is down.
* **The group `auditor`.** It reads, exports and verifies the audit
trail and reads the rest of MAST, without being an admin.
* **Tools to write a plugin.** `mast plugins new PROVIDER [--tables]`
makes a plugin that passes its own tests and the check at once, with a
CI workflow. `mast plugins check` checks a plugin as its CI would: it
loads, its manifest imports nothing else of it, `core` is its
requirement of `mcindi-mast`, its migrations, its fixtures, and the
modules of MAST that it imports. `mast.testing` is the test harness of
a plugin. Both commands need no MAST home. See "Develop a plugin" in
the Plugin Author's Guide.
* **`mast plugins package`** makes a release of a plugin: the checks,
the wheel and the source distribution, a check that the wheel has every
file of the package, an SBOM (CycloneDX 1.6), `NAME-VERSION.plugin.json`
(what the plugin gives an installation, for the admins who decide
whether to install it) and `SHA256SUMS`. Two builds of one commit give
the same bytes. A new plugin has a release workflow that runs it on a
tag, attests the files and their SBOM, and publishes them; its `test`
extra is now `dev`, with `build`.
* **Single sign-on.** People log in to the web UI with your identity
provider, over OpenID Connect (Keycloak, Microsoft Entra ID, Okta and
others; we test with Keycloak). `mast sso` and Admin → Users → Single
sign-on say which group of the provider gives which group of MAST. The
accounts are made at the first login, and each login is in the audit
trail. The local users stay, and `mast sso link` lets one move to single
sign-on with their tokens and schedules. It is off until you set it up: see "Single
sign-on" in the Operator's Guide.
* **`mast remote run`** runs a command on a MAST server from a pipeline:
it sends the files, shows the progress and the result, saves the files
that the job wrote (`--download`), and exits with the status of the job.
It needs a URL and a token, and no MAST home or plugin. `--ref` records
what the job is for, such as the commit, on the job and in the audit
trail (`ref` of `POST /api/v1/jobs`). See "Pipelines and the API" in the
Operator's Guide.
* **The documentation is in the web UI.** `mast web` and `mastd` serve it
at `/docs/` (**Docs** in the top bar), for every user who is logged in,
with no internet access. Its references are made from the MAST that runs.
The CLI Reference now also has the programs (`mast remote`, `setup`,
`login`, `worker` and others) and a table of the commands of each root.
The HTTP API Reference is new. The Python API Reference has every public
module. The Operator's Guide has a section on DataPower appliances.
* **The import reads the released 3.x.** `mast setup import-v3` now takes
a home of 3.14.10 to 3.15.2.1, with its appliances and environments in
files. Before, it took only a database of the branch `version_3`, which
no release has. It also brings in the settings of `[global]` that you
changed, and no longer makes files next to the database of 3.x. The
aliases keep their upper and lower case, also with `mast targets import`.
* **The public modules.** `mast plugins check --public` lists the
modules of MAST that a plugin may import. The 4.x promise (Plugin API 1)
covers them; any other may change in any release.

## Changes that need your attention

* `mast jobs upgrade-db` brings the tables of core to revision `0015`.
Revision `0010` gives the events of the credential store the prefix
`core.` (`core.credential.create`) and chains them. Revision `0011`
adds the group `auditor`, unless you have a set or a group of that
name already. Revision `0012` adds the cursors of the destinations. Revision `0013`
adds the ref of a job. Revisions `0014` and `0015` add single sign-on; going back
from `0014` disables the users of single sign-on.
* MAST has a new dependency, `pyjwt`.
* The commands that take backups (`predeploy`, `deploy`, `normal-backup`
and others) now keep them in `var/backups/jobs/JOB` when the web UI or
the API runs them. Before, they were deleted with their job, after 90
days. MAST never empties `var/backups`: watch its size.
* **`mast datapower predeploy` and `postdeploy` no longer run a program
on the MAST server.** `--predeploy-command`, `--postdeploy-command` and
`--allow-shell` are removed. With them, every user who could run these
commands, also from the web UI or the API, could run programs as the
account of MAST, and so read its key files. A schedule that does not set
them runs as before. One that sets them does not run any more: make it
again without them, and run the program from your pipeline, before or
after MAST (see "Pipelines and the API" in the Operator's Guide).
* The retention of `audit_events_days` now removes only the oldest
events, and records each prune (`core.audit.prune`).
* A plugin that records a change outside a job calls
`mast.audit.record()`, with an action that starts with its name.
* The DataPower and Linux manifests declare their views themselves:
`mast_datapower.views.VIEWS` and `mast_linux.views.VIEWS` still work.
* The tests of the DataPower and Linux plugins use `mast.testing`, and
the real groups (`operator`, `datapower-operator`) where they used the
groups of the tests of core.

# MAST 4.0 (in development)

MAST 4.0 is a breaking release: see the design in `docs/design/mast-4.0.md`.
It is built on `main` in steps; MAST 3.x continues on the branch
`version_3`. This section grows with each step. The sections after it
are the changes of 3.x that 4.0 also has.

## Changes that need your attention

* **One rule for who sees what.** A target shows in the lists (the
web pages, the target bar, `mast targets list` and `show`, the API)
only for a rule on `mast/core/list-targets` scoped to it, to one of its
fleets or to all; a fleet only for a rule on `mast/core/list-fleets`
scoped to it or to all, with only the members that you see. A rule on
those paths without a scope now shows nothing (`mast permissions
add-rule` warns), and a rule on `read-status` or on commands shows no
target. `mast jobs upgrade-db` (core revision `0009`) gives the
unscoped rules on those two paths the scope of all targets, so each
user sees what they saw before, and prints each set that it changed. It
also prints each set that runs commands on targets that none of its
rules shows: add a `list-targets` rule with the same scope to it. The
groups of the plugins see every target and fleet
(`mast.plugins.SEE_ALL`). `GET /api/v1/monitoring` gives only the
fleets that you see, and the name of the credential only for a fleet
whose polling you may change.

* **Run a command offers only what you may run** (rc4). The dialog
lists the commands that you may run on every selected target; "Show"
lists the others, greyed, each with the rule that it needs (`GET
/api/v1/commands?targets=` marks each command `allowed`, with its
`rule`). The check when a job is submitted does not change. The button
shows for a user with a rule that lets them run a command of a plugin,
or a command of core that runs as a job (`mast crypto inventory`), on
some targets: an admin may now run the crypto commands without a group
of a plugin. A user who may run nothing sees "You may run no command
yet", with the groups that grant commands.

* **No Commands page.** A command runs from **Run a command**, a
dialog of the Targets page (for the selected targets), the page of a
target, the Crypto page and a job (**Edit and run again**). It lists
only the commands that take every selected target, finds one by its
name or what it does, and has the target bar and the form of the
Commands page. The links of the Commands page (`/commands?appliance=`,
`?from=JOB`) open it. Fleets are changed on the Targets page too:
select targets, then add them to a fleet, take them out, or make a new
fleet with them.

* **The Terminal page is part of core** and works on Linux hosts too.
A plugin gives the shell of each of its kinds (`Kind.terminal`, a
`mast.terminal.shell.Shell`); DataPower's logs in to the domain of the
page, Linux's opens the login shell of the user. A session has targets
of one kind. Its routes are `/api/v1/terminal/sessions` (not
`/api/v1/ssh/...`), and take `targets`, `target` and `options` (not
`appliances`, `appliance` and `domain`). On Linux hosts it needs the
new command `linux.terminal` (its effect is change): give it with the
new group `linux-operator`. In `ssh.conf`,
`max_appliances_per_session` is now `max_targets_per_session` (the old
name is still read). The job of a DataPower session was always
`datapower.terminal`.

* **A new license.** MAST 4.0.0 and later, and its DataPower and Linux
plugins, are licensed under the Business Source License 1.1, not the
GPLv3. Evaluation and personal use are free, and so is production use
by an organization whose total finances were less than US$10 million in
its last fiscal year (revenue plus capital raised, or the budget of a
public body or non-profit, with its affiliates); a larger organization needs
a commercial license from McIndi Solutions. No one, whatever
their size, may host MAST for others as a managed service or resell
access to it. Each version becomes
GPL-3.0-only four years after its release. You may write plugins under
the license of your choice. MAST 3.x stays under the GPLv3, with
best-effort security fixes for issues reported before January 1, 2029.
See [Licensing](./licensing.html).

* **One set of packages per deployment** (step 14). Every `mast web`,
`mast worker` and `mastd` that uses one database must have the same
version of MAST and of each plugin, and the same plugins. `./mast jobs
upgrade-db` records them (core revision `0007`) and prints them; a web
server or a worker with other packages does not start, and says what
differs. Upgrade every installation of a deployment before you start
any of them again (see "Upgrades" in the Operator's Guide).

* **Lower bounds for the dependencies** (step 14). Installed with pip,
MAST needs at least the versions that it is tested with, for example
SQLAlchemy 2.0.31, cryptography 50.0.2, paramiko 3.4.1, Flask 3.0 and
CherryPy 18.10. The installers and images are unchanged: they have the
versions of `uv.lock`. The DataPower plugin no longer needs pyOpenSSL:
the contrib scripts `cert-recurse.py` and `thorough-cert-audit.py` read
certificates with cryptography, and print what they printed before.

* **`git-deploy` is gone**, with `service-config.conf`, its lock and its
guide. Deploy from your own pipeline with the commands of `mast
datapower` (`deploy`, `set-file`, `import`, `predeploy`, `postdeploy`).
The `git` program is no longer needed anywhere. A schedule of 3.x that
ran it is reported as unsupported by the import (`mast.v3.REMOVED`).
The scripts `contrib/track-autoconfig.py` and `track-getconfig.py`
still work: they use `dulwich`, not `git-deploy`.

* **The crypto snapshots from before 4.0 are deleted** (step 8c). Core
revision `0004` (`./mast jobs upgrade-db`) deletes the snapshots of the
crypto inventory that have no normalized records, with their findings,
and drops the older tables of DataPower (`crypto_objects`,
`crypto_certs`, `crypto_files`, `crypto_edges`). Run the inventory
again for a new snapshot. The exceptions stay. This cannot be undone: a
downgrade makes the tables again, empty. Core revision `0005` renames
`appliance_id` of `crypto_snapshots` and `crypto_probe_results` to
`target_id`, for a script that reads the database.

* **`mast crypto inventory` takes targets** (step 8c). Its options are
`--targets` (`-a`) and `--scopes` (`-d`); a schedule that names
`appliances` and `domains` still works. Each row of its result is a
target: its kind, its collector, the child job, the snapshot, how
complete it is, and the numbers of assets and findings. A target whose
kind has no collector is a row of its own that failed, and the job is
`partial`.
`mast datapower collect-crypto` no longer takes `--workers`.

* **`mast crypto probe` reads every target that has a collector**, as
the inventory does, and probes the TLS endpoints of its kind. The XML
management port of DataPower is now named `XML management interface`
(the title of the endpoint of the kind) in the results.

* **`mast setup import-v3`** (step 13) brings a 3.x installation into a
new 4.0 home: users (with their passwords), appliances, environments,
stored credentials, and the schedules as disabled drafts to review.
Without `--apply` it only reports. The 3.x installation is only read,
and stays the way back.

* **Four bundles** (step 12), as installers and as images: the core
alone, with the Linux plugin, with the DataPower plugin, or with both
(the installer whose name has no bundle, as before). Each release
publishes the images on GHCR (`ghcr.io/mcindi/mast:VERSION`,
`VERSION-core`, `VERSION-linux`, `VERSION-datapower`).

* **An image of MAST** (step 12): `files/container/Containerfile`, with
the roles `init`, `web` and `worker`, and `files/container/compose.yaml`
for several containers with PostgreSQL. See "Installing in containers"
in the installation guide.

* **`mast setup develop` and `mast setup build`** (step 12) make the
development home and the installer of a checkout, as `./mast-setup`
does (it is still the way to start in a fresh checkout). The build tool
moved from `tools/mast_setup` to `mast/setup/build`, and its tests to
`mast/testsuite/build`.

* **`mast setup install` and `mast setup upgrade`** (step 12): make a home
from the installed packages (`pip install mcindi-mast-datapower`), and
bring it up to date after an upgrade, keeping the files that you changed
(the new ones as `NAME.new`) and never touching `etc/local`. See
"Installing from the packages" in the installation guide. In the
repository, the files of a home moved from `files/mast_home` to
`mast/_home` (core) and `plugins/mast-datapower/mast_datapower/_home`
(DataPower).

* **Admin → Permissions** (step 11): the groups and the permission
sets, to add, change and delete, and why a user may or may not do
something, with the rules that decide, as `mast permissions check` says.

* **Test in the target bar tests each kind its own way** (step 11): SOMA
and SSH for a DataPower appliance, an SSH login for a Linux host. The
JSON of `POST /api/v1/connectivity` changed: `{job_ids, rows}`, a row of
`{target, ok, firmware, problem, details}`.

* **The Targets page** (step 11) comes first in the web UI: each target
that you may see, with its kind, fleets, last collection (the crypto
inventory, and the status from its plugin), whether that is fresh, and
its errors. It needs no plugin, so a Linux-only installation has it.

* **MAST is three distributions** (step 1): the core, `mcindi-mast`
(was `mast`), and the plugins `mcindi-mast-datapower` and
`mcindi-mast-linux`. Each plugin has its own version and works with a
range of core (`>=4.0.0.dev0,<5`, see `mast plugins list`). The
installer has all three. A development home made before is updated by
`./mast-setup --development-mode`, which removes the old `mast`.

* **The plugins are packages of their own** (step 1): `mast.datapower`
is `mast_datapower`, and `mast.linux` is `mast_linux`. A script that
imports them must change (`from mast_datapower.datapower import
DataPower`). Their log files are named after them too
(`var/log/mast_datapower.deployment.log`). The commands, their ids and
their permission paths (`mast/datapower/...`) do not change.

* **A job that fails part way says what happened to each target**
(step 9). A DataPower command that fails on one appliance of several
still stops there, but its job now names the appliances it was done
on, the one that failed and why, and those not attempted; it is
`partial` (exit status 1) if some were done, not `failed`.

* **Core has no DataPower code** (step 9). `mast.plugin_utils` is
`mast_datapower.plugin_utils` (a script that imports it must change),
and core's widgets are `mast.cli.widgets`. Run `./mast jobs upgrade-db`:
core revision `0006` and DataPower revision `0002` move the cache of
parsed certificates (`crypto_cert_cache`) to the plugin; it starts empty
and fills again at the next inventory. `core.mast-tls-none` now finds
any TLS endpoint of any target whose certificate MAST does not check.

* **The crypto inventory of Linux hosts** (step 10b): `mast linux
collect-crypto`, which `mast crypto inventory` runs for each Linux host,
reads the certificates, CA bundles and key files of the host's
certificate sources (`cert_sources`, under `cert_roots`). Only
certificates leave the host; a key file is known by its metadata. A new
rule, `linux.key-file-exposed`, finds a key file that others, or the user
of MAST, can read. The TLS endpoints of a host
(`tls_endpoints`: `host:port` or a port, then the SNI name) are read from
MAST as a client; the certificate that each presents is matched to those
of the sources by fingerprint, and `mast crypto probe` probes them with
their SNI names. See "The crypto inventory of a Linux host" in the
operations guide.

* **The Crypto page shows every target that has a crypto collector**,
not only DataPower appliances, and says "target" where it said
"appliance". The JSON of its routes is unchanged.

* **A new database, upgraded on purpose.** MAST 4.0 does not open the
database of MAST 3.x: keep it for 3.x, and give 4.0 a new one (it is
made when MAST first opens it); the import of 3.x comes with a later
step of 4.0. Core and each plugin have their own tables, migrations and
version table (`mast_schema_core`, `mast_schema_datapower`), all
starting at revision `0001`. After you install a newer MAST or plugin,
run `./mast jobs upgrade-db` before you start the services: a program
of MAST no longer upgrades the tables when it opens them (it makes only
a database, or the tables of a new plugin, that are not there yet), and
says so. A plugin whose tables are older is left out until then, and
the rest of MAST works. The tables of an uninstalled plugin stay, and
`mast jobs purge-tables -o NAME -y` drops them. `downgrade-db` takes
`-o` (core or a plugin), and no longer goes back to the tables of 3.x.
A database of a 4.0 development build is taken over if it is at the
last revision of the old scripts (4007).

* **Jobs are checked again, and read per target.** A job records the
user that it runs as, and runs only while that user may: a queued job
whose rights were revoked fails before it starts, and a running one
before its next request to a target (`recheck_seconds` in `jobs.conf`).
Reading a job needs `r` on its command for each of its targets, and the
job lists and counts leave out the others; submitting a job no longer
lets one read it. Admins read every job (`r` on
`mast/core/read-all-jobs`). The user name `mast` is reserved for MAST
itself.

* **No roles, and the command line needs a user.** What a user may do
is the permission sets of their groups, everywhere: the command line,
the web UI, the API, the queue, schedules, stored credentials and the
terminal. `mast users add` takes groups (`-g`), not a role, and
`set-role` is gone (`mast groups add-member`). The command line no
longer acts as the operating system account: log in (`mast login`), or
use a service account (`mast --as NAME`). A new home makes its first
admin with `mast users add-first-admin -u NAME`, which also gets a home
back when no admin is left. The groups `viewer`, `operator` and
`admin` give no command of a plugin: put the users in
`datapower-reader` or `datapower-operator`, and grant the stored
credentials that they use (`x` on `mast/credentials/NAME`). Jobs and
schedules of MAST 3.x (`local`, `os:...`) no longer run; a schedule
acts with the permissions of the user that it runs as (its maker, or
`--run-as NAME`, which needs `x` on `mast/users/NAME`), and pauses when
they are gone. A plugin page declares `requires=` (an action) instead of
`min_role=`.
* **One command: `mast`.** The launchers of 3.x (`mast-system`,
`mast-appliances`, `mastd` ...) are gone. Each one is a root of `mast`:

    | 3.x | 4.0 |
    |---|---|
    | `mast-system`, `mast-backups`, `mast-deployment`, `mast-accounts`, `mast-network`, `mast-developer` | `mast datapower` |
    | `mast-crypto inventory`, `export`, `posture`, `rules`, `exception-add`, `exception-remove`, `exceptions`, `probe` | `mast crypto ...` |
    | `mast-crypto cert-audit`, `cert-file-audit`, `export-certs` | `mast datapower ...` |
    | `mast-crypto inventory-appliance` | `mast datapower collect-crypto` |
    | `mast-status collect` | `mast datapower collect-status` |
    | `mast-ssh` | `mast datapower ssh` |
    | `mast-appliances add`, `update`, `remove`, `list`, `pin`, `unpin`, `import`, `export` | `mast targets ...` |
    | `mast-appliances env-add`, `env-update`, `env-set-members`, `env-remove`, `env-list` | `mast fleets add`, `update`, `set-members`, `remove`, `list` |
    | `mast-jobs schedule-add` ... `schedule-run` | `mast schedules add` ... `run` |
    | `mast-jobs` (the other commands) | `mast jobs ...` |
    | `mast-credentials`, `mast-users` | `mast credentials`, `mast users` |
    | `mast-web`, `mast-worker`, `mast-version`, `test-mast` | `mast web`, `mast worker`, `mast version`, `mast selftest` |
    | `mastd start`, `stop`, `restart`, `status` (Windows: `install`, `remove` ...) | `mast daemon ...` |

    `mast` alone lists the roots and the installed plugins, and
    `mast ROOT --help` the commands of a root. In the installer,
    `./mast` (`mast.bat` on Windows) is the command; the interpreter that
    was `./mast` is now `./mast-python` (`mast-python.bat`), for example
    `./mast-python contrib/gen-cert.py`. `mast --home PATH ROOT ...` runs
    MAST in another home. The Windows service is still named `mastd`.
* **The ids of the commands changed.** The id of every DataPower
command is `datapower.NAME` (`system.get-status` is now
`datapower.get-status`), and the commands of core are `core.NAME`
(`crypto.inventory` is `core.crypto-inventory`). Jobs and schedules
store these ids. `mast/v3.py` maps every 3.x id to its 4.0 id; the
import of a 3.x installation (a later step) uses it.
* **Thirteen duplicate commands are one command each.** 3.x had the same
command in two namespaces: `flush-aaa-cache`, `flush-ldap-pool-cache`,
`flush-rbm-cache` (accounts and system), `flush-arp-cache`,
`flush-dns-cache`, `flush-nd-cache`, `flush-pdp-cache` (network and
system), `flush-document-cache`, `flush-stylesheet-cache` (developer and
system), and `set-file`, `get-file`, `del-file`, `clean-up` (deployment
and system). 4.0 keeps the one that was in `mast-system`, with two
differences:
    * `flush-pdp-cache` takes `-X`/`--XACMLPDP`, as `mast-network
    flush-pdp-cache` did (`mast-system` had `--XACML_PDP`).
    * `clean-up` backs up the files only with `-b`/`--backup-files`, as
    `mast-system clean-up` did. `mast-deployment clean-up` backed them
    up unless it was given `--backup-files`.
* **The log of the web server** is `mast.web.log`, not
`mast.datapower.web.log`.
* **The version** of MAST no longer follows the bundled Python. It is
`4.0.0`.
* **A stored credential for collecting follows the effect of the
command.** Every command now declares whether it only reads or changes
(`effect`). A credential with the purpose `collect` can be used by every
command that only reads, and by none that changes. In 3.x it could be
used only by the commands that share their appliances
(`exclusive=False`). So it can now also be used by commands that read
but need the appliances to themselves, among them `get-file`,
`normal-backup`, `export`, `fetch-logs`, `copy-directory` and
`object-audit`; these can read secrets such as the files in `cert:`.
Bind a credential for collecting only to the appliances that its jobs
may read. The commands that write on an appliance only for a moment
(`export-certs`, `get-pmr-info`, `secure-backup`) count as changing.
* **`mast selftest` runs in a copy of the home.** It used to run the
tests in the home itself, where they used its database, queued jobs for
its workers and could reach its registered appliances (with the tests'
own fake credentials, which the appliances refuse). It now copies the
configuration of the home, without `etc/local`, the private keys, the
database and the logs, and runs the tests there in a new process. Give
`-u`, `-i`, `-r` or `-A`; with none it says so. The tests of the
CycloneDX schema are skipped where `jsonschema` (a development
dependency) is not installed. For pytest, `conftest.py` now always uses
a private home, also when `MAST_HOME` is set.
* **Appliances are targets, and environments are fleets.** A DataPower
appliance is a target of the kind `datapower`, with the same id, and an
environment a fleet of that kind (MAST 4.0 starts with a new database:
see "A new database, upgraded on purpose"). On the command line:
    * `mast targets add -n NAME -k datapower -A ADDRESS -s soma_port=5551`:
    the kind is required, and the settings are the attributes of the kind
    (`mast plugins kinds`), as `-s NAME=VALUE`. `--soma-port`,
    `--poll yes` and the other options of each setting are gone
    (`-s poll=yes`), and `update --clear NAME` sets one back.
    * `mast fleets add -n NAME -k datapower ...`: a fleet holds targets of
    one kind.
    * How a certificate or host key is checked belongs to an endpoint of
    the target (`soma`, `ssh`): `mast targets trust -n NAME -e soma -m
    none|ca` and `--ca-bundle-file` (were `--tls-mode` and
    `--ca-bundle-file` of `update`); `mast targets pin -n NAME` pins every
    endpoint, `-e ENDPOINT` one (were `--both` and `--ssh`); `mast
    targets unpin -n NAME -e ENDPOINT`.
    * New: `mast targets show`, `extend`, `set-extension`, `unextend`,
    `trust` and `review`.
* **Commands run only on registered targets.** A hostname or an IP
address that is not registered is refused before the job is queued
(it was the address itself, with the defaults of `[global]`), and so is
a target of a kind that the command does not accept.
* **The ports of an appliance** that are not set are the standard ports
of DataPower (SOMA 5550, WebGUI 9090, SSH 22), not those of `[global]`
in `appliances.conf`. The other settings that are not set still take
the defaults of `[global]`. Set a port on the target if yours differs.
* **A new address or port needs a review of the pin.** When the address
of a target or the port of a pinned endpoint changes, the endpoint is
marked REVIEW and MAST does not connect to it until an admin runs
`mast targets review` (which keeps the pin if the endpoint still shows
it) or pins it again.
* **A job runs on the targets that it was queued for.** A fleet is
replaced by its targets when the job is queued, so a member added later
is not in it. The job records the id and the revision of each target,
and if one was removed or its configuration changed (its address,
attributes, extensions, trust or name; not its notes) before the job
starts, the job fails with "The targets changed since the job was
queued" before any credential is opened or request sent. Queue it
again.
* **Stored credentials have a type**, `password` or `ssh-key`
(`mast credentials add -t ssh-key --key-file FILE`). A credential can be
bound to and used on a target only if its kind takes its type: a
DataPower appliance takes passwords. A target can be set to take
fewer types than its kind, as it is configured
(`mast targets update -n NAME --credential-type ssh-key`, for a host that
no longer takes passwords); a credential of another type is then
refused on it. Its bindings are `target` and
`fleet` (were `appliance` and `environment`), and
`mast credentials list` shows `fleet:NAME` (was `env:NAME`). The test of
a credential is the command that the kind of the target names (for
DataPower, still `datapower.check-credentials`).
* **The web API** has `/api/v1/targets`, `/api/v1/fleets` and
`/api/v1/kinds` in place of `/api/v1/appliances` and
`/api/v1/environments`. Admin → Appliances is Admin → Targets.
* **`mast.datapower.datapower.tls` is `mast.trust`**, for scripts that
import it.
* **The pages of a plugin are in its manifest.** The entry point group
`mast_web_page` is gone: the pages of core are listed in
`mast/web/page.py`, and a plugin names its pages in its manifest.

* **DataPower commands that act in a domain need `-D`** (the audit,
4.0.0-rc2). 18 commands sent an empty domain to the appliance when `-D`
was left out; they now stop with their usage (exit status 2). Scripts
that relied on that must give `-D`.

* **Who may probe which hosts** (rc2). `mast crypto probe -t host:port`
for a host that is not a registered target is allowed only if each of
its addresses is in `[probe] allow` of `crypto.conf` (CIDRs, each with an
optional `:port`), or for a user with `mast/core/crypto-probe-any-host`
(the admin set). Loopback, link-local, multicast and unspecified
addresses need the list even then. A probe where no port answered now
fails, and one where some did not is partial.

* **Running another user's schedule is a delegation** (rc2). Setting the
cron, enabling or running now a schedule that runs as someone else
needs the right to delegate to them, as changing its parameters did.
Pausing it and changing its description do not.

* **The crypto data of a target needs `r` for it** (rc2). The pages of
the crypto inventory, `mast crypto posture` and `mast crypto export`
show only the targets for which the user has `r` on
`mast/core/crypto-inventory`. The viewer and admin sets have it for
every target; a set of your own may need it.

* **A fleet backup goes on after a failure** (rc2). `mast datapower
normal-backup` still backs up one appliance at a time, but an appliance
that fails no longer stops the others: its row says why, and the job is
partial. `-s` (`--stop-on-failure`) stops at the first failure, as
before.

* **Files of MAST are not readable by other users** (rc2). `mast` adds
007 to the umask, and `mastd` uses 027. Files that exist keep their
modes: `chmod -R o-rwx var` fixes those of an existing home.

* **A new password ends the API tokens** (rc2) of that person (`mast
login`), and a bearer token gets 403 while its user must choose a new
password.

* **Logs: a folder for each day** (rc2), `var/log/<user>/<YYYYMMDD>/`,
not one for each run of the command line.

* **`mast setup install` does not replace a recorded home** (rc2) that
still exists: give `--replace-record`, or `--no-record` for a home that
the environment does not use.

* **SOMA responses have a deadline** (rc2) of 10 times the timeout for
the whole response, so that a reply that drips cannot hold a worker for
hours. The timeout still bounds each read.

* **Linux hosts** (rc2): the crypto inventory needs GNU `find` and a
`realpath` on the host, and does not read a link whose real path is
outside the permitted roots and the trust stores; such a link is a
problem of the snapshot.

* **`mast --as NAME`** (rc2) takes a user name only; anything else exits
with status 2.

* **The status of DataPower moves into core** (rc3). The Appliances
page and `/api/v1/appliances-status` are gone: the Status page and
`/api/v1/status` replace them, for every kind of target. The upgrade
(`mast jobs upgrade-db`: core 0008, then DataPower 0003) copies the
history of `status_latest`, `status_samples` and `status_rollups` into
core's `monitor_*` tables and drops them; puts the appliances that had
`poll` on in the fleet `datapower-polled` (the attribute is gone); and
turns the schedule `status-poll` into the polling of that fleet, with
its interval, credential, user and state. The downgrade puts all of it
back. `mast datapower collect-status` stays and polls through core;
its `--request-delay` and `--object-status-minutes` are gone.

* **Who may read a status** (rc3): a user with `r` on
`mast/core/read-status` for the target or one of its fleets, on the
command line, the API and the web UI alike. The upgrade gives the
`viewer` set that right on every target, so nobody loses a status; a
set of your own may need it.

* **Retention of the status** (rc3): `status_samples_days`,
`status_hourly_days` and `status_daily_days` of `[retention]` now prune
core's tables, the daily rollups first.

## New

* **The DataPower appliance index** (rc4). `mast datapower
collect-index` reads the users, user groups, domains and checkpoints of
each appliance into snapshots (the new table
`datapower_index_snapshots`; run `mast jobs upgrade-db`). The IBM
DataPower view gets the tabs Users, Groups, Checkpoints, Changes,
Findings (four rules: `datapower.privileged-user`,
`datapower.group-full-access`, `datapower.no-checkpoint`,
`datapower.statistics-off`) and Crypto profiles (the TLS profiles of
the crypto inventory).
* **The web UI reworked: the same views everywhere, actions next to
what they change** (rc4). The page of a target and of a fleet have the
same views in the same order; only the scope changes:
    * **Views of the plugins** (`mast.plugins.View`, `Action`,
    `Manifest.views` and `actions`): a table for a target, a fleet or
    every target, with the commands that act on each row next to it,
    prefilled. The Linux plugin has Summary, Findings, Users, Groups,
    Packages, Services, Ports, Firewall and Changes; the **Linux hosts**
    page shows them for every host, all the rows before you search. The
    DataPower plugin has Summary, Domains, **Services** and Objects down,
    with the common tasks of an appliance (save, back up, checkpoints,
    quiesce, reboot, error report), on the **IBM DataPower** view of an
    appliance and a new **DataPower appliances** page. The Detail panels are gone.
    * **The status poll of an appliance reads its services**
    (`ServicesStatusPlus`), each domain every 15 minutes.
    * **Crypto on the page of a target**: its open findings and its
    certificates, with Run the crypto inventory; the fleet's Crypto view
    has the same tables for the members.
    * **Actions next to the network**: Add an address, Add a route, Allow a
    port, Add a host alias, next to the lists that they change.
    * **Autocomplete** in the fields that name something: targets,
    fleets, users, groups, sets, credentials, commands, schedules,
    permission paths, and in the command forms the users, groups,
    packages, services and ports of a Linux host and the domains and
    objects of an appliance (`GET /api/v1/complete/<source>`,
    `Manifest.completions`, `Option(complete=)`).
    * The facts of a status poll read as words and units (*Uptime 16 h
    19 min*).
    * **The sidebar** groups the pages of each plugin under its title,
    and Admin, in sections that are collapsed unless the page shown is
    in one; **Find a page** over it finds a link by its name.
    * **Add a fleet** on the Fleets page, besides the Targets page and
    Admin → Targets.
    * **Every table has a filter box.** The text is a little larger.
    * **The charts** widen their range on their own when it holds no
    poll (and say so), and a metric that a target does not measure says
    why (*not measured: Statistics is disabled*).
    * The plugin pages are **Linux hosts** and **DataPower appliances**.

* **The crypto inventory of an endpoint** (rc4). An `endpoint` target is
read by core as a TLS client, without a credential (`mast crypto
collect-endpoint`, run by `mast crypto inventory`): the protocols and
key-exchange groups that it accepts, its certificates, and their
findings. The Crypto page runs it, and runs it every day.

* **API tokens in the web UI** (rc4), for scripts and MCP clients: My
tokens (the user menu) makes, lists and revokes the tokens of the user;
an admin makes one for a person in Admin → Users, or with `mast users
issue-token`. Each expires within 365 days and is shown once. A service
account still gets its token only on the MAST host.

* **Add a target on the Targets page** (rc4), with `core.add-target`.
The Permissions view shows the scope of each rule, and the fleets of
the Targets page show their description, with an Edit form.

* **Enable statistics** (rc4): `mast datapower enable-statistics` and
`disable-statistics`, and a button in the IBM DataPower view of an
appliance whose Statistics is disabled, so that its CPU is measured.

* **Which permission to grant** (rc4). The page of each target and of
each fleet has a **Permissions** view: each thing that one can do with
it (see it in the lists, read its status and its crypto inventory, each
command that takes its kind, its terminal, each stored credential bound
to it, and for a fleet, change how it is polled), the most specific
rule that allows it, scoped to it, the groups that grant it today, and
whether you may. Copy the rule as JSON (for the editor of a permission
set) or as a line of `mast permissions add-rule`; widen a segment to
`*` to cover more. An admin can ask about another user, and open the
checker of Admin → Permissions with the question filled in. The same
on the command line: `mast targets permissions -n NAME [-u USER] [-o
json]` and `mast fleets permissions`; and in the API: `GET
/api/v1/targets/<name>/permissions[?user=]` and `GET
/api/v1/fleets/<name>/permissions`. Anyone may ask about a target or a
fleet that they see; another user needs `core.check-permission`.

* **Admin → Permissions** (rc4) shows the first 5 rules of a set and
"+N more", and adds a rule with fields (path, `r`/`w`/`x`, allow or
deny, scope) as well as the JSON. A rule copied from the Permissions
view of a target can be pasted into its first field.

* **Error pages in the layout of MAST** (rc4): 403, 404 and 500 of a
page say what happened, with a way back; a 403 says what the page needs.
The API keeps its JSON errors.

* **A crawl of the web UI in a browser** (rc4,
`mast/testsuite/integration/test_web_pages.py`, a job of the tests on
GitHub): every page as an admin, an operator, a viewer and a user
scoped to one fleet, at 1366 and 390 pixels, with no error in the
console, no failed request and no page that scrolls sideways.

* **A crypto inventory of any kind of target** (step 8a). Each snapshot
now also keeps normalized records that core understands for every kind
of target: assets with a role (`certificate`, `private-key`, `identity`,
`trust-store`, `tls-server`, `listener`, `file`...), the parsed
certificates, the keys, what each TLS profile can negotiate (protocols,
IANA cipher suites, key-exchange groups), the ports of the listeners,
and how the assets are linked. A snapshot says how complete it is
(`complete`, `partial` or `failed`). The DataPower collector writes
them besides its own records, which the rules and pages still read. Run
`./mast jobs upgrade-db` (core revision `0002`).

* **Rules for every kind of target** (step 8b). The ids of the posture
rules name their provider: `core.cert-expired`, `datapower.not-saved`.
The rules of core judge the normalized records, so they apply to any
target; those of a plugin judge what only its product has, and a
plugin names them in its manifest (`rule_packs`). A fact that is not
known is never taken as bad: `core.facts-missing` says once for each
asset which facts were missing, as `info`, which does not lower the
score. The earlier ids still work in `crypto.conf` and
`mast crypto exception-add`, and the findings and exceptions that had
them are renamed by `./mast jobs upgrade-db` (core revision `0003`).

* **One export for every kind of target** (step 8b). `mast crypto
export` and **Export** on the Crypto page read only the normalized
records. Every asset of the CBOM has `mast:target`, its scope
(`mast:domain` for DataPower), `mast:class`, `mast:role`, `mast:state`
and the facts that were missing; a TLS profile has its protocols and
key-exchange groups. The spreadsheet has a sheet of the listeners, and
its columns are `Target`, `Scope` and `Name`. Only snapshots collected
with 4.0 are exported. A built-in object that the configuration names
(`system-default`) has the state reason `not in the configuration`
instead of `mast:inConfiguration`; `mast:plaintextPassword`,
`mast:adminState` and `mast:saved` are gone (the findings and the
state say it), and so are the size and the date of a file.

* **The Crypto page reads the normalized records** (step 8b). The
inventory, an asset's details, the expiring certificates, the PQC
readiness of the profiles, the history and the nearest expiry of the
Appliances page come from the records that core keeps for every kind of
target. An asset shows its role, its state with the reason, what its
TLS profile can negotiate and the facts that could not be known. The
API of one asset is now `GET /api/v1/crypto/assets/<id>` (it was
`/api/v1/crypto/objects/<id>`), and a finding and a nearest expiry name
their `asset_id`.

* **The Linux plugin** (`mast linux`): `get-status` reads the OS
(`/etc/os-release`, as data), the kernel, the uptime, the load averages
and the memory of Linux hosts over SSH, and `check-credentials` tests a
credential (`mast credentials test` uses it on a Linux host). A host is
a target of the kind `linux` (`ssh_port`, `connect_timeout`,
`command_timeout`), and takes a password or a stored SSH key; the key
reaches the command only in memory, never in its job. Only fixed
operations run on a host: no command line that a user gives, and no
sudo. Its users are in the group `linux-reader`. The crypto collector
comes with the crypto framework of core.

* **Permission sets and groups.** Rules over the paths of commands
and resources (`mast/datapower/list-*`, `mast/credentials/dp-reader`)
with `r`, `w` and `x`, scoped to all targets, some targets or some
fleets, in permission sets that groups of users have:
`mast permissions` (`add`, `add-rule`, `check`, `effective` ...),
`mast groups`, and the API under `/api/v1/permission-sets`,
`/api/v1/groups` and `/api/v1/permissions/check`. MAST makes the groups
`viewer`, `operator` and `admin`, with the users of each role of
before in them. A plugin defines groups with their sets, which MAST makes
without members: DataPower's `datapower-reader` and
`datapower-operator`.
* **Logins, service accounts and tokens on the command line.**
`mast login`, `mast logout` and `mast whoami`; service accounts for cron
jobs, scripts and services (`mast users add-service`, then
`mast --as NAME ...`); `MAST_TOKEN` and `MAST_TOKEN_FILE`; and tokens on
the API (`Authorization: Bearer`). `mast users tokens`, `rotate-token`
and `revoke-token` manage them.
* **Plugin API 1.** A plugin is a distribution with an entry point
`mast_plugin` that names its manifest: its provider, version, plugin
API, the versions of MAST that it works with, its kinds of target and
its pages. Every command declares its effect (`read` or `change`), the
kinds of target that it accepts or the capabilities that it needs, and
its target and secret parameters. Core checks all of it before it
registers any command of the plugin. A plugin with one fault is left
out whole, with none of its commands or pages, and the rest of MAST
works.
* **Kinds of target have attributes and endpoints.** A plugin declares
the settings of its kinds (`Attribute`) and the ports that MAST
connects to (`Endpoint`); core checks the values and the identity of
each endpoint. A target can have extensions with their own attributes
and endpoints, and a kind that a host has more than once has one
entry for each (two Django sites on one Linux host).
* **Kinds of target can be extended.** A target has one base kind and
any number of extensions, and a plugin can extend the kind of another
plugin (an API Connect gateway is a DataPower appliance; a Django site
is on a Linux host). An extension has the capabilities and the
commands of the kind that it extends. The commands of core ask for
capabilities, so they work with every kind that has them.
`mast plugins kinds` shows the kinds.
* `mast plugins list` and the new Admin → Plugins page show the
installed plugins, and each one that was left out with what is wrong
(`broken`, `incompatible`, `conflict`, `invalid` or `missing`) and what
to do. A job or schedule of a plugin that is missing fails with the
same advice, and so does a command that needs a kind that no installed
plugin gives.
* `mast datapower object-audit` writes its file again (it failed with
`write() argument must be str, not bytes`).
* `--help` of a command, and its form on the Commands page, say whether
it only reads or changes. The catalog of the API has `effect` and
`targets` for each command.
* The Commands page groups the commands by provider and category
(`datapower · system`), and shows the command line and the permission
path of each command.
* **The tests of each plugin come with it** (step 14). `mast selftest`
runs the tests of core and of each installed plugin, and core's tests
use a small plugin of their own in place of DataPower, so that a home
with only core, or with core and Linux, tests itself too.
* **Attestations of the installers and images** (step 14). Each
installer and image of a release has an attestation, signed by GitHub,
of the workflow and the commit that built it, and of its software bill
of materials: `gh attestation verify FILE -R McIndi/mast3` checks it
(see "Checking what you downloaded" in the Installation Guide).
* **New guides** (step 14): the CLI Migration Map (the 4.0 command of
each 3.x command, made from `mast.v3`), the Plugin Author's Guide,
Licensing, examples of permission sets, and "Recovery" and "Going back"
in the Operator's Guide.

* **Your own jobs** (rc2): a user always reads and follows the jobs
that they submitted. `core.list-jobs` decides who reads the jobs of
others. The Jobs page is open to anyone who may run a command.
* **`mast users unlock`** (rc2), and an Unlock button on Admin -> Users,
for a user that wrong passwords locked.
* **Without TLS, `localhost` is allowed** (rc2) as the host of the web
server, and any name whose addresses are all loopback.
* **The web server keeps threads free** (rc2): at most 4 requests at once
wait for appliances (choices of a widget, connectivity); one more gets
503. No request waits more than 300 s for its job.

* **Status monitoring for every kind of target** (rc3). A plugin gives
a monitor for its kinds (`mast.plugins.Monitor`, with its `Metric`s and
their thresholds; see the Plugin Author's Guide), and core polls,
keeps and shows it. `mast status collect` polls targets in parallel (a
failed poll keeps the last values); `mast status list`, `show`,
`history` and `export` (`jsonl` or `csv`) read it. Each target has a
health: *ok*, *warn* or *critical* from the thresholds, *unreachable*
when its last poll failed, *unknown* when it was never polled or not
for three intervals of its fleet (a day for a target that no fleet
polls). The history keeps each poll, and hourly and daily rollups.

* **Monitoring of each fleet** (rc3): `mast monitoring set -f FLEET
--every N --credential NAME` (and Admin → Monitoring) polls a fleet
every N minutes (a divisor of 60) with a stored credential, with
thresholds of its own for each metric. MAST keeps the schedule
`monitor-FLEET`; it skips a poll while the last one runs, and pauses
when the owner of the settings can no longer run it (the settings say
why). Changing a fleet needs `w` on `mast/core/manage-monitoring` for
it.

* **The Status page** (rc3): the health of each target that you may
read, worst first, with why, its values, a sparkline of the last day,
its crypto posture and when it was polled; and a page for each target
with charts of each metric and its thresholds (1 hour to 400 days),
its facts, and the panel of its plugin (the domains and the objects
that are down of an appliance).

* **Linux hosts are monitored** (rc3): the load per CPU, the load
averages, memory and swap used, and the free space of `/`, over SSH
with fixed operations (`nproc` and `df -kP /` are new); and the OS,
kernel, uptime and CPU count. DataPower is monitored as before: CPU,
memory, load, temporary space, domains and objects that are down, and
its firmware, model, serial and uptime.

* **The network of each target** (rc4): the page of a target shows its
IP addresses, its routes and the ports where it listens, from its
status polls (read again every 15 minutes, and kept when a poll
fails). `mast linux get-network` and `mast datapower get-network` read
them now. A Linux host runs one more fixed operation (`ip -o addr
show`, `ip -4 route show`, `ip -6 route show` and `/proc/net`, with no
privilege); an appliance is asked `IPAddressStatus`, `RoutingStatus3`
(or `RoutingStatus2`) and `TCPTable`, which says the domain and the
service of each port. Core shows the same three tables for any kind
whose monitor reads them (`mast.status.network`). Whoever may read the
status of a target sees its network: the listening ports and routes
tell an attacker much about it, so scope `mast/core/read-status` to the
fleets that each group needs.

* **Whether a listener really listens** (rc4): a listener of the crypto
inventory that is down (a DataPower handler that cannot install) or
disabled, or whose port nothing listens on by the network of its
target, is marked: the posture says "(not listening)" of it, the crypto
pages say so, the exports have `mast:listening` and a Listening column,
and the probe no longer tries it.

* **The Fleets page** (rc4): one fleet as a whole, chosen at the top:
its polling, the health of its members, a chart of each metric with a
line for each member (`GET /api/v1/fleets/<fleet>/history`), each metric
over them (lowest, average, highest, the worst member), the members,
their network (each
listening port and route with the members that have it) and crypto, and
Run a command filled in with the fleet.

## Fixed

* **The Jobs page** asks for the schedules only for a user who may list
them; the others no longer get a 403 on each load (rc4).

* **"Target", not "appliance", in core** (rc4): Admin → Credentials,
Admin → Schedules and the forms of Run a command. DataPower's own pages
still say "appliance".

* **The target bar no longer makes a page scroll sideways** by a few
pixels (rc4).

* **One function says who sees which target** (rc4): the lists of
targets, the status and the crypto data each ask
`mast.permissions.allowed_targets` for their own path, in one pass over
the targets.

* **A schedule without targets now reads the targets of the day it
runs.** The daily crypto inventory, the weekly TLS probe and a schedule
of `collect-status` with no targets were saved with the targets that
existed when they were made, so a target registered later was never
read and its certificates never checked, with no warning. They now hold
no list. A daily inventory of the Crypto page reads the targets that its
credential is bound to on that day, except those read with another
credential (`mast crypto inventory --exclude`). The schedules
`crypto-inventory` and `crypto-probe` that 4.0.0-rc1 to rc3 made still
hold their old lists: remove them (Admin → Schedules, or `mast schedules
remove`) and make them again on the Crypto page.

* `contrib/gendocs.py` failed on a guide with a brace in it (the JSON of
a permission set). Only the placeholder of the version is replaced now.
* The CLI and the API now make the same decisions (step 14): a user who
may cancel only their own jobs can do so with `mast jobs cancel` too; a
user who is denied one target is no longer refused a job on the others
in the web UI; and the command line checks the permissions of a command
of a plugin that does not run as a job.
* The first start of the Windows service right after it is installed
could fail with "Incorrect function": Windows refused its first message
to the event log ("Access is denied"), before the service was made. The
messages of the service to the event log are now best effort; one that
fails goes to the log of mastd, and the service starts.
* An audit with fuzzing, chaos tests and an outside review (rc2) fixed:
requests of the wrong shape that got a 500 (13 kinds, some open to a
viewer); cron steps below 1 and Sunday as 7, and a slow preview of a
schedule that is never due; a job that went on after its lease ended;
a SOMA response over 10 MB; an appliance that did not answer being
waited for twice; a configuration error read as an empty domain; line
breaks in the SSH login fields; certificates with odd digits and damaged
backup zips; a job's `out.zip` built in memory and following links;
a crypto export that failed on a certificate with no file name; and
three `contrib` scripts that could not run.
* A Ctrl-C that comes as a command ends exits with 130 (rc2), not a
traceback.

# Next Release

This release adds users and a login to the web GUI, and a new web UI
with a Jobs page, a Commands page that has a form for every command,
and Admin → Users. Please read "Changes that need your attention"
before you upgrade.

## Changes that need your attention

* **Backups no longer go to `tmp` by default, and `tmp` is emptied.**
The commands that take backups, or keep a copy of what they delete or
change (`mast-backups normal-backup` and `secure-backup`,
`mast-developer export`, `del-file -b`, `clean-up`, `predeploy`,
`deploy` and `firmware-upgrade`), write to `var/backups` by default. The
daily retention now deletes the files in `tmp` that are older than 30
days (`tmp_days` in `[retention]` of `jobs.conf`), but not
`var/backups`. If a crontab, a schedule or a script writes something
that you keep to `tmp` (for example `-o tmp/nightly`), point it at
`var/backups` or another folder before you upgrade, and move what you
have in `tmp` now. `tmp_days = 0` turns the new rule off.
* Every page of the web GUI needs a login. After the upgrade, add the
first admin on the MAST server, in `$MAST_HOME`:
`./mast-users add -u NAME -r admin` (`mast-users.bat` on Windows). Until
there is a user, the web GUI shows only how to do that.
* **The classic GUI is gone.** `/` is the new web UI, and each tab of
the classic GUI has a replacement there:
    * the tabs of the plugins (accounts, backups, crypto, deployment,
    developer, network, system): **Commands**, a form for every command,
    with the target bar;
    * status (live charts): **Appliances**, the status of each appliance
    that `mast-status collect` keeps;
    * ssh: **Terminal**;
    * the connectivity test of the appliance list: **Test** in the
    target bar (`mast-system test-connectivity`);
    * the progress of a job and the history downloads: **Jobs**.

    The browser no longer keeps passwords xor-encoded: a typed password
stays in the memory of the page, and a stored credential is sent by
    name. The `mast_web_plugin` entry points, `mast.plugins`,
    `mast.plugin_utils.plugin_functions`, `mast.datapower.web`,
    `var/www/templates` and `var/www/static` are removed, and so are the
    `[dirs]` and `[paths]` sections of `server.conf`. A plugin that added
    a tab adds a page instead (`mast_web_page`, see the Contributor's
    Guide). No page of the web UI may be put in a frame any more
    (`frame-ancestors 'none'`).

* `mast-web` and `mastd` refuse to serve the web GUI without TLS
(`secure = false`) on any host but `127.0.0.1` or `::1`.
* Jobs that the command line submits are recorded as `os:<account>`
(the operating system account) instead of `local`.
* **The appliances and the environments moved into the database**
(the appliance registry). MAST no longer reads `etc/local/hosts.conf`
and `etc/local/environments.conf`, nor the sections of
`etc/local/appliances.conf` for single appliances (its `[global]`
section stays). It warns while the old files are there. After the
upgrade, run `./mast-appliances import` once; `--dry-run` shows what
it would do. `etc/default/hosts.conf` and `etc/default/environments.conf`
are gone.
* A job records the registered name of each appliance it talks to (an
address of a registered appliance counts as that appliance), where it
recorded the address before.
* **MAST checks the SSH host key of a registered appliance that has a
pinned one**, and refuses another key before it logs in. Without a pin
it behaves as before (`auto_add_keys` of `ssh.conf`), with a warning.
* `--no-check-hostname` turns off every check of the certificate, as
it did before, except for a pinned certificate, which is always
checked. Its help now says so.
* SOMA requests are sent with `Content-Type: text/xml`.
* **MAST now deletes old things** each day at 03:30 UTC (the workers,
in `mastd` or `mast-worker`, do it): finished jobs
after 90 days (jobs of schedules sooner), uploads after a day, and log
files in `var/log` after 30 days. Change or turn this off in
`[retention]` of `etc/local/jobs.conf` before you upgrade if you need
them for longer. `mast-jobs prune --dry-run` shows what would go.
* The job database gets new tables, `users`, `appliances`,
`environments`, `environment_members`, `credentials`,
`credential_bindings`, `credential_uses`, `audit_events`,
`status_latest`, `status_samples`, `status_rollups` and the
`crypto_*` tables of the inventory, and new
columns: `job_results.data` (the result of a job as a table, for the
web UI), four in `appliances` for a pin that did not match, and the
table `schedules` with two columns of `jobs` (`passive`,
`schedule_id`).
MAST adds them when it starts. To go back to MAST 3.15.2.x, stop every
MAST process of the home, run `./mast-appliances export` (it writes
`hosts.conf`, `environments.conf` and `appliances.conf` again), then
`./mast-jobs downgrade-db -r 0001 -y`. That drops the new tables and
the column; the jobs stay.

## New

* `mast-users` adds, changes, disables and removes the users of the
web GUI. There are three roles: `viewer` (sees jobs), `operator` (also
runs commands and cancels their own jobs) and `admin` (also cancels
any job). The Operator's Guide explains them.
* Sessions end at a logout (on every browser of the user), at a new
password or role, when the user is disabled, after 30 idle minutes
and after 12 hours (`[auth]` in `server.conf`). Five failed logins in
a row lock a user for 15 minutes.
* `mast-jobs downgrade-db` takes the job database back to an older
revision.
* `mast-appliances` manages the appliance registry: `add`, `update`,
`remove`, `list`, the environments (`env-add`, `env-update`,
`env-set-members`, `env-remove`, `env-list`), and `import` and `export`
of the old files. Admin → Appliances does the same in the web UI.
* **Stored credentials**: `mast-credentials` (and Admin → Credentials)
stores a user name and password once, encrypted with a key in
`etc/local/credentials.key`, bound to registered appliances and
environments. Commands take `--credential NAME` in place of
`--credentials`; the worker decrypts it just before the command runs.
Operators may use credentials for collecting with commands that only
read; only admins use credentials for changing. Every use and every
change is recorded. The target bar of the Commands page offers the
credentials that fit its appliances, and keeps the one chosen (by
name, in that browser tab) for the next command and the next page.
* **Pinning**: `mast-appliances pin` shows the certificate and the SSH
host key of an appliance and pins them, so that a self-signed
appliance is checked too; `unpin` removes them. Admin → Appliances has
a **Pin** button. A certificate or a host key that changed fails the
job before any password is sent, and marks the appliance. `mast-appliances
update --ca-bundle-file` sets the authorities for the TLS check `ca`.
* **Scheduled jobs**: `mast-jobs schedule-add` (and Admin → Schedules)
puts a command in the job queue on a cron schedule, with a stored
credential. A run is skipped while the last one still runs, a schedule
whose admin may no longer submit jobs is paused, and several workers on
one database do not run it twice. Every worker (`mast-worker`, and the
one in `mastd`) queues the jobs of the schedules, unless `schedules =
false` is in the `[worker]` section of `jobs.conf`. The Jobs page can
show the jobs of one schedule. `etc/crontab` still works, and only
`mastd` reads it.
* `mast-jobs prune` deletes old jobs, uploads and logs now.
* The Installation Guide has the steps of a first run. The Operator's
Guide has a short tour of the web UI, says what MAST protects and what
it does not, and shows how to make a DataPower user that may only read,
for a `collect` credential (one access policy, `*/*/*?Access=r`).
* `mast-system check-credentials` checks that credentials log in, and
whether they can change the appliance.
* **The Appliances page** (the Status page of core replaces it in
4.0.0-rc3) is the first page of the web UI: the status
of every appliance (reachable, firmware, CPU, memory, temporary space,
domains and objects that are down, pins that changed), with charts of
the last 24 hours. `mast-status collect` polls the appliances for it;
an admin starts the schedule `status-poll` on the page, with a stored
credential for collecting. Its jobs are passive, and each worker has a
slot for passive jobs (`[worker] passive_slots = 1`), so a long job
does not hold up the polls. The status is kept for a while
(`status_*_days` in `[retention]`).
* **The crypto inventory**: `mast-crypto inventory` reads the
certificates, keys, credentials, crypto and TLS profiles of every
domain, what uses them, and the files of `cert:`, `pubcert:` and
`sharedcert:`, and keeps a snapshot of each appliance; no password or
key is kept. Each appliance is a child job. `mast-crypto export` writes
it as a CycloneDX 1.6 CBOM, a spreadsheet or a CSV of the
certificates. Besides the crypto objects and what uses them, the CBOM
has each appliance with its firmware, the certificate files, the
public key of each certificate, the algorithms and IANA code of each
cipher suite, what the newest TLS probe saw on each port (with the
certificates it was served, such as the one of the WebGUI) and the
findings of the posture rules as `vulnerabilities`. Snapshots are kept 400 days (`crypto_snapshots_days`),
but the newest of each appliance.
* **The posture rules and the Crypto page**: each snapshot is checked
by the rules of the baseline pack (certificates that expired or soon
will, old SSL and TLS protocols, TLS 1.3 off, short RSA keys, SHA-1
and MD5 signatures, self-signed certificates on production, plaintext
passwords, also those left over next to a password alias, unused
files, unsaved changes, disabled objects still in use), and MAST
checks its own setup (an appliance whose certificate is not checked, a
collect credential that can write, a collect credential never tested,
a credential not used for 180 days). An admin accepts a finding with an exception, which needs a
reason and ends on a date. The **Crypto** page shows a score for each
appliance, an expiry chart, the inventory with what uses each object
and what breaks if a certificate expires, the findings, and the
history of the snapshots with what changed. An operator runs the
inventory from it, and an admin schedules it. **Export** downloads the
newest snapshots as a CBOM, a spreadsheet or the certificates as CSV,
as `mast-crypto export` writes them. The Appliances page
shows the score and the nearest expiry. `mast-crypto posture`, `rules`,
`exceptions`, `exception-add` and `exception-remove` do the same on
the command line. The thresholds are in `crypto.conf`.
* **Post-quantum readiness**: the `pqc` pack judges each TLS profile by
the key exchange it can actually negotiate, from its firmware,
`KEMAlgs` and protocols (rules from tests of every firmware level from
10.5 to 11.0.0.3): no hybrid PQC group, TLS 1.3 off, PQC only (no
`classical`), a profile down (among others the one that `KEMAlgs` with
TLS 1.2 takes down on 10.6.2 to 11.0.0.1), preview names, firmware
without PQC control, ML-KEM without a hybrid, a legacy SSL proxy
profile, and certificates with RSA or EC keys by their NIST IR 8547
dates. The inventory now also records the state of each object and the
port of each listener. `mast-crypto probe` connects to the TLS ports of
the appliances (no credential) and records what they accept: TLS 1.0
to 1.3, each hybrid group (Python 3.15), the certificate chain. A port
where the probe and the configuration disagree is a finding. The
Crypto page has a **TLS probe** tab and a **PQC readiness** card. A
`cnsa` pack (CNSA 2.0) is there, off by default.
* **The Terminal page**: the DataPower CLI of the appliances of the
target bar, one pane each, for operators and admins. A line goes to
every ticked pane, and a slow appliance does not hold up the others;
Ctrl-C, history, a transcript to download, reconnect. Each session is
tied to its user, closes when idle (15 minutes), after 8 hours or at
logout, and is recorded as a job (`ssh.terminal`) with each line and
answer; Cancel on the Jobs page closes it. Passwords, also those typed
at a password prompt, are `********` in the job and the transcripts.
An admin can use a stored credential of purpose `change`, only on
appliances whose SSH host key is pinned. `mast-ssh --credential NAME`
does the same on the command line.
* **Test in the target bar**: whether MAST can log in to each
appliance, with the typed or the stored credential, to its XML
management interface and to its SSH (`mast-system test-connectivity`,
a passive job).
* `mast-system list-objects -O CLASS` lists the objects of a class on
the appliances, and whether every appliance has each one. With a
stored credential in the target bar, the Commands page fills its lists
of domains and other objects with it, as a job.
* The web UI (`/`): the **Jobs** page lists the jobs with filters
(by default, only the jobs that people submitted: the jobs of the
schedules, such as a status poll each minute, are one choice away, and
the page says how many it does not show),
shows one job live with its progress, its result as a table that can
be sorted and filtered, its child jobs and its downloads, and lists the
workers. **Edit and run again** on a job opens the form of its command
filled in with the parameters of the job (secrets, passwords and
uploaded files must be given again). The **Commands** page has a form for every command, made from
the same model as the command line, with a target bar for the
appliances and credentials. **Admin → Users** manages the users. It
uses Bootstrap 5, which ships with MAST, has light and dark themes, and
works at phone width.

## Fixed

* The Windows launchers (`mast-*.bat`) failed when `MAST_HOME` was in a
folder with a space in its name (`C:\Program Files\MAST`), and when
`cmd.exe` does not look for programs in the current folder
(`NoDefaultCurrentDirectoryInExePath`). They also left the console in
`MAST_HOME` after the command. Each one now calls `mast.bat` by its
full, quoted path, keeps the console where it was, and returns the exit
status of the command.
* The output of a job (the result and the progress of the commands that
show SOMA responses, such as the `developer` commands) had the color
codes of a terminal in it, which the Jobs page showed as text. A job
now keeps no such codes, and the command line uses colors only on a
terminal, not in a file or a pipe. For plugin authors:
`mast.pprint.format_xml`, `pprint_xml` and `pprint_xml_str` now
highlight only when `stdout` is a terminal (`color=None`), and
`format_xml` always returns a `str`.
* `mast-accounts add-group -A` now explains the form of an access
policy, with examples.
* `mast-ssh` wrote a line typed at a password prompt (a new password,
for example) to its log and to the audit log. Such a line is now
logged as `********`.
* `mast-crypto inventory -a` with an environment made one child job
for the whole environment, so its appliances were read one after the
other and the result showed only the first one (the snapshots of the
others were kept). Each appliance of an environment now has a child
job of its own, with the credentials given for the environment.
* The help of `mast-accounts add-group -A` and `mast-credentials add`
and `rebind -b` said twice to give the option once for each value.

# MAST Version 3.15.2.1

This release hardens the web GUI (CSRF, a strict Content Security
Policy, HSTS), makes `mastd` stop without losing jobs, makes the
scheduler reliable, and adds an Operator's Guide. The installer still
has its own Python 3.15.2. Please read "Changes that need your
attention" before you upgrade.

## Changes that need your attention

* The web GUI signs its session cookie with a random key that MAST
makes in `etc/local/server.key` the first time the web GUI starts.
The `secret_key` that MAST shipped before
(`INSECURE_SECRET_KEY_CHANGE_ME`) is ignored, with a warning in
`gui.log`; remove it from `etc/local/server.conf` if you copied it
there. A `secret_key` of your own is still used.
* The web GUI refuses a request that can change something (POST, PUT,
DELETE, PATCH) without the CSRF token of the session, with status 403.
The web GUI sends the token itself. A script that posts to the web GUI
must first load the page, and send the token of the
`<meta name="csrf-token">` tag back in the `X-CSRF-Token` header or
the `csrf_token` field. A page of the web GUI that was open during the
upgrade must be reloaded.
* When the web GUI uses TLS, it sends HSTS: browsers then use only
HTTPS for that server for a year. Set `hsts_max_age` in the `[server]`
section of `etc/local/server.conf` to change that.
* A web plugin from outside this repository must not put inline
scripts, `<style>` elements, `style` attributes or `on...` attributes
in its HTML: the Content Security Policy blocks them. Its `js()` and
`css()` are now served as files (`/plugins.js`, `/plugins.css`)
instead of in the page.

* MAST no longer installs `commandr`, `ecdsa`, `mock` and `wheel`,
which it does not use. A script or plugin of your own that imports one
of them must install it.
* `contrib/gen-cert.py` no longer replaces a key and certificate that
are there, unless you give `--force`. Its subject has only the fields
that you give; the common name is the name of the computer by default.
* `mastd stop` waits until `mastd` has stopped, and `mastd` waits for
its running jobs and scheduled tasks to end (see "Bug Fixes"). A script
or service that stops `mastd` can take as long as the longest job. With
systemd, set `TimeoutStopSec` (see the Operator's Guide). To stop
`mastd` at once, press Ctrl-C while `mastd stop` waits, or send it a
second SIGTERM.
* The scheduler runs each task of `etc/crontab` in its own process,
at the same time as the other tasks that are due, instead of one after
another.

## Features

* When the web GUI uses TLS and has no certificate (as on a fresh
install), it says so and says how to fix it: set `key` and `cert` in
the `[server]` section of `etc/local/server.conf`, or run
`./mast contrib/gen-cert.py`. It still does not start: `mast-web`
exits with status 1, and `mastd` runs without the web GUI and writes
the message to its log. Before, it stopped with a traceback.
* `contrib/gen-cert.py` makes a certificate that browsers can accept:
it names the computer, `localhost`, `127.0.0.1`, `::1` and each
`--altName`. Only the owner can read the private key; before, everyone
could. It no longer prints warnings about deprecated functions, and
its exit status is 1 or 2 when it fails.
* MAST supports Python 3.13, 3.14 and 3.15, and the unit tests run on
each of them. The installer still has its own Python 3.15.
* Each release has the report of a check of its dependencies for known
vulnerabilities (`pip-audit`) and a software bill of materials
(CycloneDX), next to the installers. A known vulnerability stops the
release.
* A running job that is cancelled stops within about a second, before
its next request to an appliance. Before, it could take up to 20
seconds (a third of `lease_seconds`), unless the command reported
progress. The job looks for a cancel every `cancel_poll_seconds` (a
new setting in the `[worker]` section of `jobs.conf`, one second by
default), apart from its heartbeat. Ctrl-C stops a job that runs in
the same program at once. A request to an appliance that has started
is still completed first.
* An Operator's Guide: the MAST home, the configuration, running MAST
as a service (with systemd units), the job queue, the security of the
web GUI, credentials, logs, backups, upgrades and troubleshooting. The
Contributor's Guide now explains how MAST is put together, how to add a
command, the conventions, the tests, the documentation and releases.
* Tests of the installed product: its launchers, the exit statuses,
cancelled jobs and workers that stop. They run on each pull request and
each release, on Linux and macOS.
* The web GUI defends itself in the browser: a CSRF token for every
request that can change something, a strict Content Security Policy
(scripts and style sheets only from the web GUI, no inline code, no
framing by other sites), HSTS over TLS, and `nosniff` and
`same-origin` referrer headers. The cookies of the web GUI are
`SameSite=Lax`, and `Secure` over TLS.

## Bug Fixes

* The launchers of Linux and macOS did not pass a signal on to MAST.
`kill`, systemd and `docker stop` could not stop `mast-worker` or
`mastd`, and the jobs of a worker were lost when it was killed later.
The launchers now become the Python process (`exec`).
* The launchers of Linux and macOS did not start in a folder whose name
has a space.
* `mastd stop` cut off the jobs that the worker of `mastd` ran, and
they became `lost`. Now `mastd` takes no more jobs and starts no more
scheduled tasks, stops when the running ones end, and stops its web
GUI last. The Windows service does the same.
* `mastd status` failed on Linux and macOS. It now says whether `mastd`
runs, with the exit status of an init script: 0 if it runs, 1 if it
does not but its pid file remains, 3 if it does not.
* `mastd restart` did not restart `mastd`: it ran `mastd start`, which
refused because `mastd` ran. `mastd start` now removes the pid file of
a `mastd` that no longer runs, instead of refusing to start.
* The scheduler of `mastd` did not log what a task printed: it logged
an error instead, after the task ran. It now logs the exit status and
the output of each task in `mast.cron`.
* The scheduler checked `etc/crontab` 60 seconds after its last check,
so its checks drifted, and the tasks of a minute that a check jumped
over did not run. It now checks at the start of each minute, and after
a delay it also runs the tasks of the minutes that it missed (up to an
hour back), once each. A task is not started again while it still runs.
* An empty line, or a line that starts with `#`, in `etc/crontab`
stopped the scheduler for a minute. Such lines are now ignored, and a
line that is not a valid task is logged once and skipped.
* On macOS, `mastd` kept the output of the program that started it, so
`mastd start` never ended when its output was a pipe (for example
`ssh server mastd start`, or `mastd restart | tee`).

# MAST Version 3.15.2

This release brings a job queue, a new command line built on pydantic
models, and an installer built from locked versions, with its own
Python 3.15.2. Please read "Changes that need your attention" before
you upgrade.

## Changes that need your attention

* A command now exits with status 1 when an appliance refuses an
action, also when the other appliances succeed. Before, the exit status
was 0 unless the command stopped with an error. Check the scripts that
call MAST and test the exit status. Commands whose result is a download
or a table of their own (`fetch-logs`, `check-connectivity` and others)
and the steps of `git-deploy` do not report a failure this way yet.
* `test-mast` exits with status 1 when a test fails.
* The Windows launchers (`mast-system.bat` and the others) return the
exit status of the command. Before, they always returned 0.
* An option whose value has no usable default is now required, for
example `--file-in` of `firmware-upgrade`, `deploy` and `set-file`.
* A bad option value is refused before the command starts, with exit
status 2 and a message that names the option.
* A plugin from outside this repository must declare its parameters
with a model (`mast.cli.Params`). A command of the old form, with its
options in the signature of a function, is refused when it is
registered.
* `git-deploy` opens its progress window only with `--progress-window`.
* The Windows `PATH` no longer has the Anaconda `Library\bin` folder.
* The installer is built with `./mast-setup` (see the Contributing
Guide). `build.py` and the `*-requirements.txt` files are gone.

## Features

* The job queue. Each command of the DataPower plugins, and each form
of the web GUI, is a job in a database (SQLite, or PostgreSQL in
`etc/local/jobs.conf`), with its progress, its result and its status.
Jobs for one appliance run one at a time, in the order of submission.
Commands that only read can share an appliance.
* `mast-worker` runs jobs from the queue. `mastd` hosts one too. With
no worker running, a command does its own job, as before.
* `mast-jobs` lists, shows, follows and cancels jobs, and lists the
workers.
* Every queued command has `--detach` (queue the job and return) and
`--local` (do the job in this process).
* Ctrl-C cancels the job of a command at its next step.
* The web GUI shows the progress of a job while it runs, with a Cancel
link, and then its output.
* The credentials of a waiting job are stored encrypted, and secret
values are removed from the progress, the result and the history of a
job before these are stored.
* Every command declares its parameters with a pydantic model. The
command line, the web form and the help are all made from it.
* A command prints the response of each appliance, also when the action
failed. The list commands print a table.
* The installer has Python 3.15.2 from a pinned python-build-standalone
release, and every library at the versions locked in `uv.lock`, so two
builds of one commit ship the same files. It runs with no internet
access. The Linux installer runs on glibc 2.28 and newer (RHEL 8,
Debian 10, Ubuntu 20.04).
* The console scripts of the installer (`python/<version>/bin`) work
from any directory, with no `MAST_HOME` set.
* MAST finds its home without the launchers: from `MAST_HOME`, from the
current directory, or from its Python interpreter.
* A relative `soma_spec_file` is relative to `MAST_HOME`.

## Bug Fixes

* `mastd` no longer fails when it checks its plugins after the first
minute (`Thread.isAlive` was removed from Python).
* `system copy-file` no longer fails (`base64.encodestring` was removed
from Python).
* `firmware-upgrade` no longer waits for the appliance for ever. It
checks every 5 seconds and stops the remaining upgrades on timeout.
* `firmware-upgrade` no longer fails on its second clean-up when the
backup directory exists.
* `disable-domain` and `enable-domain` no longer repeat rows in the web
table.
* `deployment clean-up` no longer ends with a `NameError` on the
command line.
* With `--save-config`, several `network` commands showed the responses
of the change twice instead of the responses of the save.
* `display-ethernet-interface` now uses `--timeout`.
* Two web GUI jobs of one command in the same second no longer share
their output files.
* `git-deploy` no longer changes the working directory of the process,
and its log files no longer collect the logs of later deployments.

# MAST Version 3.14.10

## Features

* SOMA spec files for DataPower 10.5.0.23, 10.6.0.11, 10.6.6.0 and
11.0.0.3. `etc/v11.0.0.3-C.xml` is the default.
* The installer uses the newest patch release of the requested Python
minor version.
* Installers for Windows, Linux and macOS are built by GitHub Actions
when a version tag is pushed, and published as a GitHub release.
* The packaging is declared in `pyproject.toml`.
* `dulwich` is installed, and a script that needs `pandas` says so.

## Bug Fixes

* Python 2 leftovers that failed or warned on Python 3.
* Every bare `except:` clause is replaced, so errors are no longer
hidden.
* The deployment tools load on a Python that has no tkinter.
* Integration tests against a DataPower container, and the bugs that
they found.

# MAST Version 3.11.6.post2

## Bug Fixes

* Fix multiple string encoding issues
* Fix CLI argument handling with respect to negative flags (ie `--no-backup`)
* Fix multiple issues in gendocs
* Documentation updates

## Features

* gen-cert.py now, by default, places the key and cert in the directory expected by mast-web

# MAST Version 3.0.4

## Bug Fixes

* Python 3 compatibility changes

# MAST Version 3.0.3

## Bug Fixes

* Python 3 compatibility changes

# MAST Version 3.0.2

## Bug Fixes

* Python 3 compatibility changes

# MAST Version 3.0.1

## Bug Fixes

* Python 3 compatibility changes

# MAST Version 3.0.0

## Bug Fixes

* Python 3 compatibility changes

# MAST Version 2.4.4

## Enhancements

* Add dprm.py to contrib scripts to allow removal of wildcarded files and directories from a group of appliances
* Add all-config.py to contrib scripts which presents a very robust view of the services running on your appliances

## Features

* The xor key is now configurable in xor.conf
* Significant features added for extract-service
* compare_files.py will now output filename and hash sorted properly
* Updated to latest version of JQuery

## Bug Fixes

* Fixed a bug which caused AccessPolicies to not be url encoded when adding a UserGroup from the Web GUI
* Fixed a bug caused by a typo in statmon.py
* MAST will now raise an error when attempting to add invalid node to a SOMA request instead of silently ignoring it


# MAST Version 2.4.3

We are pleased to present the MAST v 2.4.3 update which fixes a number of new features and provides a single bug fix. Please find a complete list of these new features and bug fixes below.

## Features

* Added xcfgdiff.py to compare a collection of xcfg files to contrib.
* Added the ability to specify a common deployment policy in service-config.conf which will be applied to every import (except environment specific configuration) during a git-deploy deployment.
* Added the ability to use environments defined in environments.conf as the hostname portion of a definition in service-config.conf.

## Bug Fixes

* Fixed a bug in contrib/statmon.py which caused a crash when a field was present in only a subset of readings.

# Mast Version 2.4.2

We are pleased to announce the 2.4.2 update to MAST for IBM DataPower. Please see below for the bug fixes and improvements.

## Enhancements

* Added compare-files.py to compare configuration and xsl files to contrib.
* Added sortxml.py to alphabetize xml elements (mostly for comparing xcfg files).

## Bug Fixes

* mast-developer export, when run in XML mode will now correctly use the .xcfg file extension.
* Fix issue when using a password with a colon ":"
* Fixed an issue on windows which caused crashes when using fs-sync.py with spaces in some filenames.
* Fixed an issue on windows when using git-deploy with the same --out-dir as a previous run since git was marking object files as read-only.

# MAST Version 2.4.1

McIndi Solutions, LLC is pleased to announce the 2.4.1 release of Mast for IBM DataPower. The changelog is below:

## Usability

* Removed delay from output of git-deploy in mast-web

## Features

* Added an option to suppress forced password change when creating a new user

## Bug fixes

* Improved handling of errors occurring during a git clone, pull and checkout in git-deploy
* Fixed logic in git-deploy to remove trailing slashes from repo urls
* Fixed a bug which caused failures when a colon was in a users password
* Fixed some dependency issues which caused non-impacting errors during installation and updates

# MAST Version 2.4.0

We are pleased to present the MAST v 2.4.0 update which fixes several bugs and provides a quite a few new features. Please find a complete list of these new features and bug fixes below.

As always feel free to email us at mastsupport@mcindi.com with any feature requests or bug reports.

## Features

* Add functionality to restart domain in mast-system
* Add functionality to add password map alias in mast-deployment
* Add functionality to delete password map alias in mast-deployment
* (Temporary solution) Added a script to output mast version
* Change default max log size to 2.5M to make it easier to email logs
* Add timestamp to logging directories
* git-deploy will now sort exports by filename
    * Common configuration will be sorted by filename
    * Environment specific configuration will be sorted by filename
    * This allows one to prefix export filenames (ie 01-export.xcfg) to ensure  that configuration is imported in a specific order
* Added script to set default log to all at error
* Added script to disable all probes
* In git-deploy added an indication that the deployment policy will be imported
* git-deploy will now validate that backups are valid before continuing
       Bug fixes

## Bug Fixes

* Fixed bug which caused some passwords and credentials to be written to the logs
* Fix issue where multiple logging directories are being created
* Fix mast versioning
* Fix logging within the installer/updater
* Fix non-impacting bug where git-deploy would try to create local:



# MAST Version 2.2.0

Listed here are the changes which will affect how users will interact with
MAST for IBM DataPower, everything listed here is also listed below in the
changes section.

* Everything we have been shipping in the usrbin directory
will now be in the contrib directory, you should adjust any commands you may
have set in a scheduler or text file to use the form mast contrib/$scriptName
as opposed to mast usrbin/$scriptName. This change frees up the usrbin directory
to be used for user specific scripts which will be left alone during upgrades.
* All scripts and options which contained underscores ("_") have been converted
to use dashes ("") instead in order to maintain consistency between commands.
* now mast-system reboot-appliance reboots the appliances serially avoiding
unplanned outages
* The `--no-check-hostname` parameter has been moved up in all commands to
ensure that it takes the `-n` short option. __BEWARE__ when performing a
secure backup, because this change affects the short option for
`--no-quiesce-before` and `--no-unquiesce-after`
* Documentation has been completly re-done to improve user experience,
there is still more to do, but we think what we have so far is a great
step forward

## Features

* We have added the abiliity to create a directory on multiple appliances
through the mast-system create-dir command (Which is also available through
the Web Gui in the system tab).
* We have added the ability to list enabled probes through the mast-developer
list-probes command (which is also available through the web gui in the
developer tab).
* A build-hotfix script was added to the contrib directory which will allow
users to apply the latest changes on their own instead of waiting for official
hotfixes. This will build a hotfix package and if a -i option is specified,
it will install it as well.
* A gendocs script was added to the contrib directory which will build a
fresh set of documentation in HTML format generated from the installed versions
of all MAST libraries.
* A cert-audit script was added to the contrib directory which will gather
subject, issuer, notBefore and notAfter from all CryptoCertificate objects
which are up and enabled. This outputs as an Excel spreadsheet.
* A cert-file-audit script was added to the contrib directory which
will gather appliance, domain, directory, filename, size, and date-modified
from all files in cert:, pubcert: and sharedcert:
* A track-autoconfig script was added to the contrib directory which
uses git to track the changes in your appliance's `.cfg` scripts over time
* A track-getconfig script was added to the contrib directory which
uses git to track the changes of the running and/or persisted configuration
of your appliances over time.
* A thorough-cert-audit script was added to the contrib directory which
pulls together tons of information from the filestore, CryptoExports, and
various object configurations and correlates all the information in an
Excel spreadsheet, This really deserves a look, but it can take a while
to run.
* MAST now includes the dulwich (under a dual Apache v2 and GPL v2 license)
Python package allowing us to natively interact with git repositories without
requiring an installation of git.

## Bug Fixes

* We have fixed inconsistencies between dashes and underscores in CLI commands.
* We have fixed an issue where dp-query needed both a StatusPprovider and an
ObjectClass to be provided, now you can specify one or both.
* A better error message is now provided by mast-developer export when an
ObjectClass or an object name is not specified.
* A better error message is now provided when no appliances are selected (by
having their checkbox checked at the top of the page) when attempting to
perform an action in the Web Gui.
* Leading and trailing whitespace is now removed from filenames in set-file
to avoid a bug in the DataPower firmware (A PMR is currently open about this
issue).
* We have fixed an issue with the installers -n option which caused
installation to fail.
* We have fixed an issue where the installers -n option would not install
the required data files resulting in a broken installation.
* pycrypto was removed from the installer since this package is included
with the installation of Anaconda and the builds usually failed because most
servers lack a proper build chain (which is the way it should be).
* The no-check-hostname option was removed from mast-system xor since it
never belonged there.
* Several bugs in the mast-deployment postdeploy command were fixed which
caused the module to be unusable.
* We have fixed an issue where under certain circumstances plaintext passwords
were visible in the logs when using mast-ssh.
* We have fixed an issue in mast-ssh where it would not know the appliance was
 finished with it's response causing the program to hang.
* We have fixed an issue in mast-ssh where it would fail to realize that
incorrect credentials were provided.
* We have fixed an issue with display-routing-table which prevented it from
falling back to RoutingStatus2 if RoutingStatus3 was unavailable from the
appliances firmware.
* We have fixed an issue where you were prevented from running mast commands
while mastd was running on Windows due to file locks on the log files.
* We have fixed an issue where mast-ssh would not log you into the
specified domain upon connection.

## Enhancements

* We have added a timeout parameter to mast-ssh which will close a
connection if a response to a command issued takes longer than the specified
timeout (defaults to 120 seconds).
* We have made it so fs-sync from-dp will now only retrieve the filestore
listing once. This provides a huge performance gain.
* We have added output to fs-sync from-dp when invoked through the CLI.
* We changed mast-system set-file to infer the filename from it's name on the
local filesystem if a target filename is not specified.
* We changed `mast-system reboot-appliance` to reboot the appliances serially
avoiding unplanned outages.
* The installer now has a way to install into the current directory without
creating a mast subdirectory
* Scripts we were shipping in usrbin are now in the contrib directory leaving
you free to modify usrbin without worrying about updates overriding the changes.
NOTE: By definition this fix will leave the current usrbin scripts alone, so
if you are not using them or if you have not made any changes to them you
should delete them and use the scripts in contrib
* The `--no-check-hostname` parameter has been moved up in all commands to
ensure that it takes the `-n` short option. __BEWARE__ when performing a
secure backup, because this change affects the short option for
`--no-quiesce-before` and `--no-unquiesce-after`

## Upstream

1. Anaconda 2.4.0 is now being used see their changelog here

# MAST Version 2.1.1

## Enhancements

* Improved versioning of MAST
* Enhanced statmon to support multiple --grep options and case-insensitive searches
* Updated chart.js to latest stable release
* Add option to ignore errors in fs-sync.py
* Added contributing guide to our documentation

## Features

* Added the basics of the user-facing automated testing suite
* Included a POC for modify-config script (This one still needs work, please submit issues to our issue tracker)

## Bug Fixes

* Changed mast.bat to set PATH during run, to avoid issues with shared
libraries not being found
* Fixed bug where latest build of pywin32 prevented mastd from starting/stoping/starting
* Fixed bug in linux version of set-env which prevented it from working
* Fixed a bug causing excess output when an error occurred in cert-audit
* Fixed a bug in formatting the output of gendocs
* Fixed rare bug causing import error during install and build-hotfix
