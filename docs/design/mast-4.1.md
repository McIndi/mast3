# Plan: MAST 4.1, the audit trail and the tools to write a plugin

| | |
|---|---|
| Date | 2026-12-06 |
| Status | Built (#185 to #196). It ships in 4.0.0, not in a 4.1 |
| Related | `docs/design/mast-4.x-planning.md` (D27, "Can the audit trail be changed?"), `mast/_home/contrib/templates/plugins.md`, `mast/_home/contrib/templates/roadmap.md` |

MAST 4.1 has two parts, in this order:

* **Part A, the audit trail.** It records who changed what, from where,
and with which result. Auditors can read and export it, and MAST sends
it to syslog and to webhooks.
* **Part B, the tools to write a plugin.** These are `mast.testing` (a
test harness), `mast plugins check` (the release checklist of the
Plugin Author's Guide, automated) and `mast plugins new` (a new plugin
that passes its own tests).

## Decisions

* **A1. The audit trail comes first, in the same plan.** Plugins call
it: a plugin records a change that it makes outside a job with
`mast.audit.record()`. That function must be in the public surface (D27)
from the first day. If we promise the surface before the function
exists, the function is either missing or added to a surface that we
already promised.
* **A2. The events are chained.** Each event holds a hash of the event
before it. This must be in the first release of the audit trail, or the
events from before have no chain. A user who can write to the database
can calculate the whole chain again. The copy at a syslog server or a
webhook holds the hashes too, and is the witness from outside. The
documentation says this.
* **A3. Scheduled jobs that only read are not recorded.** Their schedule
is recorded. A poll of the status every minute for each fleet would hide
everything else.
* **A4. Each webhook has a secret, which MAST makes if there is none.**
`audit.conf` names the webhook. Its secret follows the practice for keys
that MAST already has: a key file in `etc/local`
(`audit-webhook-NAME.key`), made by `mast.keyfile.read_or_create` with
mode 0600 when it is first needed. An admin can give a secret of their
own in that file. The secret is never in a `.conf` file, so the support
bundle never has it.
* **A5. A new group, `auditor`.** It can read and export the audit
trail, and read the rest of MAST. An auditor does not need to be an
admin.
* **A6. The tools follow the decisions of the review of Plugin API 1:**
  * The commands are `mast plugins new` and `mast plugins check`, as
  the road map says. They need no MAST home and no login.
  * `mast.testing` and the list of the public surface are part of the
  4.0 promise: a plugin made for 4.0 loads on every 4.x release, and its
  tests keep working.
  * A new plugin is named `mast-PROVIDER`, with the package
  `mast_PROVIDER`.
  * Plugin API 1 does not change. The tools have no new dependencies.

## Part A: the audit trail

### What MAST records today

* `audit_events` has only the changes to the credential store.
`job_events` has the progress of jobs.
* Logins, failed logins and lockouts go only to the log file
`mast.web.auth.log`.
* Changes to users, tokens, groups, permissions, targets, fleets,
schedules and the configuration are not recorded.
* About 40 functions make those changes. Most of them do not get the
user who asked for the change.

### The core (`mast/audit`)

* **The event.** `audit_events` gets these new columns:
  * `source`: cli, web, api, worker or scheduler;
  * `address`: the address of the web client;
  * `outcome`: ok, denied or failed;
  * `prev_hash` and `hash`.

  The model moves from `mast.credentials` to `mast.audit`. The
  migration calculates the hashes of the events that are there, so that
  they start the chain.
* **Who.** A context variable holds the user and the source. Three
places set it: the command line, the web request and the job runner.
The functions that make a change call
`audit.record(action, object, outcome="ok", **detail)`, and get no new
parameter. *Reason:* adding a parameter to 40 functions changes much
code, and a function that does not get it fails silently. Three places
are easy to review.
* **In one transaction.** An event is written in the same transaction
as its change: if the change is rolled back, so is the event. A denial
and a failed login are written in a transaction of their own. A change
to a configuration file is recorded after the file is written.
* **No secrets.** `detail` goes through `mast.support.redact`. A value
of an option with `secret=True` is never recorded.
* **The chain.** `hash = sha256(prev_hash + the event as canonical
JSON)`. The writers wait in turn on a table with one row, `audit_head`
(`SELECT ... FOR UPDATE` on PostgreSQL; SQLite has one writer already).
Changes are not frequent, so the wait is short.

### What is recorded

| Area | Events |
|---|---|
| Logins | login, failed login, lockout, logout (web and `mast login`), password set or changed |
| Users and tokens | add, delete, enable, disable, unlock, set groups; token issued, revoked, all revoked |
| Permissions | permission sets, rules, groups, grants, revokes, members |
| Registry | target added, changed, renamed, removed; extensions; trust, pin, unpin; fleets |
| Credentials | the events of today, through `record()` |
| Schedules and settings | add, update, remove, enable, disable, run now; `mast config set`; the settings of fleets and of monitoring |
| Jobs | submitted, cancelled and ended: every job that changes (`effect="change"`), and every job that a person or a token submits |
| Other | a support bundle made; an export of the audit trail; a prune of the audit trail |
| Denials | a permission refused for a change (`w`). A refused read is not recorded (A3) |

### Read and export

* The command line:
  * `mast audit list` and `mast audit show`, with filters for the time,
  the user, the action, the object and the outcome;
  * `mast audit export -f jsonl|csv -o FILE`, with the same filters;
  * `mast audit verify`, which checks the chain;
  * `mast credentials audit` stays, as a filter of the events of
  credentials.
* The API: `GET /api/v1/audit` with the same filters, and an export to
download.
* The web UI: Admin → Audit, with the filters, the detail of an event,
Export, Verify, and the state of each destination.
* The permissions: the actions `read-audit` and `export-audit` of core,
and the group `auditor` (A5).
* Retention: `audit_events_days` (400) stays. A prune records the
event `audit.prune`, with the hash of the last event that it removed,
so that `verify` starts from there.

### Syslog and webhooks

* Syslog: RFC 5424 over UDP, TCP or TLS, each event as JSON.
* Webhooks: HTTPS POST of a list of events, signed with HMAC-SHA256 in
the header `X-MAST-Signature`. The secret is in
`etc/local/audit-webhook-NAME.key` (A4). An admin can show it with
`mast audit webhooks`, which needs the permission to change the
configuration.
* Delivery: each destination has a cursor (the last event that it got)
in the table `audit_sinks`. The worker that runs the schedules sends
the events in their order, and tries again with a longer wait each
time. No event is lost while a destination is down, unless retention
removes it first. A destination that is behind shows on the Overview.
*Reason:* a cursor keeps the order and needs no table of its own for
each event, because the events are already stored.

### What plugins get

* `mast.audit.record()`, for a change that a plugin makes outside a
job: on a page, or with an action. Its action starts with the name of
the plugin (`acme.widget.reset`). `record()` refuses an action that
does not start with `core.` or with the name of an installed plugin.
* The commands of a plugin are recorded through their jobs. The author
writes nothing for them.

## Part B: the tools to write a plugin

### What is missing today

* A new plugin starts as a copy of the Linux plugin or of the guide.
Some rules are easy to break: the manifest must import nothing else of
the plugin, and `core` must equal the requirement of `mcindi-mast`.
* Our own plugins import the private test modules of core
(`test_mast_jobs.SqliteCase`, `registry_helpers.register`,
`test_mast_auth.as_role` and others). A plugin of another author that
does the same breaks when we change the tests of core.
* The list "Before a release" in the guide is done by hand.
* The plugins import 59 modules of core, and none of them is marked as
public (D27).

### `mast.testing`

| Name | What it does | Today |
|---|---|---|
| `PluginCase` | A test case with a temporary home and an SQLite database, the migrations of core and of the plugins at their head | `SqliteCase` |
| `PostgresMixin` | The same with PostgreSQL. It is skipped if no PostgreSQL URL is set | the same |
| `register_target`, `register_fleet` | Register targets and fleets for a test | `registry_helpers.register` |
| `as_user(name, groups=...)` | Run as a test user | `as_role`, `role_users` |
| `run_command(id, user=..., **params)` | Run a command as a job: the permissions, the worker and the result. Return the result and the job | none |
| `assert_audited(action, object=None)` | The audit trail has the event | none |
| `check_fixtures(folder)` | The fixtures hold no secret | `fixtures.scan` |

The tests of the DataPower and Linux plugins move to `mast.testing`.
Pages and `WebCase` wait until a plugin outside MAST needs them.

### `mast plugins check [PROVIDER]`

It shows a table with each check, its result, and what to do. It exits
with 1 if a check fails, so that the CI of a plugin can use it. It runs
in a temporary home that it makes and removes, because the CI of a
plugin has no MAST home.

* The plugin loads, and its commands load.
* The module of the manifest imports nothing else of the plugin. A new
process imports it and looks at `sys.modules`.
* `Manifest.core` is the same as the requirement of `mcindi-mast`
(`Requires-Dist`).
* The migrations: `head` is the newest revision, each revision has a
`downgrade()` that does something, and the tables are the ones that the
migrations make.
* `check_fixtures` passes on the tests of the plugin.
* An import of `mast.*` that is not in the public surface is a warning.
The list starts with the imports of our two plugins today, with
`mast.audit` and `mast.testing`. A test of core fails if one of our
plugins imports something new, so that the list grows on purpose.

### `mast plugins new PROVIDER [--tables]`

It makes `./mast-PROVIDER/`, which passes its own tests and
`mast plugins check` at once:

    mast-acme/
      pyproject.toml          the entry point; the range of mcindi-mast of this MAST
      README.md               how to develop it, and a note on its license
      .github/workflows/tests.yml   the check and the tests, with the oldest and newest MAST of its range
      mast_acme/
        plugin.py             the manifest: one kind, the groups acme-reader and acme-operator, tests=
        commands.py           a Cli with one command that reads (list-targets)
        tests/unit/test_acme.py   the plugin loads; its command runs as a job and is recorded; a reader cannot change

* `--tables` adds `models.py`, `migrations/env.py`,
`versions/0001_*.py` and `Migrations(...)` in the manifest. People make
mistakes in the setup of Alembic.
* Monitors, terminals, collectors and pages are left out. The guide
shows each one in a few lines.
* There is no `LICENSE` file: the author chooses the license.
* The files are templates (`string.Template`) in the package of core.
They need no other package, work with no network and from the
installer, and always fit the API of the MAST that made them.
* `Root` gets `local=("new", "check")`: `mast.main._run` does not need
a home (`_enter()`) or a login for those two commands, as it does for
`setup` and `support` today.

## Pull requests, in order

| PR | What |
|---|---|
| A1 | `mast.audit`, the chain and its migration; credentials use `record()` |
| A2a | Recording: logins, users, tokens, permissions |
| A2b | Recording: registry, schedules, configuration, jobs, support bundle |
| A3 | `mast audit`, the API, Admin → Audit, the group `auditor`, `verify`, the prune event |
| A4 | Syslog and webhooks, with the key file of each webhook |
| A5 | The documentation of the audit trail (the Operator's Guide, a section for auditors) |
| B1 | `mast.testing`; the tests of the plugins use it |
| B2 | `mast plugins check`; the list of the public surface |
| B3 | `mast plugins new`; the commands that need no home; a CI test that makes a plugin (with and without `--tables`), installs it, checks it and runs its tests |
| B4 | The documentation: "Develop a plugin" in the Plugin Author's Guide; the road map |

B1 needs only `record()` of A1, so it can be made at the same time as
A3 and A4.

## Left out

These wait for 5.0, whose new plugin framework uses what we learn here:

* an index of plugins, or a command to publish one;
* loading a plugin again without a restart;
* templates and `WebCase` for pages;
* any change to Plugin API 1.
