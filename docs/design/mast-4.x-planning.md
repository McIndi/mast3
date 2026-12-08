# Planning: MAST after 4.0.0-rc2

| | |
|---|---|
| Date | 2026-12-05 |
| Status | Decided, except the items in "Open items" |
| Related | `docs/design/mast-4.0.md` (D23 to D28, step 15, Q8), `mast/_home/contrib/templates/roadmap.md` |

This document records the plan for the rollout of 4.0 and the releases
after it. The road map is the public summary, in order and with no
dates. The design of 4.0 has the details of step 15. This document keeps
what is in neither: the versions that we aim for, the reasons for the
order, the review of Plugin API 1 that led to step 15, and what is still
open.

## Priorities

1. Status monitoring of Linux targets.
2. An audit trail of the service, with its export.
3. Single sign-on.

The rest waits for 4.1 or later. The work on the plugin API waits too,
as long as monitoring works for Linux.

## Releases

| Release | Has | Road map step |
|---|---|---|
| 4.0.0-rc2 | The fixes of the review of rc1 (F-01 to F-24) and of the audit (#107 to #137) | 1 |
| 4.0.0-rc3 | Status monitoring in core, Linux first, then DataPower with its history (step 15, 15a to 15f) | 1 |
| 4.0.0-rc4 | Who sees what (D28, moved back into 4.0.0), which permission to grant (the Permissions view of a target, `mast targets permissions`), Run a command offering only what one may run, and a round of fixes of the web UI (step 16) | 1 |
| 4.0.0-rc5 | The Linux plugin at the level of DataPower, part 1: the root helper, the host index, files, accounts, and services with power (LX1 to LX5 of `mast-4.x-linux.md`) | 1 |
| 4.0.0-rc6 | Part 2: packages and updates, backups and deployment, addresses and routes, the firewall, then logs with diagnostics (LX6 to LX12) | 1 |
| 4.0.0 | rc6, with the fixes that the demo needs, and no new features | 1 |
| 4.1 | The audit trail, its export, syslog and webhooks; then the tools to write a plugin and the list of the public surface (D27). See `docs/design/mast-4.1.md` | 2 |
| 4.0.0-rc4 (moved up on 2026-12-07) | Single sign-on with OpenID Connect. See `docs/design/mast-sso.md` | 3 |
| 4.2 or 4.3 | Alerts on the health of targets | 4 |
| Later | Vault, presets to share a fleet, SAML, the MCP server | 5 |
| 5.0 | A new plugin framework, designed with comments from the community | "MAST 5.0" section |

The versions after 4.0.0 are targets, not promises.

## Decisions and their reasons

### 4.0.0

* **The Linux plugin reaches the level of DataPower before 4.0.0
(2026-12-04).** Its commands change hosts, so they ship in a release
candidate, where they get audited before the release. They come in two
candidates so that the root helper and the index are tried before the
network changes land. The plan and its decisions (L1 to L7) are in
`docs/design/mast-4.x-linux.md`.

* **rc2 has only the fixes; monitoring is rc3.** rc2 is tagged on the
fixes of the review and of the audit, so that they can be tried before
the code of step 15 lands.
* **Status monitoring moves into core** (D23). DataPower had it alone,
and the Linux plugin must use the same framework: nothing about
monitoring may be tied to DataPower outside its plugin.
* **Linux first, DataPower in the same release candidate.** Linux is the
priority, so it is the first kind on the framework (15b), before the
settings and the page. DataPower moves in 15e, with its history, so that
4.0.0 has one Status page and core has no DataPower setting.
* **Core's tables are `monitor_*`.** DataPower's are `status_latest`,
`status_samples` and `status_rollups`. With other names, both exist
while DataPower's revision copies its history over, and a downgrade can
make DataPower's tables again.
* **Polling is set for each fleet, from the web UI too** (D24). Fleets
differ: one site polls production every minute and development every
5 minutes, another the other way around. MAST cannot know, so an admin
sets the interval, the credential and the thresholds of each fleet.
* **One target, one poll** (D24). A target in several polled fleets is
read by the fleet with the shortest interval (the lowest fleet id on a
tie), whose credential and thresholds it has. Without this rule, two
fleets could disagree about its health.
* **A poll never piles up** (D24). A poll is skipped while the one
before it still runs, and each target has a timeout well under the
interval. SOMA's deadline for a whole response (10 times the timeout,
rc2) can be longer than a poll of every minute.
* **The polls stay out of the way** (D24). Their jobs are passive and
left out of the Jobs page by default: a fleet polled every minute makes
1,440 jobs a day.
* **A paused fleet says so** (D24). The schedules of the polls run as
the admin who set them up. When that admin is disabled or removed, the
fleet shows that its polling is paused, and why. Changing the settings
of another admin's fleet is a delegation, as for every schedule (#125).
* **Status is scoped by target from 4.0.0** (D25). It reuses the
filtering of the crypto inventory by target (#116). The viewer and
admin sets read every target, so an upgrade changes nothing for them.
* **Every read path is documented** (D26): the command line, the API
and the web UI. The audit export and, later, the MCP server use the same
functions.
* **The plugin API waits** (D27). The list of the public surface and its
test do not block 4.0.0. When they come, today's imports of the plugins
of MAST are the known set, and the test fails only on a new one.
* **4.0.0 has a gate of its own**: the migration rehearsal on a copy of
a real 3.x home, an upgrade of an rc1 database, and the exit status of
the commands whose result is a download (a known issue).

### After 4.0.0

* **The audit trail comes before single sign-on.** That way the logins
through an identity provider are recorded from the first release that
has them. The audit trail sends its events to syslog and to webhooks,
and exports them as JSON Lines or CSV.
* **The audit trail records more than today.** Its tables have only the
changes to the credential store (`audit_events`) and the events of jobs
(`job_events`). Logins, failed logins, lockouts and logouts go only to
the log file `mast.web.auth.log`; tokens, and the changes to users,
groups and permissions, are not recorded at all. An auditor asks about
those first, and wants them in one export.
* **Who sees which targets comes with single sign-on** (D28). Single
sign-on brings many users from the groups of an identity provider; the
lists of targets and fleets must then leave out what each may not read.
A user who may run a command on a target may also see it, and the
upgrade gives the existing rules a scope of every target, so that
nobody loses a target. The presets that share a fleet come later.
* **Alerts use the syslog and webhooks of the audit trail**, so they
come after it.
* **OpenID Connect first.** It covers Entra ID, Okta and Keycloak. SAML
follows when a deployment that uses only SAML needs it; we want a real
one to test against.
* **The tools to write a plugin come in 4.1, after the audit trail**
(`docs/design/mast-4.1.md`). **Vault and the MCP server wait.** Plugin
API 1 does not change: a plugin made for 4.0 loads on every 4.x release.

### 5.0

* **A new plugin framework.** We ask the community how it should be
designed, and publish the design for comments before we write it. Then
people have notice of a large change, they have a say in it, and it
gives them a reason to take part.
* **The documented public surface (D27) feeds its design**, as does API
v2. What plugins needed and did not find in Plugin API 1 is collected
for it.

## The review of Plugin API 1

We asked whether Plugin API 1 gives what status history needs. We
reviewed the code at `382c46c` (rc1 and the fixes after it). Status
history was already built and tested in `mast_datapower.status`: its
unit tests passed (22 passed, 11 skipped). The question was how it is
built.

### What Plugin API 1 gave

| Need | Primitive | How status used it |
|---|---|---|
| Tables of its own | `Migrations`: tables that the plugin owns, foreign keys to `targets.id`, and core rolls back a migration that changes core's tables | `status_latest`, `status_samples`, `status_rollups` |
| Pruning | `Manifest.retention`, with `cutoff(rule)` | `status.retention:prune`, which also makes the daily rollups |
| Per-target opt-in | An `Attribute` of the kind | `poll` (bool) |
| Collection | A command with `effect="read"`, run through the job queue, with stored credentials, progress and cancel | `datapower.collect-status` |
| A summary on the Targets page | `Manifest.status` | `status.summary:summary` |
| A web page and its API | `pages`, where `requires` guards every route | the Appliances page, `/api/v1/appliances-status` |

### Where the plugin went around the API

1. **No primitive for schedules.** The page made the schedule
`status-poll` with `mast.jobs.schedules` and read
`mast.jobs.models.Schedule` directly. Nothing was polled until an admin
clicked. *Decision:* settings for each fleet that core keeps, with one
schedule for each polled fleet (D24, step 15c).
2. **Settings of the plugin in core.** `status_samples_days`,
`status_hourly_days` and `status_daily_days` were in core's
`etc/default/jobs.conf`. *Decision:* they become rules of core, with
the same names, because core now owns the tables.
3. **The real API is larger than the documented one.** The plugins
import about 30 modules of core, among them `mast.jobs.db`,
`mast.jobs.models`, `mast.registry`, `mast.credentials.store`,
`mast.jobs.auth` and `mast.web.auth`. The guide documents the manifest
and a few helpers. *Decision:* this is a problem of documentation, and
it waits until after 4.0.0 (D27).
4. **Each plugin had to make its own time series.** Samples, hourly and
daily rollups with catch-up, pruning and the chart query were about 400
lines in the plugin. Linux had `get-status` but no history.
*Decision:* make them primitives of core (D23).
5. **History could be read only through the page.** No command or
documented API read it, and `Manifest.status` gives only the newest
status. *Decision:* the command line, the API and the web UI, all
documented (D26).
6. **No limit by target on reading.** Anyone with `core.list-targets`
saw the status of every appliance. This was consistent with core's
`/targets`. *Decision:* scope status by target in 4.0.0 (D25), and the
lists of targets and fleets with single sign-on (D28).

## Open items

The question "Can the audit trail be changed?" was decided on
2026-12-06: the events are chained (A2 of `docs/design/mast-4.1.md`).


* **Where comments on 5.0 go.** The road map points at the issue
tracker. GitHub Discussions, or one pinned issue for the plugin
framework, would keep the conversation in one place. When one exists,
change the link in the road map.
* **The call for comments on 5.0 needs an announcement**: the release
notes of 4.0.0 and its GitHub release, not only the road map.

## Next actions

1. Merge the road map, the design (step 15, D23 to D28) and this
document into `main`.
2. Build step 15 in this order, one pull request each: 15a (the
framework of core, health and the read paths), 15b (Linux), 15c (the
settings of each fleet), 15d (the Status page), 15e (DataPower and its
history), 15f (the documentation).
3. Tag 4.0.0-rc3.
4. The gate of 4.0.0: the 3.x migration rehearsal, the rc1 upgrade, and
the exit status of the download commands. Then tag 4.0.0.
5. Write the design of 4.1: the audit trail and its export.
