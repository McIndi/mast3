# Plan: from 4.0.0-rc3 to 4.0.0

| | |
|---|---|
| Date | 2026-12-03 |
| Status | Draft for review; P1 to P4 decided 2026-12-04 |
| Base | `main` at `f12beb1` (4.0.0-rc3), with the branch `web-ux` (at `7e6108f`) merged first |
| Release | 4.0.0-rc4 with all of this, then 4.0.0 after the demo |
| Related | `docs/design/mast-4.0.md` (D25, D27, D28, Q8), `docs/design/mast-4.x-planning.md` |

## Goal

Make 4.0.0 something we can demo and stand behind. Monitoring works, and
the new web UI (`web-ux`: the Overview page, one Targets page with the
status, a page for each target, Run a command in a dialog, the Terminal
in core) is most of the way there. What is left is that **a user sees
only what they may see, everywhere**; that people can find out **which
permission to grant** without reading the guide; and that the web UI
behaves properly and is simpler.

Four parts, in this order:

1. **Scoping** (D28, moved back into 4.0.0): every list of targets and
   fleets shows only what the user may see.
2. **Relevant permissions**: the help of each target (and fleet) gives
   the permission paths that matter for it. This replaces the access
   presets for 4.0.0. The Run a command dialog uses the same function to
   offer only what the user may run.
3. **A round of web fixes**: the defects that the review below found.
4. **A round of simplification**: one rule for who sees what, and the
   leftovers of DataPower in core.

Not in 4.0.0: the access presets (`mast access`), the public surface
(D27), alerts, the audit trail and SSO. The road map keeps them.

## Decisions

Decided on 2026-12-04.

| # | Question | Decision |
|---|---|---|
| P1 | What makes a target visible? | **`mast/core/list-targets` decides, and it must be scoped.** A user sees a target if an allow rule on `list-targets`, scoped to the target, to one of its fleets or to `all`, covers it, and no denial does. A rule with no scope allows nothing. Rules on `read-status` or on commands do not make a target visible: to see a target in the lists, a user needs `list-targets` for it. The same holds for fleets with `mast/core/list-fleets`. |
| P2 | What does the help of a target show? | In the `?` of the target's page: for each thing that one can do with it, the **most specific rule** (path, capability, scope of that one target), with buttons to copy the rule as JSON and as a `mast permissions add-rule` line, **and the groups that grant it today**. People widen a segment to `*` themselves. |
| P3 | What does Run a command offer? | **Only the commands that the user may run on every selected target.** With "Show all", the others are listed greyed out, each with the rule it needs (from P2). |
| P4 | Who is MAST for, and the demo? | **Fleets of any kind that MAST reaches over a network.** The plugin system is made for that, so core names no kind: it says "target", and only a plugin names its own targets ("appliance" in DataPower's pages). The demo shows DataPower and Linux as two examples of kinds, and the conformance plugin's fake devices show that a new kind needs no change to core. |

The first draft of this plan had "merge the Targets and Status pages" as
P3. `web-ux` did that (Web UX D), so it is gone from the plan.

What P1 means for the upgrade: rules that exist today keep what they
give. Revision `0009` gives the unscoped allow rules on `list-targets`,
`list-fleets` and `read-status` the scope `all` (PR 1), so after the
upgrade no rule depends on "no scope". From then on, a rule without a
scope on those paths allows nothing, as on every other path.

## What the review found

On 2026-12-03 we ran `web-ux` (`7e6108f`) from a development home with
the conformance plugin (fake devices), three fleets (`prod` polled every
minute, `dev` every 5, `hosts`), an admin (`alice`, in no group of a
plugin) and a user whose rules cover only the fleet `dev` (`bob`).
Playwright visited every page as each user, at 1366 px and at 390 px,
recorded the console errors and failed requests, and opened Run a
command on targets in and out of `bob`'s scope. The DataPower lab could
not run there (no container runtime), so DataPower and Linux need the lab
pass in part 3.

### What `web-ux` already fixed

The findings of the first review (on rc3) that are gone: the target bar
no longer says "Appliances"; one Targets page with health, why, values,
sparkline and crypto, and `/status` and `/status/<name>` lead to it;
relative times on the lists; Run a command replaces the Commands page
(its old links still work); the Overview page; a `?` help on each page;
and Admin → Permissions has a checker, "Why may a user, or may they
not?" (`POST /api/v1/permissions/check`). No page had a JavaScript error,
and no page scrolled sideways at 390 px.

### Scoping

* **S1. Two rules for who sees a target.** The Targets page
  (`mast/web/pages/targets.py`, `_visible`) shows every target to a user
  with an unscoped `x` on `mast/core/list-targets`, and the `viewer` set
  has exactly that rule. Status (`mast/status/__init__.py`,
  `readable_targets`) counts only rules whose scope covers the target.
  So `bob` sees all 6 targets on the Targets page and "6 targets" on the
  Overview; `dev1`, `dev2`, `host1` and `host2` show "never" collected,
  and their pages open (`/targets/dev1` shows "Last collection: never").
  Their status is correctly hidden, but "never" is wrong: it was hidden,
  not never collected. The crypto posture has a third function
  (`mast.crypto.posture.readable_targets`).
* **S2. Unscoped lists.** `GET /api/v1/targets`, `GET /api/v1/fleets`,
  `mast targets list` and `mast fleets list` return everything. The
  target bar takes its suggestions from `/api/v1/targets`, so in Run a
  command `bob` is offered every target and every fleet.
* **S3. Monitoring settings.** `GET /api/v1/monitoring` lists every
  fleet, with the name of its credential, to anyone with
  `core.list-monitoring` (in `viewer`).

What runs is decided correctly: `bob`'s job of `conformance.list-items`
on `dev1` is refused with "bob is not allowed x
mast/conformance/list-items on dev1: no rule allows it", and on `dev3` it
runs.

### Web

* **W1. Run a command offers what one may not run.** On `dev1` (fleet
  `prod`) and on `host1`, `bob` is offered the same 9 conformance
  commands as on `dev3`; each is refused only when he runs it. The
  dialog filters by kind (`data-run-kinds`), not by permission.
* **W2. An admin in no group of a plugin cannot run anything from the
  web.** `alice` (viewer, operator, admin) has no Run a command button on
  any page, and nothing says why. `mast users add-first-admin` prints a
  hint about the groups of the plugins; the web UI has none. The first
  admin of a demo hits this first.
* **W3. The Jobs page asks for `GET /api/v1/schedules` for every user**:
  `bob` gets a 403 and a console error on each load
  (`static/js/jobs.js:87`).
* **W4. Error pages are the bare defaults of Flask.** `/terminal` (an
  admin in no terminal group), `/crypto` and the admin pages for `bob`, and
  `/targets/nope`, show "Forbidden" or "Not Found" outside the layout of
  MAST, with no way back.
* **W5. Words that assume DataPower**, outside the plugin: Admin →
  Credentials ("Appliance", "Bind it to an appliance first.", "its user
  can change the appliance"), Admin → Schedules ("This command can change
  the appliances"). The `?appliance=` parameter of the Jobs page and of
  Run a command stays, as the name of a link that people have.
* **W6. Admin → Permissions** shows each rule on its own line: the
  `datapower-reader` set fills about 40 lines, and a set is still edited
  as JSON.

### Leftovers

* **L1.** `etc/default/jobs.conf` still says that `passive_slots` and the
  `status_*_days` rules are about "the status of the appliances (mast
  datapower collect-status)". `static/js/jobs.js:100` and the docstring
  of `mast.crypto.posture.summary` (`posture.py:325`) name the
  Appliances page, which is gone.

## The work

`web-ux` merges into `main` first, as it is. Then five pull requests, in
this order. Each one has its tests, and its part of the release notes and
of the guides. Sizes: S is up to half a day, M a day.

### PR 1. One rule for who sees what (S1, S2, S3; P1) — M

**Code**

* `mast.permissions.visible_targets(user, rules=None)`: the ids of the
  targets that `user` may see, by P1 (`x` on `mast/core/list-targets`
  with a scope that covers the target); None for MAST itself. A denial
  without a scope still covers every target.
* `mast.permissions.visible_fleets(user, rules=None)`: the fleets that a
  rule on `mast/core/list-fleets` is scoped to (by name or `all`). Its
  `members` list only the targets that `visible_targets` gives.
* `mast.permissions.decide` no longer treats a rule without a scope on
  `list-targets` or `list-fleets` as "every target": after `0009` none is
  left, and a new one allows nothing. `mast permissions add-rule` on those
  paths without `-t`, `-f` or `--all` warns that the rule allows nothing.
* Use them in: `/api/v1/targets`, `/api/v1/targets/<name>` (404 when not
  visible), `/api/v1/fleets` and `/api/v1/fleets/<name>`, `mast targets
  list/show`, `mast fleets list/show` (not found, as for a name that does
  not exist), `mast.web.pages.targets` (replaces `_visible`; this also
  scopes the Overview, the fleet filter and `/targets/<name>`, which
  404s), the choices of the forms that list targets or fleets (the target
  bar), and `/api/v1/monitoring` (only visible fleets; the credential
  name only for a user with `w` on `mast/core/manage-monitoring` for that
  fleet).
* `mast.status.readable_targets` stays: status needs `r` on
  `mast/core/read-status` as well. A visible target whose status the user
  may not read shows "—" with the title "You may not read its status",
  never "never".
* What runs does not change: `authorize` still decides each job and
  schedule. A schedule of a user keeps working on targets that the user
  can no longer see in a list.

**Upgrade.** Core revision `0009`: in every permission set, an allow rule
on `mast/core/list-targets`, `mast/core/list-fleets` or
`mast/core/read-status` with no scope gets the scope `{"all": true}`,
so that nobody loses a target. Rules without a scope on other paths, and
denials, do not change. The seed sets of a new home get the same scopes.
`mast jobs upgrade-db` prints each rule that it changed.

**Tests**

* A table test of P1: unscoped (sees nothing), `all`, target scope,
  fleet scope, a denial with and without scope; a command rule only and
  `read-status` only (see nothing in the lists).
* The conformance audit (14d) also compares the lists: the command line,
  the API and the web pages (Targets, Overview, target bar) give the same
  targets and fleets for each of its users.
* The upgrade on a copy of an rc3 database: the seed sets and a custom set
  with an unscoped `list-targets` rule see the same targets before and
  after.

**Done when** `bob` (rules only on fleet `dev`) sees `dev3` and `bad4`,
and only them, on every page, in the target bar, on the command line and
on the API; and an upgraded rc3 home shows each user what it showed
before.

### PR 2. Relevant permissions, in the help of each target (P2, P3; W1, W2) — M

**Code**

* `mast.permissions.relevant(target)`: the list of what one can do with
  a target, each with its most specific rule:

  | Action | Path | Capability | Scope |
  |---|---|---|---|
  | See it in lists | `mast/core/list-targets` | `x` | `{"targets": [NAME]}` |
  | Read its status and history | `mast/core/read-status` | `r` | same |
  | Read its crypto inventory | `mast/core/crypto-inventory` | `r` | same |
  | Each command that accepts its kind | `mast/PROVIDER/COMMAND` | `x`, and `w` if its effect is `change` | same |
  | A terminal on it, if its kind has a shell (`Kind.terminal`) | the path of the shell's command (`mast/linux/terminal`, `mast/datapower/terminal`) | `x`, `w` | same |
  | Each stored credential bound to it | `mast/credentials/NAME` | `x` | same |

  `relevant(fleet)` gives the same with `{"fleets": [NAME]}`, and adds
  `mast/core/manage-monitoring` (`w`).
* Each row lists the **groups that grant it today**: the groups whose sets
  have an allow rule that covers the path, the capability and the target
  (from `mast.permissions.list_groups` and `path_matches`), with no denial
  in the same set. The admin can add a user to one of them in place of
  writing a rule.
* With a user (admins, and a user asking about themselves): each row also
  says allowed or denied, and which rule decides. It uses the same code as
  `POST /api/v1/permissions/check` and `mast permissions check`.
* Command line: `mast targets permissions NAME [--user USER] [--json]`
  and `mast fleets permissions NAME ...`.
* API: `GET /api/v1/targets/<name>/permissions[?user=]` and
  `GET /api/v1/fleets/<name>/permissions[?user=]`. Only for a target or
  fleet that the user may see; `?user=` for another user needs what the
  checker needs (`core.check-permission`, in `admin`).
* Web, the help of a target: the `?` of the page of each target
  (`page_header(help=...)` in `_components.html`) gets a **Permissions**
  part, with the table above, the user's own allowed or denied on each
  row, a copy button for the rule as JSON and for the line `mast
  permissions add-rule -n SET -p PATH --allow x -t NAME`, and a link
  "Why may a user, or may they not?" that opens the checker of Admin →
  Permissions with the target and the path filled in. A sentence says:
  "Replace a segment with `*` to cover more: for example `mast/linux/*`
  for every Linux command." The `?` of a fleet (in the Fleets drawer of
  the Targets page) gets the same for the fleet.
* Web, Run a command (P3, W1): `GET /api/v1/commands` takes the selected
  targets (`?targets=`) and marks each command allowed or not for the
  user on all of them. The dialog lists only the allowed ones, says "N
  more that you may not run on these targets: Show", and shows each of
  those greyed out with the rule it needs. The check on submit stays.
* Web, W2: a user who may run no command on any target sees, where the
  Run a command button would be, a note: "You may run no command yet. An
  admin adds you to a group such as `linux-reader` or
  `datapower-operator`" (the groups that grant a command, from the seed
  sets of the plugins). For an admin it links to Admin → Users.

**Tests.** The rows for a DataPower, a Linux and a conformance target
(the commands come from the registry, not a list); the groups of each row
(`viewer` for `list-targets`, `linux-reader` for `mast/linux/get-status`,
none for a path that no set grants); allowed and denied with a user; 404 for a target that is not visible; the copied rule, added
with `mast permissions add-rule`, grants what the row says; `bob` is
offered nothing on `dev1` and the 9 commands on `dev3`; `alice` with no
plugin group sees the note.

**Done when** an admin can open any target, copy one line, and give a
group exactly that permission; and nobody is offered a command that will
be refused.

### PR 3. The web round (W3 to W6) — M

* **W3.** The Jobs page asks for the schedules only if the page says that
  the user may list them (a flag in the page, from
  `auth.may(principal, "core.list-schedules")`), and otherwise hides that
  filter.
* **W4.** One error page in the layout of MAST for 403, 404 and 500 of
  every HTML route (an `errorhandler` in `mast.web.app`): what happened, a
  link back, and for 403 the permission that was missing (and for a
  page of a target, the link to its relevant permissions when the user
  may see it). The API keeps its JSON errors.
* **W5.** "Target" in place of "appliance" in Admin → Credentials and
  Admin → Schedules. A kind may still name its own targets in its plugin
  (DataPower's pages say "appliance").
* **W6.** Admin → Permissions shows the first 5 rules of a set and "+N
  more"; adding a rule is a row of fields (path, `r`/`w`/`x`, allow or
  deny, scope: all, targets or fleets) as well as the JSON box. The row
  takes a rule copied from the help of a target (PR 2) as it is.
* **The lab pass.** Run `lab.sh build` and `lab.sh up` (two DataPower
  appliances, two Linux hosts), and go through the demo script below as
  an admin, an operator and a user limited to `lab-linux`, including the
  Terminal on a Linux host and on an appliance. Fix what it finds in this
  pull request, or list it in the release notes as known.

**Tests.** The Playwright crawl of this review as a test of the web UI
(`mast/testsuite/integration/test_web_pages.py`): each page for each
user, with no console error, no failed request except the expected 403
and 404, no sideways scroll at 390 px, and Run a command offering only
what each user may run.

### PR 4. Simplify — S

* `mast.crypto.posture.readable_targets` and the old `_visible` use
  `visible_targets` (or `decide` on their own path), so that one module
  says who sees what.
* L1: fix the comments of `jobs.conf`, `jobs.js` and `posture.py`.
* Remove what PR 1 to PR 3 made unused (the kind-only filter of the
  dialog, helpers of `_visible`), and the tests that tested it.
* Delete the merged branches `ccr-d8a0d2c3-xzdx04`, `web-ux` and its
  steps, and `plan-4.0.0-ga` (this one, once the plan is merged), when the
  owner agrees.

### PR 5. rc4 — S

* Release notes of 4.0.0-rc4: "Changes that need your attention" for
  scoping (rules without a scope, the upgrade `0009`), Run a command
  offering only what one may run, and `mast targets permissions`.
* The road map: 4.0.0 has scoping and the relevant permissions; the
  presets stay under "Later".
* The design: D28 back in 4.0.0, P1 to P4 as decisions, and a step 16
  for this plan.
* Tag `v4.0.0-rc4`. 4.0.0 is rc4 with the fixes that the demo needs, and
  no new feature.

## The demo script

The lab pass of PR 3, and the demo itself:

1. Log in as an admin. The Overview: counts by health, what needs
   attention, failed jobs, certificates that expire. Then the Targets
   page: DataPower and Linux fleets, with health, sparklines and crypto
   posture.
2. Admin → Monitoring: poll `lab` every minute and `lab-linux` every 5.
   Change a threshold, and see a target turn to warn.
3. Open a DataPower appliance: charts over a day, its domains and objects
   down, its last jobs.
4. Open a Linux host, and its `?`: the relevant permissions and the groups
   that grant each today. Copy the rules for `mast/core/list-targets` and
   `mast/linux/get-status`, give them to the group `linux-team` in Admin →
   Permissions, widen the second to `mast/linux/*` and scope both to the
   fleet `lab-linux`.
5. Log in as a member of `linux-team`: only the Linux hosts, everywhere:
   the Overview, the Targets page, the target bar, the Jobs page, `mast
   targets list`.
6. As that user, select two hosts, Run a command: only the Linux
   commands; run `get-status`, and follow the job.
7. Back as the admin: the checker of Admin → Permissions (or `mast
   permissions check`) says why the user may not see an appliance.
8. The Terminal on both Linux hosts at once.
9. Any kind (P4): the Admin → Plugins page lists the kinds; a third
   plugin (the conformance plugin's fake devices in a development home)
   shows up on every page above with no change to core.

## Risks

* **P1 hides targets from users who may run commands on them but have no
  `list-targets` for them.** A custom set with `mast/linux/*` scoped to a
  fleet, and no `list-targets`, still runs its commands but sees no
  target in the lists or the target bar. The upgrade prints each set
  that has scoped command rules and no `list-targets` rule with the same
  scope, and the release notes say to add one (the help of a target, PR 2,
  shows it first). The seed sets of the plugins (`linux-reader`,
  `datapower-operator`, ...) get a `list-targets` rule for their kinds'
  targets, scoped to `all`, so that their members see what they may run.
* **Performance.** `visible_targets` decides each target for a user, and
  Run a command decides each command for the selected targets. With the
  rules read once, a few thousand targets or a hundred commands on fifty
  targets take milliseconds; the Targets page already does the first. The
  tests of PR 1 and PR 2 time 2,000 targets, and 100 commands on 50
  targets.
* **`web-ux` is large** (96 files). It merges as it is, before PR 1, so
  that this plan does not build on code that is about to change; its own
  tests and the crawl of this review are its gate.
* **The lab needs a host with podman**: the cloud sessions cannot run it,
  so the lab pass is done on a workstation.
