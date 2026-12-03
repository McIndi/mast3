# Plan: from 4.0.0-rc3 to 4.0.0

| | |
|---|---|
| Date | 2026-12-03 |
| Status | Draft for review |
| Base | `main` at `f12beb1` (4.0.0-rc3) |
| Release | 4.0.0-rc4 with all of this, then 4.0.0 after the demo |
| Related | `docs/design/mast-4.0.md` (D25, D27, D28, Q8), `docs/design/mast-4.x-planning.md` |

## Goal

Make 4.0.0 something we can demo and stand behind. Monitoring works.
What is left is that **a user sees only what they may see, everywhere**;
that people can find out **which permission to grant** without reading
the guide; and that the web UI behaves properly and is simpler.

Four parts, in this order:

1. **Scoping** (D28, moved back into 4.0.0): every list of targets and
   fleets shows only what the user may see.
2. **Relevant permissions**: each target (and fleet) can tell you the
   permission paths that matter for it. This replaces the access presets
   for 4.0.0.
3. **A round of web fixes**: the defects that the review below found.
4. **A round of simplification**: one rule for who sees what, one page
   for targets, and the leftovers of DataPower in core.

Not in 4.0.0: the access presets (`mast access`), the public surface
(D27), alerts, the audit trail and SSO. The road map keeps them.

## Decisions to confirm

These are the defaults that this plan uses. Each one can change without
changing the order of the work.

| # | Question | Default in this plan | Alternatives |
|---|---|---|---|
| P1 | What makes a target visible? | Any **allow rule scoped to the target or one of its fleets** (or `all`), not covered by a denial, on `mast/core/list-targets`, `mast/core/read-status`, or the path of a command that accepts the target's kind. A rule with no scope grants no target, as the guide to permissions already says. | Keep "an unscoped `list-targets` rule means every target" (what the Targets page does today); or let only `list-targets` decide. |
| P2 | What does the help of a target show? | For each thing that one can do with it, the **most specific rule** (path, capability, scope of that one target), with buttons to copy the rule as JSON and as a `mast permissions add-rule` line. People widen a segment to `*` themselves. | Paths only; or also which groups grant each one today. |
| P3 | Do the Targets and Status pages merge? | **Yes**: one Targets page, by fleet, with health, values, sparkline, crypto and help; one page for each target. `/status` and `/status/NAME` redirect. | Keep both and remove the status columns from Targets; or leave them. |
| P4 | Who is the demo for? | **Mixed estates** (DataPower and Linux), so that the web pass removes the words that assume DataPower. | DataPower shops only; or new prospects of any stack. |

## What the review found

On 2026-12-03 we ran rc3 from a development home with the conformance
plugin (fake devices), three fleets (`prod` polled every minute, `dev`
every 5, `hosts`), an admin (`alice`) and a user whose rules cover only
the fleet `dev` (`bob`). Playwright visited every page as each user, at
1366 px and at 390 px, and recorded the console errors and failed
requests. The DataPower lab could not run there (no container runtime),
so DataPower and Linux need the lab pass in part 3.

### Scoping

* **S1. Two rules for who sees a target.** The Targets page
  (`mast/web/pages/targets.py:75`, `_visible`) shows every target to a
  user with an unscoped `x` on `mast/core/list-targets`. Status
  (`mast/status/__init__.py:72`, `readable_targets`) counts only rules
  whose scope covers the target. `bob` saw `dev1`, `dev2`, `host1` and
  `host2` on the Targets page, all marked "never" collected, and their
  status was correctly hidden. "never" is wrong: it was hidden, not never
  collected. The crypto posture has a third function
  (`mast.crypto.posture.readable_targets`).
* **S2. Unscoped lists.** `GET /api/v1/targets` (`mast/web/api.py:927`),
  `GET /api/v1/fleets` (`mast/web/api.py:1426`), `mast targets list`
  (`mast/registry/cli.py:227`) and `mast fleets list`
  (`mast/registry/cli.py:584`) return everything. The target bar takes
  its suggestions from `/api/v1/targets` (`static/js/targets.js:262`), so
  it suggests every target.
* **S3. Monitoring settings.** `GET /api/v1/monitoring` lists every
  fleet, with the name of its credential, to anyone with
  `core.list-monitoring` (in `viewer`).

### Web

* **W1. The target bar speaks DataPower.** "Appliances", "appliance,
  environment or hostname", a Test tooltip about SOMA, and "No
  appliances yet." when nothing is chosen (6 targets existed). It is on
  the Commands and Schedules pages (`templates/targetbar.html`).
* **W2. The Jobs page** says "Appliances" (column and filter) and asks
  for `GET /api/v1/schedules` for every user: `bob` gets a 403 and a
  console error on each load (`static/js/jobs.js:87`).
* **W3. Error pages are the bare defaults of Flask.** A page that one may
  not open, or a target that one may not see, shows "Forbidden: You
  don't have the permission to access the requested resource", outside
  the layout of MAST, with no way back.
* **W4. Times in three formats.** Raw ISO with microseconds on the
  Targets page ("2026-12-03T23:47:15.647763+00:00") and in "Polled:" of
  a target's page; local times on Status and Jobs; UTC on Schedules.
* **W5. The Targets page** "Status" column says "core: ok", and the
  errors column repeats the status error.
* **W6. Commands.** An admin who is in no plugin group gets a 403 on
  `/commands` and has no Commands item in the menu, with nothing that
  says why. A user sees core commands that they may not run (`bob` was
  offered the crypto commands, and gets a 403 on the Crypto page).
* **W7. Admin → Permissions** shows each rule on its own line: the
  `datapower-reader` set fills about 40 lines, and a new set is typed as
  JSON.
* No page had a JavaScript error, and no page scrolled sideways at
  390 px (tables scroll inside themselves).

### Leftovers

* **L1.** `etc/default/jobs.conf` still says that `passive_slots` and the
  `status_*_days` rules are about "the status of the appliances (mast
  datapower collect-status)". `static/js/jobs.js:100` and the docstring
  of `mast.crypto.posture.summary` (`posture.py:325`) name the
  Appliances page, which is gone.

## The work

Six pull requests into `main`, in this order. Each one has its tests,
and its part of the release notes and of the guides. Sizes: S is up to
half a day, M a day.

### PR 1. One rule for who sees what (S1, S2, S3; P1) — M

**Code**

* `mast.permissions.visible_targets(user, rules=None)`: the ids of the
  targets that `user` may see, by P1; None for MAST itself. The paths of
  the commands that accept a kind come from `mast.jobs.registry` and
  `mast.plugins.accepting`; cache them for one call. A denial without a
  scope still covers every target.
* `mast.permissions.visible_fleets(user, rules=None)`: a fleet is visible
  if a rule of P1 is scoped to it or to `all`, or if one of its members
  is visible. Its `members` list only the visible targets.
* Use them in: `/api/v1/targets`, `/api/v1/targets/<name>` (404 when not
  visible), `/api/v1/fleets` and `/api/v1/fleets/<name>`, `mast targets
  list/show`, `mast fleets list/show` (not found, as for a name that does
  not exist), `mast.web.pages.targets` (replaces `_visible`), the choices
  of the forms that list targets or fleets, and `/api/v1/monitoring`
  (only visible fleets; the credential name only for a user with `w` on
  `mast/core/manage-monitoring` for that fleet).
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

* A table test of P1: unscoped, `all`, target scope, fleet scope, a
  denial with and without scope, a command rule only, `read-status` only.
* The conformance audit (14d) also compares the lists: the command line,
  the API and the web pages give the same targets and fleets for each of
  its users.
* The upgrade on a copy of an rc3 database: the seed sets and a custom set
  with an unscoped `list-targets` rule see the same targets before and
  after.

**Done when** `bob` (rules only on fleet `dev`) sees `dev3` and `bad4`,
and only them, on every page, in the target bar, on the command line and
on the API; and an upgraded rc3 home shows each user what it showed
before.

### PR 2. Relevant permissions for each target (P2) — M

**Code**

* `mast.permissions.relevant(target)`: the list of what one can do with
  a target, each with its most specific rule:

  | Action | Path | Capability | Scope |
  |---|---|---|---|
  | See it in lists | `mast/core/list-targets` | `x` | `{"targets": [NAME]}` |
  | Read its status and history | `mast/core/read-status` | `r` | same |
  | Read its crypto inventory | `mast/core/crypto-inventory` | `r` | same |
  | Each command that accepts its kind | `mast/PROVIDER/COMMAND` | `x`, and `w` if its effect is `change` | same |
  | Each stored credential bound to it | `mast/credentials/NAME` | `x` | same |

  `relevant(fleet)` gives the same with `{"fleets": [NAME]}`, and adds
  `mast/core/manage-monitoring` (`w`).
* With a user (admins, and a user asking about themselves): each row also
  says allowed or denied, and which rule decides (from
  `mast.permissions.decide`, as `mast permissions check` does).
* Command line: `mast targets permissions NAME [--user USER] [--json]`
  and `mast fleets permissions NAME ...`.
* API: `GET /api/v1/targets/<name>/permissions[?user=]` and
  `GET /api/v1/fleets/<name>/permissions[?user=]`. Only for a target or
  fleet that the user may see; `?user=` for another user needs what
  `mast permissions check` needs (`core.check-permission`, in `admin`).
* Web: a **Permissions** section on the page of each target (and a `?`
  next to each fleet's name), with the table above, a copy button for the
  rule as JSON and for the line `mast permissions add-rule -n SET -p PATH
  --allow x -t NAME`, and a link "Why may a user, or may they
  not?" that opens Admin → Permissions with the target filled in. A
  sentence says: "Replace a segment with `*` to cover more: for example
  `mast/linux/*` for every Linux command."

**Tests.** The rows for a DataPower, a Linux and a conformance target
(the commands come from the registry, not a list); allowed and denied
with a user; 404 for a target that is not visible; the copied rule, added
with `mast permissions add-rule`, grants what the row says.

**Done when** an admin can open any target, copy one line, and give a
group exactly that permission.

### PR 3. One Targets page (P3) — M

**Code**

* `/targets`: the targets that the user may see, **grouped by fleet**
  (targets in no fleet last), with health, why, values, the sparkline of
  the last day, crypto posture and "polled by" — what the Status page
  shows today — and the kind and address. The health filter stays, and a
  fleet filter is added.
* `/targets/<name>`: the page of a target: health and facts, the charts
  with their range, the panel of its plugin (DataPower: domains and
  objects down), its crypto posture, its last jobs, and the Permissions
  section of PR 2.
* `/status` and `/status/<name>` redirect (301) to them. The API
  (`/api/v1/status...`) does not change.
* Remove `templates/status.html`, `status.js` and the overview of
  `targets.html` that they duplicate; `status_target.html` and its script
  become those of the target's page.

**Tests.** The redirects; both users see the same targets as on the
API; the page of a target that one may not see is the 404 page of PR 4.

### PR 4. The web round (W1 to W7) — M

* **W1.** The target bar says "Targets", with the placeholder "target,
  fleet or address"; it says "No target chosen." The Test tooltip comes
  from the connectivity test of each kind (`Kind.connectivity_test`), not
  a text about SOMA. "No TLS check" stays only when a chosen target has a
  TLS endpoint.
* **W2.** The Jobs page says "Targets"; it asks for the schedules only if
  the page says the user may list them (a flag in the page, from
  `auth.may(principal, "core.list-schedules")`), and otherwise hides that
  filter.
* **W3.** One error page in the layout of MAST for 403, 404 and 500 of
  every HTML route (an `errorhandler` in `mast.web.app`): what happened, a
  link back, and for 403 the permission that was missing. The API keeps
  its JSON errors.
* **W4.** One time format: `formatTime()` in `static/js/api.js` (local
  time, the full ISO time and UTC in its title), used by every page.
  Schedules keep their cron times in UTC, as now.
* **W5.** On the merged page, one "Why" column; the errors of the
  crypto inventory go to its own column.
* **W6.** The Commands item is shown to a user who may run any command,
  and lists only the commands that they may run (the catalog asks
  `auth.may` for each). An admin with no plugin group sees a page that
  says: "You may run no command of a plugin: add yourself to a group
  such as `datapower-operator` or `linux-reader`."
* **W7.** Admin → Permissions shows the first 5 rules of a set and "+N
  more"; adding a rule is a row of fields (path, `r`/`w`/`x`, allow or
  deny, scope: all, targets or fleets) as well as the JSON box.
* **The lab pass.** Run `lab.sh build` and `lab.sh up` (two DataPower
  appliances, two Linux hosts), and go through the demo script below as
  an admin, an operator and a user limited to `lab-linux`. Fix what it
  finds in this pull request, or list it in the release notes as known.

**Tests.** The Playwright crawl of this review as a test of the web UI
(`mast/testsuite/integration/test_web_pages.py`): each page for each
user, with no console error, no failed request except the expected 403
and 404, and no sideways scroll at 390 px.

### PR 5. Simplify — S

* `mast.crypto.posture.readable_targets` and the old `_visible` use
  `visible_targets` (or `decide` on their own path), so that one module
  says who sees what.
* L1: fix the comments of `jobs.conf`, `jobs.js` and `posture.py`.
* Remove what PR 3 made unused (routes, templates, CSS, JS), and the
  tests that tested it.
* Delete the merged branches `ccr-d8a0d2c3-xzdx04` and
  `plan-4.0.0-ga` (this one, once the plan is merged).

### PR 6. rc4 — S

* Release notes of 4.0.0-rc4: "Changes that need your attention" for
  scoping (rules without a scope, the upgrade `0009`), the merged page
  and its redirects, and `mast targets permissions`.
* The road map: 4.0.0 has scoping and the relevant permissions; the
  presets stay under "Later".
* The design: D28 back in 4.0.0, P1 to P4 as decisions, and a step 16
  for this plan.
* Tag `v4.0.0-rc4`. 4.0.0 is rc4 with the fixes that the demo needs, and
  no new feature.

## The demo script

The lab pass of PR 4, and the demo itself:

1. Log in as an admin. The Targets page: DataPower and Linux fleets, with
   health, sparklines and crypto posture.
2. Admin → Monitoring: poll `lab` every minute and `lab-linux` every 5.
   Change a threshold, and see a target turn to warn.
3. Open a DataPower appliance: charts over a day, its domains and objects
   down, its last jobs.
4. Open a Linux host: its Permissions section. Copy the rule for
   `mast/linux/get-status`, give it to the group `linux-team`, widen it to
   `mast/linux/*`.
5. Log in as a member of `linux-team`: only the Linux hosts, everywhere:
   the Targets page, the target bar, the Jobs page, `mast targets list`.
6. As that user, run `get-status` on a host from Commands, and follow the
   job.
7. Back as the admin: `mast permissions check` says why the user may not
   see an appliance.

## Risks

* **P1 hides targets from users whose sets have unscoped rules on
  command paths only.** The upgrade adds `all` only to the three core
  paths. A group with `mast/datapower/*` and no scope runs nothing today
  either (a rule without a scope grants no target), so it loses nothing.
  The upgrade prints such rules, so an admin can scope them.
* **Performance.** `visible_targets` decides each target for a user. With
  the rules read once, a few thousand targets take milliseconds; the
  Targets page already does this. The test of PR 1 times 2,000 targets.
* **Merging pages breaks bookmarks**; the 301 redirects keep them working.
* **The lab needs a host with podman**: the cloud sessions cannot run it,
  so the lab pass is done on a workstation.
