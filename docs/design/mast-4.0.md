# Design: MAST 4.0

| | |
|---|---|
| Status | Built. In the release candidates of 4.0.0 |
| Date | 2026-11-26 |
| Target release | 4.0.0 |
| Branch | `main` (4.x). The 3.x releases continue on `version_3`. |
| Scope | The core split, one CLI, path-based permissions, the DataPower and Linux plugins, the schema lifecycle, distribution, and the import from 3.x. |

## Summary

MAST 4.0 splits MAST into a core and plugins, in one repository:

| Distribution | Import | Responsibility |
|---|---|---|
| `mcindi-mast` | `mast` | Identity, permissions, credentials, targets, fleets, execution, scheduling, the crypto framework, the web UI, the API, setup, and the SDK |
| `mcindi-mast-datapower` | `mast_datapower` | DataPower transport, commands, collectors, rules, status, and the shell of the terminal |
| `mcindi-mast-linux` | `mast_linux` | Linux status and public-certificate collection over SSH |

All parts are delivered together in 4.0. The steps in "Plan" are milestones in that release, not separate releases.

4.0 is a breaking release. It has no compatibility aliases, no legacy console scripts, and does not keep the 3.x command IDs. An existing installation moves to 4.0 with a one-time import (step 13). The 3.x installation is not changed.

## Release lines

| Branch | Line | Tags | Gets |
|---|---|---|---|
| `main` | 4.x | `v4.*` and later | All new work, including this design |
| `version_3` | 3.x | `v3.*` | Fixes, and 3.x work that is already in progress |

A fix to 3.x goes to `version_3` first and is then merged into `main`. When the DataPower code has moved into `mast_datapower` (step 9), these merges will conflict, so fixes are then ported by hand.

`release.yml` refuses a tag that is not on the branch of its line. Only the highest release is "Latest" on GitHub, so a 3.x fix after 4.0 does not replace 4.x as Latest.

## Decisions

| # | Decision |
|---|---|
| D1 | There are three distributions: `mcindi-mast`, `mcindi-mast-datapower` and `mcindi-mast-linux`. Core imports neither plugin. |
| D2 | From 4.0, the MAST version and the plugin versions do not follow the bundled Python. Core starts at `4.0.0`, and the plugin API at `1`. |
| D3 | There are no compatibility aliases, no legacy console scripts, and the 3.x command IDs are not kept. The 3.x import (step 13) replaces them. |
| D4 | There is one console command, `mast`. Each plugin command is `mast PROVIDER COMMAND`. |
| D5 | A plugin command has one identity everywhere: the ID `PROVIDER.COMMAND`, the permission path `mast/PROVIDER/COMMAND`, and the CLI invocation `mast PROVIDER COMMAND`. |
| D6 | The DataPower namespaces (`system`, `backups`, ...) are flattened into `datapower`. Categories stay as catalog and UI metadata only. |
| D7 | A plugin adds commands only beneath its own provider root. The `extends` mechanism of the earlier draft is removed. |
| D8 | Path-based permission sets and groups replace roles. There is no `User.role` and no `Page.min_role`. |
| D9 | Each package has its own Alembic migration context and version table. 4.0 starts with fresh baselines. |
| D10 | The crypto framework is in core. Product interpretation (for example, DataPower firmware defaults and `KEMAlgs`) is in the collectors. |
| D11 | `git-deploy` is removed. The supported deployment commands stay. |
| D12 | The documented PyPI install is `python -m pip install mcindi-mast-datapower`. The Linux plugin is published separately. |
| D13 | The zip installers and the GHCR images bundle core and DataPower, from the same tested lockfile. |
| D14 | Duplicate commands of 3.x are merged: one 4.0 command for each pair, and both 3.x ids map to it (Q1). |
| D15 | Core commands have permission paths `mast/core/NAME`. Core resources have reserved roots of their own: `mast/credentials/NAME`, `mast/targets/NAME`, `mast/fleets/NAME`. No plugin may use these names as its provider (Q3). |
| D16 | Prefix wildcards stay as designed. Their safety rests on the correct `effect` of every command; there is no separate flag for sensitive reads (Q2). |
| D17 | In the installer, `mast` is the command and the interpreter is `mast-python`. Core has program roots for its processes: `mast web`, `mast worker`, `mast daemon`, `mast version`, `mast selftest`. |
| D18 | A target has one base kind and any number of extensions. An extension is a kind that extends another kind, of the same plugin or another one (`django` extends `linux`, `apic-gateway` extends `datapower`), and extensions can extend extensions. An extension inherits the attributes, endpoints, credential types, trust and capabilities of the kind that it extends, and adds its own. It may change how an inherited capability works, but never removes or redefines an inherited attribute. |
| D19 | A command that accepts a kind accepts every kind that extends it, and a target qualifies through its base kind or any of its extensions. A plugin's commands may accept the kinds of other plugins. A command that accepts only kinds that no installed plugin gives is unavailable, with the plugin to install, and the rest of its plugin works. |
| D20 | Kinds declare capabilities (`collect-crypto`, `test-credentials`, ...). A core command never names a plugin kind: it asks for capabilities (`needs`) and accepts every installed kind that has them, so a plugin installed later is covered with no change to core. |
| D21 | One kind has one definition: two plugins that give the same kind are both left out. A plugin whose kind extends a kind that no installed plugin gives is left out until that plugin is installed. |
| D22 | Five managed roles replace the groups of the plugins (`mast-viewer`, `mast-operator`, `mast-privileged`, `mast-auditor`, `mast-admin`). They are permission sets that MAST regenerates from the command registry (`mast.permissions.sync_roles`) by the `access` of each command (read, sensitive, change or privileged), and nobody edits them. A group has a role for a scope (targets or fleets) and for some plugins (`group_permission_sets.scope` and `.providers`). A plugin gives templates of sets (`mast.plugins.SetTemplate`) that an admin copies; installing a plugin grants nothing. `mast-admin` has every installed plugin. Revision 0018 moves a home to them. |
| D23 | Status monitoring is a framework of core, as crypto is (D10). A plugin says how to read the status of its kinds and which values it gives. Core keeps the values, sums them up, prunes them, polls on a schedule, decides who may see them, and shows them. Nothing of DataPower is in core, and the Linux plugin uses the same framework (step 15). |
| D24 | Polling is set for each fleet: whether it is polled, how often (from 1 to 60 minutes), with which stored credential, and its thresholds. An admin changes it in the web UI or on the command line, and MAST keeps one schedule for it. A target in several polled fleets is polled once, by the fleet with the shortest interval (the lowest fleet id on a tie), whose credential and thresholds it then has. A poll of a fleet is skipped while the one before it still runs, and the read of each target has a timeout well under the interval. The jobs of the polls are passive and left out of the Jobs page by default. A fleet whose schedule cannot run as its owner (the owner is disabled or removed) shows that its polling is paused, and why. |
| D25 | A user sees the status of a target only if a rule lets them read `mast/core/read-status` for it (a scope of targets or fleets). Lists leave out the others, and one target that the user may not see is not found. |
| D26 | Status can be read on the command line, the API and the web UI, which are documented and decide the same way. The MCP server and the audit export (road map) use the same functions. |
| D27 | Deferred until after 4.0.0. The core modules, tables and functions that a plugin may use will be listed in the plugin guide, with the tools to write a plugin. The imports of the plugins of MAST today are recorded then as the known set, so that a test fails only on a new import, and what Plugin API 1 lacks goes into the design of the plugin framework of 5.0. 4.0.0 does not wait for it. |
| D28 | (4.0.0, step 16) A user sees only the targets and fleets that they may read (Q8): the lists of targets and fleets, the Targets page, the target bar and the choices of the forms leave out the others, as the jobs already do (`job_reader`). A user who may run a command on a target may also see it, so that no one is refused a target that they may work on. The upgrade gives the rules of the groups of an existing installation a scope of every target, so that nobody loses a target. It comes with single sign-on (road map), when many users come from the groups of an identity provider. Presets over fleets and targets, which write ordinary rules, come later. Status is scoped by target from 4.0.0 (D25). |

## Deferred

* Layer7. It is the next commercial integration, after a test environment is available.
* MCP, change plans, general workflows, and arbitrary remote execution.
* A Git-backed DataPower deployment primitive that replaces `git-deploy`.

## Plan

### 1. Package boundaries

Create the three distributions in one repository (see "Summary"). Each plugin declares the range of core that it requires.

Remove compatibility aliases, legacy console scripts, and the preservation of 3.x command IDs from the implementation.

**Done when:** each distribution builds alone, each plugin declares its core dependency, and core imports neither plugin.

**Status (1a, the packages).** The plugins are top-level packages: `mast_datapower` (was `mast.datapower`) and `mast_linux` (was `mast.linux`), each with its manifest as its `mast_plugin` entry point; their permission paths and command ids (`mast/datapower/...`, `datapower.normal-backup`) do not change. They are still in the one distribution `mast`, whose wheel has the three packages. A test walks the imports of `mast` and finds neither. 

**Status (1b, the distributions).** The repository is a uv workspace of three distributions: `mcindi-mast` (the core, at the root; the package `mast`), `plugins/mast-datapower` (`mcindi-mast-datapower`, the package `mast_datapower`) and `plugins/mast-linux` (`mcindi-mast-linux`, `mast_linux`). Each builds alone (`uv build --package NAME`), each plugin needs `mcindi-mast>=4.0.0.dev0,<5`, the range of `core` in its manifest, and has its own version (`collector_version` is the plugin's). Core needs neither plugin; its development dependencies have both, so the tests of the checkout run with them. `mast-setup` builds the three wheels and installs them in the installer and, editable, in a development home (removing the `mast` of before). The tests of an installation without a plugin come with step 14.

### 2. One CLI and one command registry

Install one console entry point, `mast`:

```text
mast datapower get-status
mast datapower normal-backup
mast datapower cert-audit
mast linux get-status
mast linux check-credentials
mast linux collect-crypto

mast crypto inventory
mast targets ...
mast fleets ...
mast credentials ...
mast jobs ...
mast schedules ...
mast users ...
mast groups ...
mast permissions ...
mast plugins ...
mast setup ...
```

One mapping connects command identity, permission path and invocation:

| Property | Example |
|---|---|
| Provider | `datapower` |
| Command name | `get-status` |
| Canonical command ID | `datapower.get-status` |
| Permission path | `mast/datapower/get-status` |
| CLI invocation | `mast datapower get-status` |

* A command name is unique within its provider. The 13 names that collide when the namespaces are flattened were duplicates of one SOMA action, and are merged (D14).
* Categories (system, backups, deployment, crypto, ...) are catalog and UI metadata. They do not add CLI levels or permission-path segments.
* Core commands have explicit canonical names, such as `core.add-target` and `core.cancel-own-job`.
* The CLI parsers, the help, the web forms and the JSON catalog are generated from the same command specifications.
* Jobs and schedules store canonical IDs.
* Core reserves its root commands. Generic crypto operations dispatch through collector interfaces.

**Done when:** the CLI, the web UI and the API resolve the same specifications, every plugin invocation is `mast PROVIDER COMMAND`, and a duplicate ID or CLI route always fails registration the same way.

### 3. Plugin API 1

Each distribution has one `mast_plugin` entry point.

A plugin ships a manifest with its provider identity, version, supported core versions, plugin API version, target kinds, command ownership and schema versions. Core reads the manifest without importing the plugin's runtime code.

Plugin API 1 defines interfaces for:

* Commands and typed parameters.
* Target attributes and connection environments.
* Credential types and credential testing.
* Named connection endpoints and trust verification.
* Choice providers.
* Crypto collectors and rule packs.
* Optional status summaries and web pages.
* Models, migrations, retention, and packaged home files.

Every executable command declares:

* `effect="read"` or `effect="change"`. `effect` is separate from `exclusive`.
* The target kinds or capabilities that it accepts.
* Its target parameters and secret parameters.
* Its result structure.
* Its scheduling locks.

Core registers a plugin only after the plugin is fully validated. A plugin that fails registers no commands or pages. `mast plugins list` and the web UI show the failure.

**Done when:** missing, incompatible, conflicting and broken plugins give diagnostics that say what to do, and core stays available.

**Status.** The manifest (`mast.plugins.Manifest`) has the provider, the version, the plugin API, the supported core versions (a version specifier), the commands, the kinds (`mast.plugins.Kind`: a name, what it extends, its capabilities) and the pages. Every command declares `effect`, the kinds that it accepts (`targets`) or the capabilities that it needs (`needs`), its target and secret parameters (`Option(target=True)`, `Option(secret=True)`) and its locks (`locks`, which was `resources`). Registration checks every command first, and a plugin with one fault is left out with its commands and pages. A failure is `broken`, `incompatible`, `conflict`, `invalid` or `missing`, with a fix, in `mast plugins list` and Admin → Plugins. `mast plugins kinds` shows every kind, what it extends and its capabilities (D18 to D21). The interfaces for target attributes, credential types, endpoints and trust come with step 4, schema versions with step 7, and crypto collectors with step 8. The result structure of a command is not declared yet: commands return `Text` or `Table`. The purpose `collect` of a stored credential now follows `effect`, not `exclusive`.

### 4. Targets, fleets, credentials and trust

The appliance-specific core model is replaced:

* A **target** has an immutable ID, a name, a base kind, any number of extensions (D18), an address, validated attributes, an attribute-schema version and a configuration revision. Each extension adds its own attributes, and an extension that a host has more than once (two Django sites on one host) holds one entry for each.
* A **fleet** holds targets of one base kind, or of one extension and its descendants. It has a description and a production flag.
* A **credential** has a credential type, an encrypted payload, a purpose, and target or fleet bindings.
* A **trust record** is attached to a named endpoint.

Transport settings such as `soma_port`, `ssh_port` and `web_port` are plugin attributes. A plugin describes its endpoints. Core does certificate and host-key verification, the pin preview, the confirmation and the audit records.

* Credential types are username/password and SSH private key. Secret material is stored only in the credential store.
* A target's base kind cannot change. Adding or removing an extension is a change to the target, and an extension that adds an endpoint needs a trust review for it. A change to an endpoint's address, port or identity needs an explicit trust review.
* Plugin commands run only against registered targets. Core has a built-in `endpoint` kind for TCP connectivity checks and TLS probes, so core works with no plugin.
* A fleet is resolved to target IDs before submission. The job records those IDs and the configuration revisions of the targets. A change to fleet membership never adds targets to a queued job.

**Done when:** a wrong-kind selection, a mixed-kind fleet, an unregistered plugin target and a changed endpoint are all handled before credentials are sent.

**Status (4a).** Targets and fleets replace appliances and environments (`mast.registry`, migration `4001`): a target has an immutable id, a name, a base kind, extensions with entries, an address, attributes checked against its kind (`mast.plugins.Attribute`), the schema version of its kind and a revision that every change raises. Each endpoint of its kinds (`mast.plugins.Endpoint`) has a trust record; the certificate and host-key checks, the pin preview and the review moved from the DataPower plugin into core (`mast.trust`). A change of the address, or of the port of a pinned endpoint, marks the pin for review, and nothing is sent to it until an admin reviews or replaces it (pins only: a CA check is itself a check of the new address). A fleet has a kind, and its members must be of it. Commands run only on registered targets of a kind that they accept; the queue refuses anything else before a job exists. The DataPower ports default to the standard ports, so that core can preview a pin without DataPower code. The target ids and revisions of each job are 4c, below.

**Status (4b).** A stored credential has a type, `password` or `ssh-key` (a private key and its passphrase, checked when stored; migration `4002`). A kind declares the types that its targets take (`Kind.credential_types`) and the command that tests a credential on one of them (`Kind.credential_test`); core names no plugin command. A credential is bound to targets and fleets only of kinds that take its type, and used only on those. A target can also be set to take fewer types than its kinds (`credential_types`: how it is configured now, such as a Linux host that took a password to install an SSH key and then takes only keys); a credential of another type is refused on it when it is used, while its bindings stay. The setting is configuration: changing it raises the revision of the target. The plugins of 4.0 take passwords, so an SSH key is not given to any command yet: the Linux plugin (step 10) adds the way a command receives one. `mast targets import` and `export` of the 3.x files stay until the 3.x import (step 13).

**Status (4c).** A job records the id and the revision of each of its targets (`job_targets.target_id` and `revision`; migration `4003`), and the fleets of its target parameters are replaced by their targets when it is queued, so a change to a fleet adds no target to it. Before the runner opens a stored credential or calls the command, it checks each recorded target: a target that was removed or whose revision changed fails the job (`mast.jobs.queue.changed_targets`). A change of the notes alone does not raise a revision. With 4a and 4b, the "Done when" of this step holds: a wrong kind and an unregistered target are refused at submission, a mixed-kind fleet cannot be made, and a changed endpoint (a new address or port of a pin) or a changed target gets no credential. `mast targets import` and `export` of the 3.x files stay until the 3.x import (step 13).

### 5. Path-based permission sets and groups

| Capability | Meaning |
|---|---|
| `r` | Discover commands, and read authorized resources or stored results |
| `w` | Modify a resource, or permit a command's change effects |
| `x` | Execute a command or perform a protected action |

* Running a command needs `x`. A command whose effect is `change` needs `w` and `x`. Reading its output needs `r`.
* A path is exact, or ends in one `*` prefix wildcard:

  ```text
  mast/datapower/get-status
  mast/datapower/list-*
  mast/datapower/*
  mast/credentials/dp-reader
  ```

* `mast/datapower/get-status` is `mast datapower get-status`. `mast/datapower/list-*` applies to the matching commands directly beneath `mast datapower`.
* A prefix grants every command that matches it, whatever the command does: `mast/datapower/get-*` also matches `get-file`, which reads any file of an appliance. The `effect` of each command must be right (D16).
* Malformed paths, embedded wildcards and unknown capabilities are rejected.
* The default is deny. Matching grants from all permission sets are combined. An explicit denial that applies wins for the capability that it denies.
* A target-related rule has an explicit scope: all targets, given targets, or given fleets. Names are resolved to immutable IDs when the policy is saved. A rule with no scope grants no target access.

Example:

```json
{
  "name": "datapower-lab-reader",
  "rules": [
    {
      "path": "mast/datapower/list-*",
      "allow": ["r", "x"],
      "scope": {"fleets": ["dp-lab"]}
    },
    {
      "path": "mast/credentials/dp-reader",
      "allow": ["x"],
      "scope": {"fleets": ["dp-lab"]}
    }
  ]
}
```

Users and service accounts belong to groups. Groups reference named permission sets. Role ranking and the single `User.role` field are removed.

Core makes five managed roles, which nobody edits, and five groups that each have the role of their name (a group of the admin's own may have any role):

| Role | What it has |
|---|---|
| `mast-viewer` | The non-secret core operational views, and the plugin commands whose access is `read` |
| `mast-operator` | Viewer, the cancellation of their own jobs, the crypto inventory and probe, and the plugin commands whose access is `sensitive` or `change` |
| `mast-privileged` | The plugin commands whose access is `privileged` (the terminals, the root helper) |
| `mast-auditor` | The audit trail and the lists of identities, permissions, credentials and configuration, with the viewer |
| `mast-admin` | All of core on every target, and every command of every plugin that is installed |

A plugin command is granted by the role of its access, for the scope and the plugins that the group has the role for (D22), and by sets of the admin's own, which may start from a template of the plugin.

For a credential, `r` shows its metadata, `w` manages the record, and `x` permits its use. No operation returns a decrypted secret. The purpose and the target bindings of a credential still restrict its use.

**Done when:** permission sets and memberships can be managed through the CLI and the API, and administrators can see effective permissions and the rules that match.

**Status.** `mast.permissions` (migration `4004`): permission sets of rules, groups (`user_groups`), the sets of a group and its members. A path is `mast/ROOT/NAME`; a `*` may only end it and matches within the last segment, so `mast/datapower/*` is every command of DataPower and never more. Scopes are kept as ids (a renamed target stays in scope). A denial without a scope applies to every target; an allow without a scope grants no target. Core actions that are not commands have a path of their own (`mast/core/cancel-own-job`). The roles and the groups `viewer`, `operator`, `privileged`, `auditor` and `admin` are made as the table above says (D22); the group `operator` has its role for core alone, so a plugin command needs a group of the admin's own that has the role for the plugin. `mast permissions` (sets, rules, `check`, `effective`), `mast groups` (sets, members) and the admin API manage them and explain decisions. Until step 6, the role of a user decided what they may do and each user was kept in the groups of their role; step 6 enforces the rules, removes `User.role`, and adds service accounts with tokens (see its status). A page of the web UI for permissions is part of step 11.

### 6. Enforcement

* Authenticated MAST identities replace the automatic local OS-admin identity. `mast login` gives revocable tokens for the CLI. A dedicated local setup operation makes the first administrator.
* The same authorization service is used by the CLI, the web UI, the API, workers, schedules, choice lookups, collectors and terminal sessions.
* At submission, the command, every resolved target and each credential use are authorized. If one selected target is not authorized, the whole submission is rejected.
* Before execution and before credential decryption, the identity status, current permissions, credential bindings, target kind and target configuration are checked again. The request guard checks authorization changes, as it checks cancellation and lease ownership. After a revocation, no further requests are sent.
* Each job stores the canonical permission path, the provider version, the submitter, the execution identity and the target IDs. Access checks on old jobs work without importing the original plugin.
* Job lists, counts, events, downloads, inventory and exports are filtered the same way. In 4.0, the detailed output of a multi-target job is shown only to a caller who may read it for every recorded target. Ownership alone does not give read access.
* A schedule has an explicit `run_as` identity. Scheduling work as another identity needs a delegation permission, and that identity's current rights are checked each time the schedule fires. The creator, the editor, the execution identity and the schedule ID are recorded.
* A generic inventory operation authorizes the provider collectors as well as the generic command.

**Done when:** neither direct calls nor generic dispatch can get around authorization, and the revocation tests pass for queued and running jobs.

**Status (6a).** Service accounts (`users.kind`) and tokens (`mast.auth.tokens`, migration `4005`): a token is `mast_<id>_<secret>`, only the SHA-256 of the secret is stored, and it works until it expires or is revoked, while its user exists and is enabled. The command line acts for the user of `MAST_TOKEN`, else `MAST_TOKEN_FILE`, else the token of `mast login` (kept in the account of the person, for each home, expiring after `[auth] max_hours`). `mast --as NAME` sets `MAST_TOKEN_FILE` to the token file of a service account (`etc/local/tokens/NAME.token`, mode 0600), which `mast users add-service` writes: the answer to Q5 for cron, `contrib` scripts and the Windows service, which run as the owner of the home. A token that does not work is an error, never a fallback. The API takes `Authorization: Bearer`, without a CSRF token. Without a token, the command line is still the OS account as an admin; 6b removes that, with the roles, and adds the setup of the first admin.

**Status (6b).** `mast.jobs.auth.authorize` is the one check, and it asks the permission sets: a command id needs `x` (and `w` for `change`) on its path for every target; `use-credential` needs `x` on `mast/credentials/NAME` for every target; `read` is `core.list-jobs`; cancelling is `core.cancel-job` or `mast/core/cancel-own-job`. Every command of core that runs on the command line is checked at dispatch, and each web route checks the core command that does the same (`POST /api/v1/targets` is `core.add-target`). Pages declare `requires`. `User.role`, `mast.auth.roles` and `mast users set-role` are gone (migration `4006`; a downgrade gives back the role of the highest group of a role). Without a token the command line acts for nobody; `mast users add-first-admin` (anonymous, only while no enabled user may add users) makes the first admin, or a service account with `--service`. `SYSTEM` is MAST itself (worker, scheduler, library calls without a principal). A schedule acts as `schedule:NAME` with the permissions of its maker at each firing, and pauses on a `Denied` (not on a credential that is not bound). The seeded sets now scope admin's core and credential rules to all targets, give operator the crypto inventory and probe, and give viewer the CBOM export; 4006 updates the seeded sets that no admin changed.

**Status (6c).** A job records its execution identity (`run_as`: the user whose permissions it has, `mast` for MAST itself), the permission path and the effect of its command and the version of its provider, besides its submitter, its schedule and its target ids (migration `4007`), so it is checked and read without the plugin. Before the runner decrypts a stored credential or calls the command, and every `recheck_seconds` while it runs (from the thread of the heartbeat, which the request guard reads without the database), `mast.jobs.queue.recheck` checks that the user exists and is enabled and that its sets still allow the command (`x`, and `w` for a change) on each recorded target and the use of the credential; a revoked job fails before its next request. Reading a job, its events, its result and its files needs `r` on its path for every recorded target (`mast.jobs.auth.job_reader`); lists and counts leave out the others, and ownership gives no read. `r` on `mast/core/read-all-jobs` reads every job (in the seeded admin set). A schedule has `run_as` (default: its maker) and `updated_by`; running as another user, or changing what a schedule of another user runs, needs `x` on `mast/users/NAME` (a new resource root, `mast/users/*` in the seeded admin set), and the rights of `run_as` are checked at each firing. A downgrade pauses the schedules that ran as another user than their maker. The seeded viewer set reads the jobs of the crypto inventory and probe. The user name `mast` is reserved. The generic inventory and its collectors are authorized as each child job is submitted as the parent's identity; that step 8 moves the inventory into core does not change this. With 6a to 6c, the "Done when" of this step holds: the unit tests revoke queued and running jobs, and every path to a job (CLI, API, schedules, child jobs) goes through `submit` and the runner.

### 7. Schema lifecycles

4.0 starts with fresh migration baselines. Core owns its tables, and each plugin owns its tables. Each has its own Alembic migration context and version table:

```text
mast_schema_core
mast_schema_datapower
mast_schema_linux
```

* A plugin declares the core schema versions that it needs in its metadata. Core is upgraded first, then the compatible installed plugins. Dependencies between packages are not in Alembic's revision graph.
* Migrations run explicitly, through setup or the container's initialization role. Runtime processes check schema compatibility when they start.
* A plugin migration never changes core tables. It may add foreign keys to documented core tables. Migration generation is limited to the tables of the owning package.
* When a plugin is removed, its tables and revision records stay. A separate, explicit purge operation removes them. A missing plugin's migrations do not stop core from reading its own schema.
* The supported 4.x upgrades and downgrades are tested on SQLite and PostgreSQL. An incompatible schema version is rejected with clear recovery instructions.

**Done when:** core starts with a plugin absent whose tables remain, and reinstalling the plugin restores access with no data reconstruction.

**Status.** `mast.jobs.schemas`: core and each plugin have their own Alembic scripts and version table (`mast_schema_core`, `mast_schema_datapower`), each starting at a fresh baseline `0001`; the scripts of 3.x and of the 4.0 development (`0001` to `4007`) are gone. A plugin declares its tables in its manifest (`mast.plugins.Migrations`: the location of its scripts, the tables that it owns, its head and the oldest core revision that it needs; revisions are four digits, so MAST checks a database without importing Alembic). Core owns `CORE_TABLES`, including the crypto tables, which step 8 moves into core. Decisions taken while the step was built, for review:

* **What "explicit" means.** A program that opens the database makes it if it has no tables, and makes the tables of a plugin that is new to it: there is nothing to upgrade, and a fresh home or a newly installed plugin works at once. Anything else is upgraded only by `mast jobs upgrade-db` (core first, then each compatible plugin), until step 12 adds `mast setup upgrade` and the container's initialization role. Outdated core tables stop every program with `SchemaOutdated`, which names the command; an outdated plugin is left out (`incompatible`) while core goes on. `upgrade-db`, `downgrade-db` and `purge-tables` need no identity: while the tables are not up to date nobody can be checked, and they are for the owner of the home.
* **The fence.** A migration of a plugin runs in one transaction with the columns, foreign keys and indexes of the tables of core compared before and after; a difference rolls it back. Autogenerate sees only the tables of the owner (`include_object`).
* **Removal and purge.** Core records the tables of each plugin when its migrations run (`mast_schema_tables`), so `mast jobs purge-tables -o NAME -y` can drop them once the plugin is gone (it refuses while the plugin is installed, and never drops a table of core).
* **Older databases.** A database of MAST 3.x, or of a 4.0 development build before `4007`, is refused with what to do; the 3.x import is step 13. A database of a development build at `4007` (the schema of both baselines, checked column by column on SQLite and PostgreSQL) is taken over in place.
* **Downgrades.** `mast jobs downgrade-db -r REV [-o OWNER] -y`. Core is not taken below the revision that an installed plugin needs. Downgrades to 3.x are gone with its scripts.

### 8. The crypto framework in core

Snapshot storage, object relationships, certificates, findings, exceptions, posture, probing and the CBOM export move into core.

* Normalized records describe object roles, certificate and key metadata, relationships, TLS versions, cipher suites, key-exchange groups, listeners and collection problems. Native class names and sanitized native attributes are kept separately.
* Configured facts and observed facts are kept apart. Unknown, unsupported, unavailable and incomplete information is shown explicitly.
* Product and firmware interpretation stays in the collectors. DataPower firmware defaults and the behavior of `KEMAlgs` are in the DataPower plugin.
* A snapshot writer validates collector output and records completeness, errors, timestamps, the collector version and the source target. A failed or incomplete collection never appears as a clean posture assessment.
* Rules have provider-qualified identities. Generic rules run on normalized facts. Product rules run only on the target kinds that they apply to.
* `mast crypto inventory` is a parent operation with one collection job per target. Starting a collection directly, through the inventory or through a schedule needs the same provider permissions.

**Done when:** the same core rules and exporter process the DataPower and Linux fixtures, with no product-specific branches in core.

**Status.** The design (normalized records in core, the native record of each asset as JSON, the collector interface, the qualified rule ids, the exporter and the migration) is agreed, in `mast-4.0-crypto.md`. 8a is built: the normalized tables (core migration `0002`), the `Collected` records and their checks, core's snapshot writer, and the DataPower collector writing them besides its older tables; see the status of 8a there. The rules of 8b are built too: qualified rule ids, core rules on the normalized records, DataPower's rules and advice in its rule pack, and the missing-fact findings (core migration `0003`). The exporter and the pages of 8b are built too: `mast.crypto.export` and the Crypto page read the normalized records. 8c's first part is built: the DataPower rules read the native records of the assets, and core migration `0004` drops the older tables. Its second part too: `target_id` (core migration `0005`) and the models of the snapshots, findings, exceptions and probes in `mast.crypto.models`. Its third part too: the collector interface (`Manifest.collectors`), and `mast crypto inventory` in core, running the collector of each target's kind. Its fourth part too: the posture and the probe in `mast.crypto`, the probe taking the TLS endpoints of the kind and the listeners from the collector (`Collector.ports`). Its fifth part too: the Crypto page in core (`mast.crypto.page`), DataPower's firmware support for PQC through `Collector.support`. Step 8 is done: core imports nothing of `mast_datapower.crypto`.

### 9. Extract DataPower and remove `git-deploy`

* Move the DataPower transports, environments, commands, helpers, collectors, native rules, status tables and terminal into `mast_datapower`.
* Mount its commands directly beneath `mast datapower`. Update the command registration, help, documentation, contributed scripts, tests and generated forms to the flat names. Keep the functional categories as metadata.
* Replace the core imports of DataPower and the DataPower assumptions in command discovery, widgets, pinning, credential testing, retention, migrations, configuration and logging.
* Remove `git-deploy`: its command registration, implementation, dedicated locks, configuration, tests, current documentation and catalog entries.
* Remove external Git from the runtime image requirements. Remove a Python dependency only after its remaining users are checked. The tracking scripts in `contrib` (`track-autoconfig.py`, `track-getconfig.py`) use `dulwich` without `git-deploy`.
* Route the supported DataPower operations through the 4.0 registry and execution service. An unrestricted terminal session is a change operation that needs `w` and `x`.
* Every target operation uses the request guard and reports an explicit outcome for each target. Correct the existing commands that exit with success when targets fail.

**Done when:** DataPower works through its package and the flat CLI, core has no DataPower imports, and `git-deploy` is absent from every executable interface.

**Status (git-deploy).** `git-deploy` is removed: its command, its code (`mast/datapower/deployment/git_deploy.py`), its lock, `service-config.conf`, its guide, its tests and the mentions of `git` in the installation notes. `mast.v3.REMOVED` names it, for the import to report its schedules as unsupported. `dulwich` stays: the tracking scripts of `contrib` use it. The rest of this step (the package of DataPower, and core without DataPower imports) comes after step 8.

**Status (retention).** A plugin prunes its own tables: `Manifest.retention` names a function that the daily retention of core calls (`mast_datapower.status.retention` for the status of the appliances), so `mast.jobs.retention` no longer imports the status of DataPower. A plugin whose retention fails is logged, and the rest goes on. What core still imported of DataPower then: the crypto inventory (step 8), and `Environment` in `mast.plugin_utils` and in the choice lookups of the web API.

**Status (9a, core without DataPower imports).** Core imports nothing of `mast_datapower`. `mast.plugin_utils` (the appliance options, `Environment`'s results and steps, the choices of the web forms) is `mast_datapower.plugin_utils`; core's own widgets are `mast.cli.widgets`. A plugin fills its choice widgets through `Manifest.choices` (a module with `is_choice`, `choices`, `ask`, `LOOKUP_COMMAND`, `lookup_params` and `from_result`), which the web API asks. `crypto_cert_cache` is a table of the DataPower plugin (its revision `0002`; core's `0006` drops it from core: it is only a cache). The crypto rules take no kind for a snapshot without one, the self-checks cover every registered target, and `core.mast-tls-none` every TLS endpoint of any kind. Still to do in step 9: the package `mast_datapower` (with step 1), the flat `mast datapower` commands, the Test button of the target bar (`/api/v1/connectivity` runs `datapower.test-connectivity`; with step 11), and an explicit outcome for each target of every operation (9b, below).

**Status (9b, the outcome of each target).** `mast.cli.results.each_target` keeps how far a command got through its targets, and the runner, in `tracking_targets`, says for a command that raised what happened to each: done, failed (with the error) or not attempted; the job is `partial` if some were done. DataPower goes through `Environment.each()` (and `perform_action`), which all its loops over the appliances use now. A command still stops at its first failure, as before: going on after a failed change could be worse than stopping. The commands whose result has outcomes (`ActionResults`, `Report`, the tables of `check-credentials`, `test-connectivity`, the inventories) report a failure on one appliance as before.

### 10. The Linux reference plugin

`mast_linux` gives Linux status and public-certificate inventory over SSH:

| Command ID | Permission path | Invocation |
|---|---|---|
| `linux.get-status` | `mast/linux/get-status` | `mast linux get-status` |
| `linux.check-credentials` | `mast/linux/check-credentials` | `mast linux check-credentials` |
| `linux.collect-crypto` | `mast/linux/collect-crypto` | `mast linux collect-crypto` |

* The collector is connected to `mast crypto inventory`.
* Status gives the OS identity, kernel version, uptime, load averages and memory, from fixed operations and known files. `/etc/os-release` is parsed as data.
* The target attributes are the SSH port, timeouts, named certificate sources, permitted certificate roots, and explicit TLS endpoints (host, port and SNI).
* Public certificates are extracted remotely through fixed operations. Raw files that can contain private keys are not transferred. Certificates seen on endpoints are matched to collected certificates by fingerprint.
* Key files in the named certificate sources are inventoried by their metadata only (name, owner, group, mode and size), without being read. A key file that its owner does not keep to itself (readable by others than its owner and group, or by the user of MAST) is a finding. The contents of a key, its algorithm and its size, and where it is used are not known; the algorithm and size of the key of a certificate come from the certificate.
* The effective TLS configuration and the service that owns an endpoint are reported as unknown unless they are directly established.
* Out of scope for 4.0: arbitrary shell commands, sudo, package management, service control, general file browsing, reading private keys and certificate deployment. Reading keys on the host (`openssl pkey -pubout`, so that only the public key leaves it) needs sudo and waits for a later release (2026-11-29).
* Changed on 2026-12-04 (`docs/design/mast-4.x-linux.md`, L6): the Linux plugin reaches the level of the DataPower plugin in 4.0, in 4.0.0-rc5 and rc6 (after the rc4 of step 16). Changes and root reads go through a root helper with a fixed table of operations and one sudoers rule, never an arbitrary command. The plugin gets files, accounts, services, packages, backups, the network, the firewall and a host index. Reading private keys stays out of scope.
* Fixtures: non-privileged OpenSSH and NGINX containers with valid and expired certificates, weak keys, key files with safe and unsafe modes, malformed and unreadable sources, wrong credentials, host-key mismatches, missing tools and partial collection.

**Done when:** a Linux-only installation uses the production plugin interfaces and the crypto framework, with fixtures that are all open source.

**Status (10a).** `mast_linux` (provider `linux`, entry point in the one distribution until step 1/9 splits them): the kind `linux` (`ssh_port`, `connect_timeout`, `command_timeout`; endpoint `ssh`; credential types `password` and `ssh-key`; `credential_test` = `linux.check-credentials`), the group `linux-reader`, and `linux.get-status` and `linux.check-credentials`. Only the fixed operations of `mast_linux.host.OPERATIONS` run; `/etc/os-release` is parsed as data. The way a command receives an SSH key: the runner opens a stored `ssh-key` credential (`mast.credentials.store.open_secret`) only for a command whose kinds take keys, and gives it as an `SSHIdentity` in a context variable (`mast.cli.results.current_identity`), never in the parameters of the job; the key and its passphrase are redacted. `mast.credentials.testing.params` uses the target parameter of the test command. The unit tests run against an SSH server in the test process (paramiko). Not built yet (10a): the crypto collector, the TLS endpoints and the container fixtures.

**Status (10b, part 1).** The Linux kind can `collect-crypto`, its scope is `source`, and it has `cert_sources` and `cert_roots` (text, one absolute path per line; default roots `mast_linux.crypto.DEFAULT_ROOTS`). Its collector `linux.files` (`mast linux collect-crypto`, `mast_linux.crypto`) reads each source with the path operations of `mast_linux.host.PATH_OPERATIONS` (`find`, `openssl crl2pkcs7 | pkcs7 -print_certs`, `openssl x509 -inform DER`, `grep -q`, `test -r`), each on one path that `checked_path` accepts (absolute, normal, under a permitted root) and quotes. A file with one certificate is a `certificate`, with several a `trust-store` that `contains` them; a file with a private key is a `private-key` known by its metadata (and whether MAST's user can read it; an unreadable file by its name), its algorithm `not collected` unless the file holds its certificate. A source outside the roots, a missing source and a missing `openssl` are problems (partial). The rule pack `mast_linux.rules` has `linux.key-file-exposed`. The unit tests run the real operations on temporary files through the SSH server of the tests. Since #87's review, a file in two sources is read once, and a file that looks like a certificate (`has-cert`, or its name) but has none that can be read is a problem.

**Status (10b, part 2).** `tls_endpoints` (text: `host:port`, `[address]:port` or a port of the host, then the SNI name): the collector connects from MAST, as a client (`mast.crypto.probe.handshake`, one handshake; nothing runs on the host), and keeps a `listener` that `uses` a `tls-server` that `presents` its certificate: every copy in the sources with the same fingerprint, else a certificate seen on the wire (`native_class` `observed`). The protocols, ciphers and groups of the server are `not collected`: one handshake shows what was negotiated (kept in its native record), not what the server allows; the probe sees that. The collector's `ports` (`mast_linux.crypto.ports`) gives the probe the endpoints with their SNI names (`server_name`, which `probe_port` now sends). An endpoint that cannot be reached is `down`, and a problem. The probe now probes a port once for each SNI name, and keeps its newest result for each.

**Status (10b, part 3).** The fixtures: `mast/testsuite/integration/linux` (an Alpine image with OpenSSH, NGINX, OpenSSL and GNU find, built by the tests) and `test_linux_container.py`, which writes into it, as root, valid, expired and weak (RSA 1024) certificates, key files with a safe (0640 root:nginx) and an unsafe (0644) mode, a malformed certificate, a source that the user of MAST cannot list, and NGINX on TLS with two SNI names; and reads it as `mast`, a user with no privilege. It checks the records and findings, that no key leaves the host, `mast crypto inventory` and `mast crypto probe` with SNI, a wrong password, a host key that is not the pin, and a host without `openssl`. They run wherever there is podman or docker (CI's integration job too). The Linux plugin now uses only the plugin interfaces and the crypto framework, with open-source fixtures; an installation without the DataPower package can be tested once step 1 splits the distributions (step 14 tests it).

### 11. The permission-aware web UI

* Core pages: Targets, Jobs, Commands, Crypto, and administration.
* Targets shows each target's kind, fleets, last collection, freshness and errors. A plugin can add a status summary, so basic visibility needs no plugin-specific page.
* Capability checks replace role comparisons and `Page.min_role`. Navigation and forms are filtered by effective permissions, and the server enforces every operation.
* Each plugin command shows its flat CLI invocation and its canonical permission path. Categories organize the commands on the page and do not change either identity.
* Administration covers users, service accounts, groups, permission sets, credentials, schedules and plugin health. It shows why a user can or cannot do an operation.
* The detailed DataPower status stays in the DataPower plugin. The Terminal page is core (`mast.terminal`); each plugin gives the shell of its kinds (`Kind.terminal`).

**Done when:** an operator of a Linux-only installation has a usable UI, and users see only the records and actions that they are authorized for.

**Status (11a, the Targets page).** `mast.web.pages.targets` is a page of core, first in the navigation, for every user who may list the targets: each target with its kind and extensions, address, fleets, last collection (the newest of its crypto inventory and of what its plugin says), freshness (`fresh`, `stale` after `STALE_HOURS`, `never`) and errors; JSON at `/api/v1/targets-overview`. A plugin adds a status in a few words with `Manifest.status` (`module:function` of a list of targets); DataPower's (`mast_datapower.status.summary`) reads `status_latest`. A user sees every target if a rule lets them list the targets with no scope (or all), except one that a denial covers; with narrower rules, the targets that those cover.

**Status (11b, the Test button).** The Test button of the target bar runs, for each kind of its targets, the command of `mast.plugins.connectivity_test`: the kind's new `Kind.connectivity_test` (DataPower's is `datapower.test-connectivity`, SOMA and SSH), else its `credential_test` (`linux.check-credentials`). `/api/v1/connectivity` runs a passive job for each command, builds its parameters from its model, and answers `{job_ids, rows}`, a row of `{target, ok, firmware, problem, details}`; a target that no kind can test is refused (422). The bar shows a badge for each check of a row.

**Status (11c, Admin → Permissions).** The Commands page already shows each command's command line and permission path. Admin → Permissions (`/admin/permissions`, `admin-permissions.js`) lists, adds, changes and deletes the groups (their sets and members) and the permission sets (their rules, as JSON), on the routes of `mast.web.permissions`, and answers why a user may or may not run a command or use a path, on targets: each decision with its reason and the rules that decide. Step 11 is built; service accounts are users of the kind `service` on Admin → Users.

### 12. Home setup and the three channels

Setup moves into core:

```text
mast setup install PATH
mast setup upgrade
mast setup develop
mast setup build
```

* The setup and build commands work before a home exists. A documented bootstrap command uses the repository's Python tooling in a checkout.
* The defaults and other home files are packaged in the wheels. Setup tracks which package owns each file, rejects conflicting contributions, and updates packaged defaults without overwriting local configuration or secrets.
* The runtime home is found from `--home`, then `MAST_HOME`, then the home recorded in the virtual environment. A zip launcher gives its home explicitly.

PyPI, in a virtual environment:

```text
python -m pip install mcindi-mast-datapower
mast setup install /path/to/mast-home
```

The Linux plugin is published separately, as `mcindi-mast-linux`.

* The zip installers and the GHCR images are built from the same tested lockfile, and bundle core and DataPower.
* The image has the roles initialization, web, worker and scheduler. The documented multi-container deployment uses PostgreSQL. The persistent home is initialized or upgraded before the runtime services start.
* `jobs.key`, `credentials.key` and `server.key` are deployment secrets, shared by the processes that need them. The image contains no deployment secrets. It runs as a non-root user and supports a read-only root file system.

**Done when:** a fresh installation and an upgrade work through wheels, zip and containers, including paths with spaces and relocated zip installations.

**Status (12a, the files of a home and mast setup install).** The files of a home are package data: core's in `mast/_home` (was `files/mast_home`), DataPower's in `mast_datapower/_home` (its SOMA specs, `appliances.conf`, `status.conf`, `ObjectClasses.txt`, the lists of status providers, the deployment policy and its scripts of `contrib`; core keeps `gendocs.py` and `gen-cert.py`, the certificate of the web UI), named by the new `Manifest.home`. `mast.setup` gathers them (`contributions`; two owners of one file are refused) and `mast setup install PATH` makes a home of them, records each file's owner, version and SHA-256 in `var/lib/setup.json`, and records the home in the virtual environment (`mast-home` in `sys.prefix`), which `mast.home.find_home` takes after `--home` and `MAST_HOME`. `mast setup upgrade` adds what is missing, replaces what nobody changed, keeps what was changed (the new file next to it as `NAME.new`) and never writes over `etc/local`. `mast setup` is a root that needs no home. The installer and the development home take the same files (`tools/mast_setup`: `home_sources`), and the tests make their home with `mast.setup.install`. Checked by hand: wheels in a new virtual environment, a home in a path with a space, `mast plugins list` and `mast jobs upgrade-db` from another folder, and an upgrade over changed files. Still to do: `mast setup develop` and `mast setup build` in core with a bootstrap of a checkout (12b), and the container images (12c).

**Status (12b, develop and build in core).** The build tool is core's: `mast.setup.build` (was `tools/mast_setup`), its tests in `mast/testsuite/build`. `mast setup develop [OPTIONS]` and `mast setup build [OPTIONS]` run it, in a checkout only (`find_repo`; an installed MAST is told to use `mast setup install`); their options are those of `./mast-setup`. `./mast-setup` stays the documented bootstrap: it imports the tool from the checkout, so it runs before MAST is installed, with Python 3.11 and uv, as CI and the release workflow do. 

**Status (12c, the image).** `files/container/Containerfile` builds the image from the checkout: the wheels and the requirements of `uv.lock` (as the installer), core and DataPower, on `python:3.15-slim`, as uid 10001, with `MAST_HOME=/mast/home` (a volume). `mast-container` has the roles `init` (`mast setup install` or `upgrade`, a self-signed certificate and `host = 0.0.0.0` if there are none, `mast jobs upgrade-db`), `web` and `worker`; any other word is a root of `mast`. There is no scheduler role: every worker queues the jobs of the schedules, once for all of them (`QueueScheduler`), so a scheduler would only be a worker. `compose.yaml` runs PostgreSQL, `init`, `web` and a worker, read-only with a tmpfs `/tmp`. The keys (`etc/local`) are made in the home volume, which the containers share; the image has none. Checked by hand with podman: a read-only root file system, the first admin through the image, web over HTTPS, and with PostgreSQL a job queued from one container and run by the worker of another, and `init` again as after a new image. 

**Status (12d, the bundles; decided 2026-11-30).** Four bundles, of the zip and of the image: the core alone, core with Linux, core with DataPower, and core with both. `mast setup build --plugins none|linux|datapower|all` (`BUNDLES` in `mast.setup.build.assemble`) exports the requirements of those distributions only (`uv export --package` for each), builds their wheels and copies their home files; the name of the zip says the bundle (`MAST-V_core_py…`, `_linux_`, `_datapower_`), and the full bundle keeps the name of before. The image takes `--build-arg PLUGINS=`. The release workflow builds the four zips on each platform (and checks the plugins of each), and, for a tag, builds, checks and pushes the four images to GHCR: `ghcr.io/OWNER/mast:VERSION` (full), `VERSION-core`, `VERSION-linux`, `VERSION-datapower`, and `latest` for the full bundle of the newest release. CI builds and checks each image. There is no scheduler role (decided 2026-11-30). `mast selftest` runs in each bundle (step 14b and 14c).

### 13. The one-time 3.x import

* The import makes a fresh 4.0 home and database. The 3.x installation is not changed.
* `mast setup import-v3 SOURCE --dry-run` shows what would be imported, and a separate apply operation imports it. The supported source is the documented 3.x schema at revision `0011`. Any other schema is rejected (see Q6).
* It imports targets, fleets, production flags, compatible configuration and stored credentials. Credentials are decrypted with the source key and encrypted again with the destination key, with no plaintext intermediate files.
* It gives a complete map from the 3.x launchers and stored command IDs to the 4.0 CLI and IDs:

  | 3.x invocation | 4.0 invocation | 4.0 command ID |
  |---|---|---|
  | `mast-system get-status` | `mast datapower get-status` | `datapower.get-status` |
  | `mast-backups normal-backup` | `mast datapower normal-backup` | `datapower.normal-backup` |
  | `mast-crypto cert-audit` | `mast datapower cert-audit` | `datapower.cert-audit` |

* Supported schedules are imported as disabled drafts that need a 4.0 execution identity and a permission review. Schedules of removed commands, including `git-deploy`, are reported as unsupported.
* Users and group assignments are made through the 4.0 identity model.
* Historical jobs, inventories, findings and exceptions stay in the archived 3.x installation. Pending and running jobs are not imported.
* Operators stop the 3.x workers and schedules before the cutover. To roll back, stop 4.0 and resume the preserved 3.x installation. Changes made in 4.0 are not copied back.

**Done when:** an import rehearsal gives a report that can be reviewed, leaves its source unchanged, and cannot activate imported automation without an explicit action.

**Status (13a).** `mast setup import-v3 SOURCE` (`mast.setup.import_v3`) rehearses by default (`plan`: a report of what would be imported, and why not, with nothing changed) and imports with `--apply` (`apply`), into a home that has no targets, fleets, stored credentials, schedules or users yet. The source is the 3.x home: its `jobs.conf` (default and local) gives its database and its key file; SQLite is opened read-only (`mode=ro`), and the key file is read, never made; a database whose `alembic_version` is not `0011` is refused. It imports the users with their password hashes (`mast.auth.users.add_hashed`; the hashing of 3.x and 4.0 is the same) in the group of their role and, for an operator, the group `datapower-operator` that the import makes with the roles `mast-operator` and `mast-privileged` for DataPower; the appliances as `datapower` targets with their attributes, SOMA trust and pin, and SSH host key; the environments as fleets, with their production flag; the stored credentials, each token unsealed as 3.x does (`{v, id, username, password}`, refused if it is another's) with the keys of the source and created again in memory; and the schedules of the commands that 4.0 has (`mast.v3`), as disabled drafts (`schedules.add(draft=True)`: their rights are checked when they are enabled) that run as their 3.x author if that user was imported. The schedules of removed commands (`git-deploy`) and those whose parameters 4.0 refuses are reported, not imported. The jobs (and the waiting and running ones), the crypto inventory and the status stay in 3.x, and the report says so. Not yet: a 3.x source on PostgreSQL is opened with the URL of its `jobs.conf` (`MAST_V3_DB_URL` overrides it), with no read-only guard: use a database user that may only read.

### 14. Conformance testing and the 4.0 release

* Test core alone, core with Linux, core with DataPower, and core with both. In the isolated-installation tests, the other plugin packages are physically absent.
* Cover command identity, flat CLI mounting, permission-path mapping, collisions, broken plugins, data kept after uninstall, typed target validation, endpoint trust, credential redaction, cancellation, leases, per-target outcomes and the schema lifecycle.
* Cover permission unions, explicit denials, wildcard boundaries, target scopes, credential use, result filtering, schedule delegation and revocation. Assert that the CLI and the API make the same decisions.
* A small conformance-test plugin exercises the authorization of change commands. The Linux plugin stays within its collection scope.
* Replay fixtures come from synthetic or explicitly sanitized data. A test checks that the fixtures contain no passwords, private keys, tokens or raw sensitive configuration.
* Test the oldest and newest supported dependency versions, and the supported core/plugin version combinations in both directions. All runtime processes of one deployment must have the same core and plugin package set.
* Publish the installation instructions, the CLI migration map, permission-set examples, plugin-author documentation, licensing terms, recovery procedures, SBOMs and artifact attestations.

**Status (14a, the tests of each plugin).** The tests of a plugin are in its package (`mast_datapower/tests`, `mast_linux/tests`, each with `unit` and `integration`, and DataPower's `regression`), and `Manifest.tests` names them: `mast selftest` runs core's tests and those of each installed plugin. pytest takes the root of the checkout, with the unit tests of core and of the plugins as its `testpaths`.

**Status (14b, the conformance plugin).** Core's tests use a plugin of their own, `mast.testsuite.conformance` (provider `conformance`, kinds `device` and `host`), and no real plugin, so they pass with no plugin installed. It uses every part of the plugin API: commands that read and change (one not queued, one with `out_dir`, one with an upload), attributes, endpoints, the credential and connectivity tests, groups, a table with its migration, retention, a rule pack, a collector, choices (a fixed list and `configured:Item`, also by a job with a stored credential), the status of the Targets page, a page and a file of the home. Its devices are not real: a password works if it is `right`, and a device whose name starts with `bad` fails. It comes with core but loads only when `MAST_TEST_CONFORMANCE` is set (`mast.plugins.CONFORMANCE`), as `conftest.py` and `mast selftest` do, also for the processes that the tests start. The tests of core that were about DataPower moved to its package: its catalog and the names of 3.x, the import of a 3.x home and of the files of the registry of 3.x (core reads them as DataPower appliances), the takeover of a 4007 database, its choices, results, pages and tables. A test fails if a module of core's tests imports a plugin outside a `try` that catches `ImportError`. Core alone, core with Linux and core with DataPower pass their tests.

**Status (14c, CI for each bundle).** The `bundle` job of the tests workflow builds the installer of each bundle (`none`, `linux`, `datapower`, `all`), unzips it, checks that each plugin of the bundle is loaded and that the package of each other plugin cannot be imported (it is not installed), and runs `mast selftest -u -r` in it. The tests run as they are installed, from the wheels and not from the checkout, so a plugin that is not in the bundle is physically absent. Locally on 2026-11-30: core alone 997 tests, with Linux 1025, with DataPower 1466, with both 1494, all passed.

**Status (14d, the conformance audit).** `test_mast_conformance` asks, for users whose sets have unions, denials, wildcards, target and fleet scopes and a rule without a scope, whether the command line and the API allow each command of the conformance plugin (read and change, with and without targets, queued and not), the targets of core and the cancelling of one's own job and of another's; both must answer as `mast.permissions.check_command` does. It found three differences, now fixed: the API checked a job's command with no target before queueing it, and with no target every denial counts (a user denied one target was refused on all of them), so it checks the job's targets, as `queue.submit` does; `mast jobs cancel` needed `x` and `w` on `core.cancel-job`, so a user with only `cancel-own-job` could cancel their own job through the API but not the command line: `queue.cancel` decides for both (`Command.checks_itself`), and a whole job id needs no right to read the jobs; and the command line ran a plugin's command that is never queued with no check: it checks it as the API does. A plugin that is uninstalled keeps its targets, its jobs and their results, its crypto inventory and its tables, which are its own again when it is installed again. `mast.testsuite.fixtures.scan` looks in the fixtures of the tests (every file that is not Python) for private keys, password and secret elements and settings, passwords in URLs, `Authorization` headers and tokens of MAST; core and each plugin scan their own tests, and a fixture may hold only the canaries that its tests declare (DataPower: the two secrets of its lab configuration, which its tests check are never kept).

**Status (14e, versions; decided 2026-12-01).** *Dependencies:* the lower bound of each direct dependency is the oldest version that the tests pass with on Python 3.13 (Cliff's choice; found by locking with `--resolution lowest-direct`): pydantic 2.9.0, markdown 3.3.5, pygments 2.5.0, colorama 0.3.9, packaging 21.0, flask 3.0.0, cherrypy 18.10.0 (the older ones import `cgi`), lxml 5.3.0, paramiko 3.4.1 (older ones warn about TripleDES), openpyxl 2.6.0, sqlalchemy 2.0.31 (the first for Python 3.13), alembic 1.9.0, cryptography 43.0.0 (the first that refuses a common name of more than 64 characters), psycopg 3.2.2, requests 2.25.0, dulwich 0.21.0, and DataPower's pyOpenSSL 24.2.1 and python-dateutil 2.7.0 (since 2026-12-04, cryptography 50.0.2, which has ML-DSA and ML-KEM, and no pyOpenSSL: Cliff's choice). The CI job `dependencies` tests them (lowest-direct on Python 3.13) and the newest releases (`uv lock --upgrade` on Python 3.15); the installer keeps `uv.lock`. *Core and plugin versions:* a plugin loads on every core that its `Manifest.core` admits, newer or older than the one it was made with (`TestCoreAndPluginVersions`), and the installed plugins admit the whole 4.x line, as their distributions' requirement of `mcindi-mast` says too. *One package set per deployment* (Cliff's choice: refuse to start): `mast jobs upgrade-db` (and the program that makes a database) records the package set of its MAST (`mcindi-mast` and the distribution of each installed plugin, with their versions) in the core table `deployment` (revision 0007; `mast.jobs.deployment`) and prints it. A web server or a worker (also those of `mastd`) whose package set is another does not start, and says what differs; a running worker checks again with its heartbeat and stops taking jobs. A database that has no record gets the package set of the first program that checks it.

**Status (14f, documents and attestations).** The guides (`contrib/templates`, built by `contrib/gendocs.py`) now have: the CLI Migration Map (`CLIMigration`, made from `mast.v3` at build time: each 3.x command line, its 4.0 command line and id, the removed commands, the renamed parameters and the launchers), the Plugin Author's Guide (`plugins.md`: packaging, the manifest, commands, tests, versions and deployments, a checklist), Licensing (`licensing.md`), examples of permission sets in the Operator's Guide (each one checked by `test_mast_docs`), and its "Going back" (downgrade after an upgrade) and "Recovery" (restoring a backup, lost keys, no admin, a failed upgrade of the tables, a plugin that does not load). The Installation Guide describes the four bundles and how to check an attestation. gendocs replaces only the placeholder of the version, so a guide may hold JSON and Python with their braces (it failed on the Operator's Guide before); `test_mast_docs` builds every guide. The release workflow attests each installer (SLSA build provenance, and its CycloneDX SBOM) and each image, pushed to GHCR next to it (`actions/attest`), one image per job of a matrix. The SBOM stays that of `uv.lock` (every package of every platform). Decided 2026-12-01: a home whose only admin forgot their password stays locked out (there is no reset outside of an admin, on purpose); the guides tell admins to keep two admins, one for daily use and a sealed break-glass one, as IBM DataPower advises. Decided 2026-12-01 (the license): from 4.0.0, the core and the DataPower and Linux plugins are licensed under the Business Source License 1.1 (`BUSL-1.1`). Its Additional Use Grant allows production use by an individual for personal purposes, and by an organization whose total finances (with its affiliates: revenue plus capital raised, or the annual budget of a public body or non-profit) were less than US$10M in its last fiscal year, the same rule for every kind of organization; no one, at any size, may host MAST for third parties as a managed service or resell access to it (as decided for PKI Workbench); evaluation is non-production use and free; plugins may be written and distributed under any license. The Change Date is four years after each version is published, and the Change License `GPL-3.0-only`. 3.x stays under the GPLv3, with best-effort security fixes for issues reported before 2029-01-01. The version is `4.0.0`, and the first release candidate is the tag `v4.0.0-rc0` (a prerelease).

Release **4.0.0** after step 15 (4.0.0-rc3) and the Linux fixture suite, the DataPower regression suite, the installed-product checks, the migration rehearsal on a copy of a real 3.x home, an upgrade of an rc1 database, and the distribution checks pass. Commands whose result is a download or a table of their own report a failure in their exit status before 4.0.0 (a known issue of the road map). 4.0.0 has no feature that rc3 does not have.

### 15. Status monitoring

Status monitoring is the least that an installation of 4.0 shows: the
health of every target that it manages, over time, for the targets that
each user may see. DataPower had it alone (`mast_datapower.status`: its
own tables, rollups, retention, schedule and page). This step moves it
into core (D23 to D26), so that DataPower and Linux, and the plugins of
others, give their values and core does the rest. Linux is the first
kind on the framework; DataPower follows in the same release candidate.

**What a plugin gives.** A kind with the capability `collect-status`,
and a `mast.plugins.Monitor` in the manifest:

    :::python
    Monitor(
        kinds=("linux",),
        read="mast_linux.monitor:read",
        metrics=(
            Metric("load_per_cpu", "Load per CPU", unit="",
                   rollup="avg", warn=1.0, critical=2.0),
            Metric("mem_used_pct", "Memory used", unit="%",
                   rollup="avg", warn=85, critical=95),
            Metric("root_free_pct", "Free on /", unit="%",
                   rollup="min", warn=15, critical=5, lower_is_worse=True),
        ),
        facts=("os", "kernel", "uptime_seconds"),
        panel=None)

* `read` is `module:function`. Core calls it for one target with its
login (the stored credential, opened as for a job), a timeout, and the
`detail` of the last poll, and it returns a `Reading`: the values of its
metrics (numbers, or None when the target does not give one), its facts
(text or numbers that are shown, not charted: firmware, OS, serial), and
a `detail` (JSON, for its panel). It raises when the target cannot be
read. It never writes to the database.
* `metrics` are what is charted and summed up. `rollup` says how an
hour and a day are summed up (`avg`, `min`, `max`, `last`); each rollup
also keeps the minimum, the maximum and the number of samples. `warn`
and `critical` are the default thresholds, which a fleet may change.
* `panel` is `module:attribute` of a part of a page of the plugin that
the Status page shows for one target, with its `detail` (DataPower: the
domains and the objects that are down), or None.

**What core does.**

* *Polling.* One core command, `core.collect-status`, reads the
targets of one fleet: it calls `read` for each target, several at a
time (`workers`), with a timeout for each that is well under the
interval of the fleet, and writes what it gets with
`mast.status.writer`. A target that fails is recorded as such; the
others are still read. Cancelling the job stops it within about a
second. One job a poll, not one a target, so that a poll every minute of
a large fleet does not fill the queue. A poll of a fleet is skipped
while the one before it still runs. The jobs of the polls are passive
and left out of the Jobs page by default (a filter shows them): a fleet
polled every minute makes 1,440 a day.
* *Settings for each fleet* (D24): `mast monitoring set FLEET --every
5 --credential NAME [--disable] [--threshold METRIC=WARN,CRITICAL]`,
`mast monitoring list`, and Admin → Monitoring in the web UI. Core
keeps one schedule `monitor-FLEET` for each polled fleet, and changes it
with the settings; its jobs run as the admin who set it up (`run_as`),
with the checks of every schedule, so an admin who changes the settings
of another's fleet needs to delegate to them (#125). If the owner is
disabled or removed, the fleet shows that its polling is paused, and
why, until an admin sets it up again. Changing a fleet's members
changes what the next poll reads. A target in two polled fleets is read
once, by the one with the shortest interval (the lowest fleet id on a
tie), whose credential and thresholds it then has. Permission:
`mast/core/manage-monitoring`, `w`, scoped to fleets.
* *Storage* (core revision `0008`): `monitor_latest` (one row a target:
when, whether it worked, the error, the credential, the values, the
facts, the detail), `monitor_samples` (one row a poll: when, whether it
worked, the values as JSON) and `monitor_rollups` (one row a target, a
metric, an hour or a day: count, avg, min, max, last; the ratio of
polls that worked). The names are not DataPower's (`status_latest`,
`status_samples`, `status_rollups`), so that both exist while
DataPower's revision copies its history over. The hourly rollups are
made after each poll, the daily ones by the retention, as DataPower
does today.
* *Retention*: `status_samples_days`, `status_hourly_days` and
`status_daily_days` of `[retention]` keep their names and defaults, and
now prune core's tables.
* *Health.* Each target is `ok`, `warn`, `critical`, `unreachable` or
`unknown` (never polled, or older than three intervals), from its last
reading and the thresholds of the fleet that polls it. No alerts in
4.0: alerts on changes of health come after the audit trail, through
its syslog and webhooks (road map).
* *Reading it* (D25, D26), each filtered by `mast/core/read-status` for
the target, as `mast.crypto.posture.readable_targets` does for the
crypto inventory:
    * `mast status list [--fleet F] [--kind K] [--health H]`, `mast
    status show TARGET`, `mast status history TARGET --hours N [--metric
    M]`, `mast status export --since ... [--format jsonl|csv]`.
    * `GET /api/v1/status`, `/api/v1/status/<target>`,
    `/api/v1/status/<target>/history?hours=N&metric=M`, and
    `/api/v1/monitoring` for the settings, in the API reference.
    * The Status page: every target that the user may see, by fleet,
    with its health, its facts, and sparklines; a target's charts of
    each metric for an hour to 400 days (samples, then hourly, then
    daily rollups), and the plugin's panel. The Targets page summary
    (`Manifest.status`) is replaced by the health of core.
    * The viewer and admin sets read the status of every target, so an
    upgrade changes nothing for them.

**Linux.** `mast_linux.monitor.read` uses the fixed operations of
`get-status`, and two more in `OPERATIONS`: `nproc` and `df -kP /`. Its
metrics are the load averages (1, 5 and 15 minutes, and per CPU),
`mem_used_pct`, `swap_used_pct` and `root_free_pct`, and its facts the
OS, the kernel and the uptime. It still runs nothing else. Its tests
poll the Alpine container of its integration tests.

**DataPower.** `mast_datapower.monitor.read` is today's `poll`; its
metrics are `cpu_1m`, `mem_used_pct`, `load_pct`,
`fs_free_temporary_mb`, `domains_down` and `objects_down`, and its facts
the firmware, model, serial, delivery and uptime. Its revision `0003`
copies `status_latest`, `status_samples` and `status_rollups` into
core's `monitor_*` tables and drops its own; the targets with `poll` set
go into a fleet `datapower-polled`, polled with the settings of the
schedule `status-poll`, which is removed with the attribute `poll`. Its
downgrade makes its tables again from core's. `mast datapower
collect-status` stays, as a command that reads the status now and
records it. The Appliances page becomes the Status page and the
DataPower panel.

**Plan.** One pull request each, in this order:

* 15a. `Monitor`, `Metric`, `Reading`, the tables, the writer,
`core.collect-status`, health, the read paths with `read-status`, and
the conformance plugin's monitor.
* 15b. Linux on the framework, with its container tests.
* 15c. Settings for each fleet: the command line, the schedules and
Admin → Monitoring.
* 15d. The Status page.
* 15e. DataPower on the framework, with its migration of the history
(tested on a copy of an rc2 database with history).
* 15f. The documentation: the API reference, "Monitoring" in the
Operator's Guide, and `Monitor` in the Plugin Author's Guide.

**Not in step 15.** The list of the public surface (D27) comes after
4.0.0, as the road map says. The filtering of the lists of targets and
fleets (D28) came back into 4.0.0 as step 16. Presets that share a
fleet with a group in one step (`mast access`) come later.

**Release:** 4.0.0-rc3 has all of step 15.

**Done when:** core with Linux alone and core with DataPower alone each
poll a fleet every minute and another every 5 minutes, set in the web
UI; a user scoped to one fleet sees only the status of its targets on
the command line, the API and the web UI, which make the same decisions
(step 14's conformance audit covers `read-status` and
`manage-monitoring`); an rc2 database upgrades with its DataPower
history; and core has no DataPower setting.

### Step 16. Who sees what, and which permission to grant (4.0.0-rc4)

The plan is in the notes of the 4.0.0 plan (P1 to P4, decided
2026-12-04).

* **P1. One rule for who sees what** (D28). A target shows in the lists
only for `x` on `mast/core/list-targets` scoped to it, to one of its
fleets or to all; a fleet for `x` on `mast/core/list-fleets` scoped to
it or to all. Core revision `0009` gives the unscoped rules on those
paths the scope of all targets. `mast.permissions.allowed_targets` is
the one function behind the lists, the status (`read-status`) and the
crypto data (`crypto-inventory`).
* **P2. Which permission to grant.** `mast.permissions.relevant` gives,
for a target or a fleet, each thing that one can do with it, its most
specific rule, the groups that grant it today and whether a user may.
The Permissions view of the page of a target and of a fleet, `mast
targets permissions`, `mast fleets permissions` and `GET
/api/v1/targets/<name>/permissions` show it. It replaces the access
presets for 4.0.0.
* **P3. Run a command offers only what one may run** on every selected
target, and lists the others, greyed, with the rule that each needs.
* **P4. Any kind of target.** Core says "target"; only a plugin names
its own targets.
* **The web round.** The Jobs page asks for the schedules only when it
may; error pages in the layout of MAST; "target" in core's pages; the
rules of a set in short, and a rule added with fields; a crawl of every
page in a browser as each kind of user.

**Release:** 4.0.0-rc4 has all of step 16. The Linux plugin follows in
rc5 and rc6 (`mast-4.x-linux.md`, L6), and 4.0.0 is rc6 with the fixes
that the demo needs, and no new feature.

## Open questions

These come from a comparison of the plan with the 3.x code at `2427b09`. Q1 to Q4 are decided (D14 to D16, and step 2).

**Q1 (decided: D14). Flat-name collisions.** 3.x has 119 commands. Flattening into `datapower` gives 13 names that occur in two namespaces:

| Name | 3.x namespaces |
|---|---|
| `clean-up`, `del-file`, `get-file`, `set-file` | `deployment`, `system` |
| `flush-aaa-cache`, `flush-ldap-pool-cache`, `flush-rbm-cache` | `accounts`, `system` |
| `flush-arp-cache`, `flush-dns-cache`, `flush-nd-cache`, `flush-pdp-cache` | `network`, `system` |
| `flush-document-cache`, `flush-stylesheet-cache` | `developer`, `system` |

The `flush-*` pairs are separate implementations of the same SOMA action (for example `mast_datapower/accounts/accounts.py` and `mast_datapower/system/system.py`, both `FlushAAACache`). Merge each pair into one command, and map both 3.x IDs to it in the import (step 13)? The file commands must be compared before names are chosen. (`crypto.export` and `developer.export` do not collide, because `crypto` moves to core.) The `datapower` root will also have three similar connectivity commands: `check-connectivity`, `test-connectivity` and `tcp-connection-test`.

**Q2 (decided: D16).** Prefix wildcards over command names.** In the example, `mast/datapower/get-*` with `r` and `x` matches 8 commands: `get-status` and `get-config`, and also `get-file`, `get-filestore`, `get-encrypted-filesystem`, `get-temporary-filesystem`, `get-error-reports` and `get-pmr-info`. `get-pmr-info` generates an error report on the appliance, so its effect is `change`. `get-file` reads any file, including `cert:///`, so with `effect="read"` a "reader" can download key material. The safety of a prefix grant depends on the `effect` of every matching command, and command names become security-relevant. Should the example use a safer path, should sensitive reads need their own grant, or should grants be able to select on `effect` or category? Note that 91 of the 119 commands are `exclusive=True` today, so `exclusive` is no guide to `effect`.

**Q3 (decided: D15).** Permission paths for core. For plugins, the ID, the path and the invocation are one mapping. For core, `core.add-target` is invoked as `mast targets add`, and its permission path is not defined. `mast/core/credentials/dp-reader` puts a resource beneath the same `mast/core/` prefix as core commands, so `mast/core/*` grants all core commands and all credentials. Define a separate scheme for core commands and core resources?

**Q4 (decided: `datapower.collect-crypto`).** The DataPower collection command. Linux has `linux.collect-crypto`. The plan does not name the DataPower command that replaces `crypto.inventory-appliance`. `datapower.collect-crypto`, for symmetry?

**Q5 (decided: service accounts, step 6a).** Unattended local use. Decision: cron, `contrib` scripts and the Windows service run as the owner of the home, and use a service account whose token file only that owner can read: `mast --as NAME`, with nothing else to set up. A script elsewhere gets the token once and passes it in `MAST_TOKEN` or on the API. Before: today every CLI call is an admin: `os_principal()` in `mast/jobs/auth.py`, and `principal_of` treats `os:` and `local` as admin. With `mast login`, cron entries, `contrib` scripts and the Windows service each need a token or a service account. Steps 6 and 12 should say how unattended local use works.

**Q6 (decided 2026-12-07: `0011`, and the released 3.x). The import source revision.** No release of 3.x has `0011`: 3.15.2 and 3.15.2.1 have `0001` (only jobs), and older ones have no database. The import reads their appliances and environments from `hosts.conf`, `environments.conf` and `appliances.conf`, as 3.x does. The question was: the current 3.x head is `0011`. 3.x work in progress on `version_3` (the next crypto step) plans a migration `0012`. If that ships in 3.x, step 13 must support it.

**Q8 (decided: D28, with single sign-on). Who sees which targets.** D25 filters status by target. The list of targets (`/api/v1/targets`, `mast targets list`) and the jobs are filtered by `core.list-targets` and `core.list-jobs`, which have no scope of targets today. Should the targets that a user may not see be left out there too, so that the Status page and the Targets page agree?

**Q7. Credential types.** 3.x credentials have only a username, a token and a purpose (`mast/credentials/models.py`). The credential type and SSH private-key credentials are new work in step 4, and the import maps every 3.x credential to username/password.

## Earlier draft

An earlier draft (`core-split.md`, not merged) kept the 3.x launchers, command IDs and `mast_datapower` as an alias, shipped the seams in 3.x releases, and kept migrations 0001–0011 in one chain with plugin branches. This design replaces it. With separate release lines, 4.0 can break compatibility, and the 3.x import replaces the aliases.
