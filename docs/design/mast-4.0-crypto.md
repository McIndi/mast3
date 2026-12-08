# MAST 4.0 step 8: the crypto framework in core

Status: **built**. "Where it is now" describes the code before it. It turns step 8 of `mast-4.0.md`
into a data model, interfaces and a migration path. The answers to the
questions of the review are under [Decisions](#decisions) and are
written into the sections above them.

## Where it is now

All of the crypto inventory is in `mast_datapower.crypto` (about 6,300
lines), and its tables are DataPower-shaped:

* `crypto_objects` has the DataPower `domain`, `class` and `name` of each
object, its configuration without secrets (`attrs`), and its state.
* `crypto_certs` has the parsed certificate of each `CryptoCertificate`.
* `crypto_files` has the files of `cert:`, `pubcert:` and `sharedcert:`.
* `crypto_edges` has which object refers to which, through which
element.
* The rules (`rules.baseline`, `pqc`, `cnsa`, `selfcheck`) read DataPower
classes and attributes (`CryptoKey`, `SSLServerProfile`, `KEMAlgs`).
* The CBOM export and the spreadsheets turn DataPower classes into
CycloneDX asset types.
* The probe takes its ports from the DataPower listeners of the newest
snapshot, and the XML management and WebGUI ports.

`mast crypto` is already a root of core, but it imports
`mast_datapower.crypto`.

## The model

A snapshot holds two layers: **normalized records** that core, its
rules and its exporter understand, and the **native** records of the
collector, kept as they are. Nothing in core reads a native class name.

### Snapshots

`crypto_snapshots` gains:

| Column | Meaning |
|---|---|
| `target_id` | Was `appliance_id`. |
| `kind` | The kind of the target when it was collected (`datapower`, `linux`). |
| `collector` | The provider and the name of the collector (`datapower.config`). |
| `collector_version` | The version of its plugin. |
| `completeness` | `complete`, `partial` or `failed`. A snapshot that is not `complete` is never shown as a clean posture. |
| `started_at`, `collected_at` | When the collection started and ended. |

`problems` stays: a list of `{scope, object, reason}` (a DataPower
domain is a scope; so is a certificate directory of a Linux host).

### Normalized records

`crypto_assets`: one row for each thing, with a **role**:

| Role | DataPower | Linux |
|---|---|---|
| `certificate` | `CryptoCertificate` | a PEM file in a certificate source |
| `private-key` | `CryptoKey` | a key file in a certificate source (its metadata only, not read) |
| `secret-key` | `CryptoSSKey` | |
| `identity` | `CryptoIdentCred` (a key and its certificates, presented together) | |
| `trust-store` | `CryptoValCred` | a trust store (CA bundle) |
| `password` | `PasswordAlias` (name only) | |
| `tls-server` | `SSLServerProfile` | an explicit TLS endpoint |
| `tls-client` | `SSLClientProfile` | |
| `listener` | a front side handler, a management service | an explicit TLS endpoint |
| `service` | a gateway, a proxy | |
| `file` | a file of `cert:`, `pubcert:`, `sharedcert:` | a certificate source |

Each asset has a `scope` (the DataPower domain, or `""`), a `name`, a
`state` (`enabled`, `disabled`, `up`, `down`, `unknown`) and the reason
of a state that is not `up`, and its native record (see below). Facts carry their **source**: `configured` (read from the
configuration) or `observed` (seen on the wire by the probe). An unknown
fact is `NULL` with a `facts_missing` list that says which and why
(`unsupported`, `unavailable`, `not collected`), so that a rule can tell
"no" from "not known".

Details by role, one table each, so that the columns mean one thing:

* `crypto_certificates`: the columns of `crypto_certs` now, keyed by
asset (SHA-256, subject, issuer, serial, signature and key algorithm,
key size or curve, validity, SANs, self-signed). `crypto_certs` goes
with the other DataPower tables in 8c.
* `crypto_keys`: algorithm, size or curve, where it lives (`file`,
`hsm`, `unknown`), and the certificate whose public key it is, if known.
For a key file: its path, owner, group, mode and size, which a rule
judges without the contents.
* `crypto_tls`: for a `tls-server` or `tls-client`: the protocol versions,
the cipher suites (IANA names), the key-exchange groups, the signature
algorithms, whether the peer is authenticated, and the source of each.
Product interpretation stays in the collector: the DataPower plugin
turns firmware, `Protocols` and `KEMAlgs` into the groups that the
profile can negotiate (`mast_datapower.crypto.pqc`), and writes those.
* `crypto_endpoints`: for a `listener`: the address and port, and the
`tls-server` that it uses.

`crypto_relations` replaces `crypto_edges`, with a typed relation:
`uses` (a listener uses a profile), `presents` (a profile presents an
identity), `trusts` (a profile validates with a trust store), `contains`
(an identity or a trust store holds certificates), `signs` (an issuer), `stored-in` (a
certificate in a file). `via` (the native element, `Idcred`) stays as
native detail.

### Native records

Each asset keeps its native record in two columns of `crypto_assets`:
`native_class` (`SSLServerProfile`) and `native` (JSON: the attributes
without secrets, as `crypto_objects.attrs` is now, and the running and
saved state). Core stores them and never reads them; the rules and pages
of the plugin do. There are no tables of a plugin for the inventory. A
plugin gets tables of its own (step 7) only for something that does not
fit the normalized records and is truly its own.

## The collector interface

A plugin declares its collectors in its manifest, as it declares kinds:

```python
manifest = Manifest(..., collectors=(Collector(
    "datapower.config", ("datapower",), "datapower.collect-crypto",
    params="mast_datapower.crypto.inventory:child_params"),))
```

A `Collector` names itself (`datapower.config`, which each snapshot
keeps), the kinds it collects (and their extensions), its command
(`datapower.collect-crypto`, so that the permission of the provider
applies, D-step 6) and, if its parameters are not the default
`{"targets": [name], "credential"/"credentials"}`, a function that makes
them from the options of the inventory. Its version is that of its
plugin. `ports` (optional, `module:function`) lists the TLS ports of a
target from its snapshot, for `mast crypto probe`. `support` (optional, `module:function`) says
what the software of a target can do for PQC, for the readiness of the
Crypto page. It is declared in the manifest, not imported, so that MAST
checks it without the code of the plugin.

The command reads one target into a `Collected` object (pydantic:
snapshot facts, assets, details, relations, native records and
problems) and hands it to core's **snapshot writer**, which validates
it, sets `completeness` and writes it in one transaction; then the
rules run. A collector never writes the tables itself.

`mast crypto inventory` (`mast.crypto.inventory`) stays a parent
operation with one child job for each target, as now; each child runs
the collector of the kind of its target (an extension's first), under
the identity of the parent (6c). A target whose kind has no collector is
reported as a row of its own that failed (the job is `partial` if
others were read); a kind without `collect-crypto` is refused when the
inventory is submitted, as for any command. With no targets
given, the inventory reads every registered target that has a
collector.

## Rules

* A rule id is provider-qualified: `core.cert-expired`,
`core.tls-protocol-old`, `datapower.kemalgs-tls12-down`.
* A core rule reads only normalized records, and runs on every
snapshot. A product rule declares the kinds it applies to and may read
the native records; it lives in its plugin and registers through the
manifest (`rule_packs=`).
* The packs (`baseline`, `pqc`, `cnsa`, `mast`) stay, with the
qualified ids. Exceptions store the qualified id.
* A fact that is unknown is never treated as bad. A rule that needs a
fact that is missing raises one `info` finding for each asset, which
names the missing facts and why they are missing. A fact that is
`not collected` on purpose (the algorithm of a key file of a Linux host, which is not read in 4.0)
raises nothing; it shows only in the snapshot. A missing-fact finding
never counts against the posture as a failure.

## The probe

The probe stays in core. For every kind, it probes the
`crypto_endpoints` of the newest snapshot of the target, and the
management ports from the endpoints of the kind (step 4).

## The exporter

The CBOM, the spreadsheets and the CSV read only the normalized
records, so the same exporter writes the DataPower and the Linux
inventories. `mast:class` and `mast:domain` stay as properties, from the
native records, when they exist.

## Migration

Old snapshots are not converted: the new schema is authoritative from
4.0. The core migration of 8a adds the new tables and columns. The one
of 8c drops `crypto_objects`, `crypto_certs`, `crypto_files` and
`crypto_edges`, and deletes the snapshots that have no normalized
records, with their findings. The exceptions stay (decided while 8c
was built). That migration cannot be undone: a downgrade past it gives
empty crypto tables. This is accepted for the
jump from 3.x to 4.0 only; the migrations of the 4.x line keep working
in both directions.

## Order of the work

1. 8a: the normalized tables, the writer and its validation, and the
DataPower collector writing both layers (the old tables kept until the
rules move).
2. 8b: the rules on normalized records, the qualified ids, product
rules in the plugin; the exporter on normalized records.
3. 8c: drop the older DataPower tables; move the generic code from
`mast_datapower.crypto` to `mast.crypto`.
4. Step 10 then adds the Linux collector, and its fixtures prove the
"Done when".

## Status of 8a

Built (core migration `0002`):

* `mast.crypto.records`: `Collected` and its records (pydantic), checked
when made: unique asset keys, details that name an asset of their role,
relations and endpoints that name assets that are there, and the known
roles, states, relations, sources and reasons of missing facts.
* `mast.crypto.models`: `crypto_assets` (with `native_class` and
`native`), `crypto_certificates`, `crypto_keys`, `crypto_tls`,
`crypto_endpoints` and `crypto_relations`. `crypto_snapshots` gains
`kind`, `collector`, `collector_version`, `completeness`, `started_at`
and `facts`; `appliance_id` becomes `target_id` in 8c, with the code
that reads it. A snapshot's `problems` are `{scope, object, reason}`.
* `mast.crypto.writer.write`: one snapshot in one transaction, `failed`
with an error, `partial` with problems, else `complete`. Its `also`
hook lets the DataPower collector keep its older records in the same
transaction until 8c.
* `mast_datapower.crypto.normalize`: the records of DataPower.
`CryptoProfile` is a `tls-server`, and an `SSLProxyProfile` a
`tls-client` if its direction is `forward`. `SecureBackupMode` is a
setting, not an asset; only the older tables keep it. The TLS facts are
read for `SSLServerProfile` and `SSLClientProfile`: protocols, cipher
suites in IANA names, and the groups that `pqc.effective_groups`
gives (`classical` stands for every classical group); the signature
algorithms are `unsupported`. An `SSLSNIServerProfile` has its own
protocols; its cipher suites, groups and client authentication are
`not collected`, since they are those of the server profiles that it
maps. A key takes its algorithm and size from
the certificate that an identity pairs it with; a key that no identity
pairs is `unavailable`. A snapshot's `collected_at` is now when the
collection ended; `started_at` is when it began.

The rules, pages and exporter still read the older tables (8b).

## Status of 8b (the rules)

Built (core migration `0003`):

* `mast.crypto.rules`: the framework, from `mast_datapower.crypto.rules`.
A rule id is `provider.name`; `rule(..., kinds=, needs=)`; a plugin's
`Manifest.rule_packs` names its modules, and `load()` refuses a rule
whose id does not start with its provider. `advice(rule_id, kinds)`
lets a plugin change a core rule's remediation (or message) for its
kinds, or drop the finding (`False`) where it does not apply to the
product. The `View` has the normalized records for the core rules,
and the older DataPower tables for the DataPower rules until 8c.
* The core rules (`baseline`, `pqc`, `cnsa`, `selfcheck`, `facts`) read
only the normalized records; a test checks that their modules name no
native record. `core.facts-missing` gives one `info` finding for each
asset whose missing facts (`unsupported` or `unavailable`) a rule that
is on `needs`.
* The DataPower rules (`mast_datapower.crypto.rules.datapower`):
plaintext passwords, unused files, not saved, the old protocols of a
`CryptoProfile`, `KEMAlgs` preview names, firmware, profiles down, the
probe mismatch and the legacy proxy profile; and its advice on the core
rules (`Protocols`, `KEMAlgs`, firmware levels, `IgnoreExpiration`, no
TLS 1.3 finding on a firmware without it).
* An identity `presents` its certificate (and `contains` its key and CA
certificates), so a rule can tell the certificate it presents. An
object only in the saved configuration is a `disabled` asset.
* A finding has `asset_id` and, while the pages read them, `object_id`.
Migration `0003` qualifies the rule ids of the findings and exceptions
(and its downgrade takes them back); `crypto.conf` and
`mast crypto exception-add` still take the earlier ids
(`mast.crypto.rules.ALIASES`).

## Status of 8b (the exporter)

Built: `mast.crypto.export` (it was `mast_datapower.crypto.export`)
reads only the normalized records, and of a native record only its
class (`mast:class`). The scope of an asset is named by its kind
(`mast.plugins.Kind.scope`: `domain` for DataPower, `mast:domain`), so
core needs no DataPower name. To keep what the export had:

* The normalizer makes an asset of each object that the configuration
names but does not have (a built-in `system-default`), in the state
`unknown` with the reason `not in the configuration`, and links it.
* Every object that names a file (an AAA policy with an LTPA key) uses
it (`uses`; a certificate or a key is `stored-in` it), so that a file
is `mast:unused` only when nothing uses it. A file whose users were
not read has `users` missing, and is not called unused.

What the export no longer has, because it is in a native record only:
the admin state and `saved` (the state says it), the plaintext password
of a key (its finding says it), and the size and date of a file. Only
snapshots with normalized records (collected with 4.0) are exported.

## Status of 8b (the pages)

Built: the Crypto page (`mast.crypto.page`, `crypto.js`) and
the nearest expiry of `posture.summary` (the Appliances page) read the
normalized records. One asset is `GET /api/v1/crypto/assets/<id>` (was
`/objects/<id>`). An asset shows its role, its state and its reason
(which says what `running` and `saved` said), its TLS facts and its
missing facts; its native record is shown as it is, as the
configuration. The PQC readiness counts the TLS profiles whose groups
are known, a hybrid one by a hybrid group, a down one by its state; the
firmware support still comes from the snapshot's firmware. The history
compares the state, the native record, the certificate and the TLS
facts of each asset (not the files, as before).

With this, 8b is done: what still reads the older tables is the
DataPower rules (`View.objects`, until 8c) and the `object_id` of a
finding.

## Status of 8c, part 1 (the older tables go)

Built (core migration `0004`):

* The DataPower rules read the native records of the assets
(`mast_datapower.crypto.rules.native.Native`): an object is an asset
whose native record has `running` (the ones the collector read, not
those it made for what the configuration names but does not have, nor
for an object that only names a file); its links are the relations, by
`via`; a file's users are the assets linked to it, or not known if its
`users` are missing. `View` keeps only the normalized records, with
`vias` (the `via` of each relation); a `Finding` on a native object
takes its asset.
* The probe finds its listeners in `crypto_endpoints` and the
relations; the collector writes only the normalized records (the
writer has no `also` hook).
* Migration `0004` deletes the snapshots that have no normalized
records, with their findings, drops `crypto_findings.object_id` and the
tables `crypto_objects`, `crypto_certs`, `crypto_files` and
`crypto_edges`. It cannot be undone: the downgrade makes them again,
empty. The exceptions are kept, not deleted as the migration section
said (Cliff, 2026-11-29): they are patterns that match the findings of
the new snapshots, and their ids were qualified by `0003`.

## Status of 8c, part 2 (target_id, the models in core)

Built (core migration `0005`, which can be undone): `appliance_id` of
`crypto_snapshots` and `crypto_probe_results` is `target_id`, with its
index (`ix_..._target_at`) and foreign key; the code, the probe results
(`target_id`) and `posture.latest_snapshots(session, target_ids)`
follow. `CryptoSnapshot`, `CryptoFinding`, `CryptoException` and
`CryptoProbeResult` are in `mast.crypto.models`;
`mast_datapower.crypto.models` keeps only DataPower's certificate cache
(`crypto_cert_cache`) and how the certificates were read.

## Status of 8c, part 3 (the collector interface)

Built: `mast.plugins.Collector` and `Manifest.collectors`, checked with
the manifest (a name and a command of the provider, a tuple of kinds,
`params` as `module:function`); `plugins.collector_of(kind)` (the
nearest kind wins). `mast crypto inventory` is core's
(`mast.crypto.inventory`): its options are `targets` and `scopes`
(`appliances` and `domains` are still read, for the schedules of 3.x),
and each row is what the child kept: its job, its snapshot, the
completeness and the numbers of assets and findings.
`datapower.collect-crypto` is DataPower's collector command, and
`mast_datapower.crypto.inventory.child_params` makes its parameters.

## Status of 8c, part 4 (the posture and the probe in core)

Built: `mast.crypto.posture` (the findings, the score, the exceptions),
`mast.crypto.probe` and `mast.crypto.suites` (the names of the cipher
suites) are in core, and `mast.crypto.certificates.parse` reads a
certificate for the collectors and the probe (DataPower adds the key
algorithm of its `CertificateDetails`). The probe takes the TLS
endpoints of the kind at the ports of the registry (the XML management
interface of DataPower), and the listeners of the snapshot from
`Collector.ports` of the kind's collector, or else every endpoint of a
listener with a TLS server. DataPower's `ports`
(`mast_datapower.crypto.ports`) keeps its knowledge: the listeners of a
server-side profile, the management services, the WebGUI, and the
ports of the registry behind NAT. With no targets, the probe reads
every registered target that has a collector.

## Status of 8c, part 5 (the Crypto page in core)

Built: the Crypto page is core's (`mast.crypto.page`, with its script,
style and template), listed in `CORE_PAGES`, for every registered
target that has a collector; its text says "target". The PQC readiness
counts the hybrid groups of core (`mast.crypto.rules.pqc.HYBRID`); what
the software of a target can do comes from `Collector.support`, a
level of `SUPPORT_LEVELS` and its text: DataPower's
(`mast_datapower.crypto.pqc.support`) reads its firmware. A kind without
it is "not known". `mast_datapower.crypto.rules` re-exports nothing of
core any more.

8c is done: core imports nothing of `mast_datapower.crypto`.

## Decisions

The answers of the review (2026-11-29):

1. **Roles.** A `CryptoIdentCred` is an `identity`; a `CryptoValCred` and
a Linux CA bundle are a `trust-store`. There is no `credential` role.
2. **Native records.** Core has the tables, since the same primitives
apply to most targets. The native record is two columns of an asset,
not a table; there are no plugin tables for the inventory.
3. **Old snapshots.** Not converted. They, their findings and the
exceptions are dropped; the migration cannot be undone.
4. **Unknown facts.** One `info` finding for each asset that a rule
cannot judge; nothing for facts that are `not collected` on purpose;
never a failure of the posture.
5. **The probe.** Stays in core, on `crypto_endpoints` and the
endpoints of the kind.
