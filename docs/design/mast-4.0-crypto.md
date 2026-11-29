# MAST 4.0 step 8: the crypto framework in core

Status: **design agreed, not built**. It turns step 8 of `mast-4.0.md`
into a data model, interfaces and a migration path. The answers to the
questions of the review are under [Decisions](#decisions) and are
written into the sections above them.

## Where it is now

All of the crypto inventory is in `mast.datapower.crypto` (about 6,300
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
`mast.datapower.crypto`.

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
profile can negotiate (`mast.datapower.crypto.pqc`), and writes those.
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

A plugin declares its collectors in its manifest, as it declares pages:

```python
manifest = Manifest(..., collectors=("mast.datapower.crypto.collector:collector",))
```

A collector names the kinds it collects (`kinds=("datapower",)`), its
command (`datapower.collect-crypto`, so that the permission of the
provider applies, D-step 6) and a version. The command returns a
`Collected` object (pydantic: snapshot facts, assets, details,
relations, native records and problems). Core's **snapshot writer**
validates it, sets `completeness`, writes it in one transaction, and
runs the rules. A collector never writes the
tables itself.

`mast crypto inventory` stays a parent operation with one child job for
each target, as now; each child runs the collector of the kind of its
target, under the identity of the parent (6c). A target whose kind has
no collector is reported, not skipped silently.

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
`crypto_edges`, and deletes the
snapshots that have no normalized records, with their findings and the
exceptions (nobody uses them yet). That migration cannot be undone: a
downgrade past it gives empty crypto tables. This is accepted for the
jump from 3.x to 4.0 only; the migrations of the 4.x line keep working
in both directions.

## Order of the work

1. 8a: the normalized tables, the writer and its validation, and the
DataPower collector writing both layers (the old tables kept until the
rules move).
2. 8b: the rules on normalized records, the qualified ids, product
rules in the plugin; the exporter on normalized records.
3. 8c: drop the older DataPower tables; move the generic code from
`mast.datapower.crypto` to `mast.crypto`.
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
* `mast.datapower.crypto.normalize`: the records of DataPower.
`CryptoProfile` is a `tls-server`, and an `SSLProxyProfile` a
`tls-client` if its direction is `forward`. `SecureBackupMode` is a
setting, not an asset; only the older tables keep it. The TLS facts are
read for `SSLServerProfile` and `SSLClientProfile`: protocols, cipher
suites in IANA names, and the groups that `pqc.effective_groups`
gives (`classical` stands for every classical group); the signature
algorithms are `unsupported`. A key takes its algorithm and size from
the certificate that an identity pairs it with; a key that no identity
pairs is `unavailable`. A snapshot's `collected_at` is now when the
collection ended; `started_at` is when it began.

The rules, pages and exporter still read the older tables (8b).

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
