# MAST 4.0 step 8: the crypto framework in core (proposal)

Status: **proposal, for review**. Nothing here is built yet. It turns
step 8 of `mast-4.0.md` into a data model, interfaces and a migration
path, and lists the questions that need an answer first. Steps 6c, 7
and the removal of `git-deploy` (step 9) are built; this step was not,
because the shape of the inventory is a design decision, not a
mechanical one.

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
| `private-key` | `CryptoKey` | (not collected in 4.0) |
| `secret-key` | `CryptoSSKey` | |
| `credential` | `CryptoIdentCred`, `CryptoValCred` | a trust store (CA bundle) |
| `password` | `PasswordAlias` (name only) | |
| `tls-server` | `SSLServerProfile` | an explicit TLS endpoint |
| `tls-client` | `SSLClientProfile` | |
| `listener` | a front side handler, a management service | an explicit TLS endpoint |
| `service` | a gateway, a proxy | |
| `file` | a file of `cert:`, `pubcert:`, `sharedcert:` | a certificate source |

Each asset has a `scope` (the DataPower domain, or `""`), a `name`, a
`state` (`enabled`, `disabled`, `up`, `down`, `unknown`) and the reason
of a state that is not `up`, and `native_id`, the row of the collector's
own record. Facts carry their **source**: `configured` (read from the
configuration) or `observed` (seen on the wire by the probe). An unknown
fact is `NULL` with a `facts_missing` list that says which and why
(`unsupported`, `unavailable`, `not collected`), so that a rule can tell
"no" from "not known".

Details by role, one table each, so that the columns mean one thing:

* `crypto_certs`: as now, keyed by asset (SHA-256, subject, issuer,
serial, signature and key algorithm, key size or curve, validity, SANs,
self-signed).
* `crypto_keys`: algorithm, size or curve, where it lives (`file`,
`hsm`, `unknown`), and the certificate whose public key it is, if known.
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
identity), `trusts` (a profile validates with a credential), `contains`
(a credential holds certificates), `signs` (an issuer), `stored-in` (a
certificate in a file). `via` (the native element, `Idcred`) stays as
native detail.

### Native records

`crypto_native`: one row for each native object: `asset_id`, `class`,
`attrs` (sanitized, as `crypto_objects.attrs` is now), `running` and
`saved`. The DataPower rules and pages use it; core does not.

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
validates it, sets `completeness`, writes it in one transaction, runs
the rules, and keeps the native rows. A collector never writes the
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
qualified ids. Exceptions store the qualified id; the migration
renames the ids of existing exceptions and findings.
* A finding about a fact that is unknown is not raised as if the fact
were bad: such a rule yields an `info` finding that the fact is
missing, at most.

## The exporter

The CBOM, the spreadsheets and the CSV read only the normalized
records, so the same exporter writes the DataPower and the Linux
inventories. `mast:class` and `mast:domain` stay as properties, from the
native records, when they exist.

## Migration

One core migration (`0002`) adds the new tables and columns and
converts the snapshots that exist: each `crypto_objects` row becomes an
asset with the role of its class (the table above, kept in the
migration, not imported from the plugin), plus a native row with its
`attrs`; edges become relations of the type that their `via` gives.
`crypto_objects` and `crypto_edges` are dropped after it. The downgrade
does the reverse for DataPower snapshots. The rule ids of findings and
exceptions are renamed.

The models of the native records of DataPower stay in core in 4.0, as
one generic table (`crypto_native`), so that the DataPower plugin needs
no tables of its own for the inventory.

## Order of the work

1. 8a: the normalized tables, the writer and its validation, and the
DataPower collector writing both layers (the old tables kept until the
rules move).
2. 8b: the rules on normalized records, the qualified ids, product
rules in the plugin; the exporter on normalized records.
3. 8c: drop `crypto_objects` and `crypto_edges`; move the generic code
from `mast.datapower.crypto` to `mast.crypto`.
4. Step 10 then adds the Linux collector, and its fixtures prove the
"Done when".

## Questions for the review

1. **Roles.** Is the list of roles right, and is a DataPower
`CryptoIdentCred` a `credential` (as above) or an identity of its own
(a key and a certificate that are presented together)?
2. **Native table.** One generic `crypto_native` table in core (as
above), or the DataPower plugin owns tables of its own for its native
records (step 7 lets it)?
3. **Old snapshots.** Convert them (as above), or keep them readable in
the old tables until retention removes them (400 days by default)?
4. **Unknown facts.** Is an `info` finding for a missing fact wanted, or
should a missing fact only show in the snapshot, not in the posture?
5. **The probe.** Keep it in core, reading `crypto_endpoints` of the
newest snapshot for every kind, with the kind's endpoints (step 4) for
the management ports?
