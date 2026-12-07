# Canonical schema mapping

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

DI-SPEC v0.6.1 allows durable metadata to be declared or inherited. This implementation
uses table-level inheritance rather than repeating `schema_name`, `schema_version` and
`storage_semantics` in every row. Schema identity is fixed by the code-to-table mapping
plus the store's `schema_version`.

| Canonical record | Table | Storage behaviour |
|---|---|---|
| `IdentityRoot` | `identity_roots` | immutable; UPDATE/DELETE/second-insert blocked by trigger |
| `ContinuationRecord` | `continuations` | immutable fact |
| `LineageRecord` | `lineages` | immutable fact |
| `HabitatIncarnationRecord` | `habitat_incarnations` | start immutable; ended once on migration |
| `RuntimeEpochRecord` | `runtime_epochs` | start immutable; exactly one finalization |
| `ContinuityHead` | `continuity_heads` | mutable projection |
| `LedgerEvent` | `ledger_events` | append-only; UPDATE and DELETE blocked by trigger |
| — (audit side-record) | `ledger_event_provenance` | who wrote an event; deliberately not part of the hashed event |
| — (derived counter) | `continuation_sequence` | strictly increasing by trigger |
| `StateHeadManifest` | `state_head_current` | mutable projection |
| `WriterAuthority` | `writer_authority` | mutable projection; generation monotonic by trigger |
| `RuntimeAttestation` | `runtime_attestations` | immutable fact |
| `RuntimeCredential` | `runtime_credentials` | body hash only; the signing tag is never stored |
| `CapabilityPolicy` | `capability_policies` | immutable rows; one active at a time |
| `ActionEnvelope` | `action_envelopes` | immutable fact; unique per idempotency key |
| effect journal entry | `effect_journal` | append-only; UPDATE and DELETE blocked by trigger |
| — (derived) | `action_states` | mutable projection of the journal |
| `HabitatEnforcementReport` | `habitat_enforcement_reports` | immutable fact |
| `CheckpointRecord` | `checkpoints` | immutable fact |
| `BackupRecord` | `backups` | immutable fact |
| `ForkRecord` | `fork_records` | immutable fact; no FK on either continuation id |
| `HabitatMigrationRecord` | `habitat_migrations` | immutable fact |
| `RecoveryReport` | `recovery_reports` | immutable fact |
| `ContinuityTime` | JSON columns | embedded value |

## Schema versions

| Version | Milestone |
|---|---|
| 1 | 0.1.0 Immutable Identity + Continuation |
| 2 | 0.1.1 Canonical Ledger + Fenced Writer |
| 3 | 0.1.2 Trusted Supervisor + Protected Persistence |
| 4 | 0.1.3 Runtime Attestation + Ephemeral Runtime Credential |
| 5 | 0.1.4 Effect Broker + Commit-Time Authorization |
| 6 | 0.1.5 Windows Enforced Habitat |
| 7 | 0.1.6 Recovery / Checkpoint / Backup / Fork / Migration Identity |

No column is ever dropped or repurposed. A later milestone adds; it does not rewrite
what an earlier one recorded.

## No REAL columns

Deliberate. Every hashed projection value must survive DI-CANONICAL-JSON-1, which
rejects floating point. Durations are `INTEGER` nanoseconds and structured values are
canonical `TEXT`. The store raises if it ever finds a `REAL` or a `BLOB` in a projected
family, rather than hashing something it cannot canonicalise.

The one exception is data imported verbatim from a 0.1.0 store, whose JSON columns
contain a float inside their text. Those columns are hashed as opaque strings and never
re-encoded, because rewriting them would be rewriting a recorded fact.

## Which tables form the hashed projection

`RECORD_FAMILIES` in `persistence/schema.py`. Excluded, with reasons:

- `ledger_events` — the source of truth, not a projection of it.
- `ledger_event_provenance` — records the pid and executable of whichever embodiment
  appended an event, which legitimately differs between the original run and a rebuild.
- `metadata`, `supervisor_sessions`, `protected_artifacts` — operational state, not
  history.
- `state_head_current` — the output.

## Which tables carry database-level immutability triggers

Four do: `identity_roots`, `ledger_events`, `effect_journal` and
`ledger_event_provenance`. On those, SQLite itself aborts an `UPDATE` or a `DELETE`, so
a bug or an injected statement cannot rewrite them through the normal store.

The remaining immutable-fact tables — `continuations`, `lineages`,
`habitat_incarnations`, `runtime_epochs`, and the 0.1.4–0.1.6 fact tables — do not,
because several of them have legitimate one-time transitions: an epoch is finalized
once, a habitat incarnation is ended once by a migration, a credential's status changes
on revocation. A blanket trigger would forbid those.

They are protected instead by two other means:

1. `insert_exact` refuses to overwrite an existing row whose content differs, so the
   application layer cannot silently replace a fact.
2. Every one of them is inside a record family covered by the state head, so any change
   made outside the runtime is detected by the live-versus-rebuilt comparison in
   `di-runtime verify`.

That is detection rather than prevention, and it is weaker than a trigger. It is named
here rather than left implicit.

### The residual limitation on `ledger_event_provenance`

This table is the only record of which lease generation and which credential authored
each event. It is append-only by trigger, but it is **not** covered by the state head
and **not** part of the hash chain, because it records the pid and executable of
whichever embodiment appended an event — values that legitimately differ between the
original run and a rebuild, and that a rebuild therefore cannot reproduce.

An attacker with direct database access who first drops the triggers can rewrite the
authorship trail without breaking chain verification. The events themselves, their
order and their content remain protected; only the record of who wrote them does not.
