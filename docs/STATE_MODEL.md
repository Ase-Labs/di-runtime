# State model

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

```text
IdentityRoot                       immutable, one per store
└── ContinuationRecord             one independently developing causal branch
    └── LineageRecord              ancestry, incl. shared_history_until_sequence
        └── HabitatIncarnationRecord    one placement in one habitat
            ├── RuntimeEpochRecord #1   one running embodiment
            ├── RuntimeEpochRecord #2
            └── ...

ContinuityHead                     mutable projection: where we stand right now
WriterAuthority                    mutable projection: who may write right now
LedgerEvent[]                      the authoritative append-only history
StateHeadManifest                  deterministic hash of the whole projection
```

## Storage semantics

Every durable type declares one, as the plan's §7 requires.

| Semantics | Types |
|---|---|
| `IMMUTABLE_FACT` | `IdentityRoot`, `ContinuationRecord`, `LineageRecord`, `HabitatIncarnationRecord`, `RuntimeEpochRecord`, `LedgerEvent`, `ActionEnvelope`, effect journal entries, `CheckpointRecord`, `ForkRecord`, `HabitatMigrationRecord`, `RuntimeAttestation` |
| `MUTABLE_PROJECTION` | `ContinuityHead`, `WriterAuthority`, `state_head_current`, `action_states`, `runtime_credentials.status` |
| `EMBEDDED_VALUE` | `ContinuityTime`, deadlines, target observations |
| `EPHEMERAL` | supervisor sessions, in-memory leases and credentials |
| `REVISION_CHAIN` | none yet; beliefs, procedures and dispositions arrive in 0.5.x |

## What a restart is, and is not

```text
same IdentityRoot
+ same ContinuationID
+ same Lineage
+ same HabitatIncarnation
+ next RuntimeEpoch
+ next lease generation
= a new embodiment of the same individual
```

A restart is not a new individual. A backup restore is not a new individual. Only an
explicitly activated fork creates one, and it writes a distinct `ContinuationID` into a
separate state directory with a recorded shared ancestry.

## Runtime epoch finalization

An epoch is inserted at start with `ended_at = null` and `termination_class = null`. It
may be finalized exactly once; SQLite refuses a second finalization and refuses any
change to the start fields.

An epoch that was never finalized is recorded as `UNKNOWN` at the next reopen, not
assumed clean.

## The state head, and why one column is excluded

`state_head` is the hash of a manifest whose `record_family_heads` cover every
projection table, including `continuity_heads`, which is where `state_head` itself
lives. The column is therefore excluded from its own family snapshot, identically on the
live path and the rebuild path. Nothing else is excluded.

Verification compares three values, and each catches a different failure:

| Value | Catches |
|---|---|
| rebuilt from the ledger | a ledger that no longer produces this state |
| recorded at write time | a state head altered after the fact |
| recomputed from the live tables | a projection row edited directly in the database |
