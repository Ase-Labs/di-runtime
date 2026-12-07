# Migrating a DI-RUNTIME 0.1.0 state directory

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

```powershell
di-runtime --state-dir D:\DigitalIndividual\state migrate --dry-run
di-runtime --state-dir D:\DigitalIndividual\state migrate
```

A consistent backup is taken with SQLite's own backup API before anything changes, and
its path is printed. Each of the six schema steps runs inside its own exclusive
transaction.

## What is preserved exactly

- `identity_root_id`, `continuation_id`, `lineage_id`, `habitat_incarnation_id`
- `genesis_hash`, and therefore the root still verifies against the value it was born
  with
- every runtime epoch number and its termination class
- every stored `ContinuityTime`, byte for byte, including its floating point
  `monotonic_time`
- the logical sequence counter, which resumes at `legacy + 1` so that no new event can
  occupy a position the old store already used

## What is deliberately not done

Schema version 1 has no ledger. There is therefore no honest way to produce the ledger
events that "would have been" written for its past runtime epochs, and fabricating them
would create a chain of hashes attesting to facts that were never recorded that way.

The migration records **one** event whose meaning is narrow and true:

```json
{
  "source_runtime_version": "DI-RUNTIME 0.1.0",
  "source_schema_version": 1,
  "legacy_logical_sequence": 6,
  "tables": { "...": { "columns": [...], "rows": [...], "rows_sha256": "..." } },
  "invented_history": false,
  "note": "Rows captured verbatim from a schema version 1 store at migration time. No ledger event was reconstructed for any past runtime epoch, because schema version 1 recorded none."
}
```

`tests/integration/test_migration_from_0_1_0.py` asserts that no `IDENTITY_GENESIS`, no
`RUNTIME_EPOCH_OPENED` and no `RUNTIME_EPOCH_FINALIZED` event exists after a migration.

## Why the legacy rows travel as opaque text

A 0.1.0 `ContinuityTime` contains `"monotonic_time": 1603.709720941`, a float.
DI-CANONICAL-JSON-1 rejects floats, so re-encoding the value is impossible and rounding
it would be rewriting a recorded fact.

The importer therefore carries every JSON column as the exact string SQLite returned,
and the projection hashing treats all JSON columns as opaque strings. The rows are
hashable, byte-exact and never touched. New records written after the migration use
`monotonic_ns` as an integer.

## Verifying afterwards

```powershell
di-runtime --state-dir D:\DigitalIndividual\state verify
```

This walks the whole chain, rebuilds every projection from the ledger and compares three
values. A migrated store passes it, which is what makes the claim "the migration
preserved historical meaning" checkable rather than asserted.

## Rolling back

Stop the runtime, delete the state directory and copy the pre-migration backup back into
place. It is a passive backup of the same continuation: restoring it resumes the same
individual at the 0.1.0 schema, and grants no writer authority until something boots it.
