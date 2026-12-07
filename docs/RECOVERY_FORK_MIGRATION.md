# Recovery, backup, fork and habitat migration

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

The three operations below all involve a second location on disk, and only one of them
creates a second individual. Confusing them is the failure the plan warns about most
explicitly.

| Operation | ContinuationID | Writer authority | Result |
|---|---|---|---|
| copy the directory | same | not granted | a second **embodiment** of one individual — dangerous if both run |
| restore a passive backup | same | must be re-acquired | the same individual resumed at an earlier point |
| `fork activate` | **new** | own, independent | a second **individual** with recorded shared ancestry |
| `migrate-habitat` | same | same | the same individual, somewhere else |

---

## Startup recovery

Every boot answers four questions before the runtime acts normally:

1. **Is the history intact?** The chain is walked and every hash recomputed.
2. **Do the projections still follow from it?** They are rebuilt and compared.
3. **Did any effect's outcome remain unestablished?** The journal is classified, and an
   unknown outcome is never promoted to a known one.
4. **Did the placement change in a way that could mean two copies are running?**

Verdicts:

| Verdict | When | Consequence |
|---|---|---|
| `CLEAN` | nothing found | proceed as `ACTIVE` |
| `RECOVERED` | only informational findings | proceed as `ACTIVE` |
| `SAFE_HOLD_REQUIRED` | any unknown or partial effect | lifecycle becomes `SAFE_HOLD` |
| `INTEGRITY_FAILURE` | chain broken or projection diverged | **nothing is written** |

The last one matters: recovery refuses to append to a ledger it has just found broken,
because extending a chain that no longer verifies would destroy the evidence of what
went wrong. The finding is returned instead.

---

## Checkpoints

A checkpoint names one exact position: "through logical sequence N, the ledger head was
H and the projected state hashed to S". It is a claim that can be checked later, not a
copy of anything. `checkpoint verify` recomputes its hash, re-derives the state head from
the stored manifest and confirms the ledger head against the event at that sequence.

Creating a checkpoint is itself a recorded event, so a second checkpoint necessarily
describes a later position.

---

## Passive backups

A consistent copy via SQLite's backup API, plus the protected directory, plus the
artifact directory, plus a hashed file manifest and a `RESTORE_NOTICE.txt`.

The signing key is **excluded by default**. Credentials are bound to a lease generation
that a restore cannot inherit, so nothing is lost by leaving the key behind, and copying
long-lived key material into every archive would be the more dangerous default.
`--include-secrets` opts in.

### Restoring

```powershell
di-runtime backup restore D:\...\backups\backup-seq56-... --into D:\DigitalIndividual\restored
di-runtime --state-dir D:\DigitalIndividual\restored boot
```

The restored copy resumes the **same** continuation. It creates no continuation record,
no lineage entry and no fork record, and it must acquire its own writer lease. Its first
boot records a `BACKUP_RESTORED` event saying where it resumed from, with
`created_new_continuation: false`.

The restore marks the copy so its first boot knows what it is. Every process fingerprint
and lease holder inside it describes a process on the machine the backup came from, so
probing those pids on the new host would be meaningless — a matching pid there belongs
to an unrelated program. Restoring is itself the operator's statement that the original
is not running, which the restore notice spells out.

### The danger the runtime cannot undo

Running a restored copy while the original is still running produces two embodiments of
one continuation writing two divergent histories. That is not a fork and cannot be
reconciled afterwards.

The runtime detects the conditions that make it likely — it reports
`STATE_DIRECTORY_RELOCATED` when a store is opened somewhere other than where it last
ran — and says what to do instead. It cannot prevent an operator from starting both.

---

## Fork activation

```powershell
di-runtime fork plan
di-runtime fork activate --into D:\DigitalIndividual\child --habitat-id child-workstation
```

`plan` creates nothing at all. `activate` writes a genuinely separate individual:

- a new `ContinuationID` with `parent_continuation_id` set
- a new lineage with `parent_lineage_id`, `ancestry_refs` and
  `shared_history_until_sequence`
- the **same** `IdentityRoot`, copied verbatim: shared genealogical origin
- its own ledger, starting at sequence 1 with `LEDGER_INITIALIZED(origin=FORK)` and
  `CONTINUATION_FORKED(role=CHILD_ORIGIN)`
- a `RuntimeEpochRecord` for epoch 1, already finalized: the child was created inside
  the parent's process, it was not yet running
- **no capability policy**. Authority is never inherited across a fork; an operator must
  grant the child its own.

The parent records `CONTINUATION_FORKED(role=PARENT_RECORD)` in its own biography and is
otherwise unaffected. From that moment the two histories are independent and nothing is
synchronised between them.

---

## Habitat migration

```powershell
di-runtime migrate-habitat --to-habitat workstation-b
```

The `ContinuationID`, the lineage and the whole ledger stay. One
`HabitatIncarnationRecord` is ended with a `migration_record_id`, another begins, and the
continuity head points at the new one. No continuation record and no fork record is
created.

A credential bound to the previous habitat incarnation stops verifying immediately,
which is the intended behaviour: execution authority does not survive a change of
habitat.
