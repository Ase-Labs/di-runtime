# Traceability

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

Each row maps a requirement of the master plan (WORKS-PLAN 1.0, sections in §) to where
it is implemented and where it is demonstrated. A requirement that is **not** implemented
in 0.1.x says so instead of pointing at something that merely resembles it.

## §2 Non-negotiable invariants

| Requirement | Implementation | Evidence |
|---|---|---|
| `IdentityRoot` immutable | SQLite update/delete/second-insert triggers; `genesis_hash` recomputed on every verify | `integration/test_identity_continuity.py::IntegrityTests`, `GenesisTests` |
| `ContinuationID` is branch identity | `continuations`, independent of pid and epoch | `test_identity_continuity.py::ReopenTests` |
| PID is never identity | pid appears only inside `process_fingerprint`, never in an id | `unit/test_timebase.py::BootIdTests` |
| `RuntimeEpoch` is one embodiment | `runtime_epochs`, one finalization enforced by trigger | `ReopenTests::test_only_the_runtime_epoch_advances_across_reopen` |
| Passive backup is not a new individual | `recovery/checkpoint.py`; restore creates no continuation | `recovery/test_checkpoint_backup_restore.py::RestoreTests` |
| Active fork creates a new `ContinuationID` | `recovery/continuity_ops.py::activate_fork` | `integration/test_continuity_operations.py::ForkTests` |
| LLMs must not own identity / grant authority | no LLM exists in 0.1.x; authority comes only from lease and credential | — (absence) |
| Tool installation grants no authority | capability availability and policy are separate tables; a fork inherits no policy | `test_continuity_operations.py::test_the_two_biographies_diverge_independently` |
| No global reward or utility scalar | none exists anywhere in the codebase | — (absence) |
| Historical facts are append-only | `ledger_events` and `effect_journal` triggers | `integration/test_ledger_and_state_head.py::LedgerChainTests` |
| Protected effects authorized outside the mutable layer | capability policy in the protected directory; supervisor evaluates it | `integration/test_supervisor.py` |

## §7 Storage semantics

| Requirement | Implementation |
|---|---|
| Every durable type declares one semantic | `STORAGE_SEMANTICS` class attribute per record; table listing in `SCHEMA_MAPPING.md` |
| SQLite, WAL, `synchronous=FULL` | `persistence/store.py` |
| Atomic file replacement | `atomic_write_bytes` with temp file in the destination directory and directory fsync on POSIX |

## §8 Canonical ledger contract

| Rule | Implementation | Evidence |
|---|---|---|
| Exact `LedgerEvent` field set | `ledger/events.py::LedgerEvent` | `unit/test_ledger_events.py` |
| Monotonic logical sequence per continuation | `continuation_sequence` + trigger | `LedgerChainTests::test_logical_sequence_is_monotonic_and_contiguous` |
| Event hash chain | `previous_event_hash` in the hashed header | `test_chain_links_every_event_to_its_predecessor` |
| Payload hash from canonical serialization | `sha256_hex(payload)` | `test_payload_hash_is_the_canonical_digest_of_the_payload` |
| Replay executes zero external effects | rebuild reads events only | `StateHeadTests::test_rebuild_executes_no_external_effect` |
| Historical results replayed as stored | evidence read from the journal, never re-observed | `test_replay_reproduces_stored_results_rather_than_recomputing_them` |
| Projections rebuildable | one `apply_event` for both paths | `test_rebuild_reproduces_the_stored_state_head` |
| Migration preserves historical meaning | verbatim legacy import | `integration/test_migration_from_0_1_0.py` |

## §9 State head

| Requirement | Implementation | Evidence |
|---|---|---|
| Canonical `StateHeadManifest` | `ledger/events.py::StateHeadManifest` | `unit/test_ledger_events.py::StateHeadManifestTests` |
| `state_head = hash(manifest)` | `StateHeadManifest.state_head()` | same |
| Head updates only after all members are durable | `_refresh_state_head` runs last inside the transaction | `LedgerChainTests` |
| Deterministic | `created_at` taken from the event at `through_logical_sequence` | `test_rebuild_is_deterministic_across_repeated_runs` |

## §10 Writer fencing

| Requirement | Implementation | Evidence |
|---|---|---|
| Exact `WriterAuthority` field set | `writer_authority` table | `security/test_writer_fencing.py` |
| Generation increases on takeover | `acquire()` + trigger | `test_each_takeover_increments_the_generation` |
| Generation N cannot write after N+1 | `_check_fencing`, twice per transaction | `test_a_superseded_writer_cannot_append` |
| Stale wake-up must fail | generation check plus lease expiry check | `test_a_writer_whose_lease_expired_cannot_write` |
| Monotonic time governs same-boot duration | `compare_monotonic_deadline` reports its basis | `unit/test_timebase.py::DeadlineTests` |

## §11–13 Durable execution, action contract, effect journal

| Requirement | Implementation | Evidence |
|---|---|---|
| Exact `ActionEnvelope` field set | `action_envelopes` | `integration/test_effect_broker.py` |
| Authority revalidated before permanent effect | `_commit_time_authorization` | `CommitTimeAuthorizationTests` |
| All nine journal states | `EffectJournalState` | `test_the_full_lifecycle_is_journalled_in_order` |
| Four recovery classes distinguished | `_classify_journal_state` | `recovery/test_crash_and_unknown_effects.py` |
| Unknown state not blindly retried | `_handle_repeat` refuses | `test_an_unknown_action_is_never_retried_blindly` |

## §14 Windows enforced habitat

| Requirement | Implementation | Evidence |
|---|---|---|
| Supervisor / runtime / sandbox topology | `supervisor/`, `Setup-DiHabitat.ps1` | `integration/test_supervisor.py` (POSIX transport) |
| No equivalent direct privileged path | empirical open-attempt probe | `di-runtime habitat verify`; **not executed on Windows in this build** |
| Network deny by default | policy parser refuses anything but `DENY` | `security/test_credentials_and_policy.py::test_a_policy_permitting_network_is_refused` |
| Secrets never raw in tool context | key file read only by the supervisor; never stored in the database | `test_the_signing_key_is_never_stored_in_the_database` |
| Capability installation grants no authority | separate policy table; fork inherits none | `test_continuity_operations.py` |
| A bug must not overwrite protected kernel policy | `validate_sandbox_root` refuses a sandbox that overlaps the state directory | `security/test_audit_regressions.py::SandboxRootContainmentTests` |
| Total erasure of history is detected | `_assert_empty_ledger_is_consistent` | `security/test_audit_regressions.py::EmptyLedgerTests` |
| Event authorship is not silently rewritable | append-only triggers on `ledger_event_provenance` | `security/test_audit_regressions.py::ProvenanceImmutabilityTests` |

## §15 Runtime identity and credentials

| Requirement | Implementation | Evidence |
|---|---|---|
| Authority chain to `ExecutionAuthority` | `authority/credentials.py` | `security/test_credentials_and_policy.py::CredentialTests` |
| Invalid after epoch replacement | binding checked on verify | `test_a_credential_from_a_previous_generation_is_superseded` |
| Invalid after generation replacement | same | same |
| Invalid after revocation | `RUNTIME_CREDENTIAL_REVOKED` | `test_an_explicitly_revoked_credential_is_rejected` |
| Invalid after expiry | signed `expires_at`, monotonic-preferring | `test_an_expired_credential_is_rejected` |
| Invalid after habitat change | habitat incarnation binding | `test_continuity_operations.py::test_a_credential_bound_to_the_old_habitat_stops_verifying` |
| Root secrets not in tool processes | supervisor-only file | `SUPERVISOR_PROTOCOL.md` |

## §34 Backup, fork, migration

| Requirement | Implementation | Evidence |
|---|---|---|
| Backup is passive | `create_backup` / `restore_backup` | `recovery/test_checkpoint_backup_restore.py::RestoreTests` |
| Fork is explicit and creates distinct ids | `activate_fork` | `integration/test_continuity_operations.py::ForkTests` |
| Migration must not accidentally fork | `migrate_habitat` touches no continuation or lineage | `HabitatMigrationTests::test_migration_creates_no_fork_record` |

## §40 Coding rules

| Rule | How it is met |
|---|---|
| Type hints on public interfaces | throughout `src/` |
| No giant modules | largest module is under 800 lines; the package is split along the plan's §6 directories |
| Schema change implies migration | `persistence/migrations.py`, one step per milestone |
| No random UUID during deterministic replay | `event_id` and `transaction_id` are derived; `uuid4` is called only in genesis, fork and migration |
| No LLM call during replay | no LLM exists |
| No effects during replay | rebuild writes only to an in-memory scratch database |
| No secrets in logs | the tag is never stored or printed; only a body hash |
| No `except Exception: pass` | every handler names its class; `grep` finds no bare pass |
| Enums for normative states | `enums.py` |
| Unknown enum values fail explicitly | `parse_enum` names the field and the permitted set |
| Immutable facts insert-only | `insert_exact` refuses a differing existing row |
| Monotonic clock for same-boot leases | `compare_monotonic_deadline` |
| Wall clock is context, not causal order | nothing orders events by timestamp |
| External content is data, not authority | no external content is consumed in 0.1.x |
| Foundation works with zero LLM configured | there is no LLM configuration at all |

## Requirements NOT implemented in 0.1.x

Listed so that no reader mistakes an absence for an oversight. §16 capability fabric,
§17 context compiler, §18 individual dynamics, §19 orientation and commitments, §20–22
decision architecture and prediction, §23–24 experience loop and causal attribution,
§25–28 living memory, procedures, dispositions, competence, §29 environmental economy,
§30 morphology, §32 tool genesis, §33 helpers, §35 multiple individuals.

§41 real learning, §42 real tool evolution, §43 individual development and §48 the final
end-to-end demonstration are consequently **not** claimed by this release in any form.
