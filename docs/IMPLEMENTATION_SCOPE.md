# DI-RUNTIME 0.1.x — Implementation Scope

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

Architecture reference: **DI-SPEC v0.6.1** · Plan: **WORKS-PLAN 1.0**
Runtime family: **0.1.x — Continuity + Enforced Habitat**, complete through 0.1.6

Each milestone below lists what it implements and what it deliberately does not claim.
A capability that is absent is absent on purpose; nothing here is a partial
implementation presented as a whole one.

---

## 0.1.1 — Canonical Ledger + Fenced Writer

**Implemented**

1. `DI-CANONICAL-JSON-1` as a hand-written encoder with explicit rejection of every
   non-canonical value. Floating point is refused outright; all durations are integer
   nanoseconds. Specified in `CANONICAL_JSON.md`.
2. `LedgerEvent` with the full field set of the plan's §8, append-only in SQLite by
   trigger as well as by convention.
3. Monotonic, contiguous `logical_sequence` per continuation, enforced by a trigger that
   refuses any non-increasing update.
4. Hash chain: `payload_hash` over the canonical payload, `event_hash` over the header
   including `previous_event_hash`.
5. Derived, non-random `event_id` and `transaction_id`.
6. `StateHeadManifest` and `state_head = sha256(canonical manifest)`, whose `created_at`
   is taken from the event at `through_logical_sequence` so that a rebuild reproduces it.
7. Full projection rebuild into a scratch database using the same handlers as the live
   append path, comparing three values: rebuilt, recorded, and live.
8. `WriterAuthority` with monotonic `lease_generation`, takeover, renewal, release,
   revocation and stale-write refusal. Specified in `WRITER_FENCING.md`.
9. Migration from schema version 1 without inventing history. Specified in
   `MIGRATION_0_1_0.md`.
10. Tamper detection for a modified payload, a modified header, a missing event, a
    broken chain link, an altered projection row and a deleted bound artifact.

**Not claimed**

- No LLM, no cognition, no decision engine, no learning, no capability invention.
- Replay executes no effects, and this release contains no stored cognitive result for
  replay to reproduce, because no cognitive provider exists yet.

---

## 0.1.2 — Trusted Supervisor + Protected Persistence

**Implemented**

1. A supervisor process that is the only one to open the protected database, read the
   signing key, evaluate the capability policy and perform brokered effects.
2. A narrow, semantic IPC surface. There is no "append this event" and no "run this
   SQL"; the operations are the ones the individual actually performs. Specified in
   `SUPERVISOR_PROTOCOL.md`.
3. Length-prefixed `DI-CANONICAL-JSON-1` frames, so a frame has exactly one byte
   representation.
4. Transports that can restrict which local account connects: a Unix domain socket at
   mode 0600 on POSIX, a named pipe with an explicit security descriptor on Windows.
5. Atomic file replacement for everything written outside the database, with directory
   fsync on POSIX.
6. WAL journalling with `synchronous=FULL` for protected commits, and a continuity head
   that advances only after every member of its transaction is durable.

**Not claimed**

- The process split becomes an **enforced** boundary only when the operating system is
  told about it. Running both under one account leaves it architectural. The habitat
  report says which of the two is the case, empirically, rather than assuming.
- The Windows named pipe transport was not executed during the build of this release;
  see `BUILD_REPORT.md` and `di-runtime selftest`.

---

## 0.1.3 — Runtime Attestation + Ephemeral Runtime Credential

**Implemented**

1. The authority chain `IdentityRoot → ContinuationID → RuntimeEpoch →
   RuntimeCredential → ExecutionAuthority`.
2. HMAC-SHA256 credentials over the canonical credential body, signed with a root secret
   that lives only in the protected directory at mode 0600.
3. Binding to epoch, lease generation, boot and habitat incarnation, so a credential
   stops being valid when any of them changes, without anything having to remember to
   revoke it.
4. All five invalidation paths of the plan's §15: epoch replacement, lease-generation
   replacement, revocation, expiry, incompatible habitat change.
5. Scoped authority (`LEDGER_APPEND`, `EFFECT_REQUEST`, `STATE_READ`, `CHECKPOINT`,
   `BACKUP`), checked per operation.
6. `RuntimeAttestation` recording the runtime's own code fingerprint and environment per
   epoch, with a `RECORD_ONLY` and a `STRICT_CODE_MATCH` policy.

**Not claimed**

- The database stores a credential's body hash, never its tag. Reading every row of
  `runtime_credentials` does not let anyone mint a credential.
- Attestation is a change detector, not a security boundary. A process that can rewrite
  the source can also rewrite the function that fingerprints it. This is stated in the
  code, not glossed over.
- No TPM, no measured boot, no code signing.

---

## 0.1.4 — Effect Broker + Commit-Time Authorization

**Implemented**

1. `ActionEnvelope` with the full field set of the plan's §12.
2. The capability policy broker: operator-owned data in the protected directory, with no
   implicit allow. Installing a capability grants no authority.
3. The complete lifecycle: request → pre-authorization → preparation → **commit-time
   authorization** → effect → evidence → outcome → reconciliation.
4. Durable `EFFECT_STARTED` **before** the effect is attempted, which is what makes a
   crash below it recoverable as unknown rather than mistaken for "never started".
5. All nine journal states of the plan's §13, append-only by trigger.
6. Idempotency keys, with a repeat refused for any action not fully reconciled.
7. Precondition fingerprints, re-observed at the commit point.
8. Recovery classification into `DEFINITELY_NO_EFFECT`, `CONFIRMED_EFFECT`,
   `PARTIAL_EFFECT` and `UNKNOWN_EFFECT_STATE`, with no blind retry of the last.
9. One real effect family: bounded local filesystem mutation inside a policy-declared
   sandbox, with path escape refused after resolution so that `..`, absolute paths and
   symlinks are all caught by one check.

**Not claimed**

- `decision_id` and `prediction_refs` exist in the envelope because the record contract
  defines them, and are normally empty. There is no decision engine and no prediction
  record in 0.1.x. The fields are carried, not faked, and the request event says so.
- Process execution, network mutation, GUI mutation, external API mutation, credential
  use as an effect class and device interaction are **not** implemented. A policy that
  tries to grant them is refused rather than accepted and quietly ignored.
- No resource reservations. `resource_reservation_refs` is carried empty; 0.6.x owns it.

---

## 0.1.5 — Windows Enforced Habitat

**Implemented**

1. PowerShell setup that creates the directory layout, an unprivileged runtime account
   and the ACLs that deny it the protected directory, refusing to proceed if that
   account is a local administrator.
2. `ctypes` Win32 helpers with no external dependency: current account SID, security
   descriptors from SDDL, named pipe creation with that descriptor, and empirical file
   access probes.
3. A verifier that tries to **break** the claim rather than confirm it. The decisive
   property is reported `ENFORCED` only when the operating system actually refuses this
   process direct access to the protected database.
4. Seven checked properties with honest status labels: `ENFORCED`, `NOT_ENFORCED`,
   `DECLARED_ONLY`, `NOT_APPLICABLE`, `UNVERIFIED`.
5. Network denied by default and structurally: 0.1.x registers no network capability at
   all, so the denial is not merely configured.
6. A check that the effect sandbox does not overlap the state directory, so an
   authorised file write cannot reach protected state through its own capability.

**Not claimed**

- On a development machine in direct mode most properties are `NOT_ENFORCED`, and the
  report says exactly that. That is the correct answer there.
- No AppContainer, no LPAC, no restricted tokens. Those constrain what a process may
  *reach*; 0.1.x reaches nothing but its own sandbox, and they belong with 0.8.x tool
  genesis and helper delegation.
- Job Objects **are** used, from 0.1.8, but only to bound resources — memory, process
  count, CPU rate — and only on the runtime process. See `docs/RESOURCE_LIMITS.md`. They
  are not used as a security boundary, and the Windows path has not been executed.
- The Windows-specific code paths were not executed during the build of this release,
  which ran on Linux. `di-runtime selftest` produces the evidence on Windows.

---

## 0.1.6 — Recovery / Checkpoint / Backup / Fork / Migration Identity

**Implemented**

1. Checkpoints naming an exact position: through-sequence, ledger head, state head,
   manifest and a checkpoint hash, verifiable against the ledger afterwards.
2. Passive backups: a consistent copy via SQLite's backup API, a hashed file manifest, a
   `RESTORE_NOTICE.txt`, and the signing key excluded by default.
3. Restore that resumes the **same** continuation, creates no individual and grants no
   writer authority; the resumed biography records where it resumed from.
4. Explicit fork activation creating a distinct `ContinuationID` with a recorded
   `shared_history_until_sequence`, its own ledger, and no inherited capability policy.
5. Habitat migration that changes placement without touching continuation or lineage,
   and creates no fork record.
6. Startup recovery that verifies the chain, rebuilds the projections, classifies the
   effect journal, notices a relocated state directory, and refuses to append to a
   ledger it has just found broken.
7. `SAFE_HOLD` on any unknown or partial effect, rather than proceeding.

**Not claimed**

- Two embodiments of one continuation running at once cannot be reconciled afterwards.
  The runtime detects and reports the conditions that make it likely; it cannot undo it.
  This is stated in the restore notice and in the recovery finding.
- No cross-host migration protocol, no signed continuation identity between machines,
  no multi-individual negotiation. That is 0.9.x.

---

## The whole family: what is still absent

Everything from 0.2.0 onward. In particular there is no perception contract, no
self/world model, no gradient field, no concern, intent or commitment, no capability
registry, no context compiler, no LLM provider, no decision arbitration, no prediction,
no outcome or delayed outcome tracking, no causal attribution, no experience record, no
episodic store, no retrieval, no belief revision, no procedure extraction, no
disposition, no competence record, no rest consolidation, no resource economy, no
morphology change, no tool genesis, no helper delegation and no second individual.

The master plan's §48 end-to-end demonstration therefore cannot be run against this
release, and this release does not claim any part of it. What 0.1.x provides is the
substrate that demonstration will stand on.
