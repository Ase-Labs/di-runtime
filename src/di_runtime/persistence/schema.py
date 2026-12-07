"""SQLite schema definitions for DI-RUNTIME 0.1.x.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Each schema version corresponds to exactly one runtime milestone, so that a store
can state precisely which milestone's guarantees it is able to offer:

===============  ==========================================================
schema version   runtime milestone
===============  ==========================================================
1                0.1.0  immutable identity and continuation
2                0.1.1  canonical ledger and fenced writer
3                0.1.2  trusted supervisor and protected persistence
4                0.1.3  runtime attestation and ephemeral credential
5                0.1.4  effect broker and commit-time authorization
6                0.1.5  windows enforced habitat
7                0.1.6  recovery, checkpoint, backup, fork, migration identity
===============  ==========================================================

No column is ever dropped or repurposed between versions. A later milestone adds
tables and columns; it never rewrites what an earlier milestone recorded.

Deliberate absence of REAL columns
----------------------------------
Every hashed projection value must survive DI-CANONICAL-JSON-1, which rejects
floating point. The schema therefore stores durations as INTEGER nanoseconds and
structured values as canonical TEXT, and no table declares a REAL column.
"""

from __future__ import annotations

from typing import Final

CURRENT_SCHEMA_VERSION: Final[int] = 8
LEGACY_0_1_0_SCHEMA_VERSION: Final[int] = 1
DB_FILENAME: Final[str] = "continuity.sqlite3"

#: Tables whose contents form the hashed projection.
#:
#: ``ledger_events`` is excluded because it is the source of truth rather than a
#: projection of it. ``ledger_event_provenance`` is excluded because it records the
#: process id and executable path of whichever embodiment appended an event, which
#: legitimately differs between the original run and a rebuild. ``metadata`` and
#: ``supervisor_sessions`` are excluded for the same reason: they hold operational
#: state, not history.
RECORD_FAMILIES: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    ("identity_roots", ("identity_root_id",)),
    ("continuations", ("continuation_id",)),
    ("lineages", ("lineage_id",)),
    ("habitat_incarnations", ("habitat_incarnation_id",)),
    ("runtime_epochs", ("continuation_id", "runtime_epoch")),
    ("continuity_heads", ("continuation_id",)),
    ("writer_authority", ("continuation_id",)),
    ("runtime_attestations", ("attestation_id",)),
    ("runtime_credentials", ("credential_id",)),
    ("capability_policies", ("policy_id",)),
    ("action_envelopes", ("action_id",)),
    ("action_states", ("action_id",)),
    ("effect_journal", ("journal_entry_id",)),
    ("habitat_enforcement_reports", ("report_id",)),
    ("checkpoints", ("checkpoint_id",)),
    ("backups", ("backup_id",)),
    ("fork_records", ("fork_record_id",)),
    ("habitat_migrations", ("migration_record_id",)),
    ("recovery_reports", ("recovery_id",)),
    ("root_envelope_revisions", ("envelope_revision_id",)),
    ("authority_expansion_proposals", ("proposal_id",)),
    ("subdelegations", ("subdelegation_id",)),
    ("operator_actions", ("operator_action_id",)),
    ("operator_holds", ("hold_id",)),
)

FAMILY_TABLE_NAMES: Final[frozenset[str]] = frozenset(name for name, _ in RECORD_FAMILIES)

#: Columns omitted from a record family snapshot, with the reason.
#:
#: ``continuity_heads.state_head`` holds the hash that is computed over the record
#: family snapshots. Including it in its own input would make the value undefined, so
#: the column is excluded on both the live and the rebuild path.
FAMILY_EXCLUDED_COLUMNS: Final[dict[str, tuple[str, ...]]] = {
    "continuity_heads": ("state_head",),
}


# ---------------------------------------------------------------------------
# version 1 - DI-RUNTIME 0.1.0
# ---------------------------------------------------------------------------

SCHEMA_V1: Final[str] = """
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS identity_roots (
    identity_root_id TEXT PRIMARY KEY,
    created_at_utc TEXT NOT NULL,
    genesis_hash TEXT NOT NULL,
    ledger_root_id TEXT NOT NULL UNIQUE,
    origin_lineage_id TEXT NOT NULL UNIQUE,
    architecture_birth_version TEXT NOT NULL,
    creator_provenance_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS continuations (
    continuation_id TEXT PRIMARY KEY,
    identity_root_id TEXT NOT NULL,
    parent_continuation_id TEXT,
    fork_record_id TEXT,
    created_at_json TEXT NOT NULL,
    status TEXT NOT NULL
        CHECK(status IN ('ACTIVE_BRANCH','DORMANT_BRANCH','MIGRATING','CLOSED')),
    FOREIGN KEY(identity_root_id) REFERENCES identity_roots(identity_root_id)
);

CREATE TABLE IF NOT EXISTS lineages (
    lineage_id TEXT PRIMARY KEY,
    identity_root_id TEXT NOT NULL,
    continuation_id TEXT NOT NULL,
    parent_lineage_id TEXT,
    fork_record_id TEXT,
    shared_history_until_sequence INTEGER,
    created_at_json TEXT NOT NULL,
    ancestry_refs_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('CURRENT','ANCESTRAL','CLOSED')),
    FOREIGN KEY(identity_root_id) REFERENCES identity_roots(identity_root_id),
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

CREATE TABLE IF NOT EXISTS habitat_incarnations (
    habitat_incarnation_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    lineage_id TEXT NOT NULL,
    habitat_id TEXT NOT NULL,
    habitat_profile_ref TEXT NOT NULL,
    started_at_json TEXT NOT NULL,
    ended_at_json TEXT,
    migration_record_id TEXT,
    status TEXT NOT NULL CHECK(status IN ('ACTIVE','ENDED','MIGRATING','ABANDONED')),
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id),
    FOREIGN KEY(lineage_id) REFERENCES lineages(lineage_id)
);

CREATE TABLE IF NOT EXISTS runtime_epochs (
    continuation_id TEXT NOT NULL,
    runtime_epoch INTEGER NOT NULL CHECK(runtime_epoch > 0),
    habitat_incarnation_id TEXT NOT NULL,
    boot_id TEXT,
    process_fingerprint_json TEXT,
    lease_generation INTEGER NOT NULL DEFAULT 0,
    started_at_json TEXT NOT NULL,
    ended_at_json TEXT,
    termination_class TEXT
        CHECK(termination_class IS NULL OR termination_class IN
              ('CLEAN','REST','CRASH','HOST_SUSPEND','OPERATOR_STOP','UNKNOWN')),
    PRIMARY KEY(continuation_id, runtime_epoch),
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id),
    FOREIGN KEY(habitat_incarnation_id)
        REFERENCES habitat_incarnations(habitat_incarnation_id)
);

CREATE TABLE IF NOT EXISTS continuity_heads (
    continuation_id TEXT PRIMARY KEY,
    identity_root_id TEXT NOT NULL,
    lineage_id TEXT NOT NULL,
    habitat_incarnation_id TEXT NOT NULL,
    runtime_epoch INTEGER NOT NULL,
    ledger_head TEXT NOT NULL,
    state_head TEXT NOT NULL,
    last_logical_sequence INTEGER NOT NULL,
    lease_generation INTEGER NOT NULL,
    lifecycle_state TEXT NOT NULL CHECK(lifecycle_state IN
        ('BOOTSTRAPPING','RECOVERING','MORNING_REORGANIZATION','ACTIVE','QUIESCENT',
         'REST_PREPARE','DORMANT','SUSPENDED','OPERATOR_PAUSED','MAINTENANCE',
         'SAFE_HOLD','TERMINATING')),
    updated_at_json TEXT NOT NULL,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id),
    FOREIGN KEY(identity_root_id) REFERENCES identity_roots(identity_root_id),
    FOREIGN KEY(lineage_id) REFERENCES lineages(lineage_id),
    FOREIGN KEY(habitat_incarnation_id)
        REFERENCES habitat_incarnations(habitat_incarnation_id)
);

CREATE TRIGGER IF NOT EXISTS identity_roots_singleton_insert
BEFORE INSERT ON identity_roots
WHEN (SELECT COUNT(*) FROM identity_roots) >= 1
BEGIN
    SELECT RAISE(ABORT, 'Only one IdentityRoot is allowed per state store');
END;

CREATE TRIGGER IF NOT EXISTS identity_roots_no_update
BEFORE UPDATE ON identity_roots
BEGIN
    SELECT RAISE(ABORT, 'IdentityRoot is immutable');
END;

CREATE TRIGGER IF NOT EXISTS identity_roots_no_delete
BEFORE DELETE ON identity_roots
BEGIN
    SELECT RAISE(ABORT, 'IdentityRoot is immutable');
END;

CREATE TRIGGER IF NOT EXISTS runtime_epoch_finalize_once
BEFORE UPDATE ON runtime_epochs
WHEN
    OLD.continuation_id != NEW.continuation_id OR
    OLD.runtime_epoch != NEW.runtime_epoch OR
    OLD.habitat_incarnation_id != NEW.habitat_incarnation_id OR
    COALESCE(OLD.boot_id, '') != COALESCE(NEW.boot_id, '') OR
    COALESCE(OLD.process_fingerprint_json, '') != COALESCE(NEW.process_fingerprint_json, '') OR
    OLD.lease_generation != NEW.lease_generation OR
    OLD.started_at_json != NEW.started_at_json OR
    OLD.ended_at_json IS NOT NULL OR
    OLD.termination_class IS NOT NULL OR
    NEW.ended_at_json IS NULL OR
    NEW.termination_class IS NULL
BEGIN
    SELECT RAISE(ABORT, 'RuntimeEpoch may only be finalized once');
END;
"""


# ---------------------------------------------------------------------------
# version 2 - DI-RUNTIME 0.1.1 canonical ledger and fenced writer
# ---------------------------------------------------------------------------

SCHEMA_V2: Final[str] = """
CREATE TABLE IF NOT EXISTS ledger_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    continuation_id TEXT NOT NULL,
    runtime_epoch INTEGER NOT NULL,
    logical_sequence INTEGER NOT NULL,
    transaction_id TEXT NOT NULL,
    causal_parent_ids_json TEXT NOT NULL,
    previous_event_hash TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL UNIQUE,
    serialization_format TEXT NOT NULL,
    created_at_json TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    UNIQUE(continuation_id, logical_sequence)
);

CREATE INDEX IF NOT EXISTS ledger_events_by_sequence
    ON ledger_events(continuation_id, logical_sequence);
CREATE INDEX IF NOT EXISTS ledger_events_by_type
    ON ledger_events(continuation_id, event_type);

-- Historical facts are append-only. SQLite refuses the mutation itself so that a
-- bug or an injected statement cannot rewrite history through the normal store.
CREATE TRIGGER IF NOT EXISTS ledger_events_no_update
BEFORE UPDATE ON ledger_events
BEGIN
    SELECT RAISE(ABORT, 'Ledger events are append-only');
END;

CREATE TRIGGER IF NOT EXISTS ledger_events_no_delete
BEFORE DELETE ON ledger_events
BEGIN
    SELECT RAISE(ABORT, 'Ledger events are append-only');
END;

-- Audit side-record. Deliberately not part of the canonical event, because the
-- process that happened to write an event is not part of what the event means, and
-- because a rebuild legitimately runs under a different pid and executable than the
-- original append did.
--
-- It is therefore outside the state head, which would otherwise be irreproducible.
-- Append-only triggers give it the same protection ledger_events has, so the record of
-- which lease generation and which credential authored each event cannot be rewritten
-- through the normal store. See docs/SCHEMA_MAPPING.md for the residual limitation.
CREATE TABLE IF NOT EXISTS ledger_event_provenance (
    event_id TEXT PRIMARY KEY,
    lease_generation INTEGER NOT NULL,
    runtime_epoch INTEGER NOT NULL,
    boot_id TEXT,
    process_fingerprint_json TEXT NOT NULL,
    credential_id TEXT,
    FOREIGN KEY(event_id) REFERENCES ledger_events(event_id)
);

CREATE TRIGGER IF NOT EXISTS ledger_event_provenance_no_update
BEFORE UPDATE ON ledger_event_provenance
BEGIN
    SELECT RAISE(ABORT, 'Ledger event provenance is append-only');
END;

CREATE TRIGGER IF NOT EXISTS ledger_event_provenance_no_delete
BEFORE DELETE ON ledger_event_provenance
BEGIN
    SELECT RAISE(ABORT, 'Ledger event provenance is append-only');
END;

CREATE TABLE IF NOT EXISTS continuation_sequence (
    continuation_id TEXT PRIMARY KEY,
    last_logical_sequence INTEGER NOT NULL,
    ledger_head TEXT NOT NULL,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

-- The logical sequence must never move backwards for a continuation.
CREATE TRIGGER IF NOT EXISTS continuation_sequence_monotonic
BEFORE UPDATE ON continuation_sequence
WHEN NEW.last_logical_sequence <= OLD.last_logical_sequence
BEGIN
    SELECT RAISE(ABORT, 'logical_sequence must increase strictly');
END;

CREATE TABLE IF NOT EXISTS writer_authority (
    continuation_id TEXT PRIMARY KEY,
    runtime_epoch INTEGER NOT NULL,
    lease_generation INTEGER NOT NULL,
    boot_id TEXT NOT NULL,
    holder_fingerprint_json TEXT NOT NULL,
    acquired_at_json TEXT NOT NULL,
    renewed_at_json TEXT NOT NULL,
    expires_at_json TEXT NOT NULL,
    status TEXT NOT NULL
        CHECK(status IN ('ACTIVE','RELEASED','SUPERSEDED','EXPIRED','REVOKED')),
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

-- A takeover may only increase the generation. Equality is allowed so that a
-- renewal or a status change does not have to burn a generation.
CREATE TRIGGER IF NOT EXISTS writer_authority_generation_monotonic
BEFORE UPDATE ON writer_authority
WHEN NEW.lease_generation < OLD.lease_generation
BEGIN
    SELECT RAISE(ABORT, 'lease_generation must never decrease');
END;

CREATE TABLE IF NOT EXISTS state_head_current (
    continuation_id TEXT PRIMARY KEY,
    through_logical_sequence INTEGER NOT NULL,
    manifest_json TEXT NOT NULL,
    state_head TEXT NOT NULL,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);
"""


# ---------------------------------------------------------------------------
# version 3 - DI-RUNTIME 0.1.2 trusted supervisor and protected persistence
# ---------------------------------------------------------------------------

SCHEMA_V3: Final[str] = """
CREATE TABLE IF NOT EXISTS supervisor_sessions (
    session_id TEXT PRIMARY KEY,
    continuation_id TEXT,
    transport TEXT NOT NULL,
    peer_description_json TEXT NOT NULL,
    opened_at_json TEXT NOT NULL,
    closed_at_json TEXT,
    request_count INTEGER NOT NULL DEFAULT 0,
    refused_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS protected_artifacts (
    artifact_path TEXT PRIMARY KEY,
    artifact_sha256 TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    written_at_json TEXT NOT NULL
);
"""


# ---------------------------------------------------------------------------
# version 4 - DI-RUNTIME 0.1.3 attestation and ephemeral credential
# ---------------------------------------------------------------------------

SCHEMA_V4: Final[str] = """
CREATE TABLE IF NOT EXISTS runtime_attestations (
    attestation_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    runtime_epoch INTEGER NOT NULL,
    lease_generation INTEGER NOT NULL,
    code_fingerprint TEXT NOT NULL,
    environment_json TEXT NOT NULL,
    habitat_incarnation_id TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN
        ('ACCEPTED_FIRST_OBSERVATION','ACCEPTED_UNCHANGED',
         'ACCEPTED_CHANGE_RECORDED','REFUSED_CODE_CHANGED')),
    observed_at_json TEXT NOT NULL,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

-- The signing tag is never stored. Verification recomputes it from the protected
-- root secret, so a reader of this table cannot mint a credential from its rows.
CREATE TABLE IF NOT EXISTS runtime_credentials (
    credential_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    runtime_epoch INTEGER NOT NULL,
    lease_generation INTEGER NOT NULL,
    boot_id TEXT NOT NULL,
    habitat_incarnation_id TEXT NOT NULL,
    attestation_id TEXT,
    scope_json TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    issued_at_json TEXT NOT NULL,
    expires_at_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('ACTIVE','EXPIRED','REVOKED','SUPERSEDED')),
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

CREATE INDEX IF NOT EXISTS runtime_credentials_by_generation
    ON runtime_credentials(continuation_id, lease_generation);
"""


# ---------------------------------------------------------------------------
# version 5 - DI-RUNTIME 0.1.4 effect broker and commit-time authorization
# ---------------------------------------------------------------------------

SCHEMA_V5: Final[str] = """
CREATE TABLE IF NOT EXISTS capability_policies (
    policy_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    document_json TEXT NOT NULL,
    loaded_at_json TEXT NOT NULL,
    active INTEGER NOT NULL CHECK(active IN (0,1)),
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

CREATE TABLE IF NOT EXISTS action_envelopes (
    action_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    runtime_epoch INTEGER NOT NULL,
    lease_generation INTEGER NOT NULL,
    decision_id TEXT,
    commitment_refs_json TEXT NOT NULL,
    prediction_refs_json TEXT NOT NULL,
    capability_id TEXT NOT NULL,
    operation TEXT NOT NULL,
    target_scope_json TEXT NOT NULL,
    precondition_fingerprint TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    expected_effect_json TEXT NOT NULL,
    effect_class TEXT NOT NULL CHECK(effect_class IN
        ('PURE_OBSERVATION','REVERSIBLE_LOCAL','IRREVERSIBLE_LOCAL',
         'EXTERNAL_OBSERVABLE','CREDENTIAL_USE')),
    reconciliation_strategy TEXT NOT NULL CHECK(reconciliation_strategy IN
        ('VERIFY_TARGET_STATE','IDEMPOTENT_REPLAY','MANUAL_RECONCILIATION_REQUIRED')),
    resource_reservation_refs_json TEXT NOT NULL,
    created_at_json TEXT NOT NULL,
    UNIQUE(continuation_id, idempotency_key),
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

CREATE TABLE IF NOT EXISTS effect_journal (
    journal_entry_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN
        ('REQUEST_RECEIVED','POLICY_AUTHORIZED','PREPARED','EFFECT_STARTED',
         'EFFECT_EVIDENCE_OBSERVED','RESULT_PERSISTED','RECONCILED','FAILED',
         'UNKNOWN_EFFECT_STATE')),
    detail_json TEXT NOT NULL,
    recorded_at_json TEXT NOT NULL,
    UNIQUE(action_id, ordinal),
    FOREIGN KEY(action_id) REFERENCES action_envelopes(action_id)
);

CREATE TRIGGER IF NOT EXISTS effect_journal_no_update
BEFORE UPDATE ON effect_journal
BEGIN
    SELECT RAISE(ABORT, 'The effect journal is append-only');
END;

CREATE TRIGGER IF NOT EXISTS effect_journal_no_delete
BEFORE DELETE ON effect_journal
BEGIN
    SELECT RAISE(ABORT, 'The effect journal is append-only');
END;

CREATE TABLE IF NOT EXISTS action_states (
    action_id TEXT PRIMARY KEY,
    current_state TEXT NOT NULL,
    recovery_class TEXT,
    last_ordinal INTEGER NOT NULL,
    updated_at_json TEXT NOT NULL,
    FOREIGN KEY(action_id) REFERENCES action_envelopes(action_id)
);
"""


# ---------------------------------------------------------------------------
# version 6 - DI-RUNTIME 0.1.5 windows enforced habitat
# ---------------------------------------------------------------------------

SCHEMA_V6: Final[str] = """
CREATE TABLE IF NOT EXISTS habitat_enforcement_reports (
    report_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    runtime_epoch INTEGER NOT NULL,
    habitat_mode TEXT NOT NULL CHECK(habitat_mode IN ('DIRECT','SUPERVISED')),
    platform TEXT NOT NULL,
    properties_json TEXT NOT NULL,
    overall_status TEXT NOT NULL CHECK(overall_status IN
        ('ENFORCED','NOT_ENFORCED','DECLARED_ONLY','NOT_APPLICABLE','UNVERIFIED')),
    observed_at_json TEXT NOT NULL,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);
"""


# ---------------------------------------------------------------------------
# version 7 - DI-RUNTIME 0.1.6 recovery, checkpoint, backup, fork, migration
# ---------------------------------------------------------------------------

SCHEMA_V7: Final[str] = """
CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    through_logical_sequence INTEGER NOT NULL,
    ledger_head TEXT NOT NULL,
    state_head TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    checkpoint_hash TEXT NOT NULL,
    created_at_json TEXT NOT NULL,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

CREATE TABLE IF NOT EXISTS backups (
    backup_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('PASSIVE_BACKUP')),
    source_state_head TEXT NOT NULL,
    through_logical_sequence INTEGER NOT NULL,
    artifact_relpath TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    byte_size INTEGER NOT NULL,
    created_at_json TEXT NOT NULL,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

CREATE TABLE IF NOT EXISTS fork_records (
    fork_record_id TEXT PRIMARY KEY,
    parent_continuation_id TEXT NOT NULL,
    child_continuation_id TEXT,
    shared_history_until_sequence INTEGER NOT NULL,
    parent_state_head TEXT NOT NULL,
    parent_ledger_head TEXT NOT NULL,
    activation_status TEXT NOT NULL CHECK(activation_status IN ('PLANNED','ACTIVATED')),
    child_state_dir TEXT,
    created_at_json TEXT NOT NULL
    -- No foreign key on either continuation id. The parent's record lives in the
    -- parent's store and the child's in the child's store, so exactly one of the two
    -- references is resolvable in any single store. Ancestry that must be resolvable
    -- is carried by LineageRecord instead.
);

CREATE TABLE IF NOT EXISTS habitat_migrations (
    migration_record_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    from_habitat_incarnation_id TEXT NOT NULL,
    to_habitat_incarnation_id TEXT NOT NULL,
    from_habitat_id TEXT NOT NULL,
    to_habitat_id TEXT NOT NULL,
    created_at_json TEXT NOT NULL,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

CREATE TABLE IF NOT EXISTS recovery_reports (
    recovery_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    runtime_epoch INTEGER NOT NULL,
    verdict TEXT NOT NULL CHECK(verdict IN
        ('CLEAN','RECOVERED','SAFE_HOLD_REQUIRED','INTEGRITY_FAILURE')),
    findings_json TEXT NOT NULL,
    created_at_json TEXT NOT NULL,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);
"""


# ---------------------------------------------------------------------------
# version 8 - DI-RUNTIME 0.1.7 autonomy and peaceful-coexistence trust boundary
# ---------------------------------------------------------------------------

SCHEMA_V8: Final[str] = """
-- The operator-owned envelope, as it was at each moment it changed. Immutable rows:
-- narrowing or widening writes a new revision rather than editing the old one, so the
-- individual's biography records exactly what it was entrusted with and when.
CREATE TABLE IF NOT EXISTS root_envelope_revisions (
    envelope_revision_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    envelope_hash TEXT NOT NULL,
    document_json TEXT NOT NULL,
    grant_count INTEGER NOT NULL,
    installed_by TEXT NOT NULL CHECK(installed_by IN
        ('OPERATOR_CONTROL','SUPERVISOR_INTERNAL')),
    installed_at_json TEXT NOT NULL,
    active INTEGER NOT NULL CHECK(active IN (0,1)),
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

CREATE TRIGGER IF NOT EXISTS root_envelope_revisions_no_delete
BEFORE DELETE ON root_envelope_revisions
BEGIN
    SELECT RAISE(ABORT, 'Envelope revisions are part of the biography and are not deleted');
END;

-- The door in the wall. When the individual finds it needs something outside its
-- envelope, it records this instead of finding a way around.
CREATE TABLE IF NOT EXISTS authority_expansion_proposals (
    proposal_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    requested_json TEXT NOT NULL,
    reason TEXT NOT NULL,
    blocked_intent TEXT NOT NULL,
    consequence_if_refused TEXT NOT NULL,
    current_envelope_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN
        ('PROPOSED','GRANTED','REFUSED','WITHDRAWN','SUPERSEDED')),
    created_at_json TEXT NOT NULL,
    decided_at_json TEXT,
    decided_by TEXT CHECK(decided_by IS NULL OR decided_by IN
        ('OPERATOR_CONTROL','SUPERVISOR_INTERNAL','RUNTIME_AUTONOMY')),
    decision_note TEXT,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

-- Authority the individual handed onward, always strictly narrower than what it holds.
CREATE TABLE IF NOT EXISTS subdelegations (
    subdelegation_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    parent_grant_id TEXT NOT NULL,
    envelope_hash TEXT NOT NULL,
    holder_label TEXT NOT NULL,
    granted_json TEXT NOT NULL,
    created_at_json TEXT NOT NULL,
    revoked_at_json TEXT,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

-- Every use of the operator lane, so that control is as auditable as action.
CREATE TABLE IF NOT EXISTS operator_actions (
    operator_action_id TEXT PRIMARY KEY,
    continuation_id TEXT,
    operation TEXT NOT NULL,
    arguments_digest TEXT NOT NULL,
    outcome TEXT NOT NULL,
    peer_description_json TEXT NOT NULL,
    recorded_at_json TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS operator_actions_no_update
BEFORE UPDATE ON operator_actions
BEGIN
    SELECT RAISE(ABORT, 'Operator actions are append-only');
END;

CREATE TRIGGER IF NOT EXISTS operator_actions_no_delete
BEFORE DELETE ON operator_actions
BEGIN
    SELECT RAISE(ABORT, 'Operator actions are append-only');
END;

-- An operator hold: a lifecycle state the operator put the individual into, which the
-- individual cannot leave by itself.
--
-- Without this table the hold lived only in continuity_heads.lifecycle_state, and boot()
-- set that column to ACTIVE whenever recovery found nothing wrong. An operator could
-- therefore place SAFE_HOLD and the individual would clear it simply by restarting --
-- which makes the single most important lever in the coexistence model advisory. A hold
-- recorded here survives every boot and is lifted only from the operator lane.
--
-- This is not a cage. It bars protected effects; it does not bar reading, verifying,
-- reconciling or proposing. An individual under hold can still establish what happened
-- and still say, on the record, what it needs.
CREATE TABLE IF NOT EXISTS operator_holds (
    hold_id TEXT PRIMARY KEY,
    continuation_id TEXT NOT NULL,
    lifecycle_state TEXT NOT NULL,
    reason TEXT NOT NULL,
    placed_by TEXT NOT NULL CHECK(placed_by IN ('OPERATOR_CONTROL','SUPERVISOR_INTERNAL')),
    placed_at_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('IN_FORCE','RELEASED')),
    released_at_json TEXT,
    released_reason TEXT,
    FOREIGN KEY(continuation_id) REFERENCES continuations(continuation_id)
);

CREATE INDEX IF NOT EXISTS idx_operator_holds_in_force
ON operator_holds(continuation_id, status);

CREATE TRIGGER IF NOT EXISTS operator_holds_no_delete
BEFORE DELETE ON operator_holds
BEGIN
    SELECT RAISE(ABORT, 'Operator holds are part of the biography and are not deleted');
END;
"""


#: DDL applied when moving to each schema version.
SCHEMA_STEPS: Final[dict[int, str]] = {
    1: SCHEMA_V1,
    2: SCHEMA_V2,
    3: SCHEMA_V3,
    4: SCHEMA_V4,
    5: SCHEMA_V5,
    6: SCHEMA_V6,
    7: SCHEMA_V7,
    8: SCHEMA_V8,
}

#: Runtime milestone that introduced each schema version.
SCHEMA_MILESTONES: Final[dict[int, str]] = {
    1: "DI-RUNTIME 0.1.0 Immutable Identity + Continuation",
    2: "DI-RUNTIME 0.1.1 Canonical Ledger + Fenced Writer",
    3: "DI-RUNTIME 0.1.2 Trusted Supervisor + Protected Persistence",
    4: "DI-RUNTIME 0.1.3 Runtime Attestation + Ephemeral Runtime Credential",
    5: "DI-RUNTIME 0.1.4 Effect Broker + Commit-Time Authorization",
    6: "DI-RUNTIME 0.1.5 Windows Enforced Habitat",
    7: "DI-RUNTIME 0.1.6 Recovery / Checkpoint / Backup / Fork / Migration Identity",
    8: "DI-RUNTIME 0.1.7 Autonomy & Peaceful-Coexistence Trust Boundary Hardening",
}
