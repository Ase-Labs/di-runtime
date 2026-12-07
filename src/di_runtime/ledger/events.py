"""Canonical ledger event type, event vocabulary and state head manifest.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The ledger is the authoritative causal history. Everything else in the runtime is a
projection that can be discarded and rebuilt from these events, which is why the
hashing rules here are stated explicitly rather than left to a helper.

Hashing
-------
``payload_hash`` is the SHA-256 of the DI-CANONICAL-JSON-1 bytes of the payload.

``event_hash`` is the SHA-256 of the DI-CANONICAL-JSON-1 bytes of the event header
with ``event_hash`` itself removed. The header contains ``payload_hash`` and
``previous_event_hash``, so one hash covers both the event's own content and its
position in the chain.

``event_id`` is derived, not random. The master plan forbids creating random UUIDs
during deterministic replay; deriving the id from the chain position and content
means a rebuild reproduces the same identifiers without needing to carry them
separately.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, ClassVar, Final

from ..canonical import SERIALIZATION_FORMAT, ZERO_HASH, assert_canonicalizable, sha256_hex
from ..enums import StorageSemantics

LEDGER_EVENT_SCHEMA_NAME: Final[str] = "di.ledger.event"
LEDGER_EVENT_SCHEMA_VERSION: Final[int] = 1
STATE_HEAD_SCHEMA_NAME: Final[str] = "di.ledger.state_head_manifest"
STATE_HEAD_SCHEMA_VERSION: Final[int] = 1

#: Bumped whenever the set of record schemas that projections build changes.
SCHEMA_SET_VERSION: Final[str] = "di-runtime-0.1.x/8"


class EventType:
    """The closed vocabulary of ledger event types in the 0.1.x family.

    A string not in :data:`ALL` is refused at append time. Event types are additive
    across milestones; none has ever been removed or redefined.
    """

    # -- 0.1.1 ledger and identity ------------------------------------------------
    LEDGER_INITIALIZED = "LEDGER_INITIALIZED"
    IDENTITY_GENESIS = "IDENTITY_GENESIS"
    IDENTITY_MIGRATED_FROM_0_1_0 = "IDENTITY_MIGRATED_FROM_0_1_0"
    SCHEMA_MIGRATED = "SCHEMA_MIGRATED"
    RUNTIME_EPOCH_OPENED = "RUNTIME_EPOCH_OPENED"
    RUNTIME_EPOCH_FINALIZED = "RUNTIME_EPOCH_FINALIZED"
    LIFECYCLE_STATE_CHANGED = "LIFECYCLE_STATE_CHANGED"

    # -- 0.1.1 writer authority ---------------------------------------------------
    WRITER_LEASE_ACQUIRED = "WRITER_LEASE_ACQUIRED"
    WRITER_LEASE_RENEWED = "WRITER_LEASE_RENEWED"
    WRITER_LEASE_RELEASED = "WRITER_LEASE_RELEASED"
    WRITER_LEASE_SUPERSEDED = "WRITER_LEASE_SUPERSEDED"
    WRITER_LEASE_REVOKED = "WRITER_LEASE_REVOKED"

    # -- 0.1.3 attestation and credentials ----------------------------------------
    RUNTIME_ATTESTATION_RECORDED = "RUNTIME_ATTESTATION_RECORDED"
    RUNTIME_CREDENTIAL_ISSUED = "RUNTIME_CREDENTIAL_ISSUED"
    RUNTIME_CREDENTIAL_REVOKED = "RUNTIME_CREDENTIAL_REVOKED"

    # -- 0.1.4 effects -------------------------------------------------------------
    CAPABILITY_POLICY_LOADED = "CAPABILITY_POLICY_LOADED"
    ACTION_REQUESTED = "ACTION_REQUESTED"
    ACTION_AUTHORIZED = "ACTION_AUTHORIZED"
    ACTION_PREPARED = "ACTION_PREPARED"
    ACTION_EFFECT_STARTED = "ACTION_EFFECT_STARTED"
    ACTION_EFFECT_EVIDENCE = "ACTION_EFFECT_EVIDENCE"
    ACTION_RESULT_PERSISTED = "ACTION_RESULT_PERSISTED"
    ACTION_RECONCILED = "ACTION_RECONCILED"
    ACTION_FAILED = "ACTION_FAILED"
    ACTION_UNKNOWN_EFFECT_STATE = "ACTION_UNKNOWN_EFFECT_STATE"

    # -- 0.1.5 habitat --------------------------------------------------------------
    HABITAT_ENFORCEMENT_VERIFIED = "HABITAT_ENFORCEMENT_VERIFIED"

    # -- 0.1.7 authority envelope, proposals, operator control -----------------------
    ROOT_ENVELOPE_INSTALLED = "ROOT_ENVELOPE_INSTALLED"
    AUTHORITY_EXPANSION_PROPOSED = "AUTHORITY_EXPANSION_PROPOSED"
    AUTHORITY_EXPANSION_DECIDED = "AUTHORITY_EXPANSION_DECIDED"
    SUBDELEGATION_CREATED = "SUBDELEGATION_CREATED"
    OPERATOR_CONTROL_EXERCISED = "OPERATOR_CONTROL_EXERCISED"
    INTEGRITY_PREFLIGHT_REFUSED = "INTEGRITY_PREFLIGHT_REFUSED"
    EFFECT_BARRIER_REFUSED = "EFFECT_BARRIER_REFUSED"

    # -- 0.1.6 recovery, checkpoint, backup, fork, migration -------------------------
    CHECKPOINT_CREATED = "CHECKPOINT_CREATED"
    BACKUP_CREATED = "BACKUP_CREATED"
    BACKUP_RESTORED = "BACKUP_RESTORED"
    CONTINUATION_FORKED = "CONTINUATION_FORKED"
    HABITAT_MIGRATED = "HABITAT_MIGRATED"
    RECOVERY_COMPLETED = "RECOVERY_COMPLETED"

    ALL: ClassVar[frozenset[str]] = frozenset(
        {
            LEDGER_INITIALIZED,
            IDENTITY_GENESIS,
            IDENTITY_MIGRATED_FROM_0_1_0,
            SCHEMA_MIGRATED,
            RUNTIME_EPOCH_OPENED,
            RUNTIME_EPOCH_FINALIZED,
            LIFECYCLE_STATE_CHANGED,
            WRITER_LEASE_ACQUIRED,
            WRITER_LEASE_RENEWED,
            WRITER_LEASE_RELEASED,
            WRITER_LEASE_SUPERSEDED,
            WRITER_LEASE_REVOKED,
            RUNTIME_ATTESTATION_RECORDED,
            RUNTIME_CREDENTIAL_ISSUED,
            RUNTIME_CREDENTIAL_REVOKED,
            CAPABILITY_POLICY_LOADED,
            ACTION_REQUESTED,
            ACTION_AUTHORIZED,
            ACTION_PREPARED,
            ACTION_EFFECT_STARTED,
            ACTION_EFFECT_EVIDENCE,
            ACTION_RESULT_PERSISTED,
            ACTION_RECONCILED,
            ACTION_FAILED,
            ACTION_UNKNOWN_EFFECT_STATE,
            HABITAT_ENFORCEMENT_VERIFIED,
            CHECKPOINT_CREATED,
            BACKUP_CREATED,
            BACKUP_RESTORED,
            CONTINUATION_FORKED,
            HABITAT_MIGRATED,
            RECOVERY_COMPLETED,
            ROOT_ENVELOPE_INSTALLED,
            AUTHORITY_EXPANSION_PROPOSED,
            AUTHORITY_EXPANSION_DECIDED,
            SUBDELEGATION_CREATED,
            OPERATOR_CONTROL_EXERCISED,
            INTEGRITY_PREFLIGHT_REFUSED,
            EFFECT_BARRIER_REFUSED,
        }
    )


#: Payload schema name and version for each event type.
EVENT_PAYLOAD_SCHEMAS: Final[dict[str, tuple[str, int]]] = {
    EventType.LEDGER_INITIALIZED: ("di.ledger.initialized", 1),
    EventType.IDENTITY_GENESIS: ("di.identity.genesis", 1),
    EventType.IDENTITY_MIGRATED_FROM_0_1_0: ("di.identity.legacy_import", 1),
    EventType.SCHEMA_MIGRATED: ("di.persistence.schema_migrated", 1),
    EventType.RUNTIME_EPOCH_OPENED: ("di.identity.runtime_epoch", 1),
    EventType.RUNTIME_EPOCH_FINALIZED: ("di.identity.runtime_epoch_finalized", 1),
    EventType.LIFECYCLE_STATE_CHANGED: ("di.identity.lifecycle_transition", 1),
    EventType.WRITER_LEASE_ACQUIRED: ("di.authority.writer_lease", 1),
    EventType.WRITER_LEASE_RENEWED: ("di.authority.writer_lease_renewal", 1),
    EventType.WRITER_LEASE_RELEASED: ("di.authority.writer_lease_release", 1),
    EventType.WRITER_LEASE_SUPERSEDED: ("di.authority.writer_lease_takeover", 1),
    EventType.WRITER_LEASE_REVOKED: ("di.authority.writer_lease_revocation", 1),
    EventType.RUNTIME_ATTESTATION_RECORDED: ("di.authority.runtime_attestation", 1),
    EventType.RUNTIME_CREDENTIAL_ISSUED: ("di.authority.runtime_credential", 1),
    EventType.RUNTIME_CREDENTIAL_REVOKED: ("di.authority.runtime_credential_revocation", 1),
    EventType.CAPABILITY_POLICY_LOADED: ("di.effects.capability_policy", 1),
    EventType.ACTION_REQUESTED: ("di.effects.action_envelope", 1),
    EventType.ACTION_AUTHORIZED: ("di.effects.action_authorization", 1),
    EventType.ACTION_PREPARED: ("di.effects.action_preparation", 1),
    EventType.ACTION_EFFECT_STARTED: ("di.effects.effect_start", 1),
    EventType.ACTION_EFFECT_EVIDENCE: ("di.effects.effect_evidence", 1),
    EventType.ACTION_RESULT_PERSISTED: ("di.effects.action_outcome", 1),
    EventType.ACTION_RECONCILED: ("di.effects.action_reconciliation", 1),
    EventType.ACTION_FAILED: ("di.effects.action_failure", 1),
    EventType.ACTION_UNKNOWN_EFFECT_STATE: ("di.effects.unknown_effect_state", 1),
    EventType.HABITAT_ENFORCEMENT_VERIFIED: ("di.security.habitat_enforcement", 1),
    EventType.CHECKPOINT_CREATED: ("di.recovery.checkpoint", 1),
    EventType.BACKUP_CREATED: ("di.recovery.backup", 1),
    EventType.BACKUP_RESTORED: ("di.recovery.backup_restore", 1),
    EventType.CONTINUATION_FORKED: ("di.identity.fork", 1),
    EventType.HABITAT_MIGRATED: ("di.identity.habitat_migration", 1),
    EventType.RECOVERY_COMPLETED: ("di.recovery.report", 1),
    EventType.ROOT_ENVELOPE_INSTALLED: ("di.authority.root_envelope", 1),
    EventType.AUTHORITY_EXPANSION_PROPOSED: ("di.authority.expansion_proposal", 1),
    EventType.AUTHORITY_EXPANSION_DECIDED: ("di.authority.expansion_decision", 1),
    EventType.SUBDELEGATION_CREATED: ("di.authority.subdelegation", 1),
    EventType.OPERATOR_CONTROL_EXERCISED: ("di.authority.operator_action", 1),
    EventType.INTEGRITY_PREFLIGHT_REFUSED: ("di.recovery.preflight_refusal", 1),
    EventType.EFFECT_BARRIER_REFUSED: ("di.effects.barrier_refusal", 1),
}


def derive_transaction_id(continuation_id: str, first_logical_sequence: int, purpose: str) -> str:
    """Derive a transaction id without randomness.

    Events written together share this value. The derivation is deterministic so that
    replay and rebuild reproduce it exactly.
    """

    material = {
        "continuation_id": continuation_id,
        "first_logical_sequence": int(first_logical_sequence),
        "purpose": purpose,
    }
    return "txn-" + sha256_hex(material)[:32]


def derive_event_id(
    *,
    continuation_id: str,
    logical_sequence: int,
    payload_hash: str,
    previous_event_hash: str,
) -> str:
    """Derive the event id from its chain position and content."""

    material = {
        "continuation_id": continuation_id,
        "logical_sequence": int(logical_sequence),
        "payload_hash": payload_hash,
        "previous_event_hash": previous_event_hash,
    }
    return "evt-" + sha256_hex(material)[:32]


@dataclass(frozen=True, slots=True)
class LedgerEvent:
    """One immutable, hash-chained fact in the authoritative history."""

    STORAGE_SEMANTICS: ClassVar[StorageSemantics] = StorageSemantics.IMMUTABLE_FACT

    event_id: str
    event_type: str
    schema_name: str
    schema_version: int
    continuation_id: str
    runtime_epoch: int
    logical_sequence: int
    transaction_id: str
    causal_parent_ids: list[str]
    previous_event_hash: str
    payload_hash: str
    event_hash: str
    serialization_format: str
    created_at: dict[str, Any]
    payload: dict[str, Any] = field(default_factory=dict)

    def header(self) -> dict[str, Any]:
        """Return the hashed header. ``event_hash`` and ``payload`` are excluded.

        ``payload`` is excluded because ``payload_hash`` already commits to it, and
        ``event_hash`` is excluded because it is the value being computed.
        """

        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "schema_name": self.schema_name,
            "schema_version": int(self.schema_version),
            "continuation_id": self.continuation_id,
            "runtime_epoch": int(self.runtime_epoch),
            "logical_sequence": int(self.logical_sequence),
            "transaction_id": self.transaction_id,
            "causal_parent_ids": list(self.causal_parent_ids),
            "previous_event_hash": self.previous_event_hash,
            "payload_hash": self.payload_hash,
            "serialization_format": self.serialization_format,
            "created_at": self.created_at,
        }

    def computed_payload_hash(self) -> str:
        return sha256_hex(self.payload)

    def computed_event_hash(self) -> str:
        return sha256_hex(self.header())

    def to_dict(self) -> dict[str, Any]:
        value = dict(self.header())
        value["event_hash"] = self.event_hash
        value["payload"] = self.payload
        assert_canonicalizable(value, label="LedgerEvent")
        return value


def build_event(
    *,
    event_type: str,
    continuation_id: str,
    runtime_epoch: int,
    logical_sequence: int,
    transaction_id: str,
    causal_parent_ids: list[str],
    previous_event_hash: str,
    created_at: dict[str, Any],
    payload: dict[str, Any],
) -> LedgerEvent:
    """Construct a fully hashed :class:`LedgerEvent`.

    The payload is canonicalized here, so a payload carrying a float or a non-string
    key fails at construction rather than corrupting a partially written transaction.
    """

    if event_type not in EventType.ALL:
        permitted = ", ".join(sorted(EventType.ALL))
        raise ValueError(f"unknown ledger event_type {event_type!r}; permitted values are {permitted}")

    assert_canonicalizable(payload, label=f"{event_type} payload")
    schema_name, schema_version = EVENT_PAYLOAD_SCHEMAS[event_type]
    payload_hash = sha256_hex(payload)
    event_id = derive_event_id(
        continuation_id=continuation_id,
        logical_sequence=logical_sequence,
        payload_hash=payload_hash,
        previous_event_hash=previous_event_hash,
    )

    partial = LedgerEvent(
        event_id=event_id,
        event_type=event_type,
        schema_name=schema_name,
        schema_version=schema_version,
        continuation_id=continuation_id,
        runtime_epoch=int(runtime_epoch),
        logical_sequence=int(logical_sequence),
        transaction_id=transaction_id,
        causal_parent_ids=list(causal_parent_ids),
        previous_event_hash=previous_event_hash,
        payload_hash=payload_hash,
        event_hash="",
        serialization_format=SERIALIZATION_FORMAT,
        created_at=created_at,
        payload=payload,
    )
    event_hash = partial.computed_event_hash()
    return LedgerEvent(
        event_id=partial.event_id,
        event_type=partial.event_type,
        schema_name=partial.schema_name,
        schema_version=partial.schema_version,
        continuation_id=partial.continuation_id,
        runtime_epoch=partial.runtime_epoch,
        logical_sequence=partial.logical_sequence,
        transaction_id=partial.transaction_id,
        causal_parent_ids=partial.causal_parent_ids,
        previous_event_hash=partial.previous_event_hash,
        payload_hash=partial.payload_hash,
        event_hash=event_hash,
        serialization_format=partial.serialization_format,
        created_at=partial.created_at,
        payload=partial.payload,
    )


@dataclass(frozen=True, slots=True)
class StateHeadManifest:
    """Deterministic description of the projected state at one exact sequence.

    ``created_at`` is deliberately not the wall time of manifest construction. It is
    the ``created_at`` of the ledger event at ``through_logical_sequence``. A state
    head that embedded the current wall time could never be reproduced by a rebuild,
    which would defeat the whole purpose of the value.
    """

    STORAGE_SEMANTICS: ClassVar[StorageSemantics] = StorageSemantics.MUTABLE_PROJECTION

    schema_name: str
    schema_version: int
    continuation_id: str
    through_logical_sequence: int
    ledger_head: str
    record_family_heads: dict[str, str]
    artifact_manifest_hash: str
    schema_set_version: str
    serialization_format: str
    created_at: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        value = {
            "schema_name": self.schema_name,
            "schema_version": int(self.schema_version),
            "continuation_id": self.continuation_id,
            "through_logical_sequence": int(self.through_logical_sequence),
            "ledger_head": self.ledger_head,
            "record_family_heads": dict(self.record_family_heads),
            "artifact_manifest_hash": self.artifact_manifest_hash,
            "schema_set_version": self.schema_set_version,
            "serialization_format": self.serialization_format,
            "created_at": self.created_at,
        }
        assert_canonicalizable(value, label="StateHeadManifest")
        return value

    def state_head(self) -> str:
        """``state_head = sha256(canonical(StateHeadManifest))``."""

        return sha256_hex(self.to_dict())


def build_state_head_manifest(
    *,
    continuation_id: str,
    through_logical_sequence: int,
    ledger_head: str,
    record_family_heads: dict[str, str],
    artifact_manifest_hash: str,
    created_at: dict[str, Any],
) -> StateHeadManifest:
    return StateHeadManifest(
        schema_name=STATE_HEAD_SCHEMA_NAME,
        schema_version=STATE_HEAD_SCHEMA_VERSION,
        continuation_id=continuation_id,
        through_logical_sequence=int(through_logical_sequence),
        ledger_head=ledger_head,
        record_family_heads=dict(record_family_heads),
        artifact_manifest_hash=artifact_manifest_hash,
        schema_set_version=SCHEMA_SET_VERSION,
        serialization_format=SERIALIZATION_FORMAT,
        created_at=created_at,
    )


#: The manifest for a store that has no events yet.
EMPTY_ARTIFACT_MANIFEST_HASH: Final[str] = sha256_hex([])
GENESIS_PREVIOUS_HASH: Final[str] = ZERO_HASH
