"""Identity and continuity record types.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

These are the record shapes established by DI-RUNTIME 0.1.0 and carried forward
unchanged in structure by 0.1.x. Preserving them is not a convenience: the master
plan requires that a later milestone migrate the identity produced by an earlier one
rather than replace it, so the field set here is effectively frozen.

Each dataclass is frozen and declares its storage semantics, so that a caller can
tell from the type alone whether a value may ever be updated in place.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, ClassVar

from ..canonical import assert_canonicalizable
from ..enums import (
    ContinuationStatus,
    HabitatIncarnationStatus,
    LifecycleState,
    LineageStatus,
    StorageSemantics,
    TerminationClass,
)


@dataclass(frozen=True, slots=True)
class IdentityRoot:
    """Genealogical origin. Immutable for the lifetime of the individual.

    The root deliberately carries no pointer to current runtime placement. Where the
    individual is running right now lives only in :class:`ContinuityHead`, so that
    ordinary operation never needs to touch this record.
    """

    STORAGE_SEMANTICS: ClassVar[StorageSemantics] = StorageSemantics.IMMUTABLE_FACT
    SCHEMA_NAME: ClassVar[str] = "di.identity.root"
    SCHEMA_VERSION: ClassVar[int] = 1

    identity_root_id: str
    created_at_utc: str
    genesis_hash: str
    ledger_root_id: str
    origin_lineage_id: str
    architecture_birth_version: str
    creator_provenance: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        assert_canonicalizable(value, label="IdentityRoot")
        return value


@dataclass(frozen=True, slots=True)
class ContinuationRecord:
    """One independently developing causal continuation.

    A restart never creates one of these. Only an explicitly activated fork does.
    """

    STORAGE_SEMANTICS: ClassVar[StorageSemantics] = StorageSemantics.IMMUTABLE_FACT
    SCHEMA_NAME: ClassVar[str] = "di.identity.continuation"
    SCHEMA_VERSION: ClassVar[int] = 1

    continuation_id: str
    identity_root_id: str
    parent_continuation_id: str | None
    fork_record_id: str | None
    created_at: dict[str, Any]
    status: ContinuationStatus

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["status"] = str(self.status)
        assert_canonicalizable(value, label="ContinuationRecord")
        return value


@dataclass(frozen=True, slots=True)
class LineageRecord:
    """Ancestry of a continuation, including where a fork's shared history ended."""

    STORAGE_SEMANTICS: ClassVar[StorageSemantics] = StorageSemantics.IMMUTABLE_FACT
    SCHEMA_NAME: ClassVar[str] = "di.identity.lineage"
    SCHEMA_VERSION: ClassVar[int] = 1

    lineage_id: str
    identity_root_id: str
    continuation_id: str
    parent_lineage_id: str | None
    fork_record_id: str | None
    shared_history_until_sequence: int | None
    created_at: dict[str, Any]
    ancestry_refs: list[str] = field(default_factory=list)
    status: LineageStatus = LineageStatus.CURRENT

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["status"] = str(self.status)
        assert_canonicalizable(value, label="LineageRecord")
        return value


@dataclass(frozen=True, slots=True)
class HabitatIncarnationRecord:
    """One placement of the continuation in a concrete habitat.

    A migration ends one incarnation and begins another under the same
    ``continuation_id``. It never creates a continuation.
    """

    STORAGE_SEMANTICS: ClassVar[StorageSemantics] = StorageSemantics.IMMUTABLE_FACT
    SCHEMA_NAME: ClassVar[str] = "di.identity.habitat_incarnation"
    SCHEMA_VERSION: ClassVar[int] = 1

    habitat_incarnation_id: str
    continuation_id: str
    lineage_id: str
    habitat_id: str
    habitat_profile_ref: str
    started_at: dict[str, Any]
    ended_at: dict[str, Any] | None
    migration_record_id: str | None
    status: HabitatIncarnationStatus

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["status"] = str(self.status)
        assert_canonicalizable(value, label="HabitatIncarnationRecord")
        return value


@dataclass(frozen=True, slots=True)
class RuntimeEpochRecord:
    """One running embodiment of the continuation.

    The epoch number advances on every reopen. It is not identity, and a process id
    appears here only as a fingerprint used for duplicate-process detection.
    """

    STORAGE_SEMANTICS: ClassVar[StorageSemantics] = StorageSemantics.IMMUTABLE_FACT
    SCHEMA_NAME: ClassVar[str] = "di.identity.runtime_epoch"
    SCHEMA_VERSION: ClassVar[int] = 1

    continuation_id: str
    runtime_epoch: int
    habitat_incarnation_id: str
    boot_id: str | None
    process_fingerprint: dict[str, Any] | None
    lease_generation: int
    started_at: dict[str, Any]
    ended_at: dict[str, Any] | None
    termination_class: TerminationClass | None

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["termination_class"] = (
            None if self.termination_class is None else str(self.termination_class)
        )
        assert_canonicalizable(value, label="RuntimeEpochRecord")
        return value


@dataclass(frozen=True, slots=True)
class ContinuityHead:
    """Mutable projection describing where the continuation currently stands.

    Every field here is derivable from the ledger. The row exists so that an ordinary
    read does not have to replay history, and it is rebuilt and compared during
    verification precisely because it is a cache and not a source of truth.
    """

    STORAGE_SEMANTICS: ClassVar[StorageSemantics] = StorageSemantics.MUTABLE_PROJECTION
    SCHEMA_NAME: ClassVar[str] = "di.identity.continuity_head"
    SCHEMA_VERSION: ClassVar[int] = 2

    continuation_id: str
    identity_root_id: str
    lineage_id: str
    habitat_incarnation_id: str
    runtime_epoch: int
    ledger_head: str
    state_head: str
    last_logical_sequence: int
    lease_generation: int
    lifecycle_state: LifecycleState
    updated_at: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["lifecycle_state"] = str(self.lifecycle_state)
        assert_canonicalizable(value, label="ContinuityHead")
        return value
