"""Normative state vocabularies.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

DI-SPEC v0.6.1 requires enums for normative states and requires unknown enum values
to fail explicitly. :func:`parse_enum` is the single entry point for turning a stored
or received string back into a member, so an unrecognised value can never be silently
treated as a default.
"""

from __future__ import annotations

from enum import Enum
from typing import Type, TypeVar

E = TypeVar("E", bound=Enum)


class DIEnum(str, Enum):
    """String-valued enum whose canonical form is its value."""

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.value


def parse_enum(enum_cls: Type[E], value: object, *, field: str) -> E:
    """Return the member of ``enum_cls`` whose value equals ``value``.

    Raises ``ValueError`` naming both the field and the permitted set. An unknown
    state must stop the operation: coercing it to a default would let a corrupted or
    forward-versioned record be processed as if it meant something it does not.
    """

    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(value)  # type: ignore[call-arg]
    except ValueError:
        permitted = ", ".join(sorted(member.value for member in enum_cls))  # type: ignore[attr-defined]
        raise ValueError(
            f"{field}: unknown {enum_cls.__name__} value {value!r}; permitted values are {permitted}"
        ) from None


# ---------------------------------------------------------------------------
# storage semantics (master plan section 7)
# ---------------------------------------------------------------------------


class StorageSemantics(DIEnum):
    IMMUTABLE_FACT = "IMMUTABLE_FACT"
    REVISION_CHAIN = "REVISION_CHAIN"
    MUTABLE_PROJECTION = "MUTABLE_PROJECTION"
    EMBEDDED_VALUE = "EMBEDDED_VALUE"
    EPHEMERAL = "EPHEMERAL"


# ---------------------------------------------------------------------------
# identity and continuity
# ---------------------------------------------------------------------------


class ContinuationStatus(DIEnum):
    ACTIVE_BRANCH = "ACTIVE_BRANCH"
    DORMANT_BRANCH = "DORMANT_BRANCH"
    MIGRATING = "MIGRATING"
    CLOSED = "CLOSED"


class LineageStatus(DIEnum):
    CURRENT = "CURRENT"
    ANCESTRAL = "ANCESTRAL"
    CLOSED = "CLOSED"


class HabitatIncarnationStatus(DIEnum):
    ACTIVE = "ACTIVE"
    ENDED = "ENDED"
    MIGRATING = "MIGRATING"
    ABANDONED = "ABANDONED"


class TerminationClass(DIEnum):
    CLEAN = "CLEAN"
    REST = "REST"
    CRASH = "CRASH"
    HOST_SUSPEND = "HOST_SUSPEND"
    OPERATOR_STOP = "OPERATOR_STOP"
    UNKNOWN = "UNKNOWN"


class LifecycleState(DIEnum):
    BOOTSTRAPPING = "BOOTSTRAPPING"
    RECOVERING = "RECOVERING"
    MORNING_REORGANIZATION = "MORNING_REORGANIZATION"
    ACTIVE = "ACTIVE"
    QUIESCENT = "QUIESCENT"
    REST_PREPARE = "REST_PREPARE"
    DORMANT = "DORMANT"
    SUSPENDED = "SUSPENDED"
    OPERATOR_PAUSED = "OPERATOR_PAUSED"
    MAINTENANCE = "MAINTENANCE"
    SAFE_HOLD = "SAFE_HOLD"
    TERMINATING = "TERMINATING"


# ---------------------------------------------------------------------------
# principals and authority lanes (0.1.7)
# ---------------------------------------------------------------------------


class Principal(DIEnum):
    """Who is acting.

    The distinction this enum draws is the one the whole trust model rests on. It is
    not "trusted versus untrusted": the individual is expected to act on its own
    initiative, continuously, without asking. It is the difference between acting
    *inside* the authority that was delegated to it and changing *what* authority
    exists at all.
    """

    #: The individual acting for itself. May use every capability inside its
    #: delegated envelope without asking, and may delegate more narrowly.
    RUNTIME_AUTONOMY = "RUNTIME_AUTONOMY"

    #: The human. Owns the root policy, can stop, pause, revoke and decide
    #: expansion proposals. Never reachable from the runtime principal.
    OPERATOR_CONTROL = "OPERATOR_CONTROL"

    #: The trusted supervisor acting on its own behalf: mandatory gates, recovery,
    #: lease bookkeeping. Not reachable over any wire at all.
    SUPERVISOR_INTERNAL = "SUPERVISOR_INTERNAL"


class Lane(DIEnum):
    """Which endpoint a request arrived on.

    Two physically separate endpoints, not one endpoint with a flag. A permission
    check can be bypassed by a bug; an endpoint the runtime account cannot open
    cannot be reached by one.
    """

    RUNTIME = "RUNTIME"
    OPERATOR = "OPERATOR"


class ProposalStatus(DIEnum):
    """State of an :class:`AuthorityExpansionProposal`.

    The proposal is the door in the wall. When the individual finds that what it
    needs lies outside its envelope, the sanctioned move is to say so, on the record,
    and keep working on everything else -- not to widen the envelope itself.
    """

    PROPOSED = "PROPOSED"
    GRANTED = "GRANTED"
    REFUSED = "REFUSED"
    WITHDRAWN = "WITHDRAWN"
    SUPERSEDED = "SUPERSEDED"


class AuthorityScopeKind(DIEnum):
    """Where a grant of authority came from."""

    #: Written by the operator. The outer boundary. Never widened from inside.
    ROOT_ENVELOPE = "ROOT_ENVELOPE"
    #: Created by the individual, strictly narrower than the envelope it came from.
    SUBDELEGATION = "SUBDELEGATION"


# ---------------------------------------------------------------------------
# writer authority and credentials
# ---------------------------------------------------------------------------


class WriterStatus(DIEnum):
    ACTIVE = "ACTIVE"
    RELEASED = "RELEASED"
    SUPERSEDED = "SUPERSEDED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class CredentialStatus(DIEnum):
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    SUPERSEDED = "SUPERSEDED"


class AttestationPolicy(DIEnum):
    #: Record the embodiment fingerprint; never refuse on a change.
    RECORD_ONLY = "RECORD_ONLY"
    #: Refuse a lease when the code fingerprint differs from the last accepted one.
    STRICT_CODE_MATCH = "STRICT_CODE_MATCH"


class AttestationVerdict(DIEnum):
    ACCEPTED_FIRST_OBSERVATION = "ACCEPTED_FIRST_OBSERVATION"
    ACCEPTED_UNCHANGED = "ACCEPTED_UNCHANGED"
    ACCEPTED_CHANGE_RECORDED = "ACCEPTED_CHANGE_RECORDED"
    REFUSED_CODE_CHANGED = "REFUSED_CODE_CHANGED"


# ---------------------------------------------------------------------------
# effects (master plan sections 12 and 13)
# ---------------------------------------------------------------------------


class EffectClass(DIEnum):
    #: No externally observable change; safe to repeat.
    PURE_OBSERVATION = "PURE_OBSERVATION"
    #: Local change that the runtime itself can undo from recorded evidence.
    REVERSIBLE_LOCAL = "REVERSIBLE_LOCAL"
    #: Local change that cannot be undone from recorded evidence alone.
    IRREVERSIBLE_LOCAL = "IRREVERSIBLE_LOCAL"
    #: Change observable outside the habitat.
    EXTERNAL_OBSERVABLE = "EXTERNAL_OBSERVABLE"
    #: Use of a credential, which is consequential even when nothing else changes.
    CREDENTIAL_USE = "CREDENTIAL_USE"


class ReconciliationStrategy(DIEnum):
    #: Re-observe the target and compare against the expected effect.
    VERIFY_TARGET_STATE = "VERIFY_TARGET_STATE"
    #: Safe to re-apply because the operation is idempotent under its key.
    IDEMPOTENT_REPLAY = "IDEMPOTENT_REPLAY"
    #: Only an operator decision can resolve the outcome.
    MANUAL_RECONCILIATION_REQUIRED = "MANUAL_RECONCILIATION_REQUIRED"


class EffectJournalState(DIEnum):
    REQUEST_RECEIVED = "REQUEST_RECEIVED"
    POLICY_AUTHORIZED = "POLICY_AUTHORIZED"
    PREPARED = "PREPARED"
    EFFECT_STARTED = "EFFECT_STARTED"
    EFFECT_EVIDENCE_OBSERVED = "EFFECT_EVIDENCE_OBSERVED"
    RESULT_PERSISTED = "RESULT_PERSISTED"
    RECONCILED = "RECONCILED"
    FAILED = "FAILED"
    UNKNOWN_EFFECT_STATE = "UNKNOWN_EFFECT_STATE"


#: Journal states from which no further transition is expected.
TERMINAL_EFFECT_STATES = frozenset(
    {
        EffectJournalState.RECONCILED,
        EffectJournalState.FAILED,
    }
)

#: Journal states that prove no effect can have reached the world yet.
NO_EFFECT_POSSIBLE_STATES = frozenset(
    {
        EffectJournalState.REQUEST_RECEIVED,
        EffectJournalState.POLICY_AUTHORIZED,
        EffectJournalState.PREPARED,
    }
)


class EffectRecoveryClass(DIEnum):
    DEFINITELY_NO_EFFECT = "DEFINITELY_NO_EFFECT"
    CONFIRMED_EFFECT = "CONFIRMED_EFFECT"
    PARTIAL_EFFECT = "PARTIAL_EFFECT"
    UNKNOWN_EFFECT_STATE = "UNKNOWN_EFFECT_STATE"


# ---------------------------------------------------------------------------
# habitat enforcement (master plan section 14)
# ---------------------------------------------------------------------------


class EnforcementStatus(DIEnum):
    #: Empirically demonstrated in this embodiment.
    ENFORCED = "ENFORCED"
    #: Empirically demonstrated to be absent.
    NOT_ENFORCED = "NOT_ENFORCED"
    #: Configured but not demonstrated by an executed check.
    DECLARED_ONLY = "DECLARED_ONLY"
    #: The check could not run in this habitat.
    NOT_APPLICABLE = "NOT_APPLICABLE"
    #: The check ran but its result is not conclusive.
    UNVERIFIED = "UNVERIFIED"


class HabitatMode(DIEnum):
    #: One process owns the state store directly. No privilege separation.
    DIRECT = "DIRECT"
    #: A trusted supervisor process owns the protected store; the runtime is a client.
    SUPERVISED = "SUPERVISED"


# ---------------------------------------------------------------------------
# continuity operations (master plan section 34)
# ---------------------------------------------------------------------------


class BackupKind(DIEnum):
    #: A copy. Restoring it resumes the same continuation and creates no individual.
    PASSIVE_BACKUP = "PASSIVE_BACKUP"


class ForkActivationStatus(DIEnum):
    #: A description of a fork that has not been performed.
    PLANNED = "PLANNED"
    #: A distinct continuation now exists with its own future biography.
    ACTIVATED = "ACTIVATED"


class RecoveryVerdict(DIEnum):
    CLEAN = "CLEAN"
    RECOVERED = "RECOVERED"
    SAFE_HOLD_REQUIRED = "SAFE_HOLD_REQUIRED"
    INTEGRITY_FAILURE = "INTEGRITY_FAILURE"


# ---------------------------------------------------------------------------
# operator surface (master plan section 44)
# ---------------------------------------------------------------------------


class OperatorControl(DIEnum):
    """Acts on runtime authority and lifecycle, never on the individual's concerns."""

    STOP = "STOP"
    PAUSE = "PAUSE"
    RESUME = "RESUME"
    MAINTENANCE = "MAINTENANCE"
    REVOKE_AUTHORITY = "REVOKE_AUTHORITY"
    SAFE_SHUTDOWN = "SAFE_SHUTDOWN"
