"""Domain errors for DI-RUNTIME 0.1.x.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Errors are typed rather than generic so that callers can distinguish an
authorization refusal from a corruption finding from an ordinary precondition
failure. DI-SPEC v0.6.1 forbids swallowing exceptions, so nothing in this runtime
catches a bare ``Exception`` and continues; every recovery path names the class it
is prepared to handle.
"""

from __future__ import annotations


class DIRuntimeError(RuntimeError):
    """Base class for every error the runtime raises deliberately."""


# ---------------------------------------------------------------------------
# lifecycle / genesis
# ---------------------------------------------------------------------------


class AlreadyInitializedError(DIRuntimeError):
    """Genesis was attempted against a state directory that already has a root."""


class NotInitializedError(DIRuntimeError):
    """An operation requires an existing genesis state that is not present."""


class ActiveRuntimeError(DIRuntimeError):
    """A second local runtime embodiment would overlap a live process."""


# ---------------------------------------------------------------------------
# integrity
# ---------------------------------------------------------------------------


class IdentityIntegrityError(DIRuntimeError):
    """Immutable identity data is inconsistent or has been altered."""


class LedgerIntegrityError(DIRuntimeError):
    """The canonical ledger failed verification.

    Raised for hash mismatch, broken previous-hash linkage, a non-monotonic or
    discontinuous logical sequence, or a payload that no longer canonicalizes to
    its recorded payload hash.
    """


class StateHeadMismatchError(DIRuntimeError):
    """A rebuilt projection does not reproduce the recorded state head."""


class SchemaMigrationError(DIRuntimeError):
    """A schema migration cannot be applied safely."""


# ---------------------------------------------------------------------------
# authority
# ---------------------------------------------------------------------------


class WriterAuthorityError(DIRuntimeError):
    """Base class for writer lease problems."""


class StaleWriterError(WriterAuthorityError):
    """A write was attempted with a lease generation that is no longer authoritative.

    This is the fencing refusal required by the master plan: after generation N+1
    becomes authoritative, generation N must not be able to append or update a
    protected projection, including after waking from a long suspension.
    """


class LeaseUnavailableError(WriterAuthorityError):
    """The writer lease is held by an embodiment that still appears live."""


class LeaseExpiredError(WriterAuthorityError):
    """The held lease passed its expiry before the operation reached commit."""


class CredentialError(DIRuntimeError):
    """Base class for runtime credential problems."""


class CredentialInvalidError(CredentialError):
    """A presented credential failed signature or binding verification."""


class CredentialExpiredError(CredentialError):
    """A presented credential is past its expiry."""


class CredentialRevokedError(CredentialError):
    """A presented credential was explicitly revoked."""


class AttestationError(DIRuntimeError):
    """The runtime embodiment did not satisfy the configured attestation policy."""


class PrincipalViolationError(DIRuntimeError):
    """An operation was attempted by a principal that may not perform it.

    Raised when a runtime-autonomy request reaches an operator-control operation. This
    is not a capability limit and must never be reported as one: the individual is not
    being told it cannot do something, it is being told that this particular lever
    belongs to the operator.
    """


class OperatorAuthenticationError(DIRuntimeError):
    """An operator-lane request did not authenticate as the operator."""


class AuthorityExpansionError(DIRuntimeError):
    """A request would widen the delegated authority envelope from the inside.

    The message always names the sanctioned alternative, because an individual told
    only "no" has an incentive to route around the check, while one told "no, and here
    is how to ask" has a reason not to.
    """


class LifecycleBarrierError(DIRuntimeError):
    """The current lifecycle state forbids this operation.

    SAFE_HOLD is the case that matters: an individual whose world state it cannot
    describe must not keep changing that world.
    """


class IntegrityPreflightError(DIRuntimeError):
    """The read-only preflight found the store's history unsound.

    Raised before any lease, any epoch append and any credential, so that a store whose
    past does not verify never acquires the authority to extend it.
    """


class ContinuationLockError(DIRuntimeError):
    """Another embodiment of this continuation is already active on this host."""


# ---------------------------------------------------------------------------
# effects
# ---------------------------------------------------------------------------


class AuthorizationDeniedError(DIRuntimeError):
    """The capability policy refused the requested operation or target scope."""


class EffectError(DIRuntimeError):
    """Base class for effect broker problems."""


class PreconditionChangedError(EffectError):
    """The target's observed state no longer matches the recorded fingerprint."""


class UnknownEffectStateError(EffectError):
    """An effect's real-world outcome could not be established.

    The master plan forbids blind retry in this situation. The action stays in
    ``UNKNOWN_EFFECT_STATE`` until an explicit reconciliation resolves it.
    """


class EffectJournalError(EffectError):
    """The effect journal contains a transition that is not permitted."""


# ---------------------------------------------------------------------------
# supervisor / habitat
# ---------------------------------------------------------------------------


class SupervisorError(DIRuntimeError):
    """Base class for trusted supervisor transport and protocol problems."""


class SupervisorUnavailableError(SupervisorError):
    """The trusted supervisor endpoint could not be reached."""


class SupervisorProtocolError(SupervisorError):
    """A frame violated the supervisor wire protocol."""


class ProtectedAccessError(DIRuntimeError):
    """An unprivileged component attempted a protected path directly."""


class HabitatEnforcementError(DIRuntimeError):
    """A required habitat enforcement property is not satisfied."""


# ---------------------------------------------------------------------------
# continuity operations
# ---------------------------------------------------------------------------


class ForkError(DIRuntimeError):
    """A fork operation is not permitted in the current state."""


class BackupError(DIRuntimeError):
    """A backup or restore operation failed its integrity requirements."""


class MigrationIdentityError(DIRuntimeError):
    """A habitat migration would have changed or duplicated identity."""


class RecoveryRequiredError(DIRuntimeError):
    """The store must complete recovery before the requested operation."""
