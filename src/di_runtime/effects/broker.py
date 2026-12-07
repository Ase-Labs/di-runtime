"""Effect broker: action envelopes, commit-time authorization and the effect journal.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The lifecycle implemented here is the one the master plan specifies::

    ActionEnvelope durable -> pre-authorization -> preparation
      -> COMMIT-TIME AUTHORIZATION -> effect -> effect evidence
      -> Outcome durable -> reconciliation

Two properties do the real work.

First, ``EFFECT_STARTED`` is durable *before* the effect is attempted. Without that
record, a crash between "we decided to write the file" and "the file exists" would be
indistinguishable from "we never started", and the runtime would be free to retry
something that already happened.

Second, authority is revalidated immediately before the permanent effect rather than
only at request time. Between a request and its effect a lease can be taken over, a
credential revoked and a policy narrowed; an action authorized minutes ago is not
authorized now.

What 0.1.x does not claim
-------------------------
``decision_id`` and ``prediction_refs`` exist in the envelope because the record
contract defines them, and they are normally empty. There is no decision engine and no
prediction record in 0.1.x; those are 0.3.x milestones. The fields are carried, not
faked.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

from ..canonical import canonical_text, sha256_hex
from ..enums import (
    EffectClass,
    EffectJournalState,
    EffectRecoveryClass,
    ReconciliationStrategy,
    parse_enum,
)
from ..errors import (
    AuthorizationDeniedError,
    EffectError,
    EffectJournalError,
    LifecycleBarrierError,
    PreconditionChangedError,
    UnknownEffectStateError,
)
from ..ledger.events import EventType
from ..ledger.service import LedgerService
from ..persistence.store import ContinuityStore
from ..timebase import continuity_time, detect_boot_id
from .policy import (
    Authorization,
    CapabilityPolicy,
    CapabilityPolicyBroker,
    OPERATION_DIRECTORY_CREATE,
    OPERATION_FILE_DELETE,
    OPERATION_FILE_WRITE,
)
from .providers import (
    FAULT_AFTER_EFFECT_BEFORE_EVIDENCE,
    FAULT_AFTER_JOURNAL_EFFECT_STARTED,
    FAULT_POINTS,
    InjectedFault,
    LocalFilesystemProvider,
    TargetObservation,
    observe,
)
from .undo import UndoStore

#: Journal state to the ledger event that records it.
_STATE_EVENTS: dict[EffectJournalState, str] = {
    EffectJournalState.POLICY_AUTHORIZED: EventType.ACTION_AUTHORIZED,
    EffectJournalState.PREPARED: EventType.ACTION_PREPARED,
    EffectJournalState.EFFECT_STARTED: EventType.ACTION_EFFECT_STARTED,
    EffectJournalState.EFFECT_EVIDENCE_OBSERVED: EventType.ACTION_EFFECT_EVIDENCE,
    EffectJournalState.RESULT_PERSISTED: EventType.ACTION_RESULT_PERSISTED,
    EffectJournalState.RECONCILED: EventType.ACTION_RECONCILED,
    EffectJournalState.FAILED: EventType.ACTION_FAILED,
    EffectJournalState.UNKNOWN_EFFECT_STATE: EventType.ACTION_UNKNOWN_EFFECT_STATE,
}


@dataclass(frozen=True, slots=True)
class EffectRequest:
    """What a caller asks for. Turned into an ``ActionEnvelope`` before anything happens."""

    capability_id: str
    operation: str
    sandbox_root: str
    relative_path: str
    idempotency_key: str
    content: bytes | None = None
    decision_id: str | None = None
    commitment_refs: tuple[str, ...] = ()
    prediction_refs: tuple[str, ...] = ()
    resource_reservation_refs: tuple[str, ...] = ()

    def target_scope(self) -> dict[str, Any]:
        return {
            "kind": "PATH_PREFIX",
            "root": self.sandbox_root,
            "relative_path": self.relative_path,
        }


class EffectBroker:
    """Drives one action from request to reconciliation, recording every transition."""

    def __init__(
        self,
        store: ContinuityStore,
        ledger: LedgerService,
        policy_broker: CapabilityPolicyBroker,
        *,
        credential_service: Any | None = None,
        revalidate_authority: Callable[[], None] | None = None,
        lifecycle_barrier: Callable[[str], None] | None = None,
        envelope_authority: Any | None = None,
        undo_store: Any | None = None,
    ) -> None:
        self.store = store
        self.ledger = ledger
        self.policy_broker = policy_broker
        self.credential_service = credential_service
        self.provider = LocalFilesystemProvider()
        #: Called during commit-time authorization. In supervised mode this re-checks
        #: the credential and the lease against the supervisor.
        self.revalidate_authority = revalidate_authority
        #: Called at pre-authorization and again immediately before the permanent
        #: effect. Raises when the lifecycle state forbids acting -- SAFE_HOLD being
        #: the case that matters. Checked twice for the same reason authority is:
        #: an operator who holds the individual while an action is in flight must win.
        self.lifecycle_barrier = lifecycle_barrier
        #: The operator-owned authority envelope. Checked in addition to the derived
        #: policy, so that an effect is refused if it falls outside what was delegated
        #: even in the event the derived policy and the envelope ever disagree.
        self.envelope_authority = envelope_authority
        #: Where the bytes a destructive effect would otherwise destroy are kept. In
        #: 0.1.6 every filesystem effect was labelled REVERSIBLE_LOCAL while the
        #: previous content was merely *identified*, and a delete called unlink. The
        #: label was doing work the implementation was not; this store is what makes it
        #: true, and when it cannot, the effect is labelled IRREVERSIBLE_LOCAL instead.
        self.undo_store = undo_store if undo_store is not None else UndoStore(store.state_dir)

    # -- reversibility -----------------------------------------------------------

    def _reversibility(
        self, *, operation: str, before: TargetObservation
    ) -> tuple[EffectClass, dict[str, Any]]:
        """Decide, before acting, whether this effect will really be undoable.

        Returned as the effect class that goes into the action envelope, so the record
        says what will be true rather than what the policy hoped for. The individual can
        read it beforehand and decide differently -- which is the point: an actor that
        knows which of its actions are recoverable can take the recoverable ones freely.
        """

        if operation == OPERATION_FILE_WRITE and not before.exists:
            return EffectClass.REVERSIBLE_LOCAL, {
                "strategy": "DELETE_CREATED_FILE",
                "guaranteed": True,
                "reason": "Nothing existed before, so removing the new file restores the state.",
            }

        if operation == OPERATION_DIRECTORY_CREATE and not before.exists:
            return EffectClass.REVERSIBLE_LOCAL, {
                "strategy": "REMOVE_CREATED_DIRECTORY",
                "guaranteed": True,
            }

        if operation in (OPERATION_FILE_WRITE, OPERATION_FILE_DELETE) and before.exists:
            if self.undo_store.would_retain(byte_size=before.byte_size):
                return EffectClass.REVERSIBLE_LOCAL, {
                    "strategy": (
                        "RESTORE_RETAINED_CONTENT"
                        if operation == OPERATION_FILE_WRITE
                        else "RESTORE_QUARANTINED_FILE"
                    ),
                    "guaranteed": True,
                    "previous_sha256": before.sha256,
                    "retained_in": str(self.undo_store.root),
                    "reason": (
                        "The previous bytes are kept in the protected undo store, which the "
                        "runtime account cannot reach, so the undo does not depend on the "
                        "good behaviour of the actor being undone."
                    ),
                }
            return EffectClass.IRREVERSIBLE_LOCAL, {
                "strategy": "NOT_REVERSIBLE",
                "guaranteed": False,
                "previous_sha256": before.sha256,
                "previous_byte_size": before.byte_size,
                "reason": (
                    f"{before.byte_size} bytes exceeds the {self.undo_store.max_bytes} byte "
                    "undo ceiling, so the previous content cannot be retained. This effect "
                    "is therefore not called reversible."
                ),
            }

        return EffectClass.REVERSIBLE_LOCAL, {"strategy": "NO_CHANGE_TO_UNDO", "guaranteed": True}

    # -- journal helpers ---------------------------------------------------------

    def _now(self, runtime_epoch: int) -> dict[str, Any]:
        return continuity_time(
            runtime_epoch=runtime_epoch, logical_sequence=0, boot_id=detect_boot_id()
        )

    def _record(
        self,
        *,
        write_context: Any,
        action_id: str,
        state: EffectJournalState,
        detail: dict[str, Any],
    ) -> None:
        event_type = _STATE_EVENTS[state]
        created_at = self._now(int(write_context.runtime_epoch))
        self.ledger.append_one(
            write_context,
            event_type,
            {
                "action_id": action_id,
                "detail": detail,
                "created_at_json": canonical_text(created_at),
            },
            purpose=f"effect-{state.value.lower()}",
        )

    def current_state(self, action_id: str) -> EffectJournalState | None:
        row = self.store.conn.execute(
            "SELECT current_state FROM action_states WHERE action_id=?", (action_id,)
        ).fetchone()
        if row is None:
            return None
        return parse_enum(EffectJournalState, row["current_state"], field="action_state")

    def journal(self, action_id: str) -> list[dict[str, Any]]:
        rows = self.store.conn.execute(
            "SELECT * FROM effect_journal WHERE action_id=? ORDER BY ordinal", (action_id,)
        ).fetchall()
        return [
            {
                "ordinal": int(row["ordinal"]),
                "state": str(row["state"]),
                "detail": self.store.json_load(row["detail_json"]),
                "recorded_at": self.store.json_load(row["recorded_at_json"]),
            }
            for row in rows
        ]

    def envelope(self, action_id: str) -> dict[str, Any] | None:
        row = self.store.conn.execute(
            "SELECT * FROM action_envelopes WHERE action_id=?", (action_id,)
        ).fetchone()
        if row is None:
            return None
        load = self.store.json_load
        return {
            "action_id": str(row["action_id"]),
            "continuation_id": str(row["continuation_id"]),
            "runtime_epoch": int(row["runtime_epoch"]),
            "lease_generation": int(row["lease_generation"]),
            "decision_id": row["decision_id"],
            "commitment_refs": load(row["commitment_refs_json"]),
            "prediction_refs": load(row["prediction_refs_json"]),
            "capability_id": str(row["capability_id"]),
            "operation": str(row["operation"]),
            "target_scope": load(row["target_scope_json"]),
            "precondition_fingerprint": str(row["precondition_fingerprint"]),
            "idempotency_key": str(row["idempotency_key"]),
            "expected_effect": load(row["expected_effect_json"]),
            "effect_class": str(row["effect_class"]),
            "reconciliation_strategy": str(row["reconciliation_strategy"]),
            "resource_reservation_refs": load(row["resource_reservation_refs_json"]),
            "created_at": load(row["created_at_json"]),
        }

    def find_by_idempotency_key(
        self, continuation_id: str, key: str
    ) -> dict[str, Any] | None:
        row = self.store.conn.execute(
            "SELECT action_id FROM action_envelopes WHERE continuation_id=? AND idempotency_key=?",
            (continuation_id, key),
        ).fetchone()
        return None if row is None else self.envelope(str(row["action_id"]))

    # -- the lifecycle ------------------------------------------------------------

    def execute(
        self,
        request: EffectRequest,
        *,
        write_context: Any,
        continuation_id: str,
        credential: Any | None = None,
        fault_injection: str | None = None,
    ) -> dict[str, Any]:
        """Run one action end to end.

        Returns the final journal state and the observed evidence. Raises rather than
        returning a failure for the cases a caller must not treat as ordinary: denied
        authorization, a changed precondition, and an unresolved unknown effect state.
        """

        if fault_injection is not None and fault_injection not in FAULT_POINTS:
            raise ValueError(
                f"Unknown fault injection point {fault_injection!r}; permitted: {sorted(FAULT_POINTS)}"
            )

        # The idempotency lookup is a pure read and comes first, because it can produce a
        # strictly more useful refusal than the barrier can. When this key names an action
        # whose real-world outcome is unknown, the answer the caller needs is "reconcile
        # *this* action", not the general "you are in SAFE_HOLD" -- and the two arrive
        # together, since an unknown outcome is what put the individual in SAFE_HOLD.
        # Nothing is written here and nothing becomes permitted: whatever this returns or
        # raises, the barrier below still governs every path that leads to an effect.
        existing = self.find_by_idempotency_key(continuation_id, request.idempotency_key)
        if existing is not None:
            return self._handle_repeat(existing)

        # An individual in SAFE_HOLD should not even open an action envelope: it does not
        # yet know what state the world is in, and recording an intent it must not carry
        # out would only create another thing to reconcile.
        self._check_lifecycle_barrier("PRE_AUTHORIZATION")

        self._check_envelope(
            continuation_id=continuation_id, request=request, byte_size=len(request.content or b"")
        )

        policy = self.policy_broker.active_policy(continuation_id)
        if policy is None:
            raise AuthorizationDeniedError(
                "No capability policy is active for this continuation, so every consequential "
                "operation is denied. Load a policy first."
            )

        byte_size = len(request.content or b"")

        # -- pre-authorization ---------------------------------------------------
        authorization = self.policy_broker.authorize(
            policy,
            capability_id=request.capability_id,
            operation=request.operation,
            target_scope=request.target_scope(),
            byte_size=byte_size,
        )

        before = observe(authorization.resolved_path)
        precondition_fingerprint = before.fingerprint()
        effect_class, undo_plan = self._reversibility(
            operation=request.operation, before=before
        )
        expected_effect = self.provider.expected_effect(
            operation=request.operation, content=request.content
        )

        action_id = "act-" + sha256_hex(
            {
                "continuation_id": continuation_id,
                "idempotency_key": request.idempotency_key,
                "capability_id": request.capability_id,
                "operation": request.operation,
            }
        )[:32]

        created_at = self._now(int(write_context.runtime_epoch))
        envelope_row = {
            "action_id": action_id,
            "continuation_id": continuation_id,
            "runtime_epoch": int(write_context.runtime_epoch),
            "lease_generation": int(write_context.lease_generation),
            "decision_id": request.decision_id,
            "commitment_refs_json": canonical_text(list(request.commitment_refs)),
            "prediction_refs_json": canonical_text(list(request.prediction_refs)),
            "capability_id": request.capability_id,
            "operation": request.operation,
            "target_scope_json": canonical_text(request.target_scope()),
            "precondition_fingerprint": precondition_fingerprint,
            "idempotency_key": request.idempotency_key,
            "expected_effect_json": canonical_text(expected_effect),
            "effect_class": effect_class.value,
            "reconciliation_strategy": authorization.reconciliation_strategy.value,
            "resource_reservation_refs_json": canonical_text(
                list(request.resource_reservation_refs)
            ),
            "created_at_json": canonical_text(created_at),
        }

        self.ledger.append_one(
            write_context,
            EventType.ACTION_REQUESTED,
            {
                "envelope": envelope_row,
                "detail": {
                    "resolved_path": authorization.resolved_path,
                    "precondition": before.to_dict(),
                    "byte_size": byte_size,
                    "note": (
                        "0.1.x has no decision engine or prediction records; decision_id and "
                        "prediction_refs are carried empty rather than fabricated."
                    ),
                },
                "created_at_json": canonical_text(created_at),
            },
            purpose="effect-request",
        )

        self._record(
            write_context=write_context,
            action_id=action_id,
            state=EffectJournalState.POLICY_AUTHORIZED,
            detail={
                "stage": "PRE_AUTHORIZATION",
                "authorization": authorization.to_dict(),
                "policy_hash": policy.policy_hash(),
            },
        )

        # -- preparation ------------------------------------------------------------
        self._record(
            write_context=write_context,
            action_id=action_id,
            state=EffectJournalState.PREPARED,
            detail={
                "expected_effect": expected_effect,
                "undo_hint": undo_plan,
                "effect_class": effect_class.value,
                "content_sha256": sha256_hex_bytes(request.content)
                if request.content is not None
                else None,
            },
        )

        # -- commit-time authorization ------------------------------------------------
        try:
            commit_authorization, at_commit = self._commit_time_authorization(
                continuation_id=continuation_id,
                request=request,
                byte_size=byte_size,
                precondition_fingerprint=precondition_fingerprint,
                credential=credential,
            )
        except (AuthorizationDeniedError, PreconditionChangedError, LifecycleBarrierError) as exc:
            self._record(
                write_context=write_context,
                action_id=action_id,
                state=EffectJournalState.FAILED,
                detail={
                    "stage": "COMMIT_TIME_AUTHORIZATION",
                    "error_type": type(exc).__name__,
                    "message": str(exc),
                    "recovery_class": EffectRecoveryClass.DEFINITELY_NO_EFFECT.value,
                },
            )
            raise

        # -- effect -------------------------------------------------------------------
        # Durable before the attempt. This record is what makes a crash below
        # recoverable as "unknown" instead of being mistaken for "never started".
        self._record(
            write_context=write_context,
            action_id=action_id,
            state=EffectJournalState.EFFECT_STARTED,
            detail={
                "resolved_path": commit_authorization.resolved_path,
                "operation": request.operation,
                "authorization": commit_authorization.to_dict(),
                "observed_before_effect": at_commit.to_dict(),
            },
        )

        if fault_injection == FAULT_AFTER_JOURNAL_EFFECT_STARTED:
            raise InjectedFault(FAULT_AFTER_JOURNAL_EFFECT_STARTED)

        retained: dict[str, Any] | None = None
        try:
            # Retained *before* the effect and after EFFECT_STARTED is durable. A copy
            # taken afterwards would be a copy of the result.
            retained = self._retain_before_effect(
                action_id=action_id,
                operation=request.operation,
                path=Path(commit_authorization.resolved_path),
                effect_class=effect_class,
            )
            self.provider.apply(
                operation=request.operation,
                path=commit_authorization.resolved_path,
                content=request.content,
                already_quarantined=bool(
                    retained and retained.get("kind") == UndoStore.KIND_QUARANTINE
                ),
            )
        except OSError as exc:
            # The effect may or may not have partially landed. That is precisely the
            # unknown case, and it must not be retried on the caller's behalf.
            self._record(
                write_context=write_context,
                action_id=action_id,
                state=EffectJournalState.UNKNOWN_EFFECT_STATE,
                detail={
                    "stage": "EFFECT_APPLY",
                    "error_type": type(exc).__name__,
                    "message": str(exc),
                    "recovery_class": EffectRecoveryClass.UNKNOWN_EFFECT_STATE.value,
                },
            )
            raise UnknownEffectStateError(
                f"The effect for action {action_id} failed partway with {type(exc).__name__}: "
                f"{exc}. Its real-world outcome is unknown and it will not be retried "
                "automatically. Run 'di-runtime effect reconcile' to resolve it."
            ) from exc

        if fault_injection == FAULT_AFTER_EFFECT_BEFORE_EVIDENCE:
            raise InjectedFault(FAULT_AFTER_EFFECT_BEFORE_EVIDENCE)

        # -- evidence -------------------------------------------------------------------
        after = observe(commit_authorization.resolved_path)
        self._record(
            write_context=write_context,
            action_id=action_id,
            state=EffectJournalState.EFFECT_EVIDENCE_OBSERVED,
            detail={"observed_after_effect": after.to_dict()},
        )

        matches = _evidence_matches(expected_effect, after)
        self._record(
            write_context=write_context,
            action_id=action_id,
            state=EffectJournalState.RESULT_PERSISTED,
            detail={
                "expected_effect": expected_effect,
                "observed_effect": after.to_dict(),
                "matches_expectation": matches,
            },
        )

        result = self.reconcile(
            action_id,
            write_context=write_context,
            continuation_id=continuation_id,
        )
        # Reported back so the individual can see, without reading its own journal,
        # whether what it just did can still be taken back.
        return {
            **result,
            "effect_class": effect_class.value,
            "undo": {
                **undo_plan,
                "retained": retained,
                "reversible": effect_class is EffectClass.REVERSIBLE_LOCAL,
            },
        }

    def _handle_repeat(self, existing: dict[str, Any]) -> dict[str, Any]:
        """Decide what a repeated idempotency key means for an action already on record.

        Only a fully reconciled action can be answered from the record. Anything still
        in flight is refused, because "the journal stops at EFFECT_STARTED" and "the
        outcome is unknown" are the same situation, and a caller that repeats the key
        would otherwise be handed a stale success or, worse, a second effect.
        """

        action_id = existing["action_id"]
        key = existing["idempotency_key"]
        state = self.current_state(action_id)

        if state is EffectJournalState.RECONCILED:
            return {
                "action_id": action_id,
                "state": state.value,
                "repeated": True,
                "note": (
                    "This idempotency key was already used and reconciled. The effect was not "
                    "repeated and the recorded outcome is returned unchanged."
                ),
                "journal": self.journal(action_id),
            }

        if state is EffectJournalState.FAILED:
            raise EffectError(
                f"Action {action_id} with idempotency key {key!r} already failed and was "
                "recorded as such. Request the effect under a new idempotency key; reusing this "
                "one would overwrite a recorded outcome."
            )

        recovery_class, explanation = _classify_journal_state(state)
        if recovery_class is EffectRecoveryClass.DEFINITELY_NO_EFFECT:
            raise EffectError(
                f"Action {action_id} with idempotency key {key!r} is still open at "
                f"{state.value if state else 'an unrecorded state'}. {explanation} Reconcile it "
                "first so the record is closed, then request under a new key."
            )

        raise UnknownEffectStateError(
            f"Action {action_id} with idempotency key {key!r} is at "
            f"{state.value if state else 'an unrecorded state'}. {explanation} Repeating it "
            "would risk applying an effect that may already have happened, so it is refused. "
            "Reconcile it explicitly first."
        )

    def _retain_before_effect(
        self,
        *,
        action_id: str,
        operation: str,
        path: Path,
        effect_class: EffectClass,
    ) -> dict[str, Any] | None:
        """Preserve what the effect is about to destroy.

        A delete is a *move* into quarantine rather than an unlink, so after this the
        file is gone from the sandbox exactly as a delete requires and the only copy is
        somewhere the individual cannot reach. An overwrite copies the previous bytes
        first. Neither happens when the effect was already labelled
        IRREVERSIBLE_LOCAL -- in that case the record and the world agree that nothing
        was kept.
        """

        if effect_class is not EffectClass.REVERSIBLE_LOCAL:
            return None
        if not path.is_file():
            return None
        if operation == OPERATION_FILE_WRITE:
            return self.undo_store.retain_copy(action_id=action_id, source=path).to_dict()
        if operation == OPERATION_FILE_DELETE:
            return self.undo_store.quarantine(action_id=action_id, source=path).to_dict()
        return None

    def _check_lifecycle_barrier(self, stage: str) -> None:
        if self.lifecycle_barrier is not None:
            self.lifecycle_barrier(stage)

    def _check_envelope(
        self, *, continuation_id: str, request: EffectRequest, byte_size: int
    ) -> None:
        """Check the action against the operator's envelope itself.

        The derived policy is what resolves paths and matches rules; this is the
        independent check that the action is inside what the operator actually
        delegated. Two checks against two documents that are supposed to agree, so that
        a disagreement fails closed instead of silently taking the wider of the two.
        """

        if self.envelope_authority is None:
            return
        envelope = self.envelope_authority.current_envelope(continuation_id)
        if envelope is None:
            raise AuthorizationDeniedError(
                "No authority envelope is installed for this continuation, so nothing is "
                "delegated and no effect is permitted. The operator installs the envelope."
            )
        self.envelope_authority.authorize_within_envelope(
            envelope,
            capability_id=request.capability_id,
            operation=request.operation,
            sandbox_root=request.sandbox_root,
            relative_path=request.relative_path,
            byte_size=byte_size,
        )

    def _commit_time_authorization(
        self,
        *,
        continuation_id: str,
        request: EffectRequest,
        byte_size: int,
        precondition_fingerprint: str,
        credential: Any | None,
    ) -> tuple[Authorization, TargetObservation]:
        """Revalidate everything immediately before the permanent effect."""

        # Re-checked here, not only at pre-authorization. Between the two the operator
        # may have put the individual into SAFE_HOLD, and a prepared action must not
        # outrun that decision.
        self._check_lifecycle_barrier("COMMIT_TIME_AUTHORIZATION")

        if self.revalidate_authority is not None:
            self.revalidate_authority()

        self._check_envelope(
            continuation_id=continuation_id, request=request, byte_size=byte_size
        )

        if credential is not None and self.credential_service is not None:
            from ..authority.credentials import SCOPE_EFFECT_REQUEST

            self.credential_service.verify(
                credential,
                required_scope=SCOPE_EFFECT_REQUEST,
                expect_continuation_id=continuation_id,
            )

        # Re-read the policy rather than reusing the parsed object: an operator may
        # have narrowed it, and a reload between request and effect must take effect.
        policy: CapabilityPolicy | None = self.policy_broker.active_policy(continuation_id)
        if policy is None:
            raise AuthorizationDeniedError(
                "The capability policy was withdrawn between request and effect."
            )

        authorization = self.policy_broker.authorize(
            policy,
            capability_id=request.capability_id,
            operation=request.operation,
            target_scope=request.target_scope(),
            byte_size=byte_size,
        )

        at_commit = observe(authorization.resolved_path)
        if at_commit.fingerprint() != precondition_fingerprint:
            raise PreconditionChangedError(
                f"The target {authorization.resolved_path} changed between the request and the "
                "commit point. Refusing to apply an effect that was authorized against a state "
                "that no longer exists."
            )
        return authorization, at_commit

    # -- reconciliation --------------------------------------------------------------

    def reconcile(
        self,
        action_id: str,
        *,
        write_context: Any,
        continuation_id: str,
        operator_resolution: str | None = None,
    ) -> dict[str, Any]:
        """Establish what actually happened and close the action.

        Reconciliation observes the target and compares it with the expectation the
        envelope committed to. It never assumes the effect succeeded because the code
        path completed.
        """

        envelope = self.envelope(action_id)
        if envelope is None:
            raise EffectJournalError(f"No action envelope {action_id!r}.")

        state = self.current_state(action_id)
        if state is EffectJournalState.RECONCILED:
            return {
                "action_id": action_id,
                "state": state.value,
                "already_reconciled": True,
                "journal": self.journal(action_id),
            }

        strategy = parse_enum(
            ReconciliationStrategy,
            envelope["reconciliation_strategy"],
            field="reconciliation_strategy",
        )

        started = any(
            entry["state"] == EffectJournalState.EFFECT_STARTED.value
            for entry in self.journal(action_id)
        )
        if not started:
            self._record(
                write_context=write_context,
                action_id=action_id,
                state=EffectJournalState.RECONCILED,
                detail={
                    "recovery_class": EffectRecoveryClass.DEFINITELY_NO_EFFECT.value,
                    "reason": (
                        "No EFFECT_STARTED entry exists, so the effect cannot have reached the "
                        "world."
                    ),
                    "strategy": strategy.value,
                },
            )
            return self._result(action_id, EffectRecoveryClass.DEFINITELY_NO_EFFECT)

        if strategy is ReconciliationStrategy.MANUAL_RECONCILIATION_REQUIRED and not operator_resolution:
            raise UnknownEffectStateError(
                f"Action {action_id} declares MANUAL_RECONCILIATION_REQUIRED. An operator must "
                "state what happened; the runtime will not guess."
            )

        resolved_path = _resolved_path_from_journal(self.journal(action_id))
        if resolved_path is None:
            raise EffectJournalError(
                f"Action {action_id} has an EFFECT_STARTED entry without a resolved path."
            )

        observed = observe(resolved_path)
        expected = envelope["expected_effect"]
        matches = _evidence_matches(expected, observed)
        precondition_unchanged = observed.fingerprint() == envelope["precondition_fingerprint"]

        if matches:
            recovery_class = EffectRecoveryClass.CONFIRMED_EFFECT
            reason = "The target matches the effect the envelope expected."
        elif precondition_unchanged:
            recovery_class = EffectRecoveryClass.DEFINITELY_NO_EFFECT
            reason = (
                "The target still matches the precondition recorded before the attempt, so the "
                "effect did not reach it."
            )
        else:
            recovery_class = EffectRecoveryClass.PARTIAL_EFFECT
            reason = (
                "The target matches neither the expected effect nor the recorded precondition, "
                "so it was changed but not as intended."
            )

        detail: dict[str, Any] = {
            "recovery_class": recovery_class.value,
            "reason": reason,
            "strategy": strategy.value,
            "expected_effect": expected,
            "observed_effect": observed.to_dict(),
        }
        if operator_resolution:
            detail["operator_resolution"] = operator_resolution

        self._record(
            write_context=write_context,
            action_id=action_id,
            state=EffectJournalState.RECONCILED,
            detail=detail,
        )
        return self._result(action_id, recovery_class)

    def _result(self, action_id: str, recovery_class: EffectRecoveryClass) -> dict[str, Any]:
        return {
            "action_id": action_id,
            "state": EffectJournalState.RECONCILED.value,
            "recovery_class": recovery_class.value,
            "journal": self.journal(action_id),
        }

    # -- recovery ----------------------------------------------------------------------

    def classify_pending(self, continuation_id: str) -> list[dict[str, Any]]:
        """Classify every action that has not reached a terminal state.

        The four classes the master plan requires are all distinguished here, and the
        unknown class is never silently promoted to one of the others.
        """

        rows = self.store.conn.execute(
            "SELECT a.action_id, s.current_state FROM action_envelopes a "
            "LEFT JOIN action_states s ON s.action_id = a.action_id "
            "WHERE a.continuation_id=? ORDER BY a.rowid",
            (continuation_id,),
        ).fetchall()

        findings: list[dict[str, Any]] = []
        for row in rows:
            action_id = str(row["action_id"])
            raw_state = row["current_state"]
            if raw_state is None:
                continue
            state = parse_enum(EffectJournalState, raw_state, field="action_state")
            if state in (EffectJournalState.RECONCILED, EffectJournalState.FAILED):
                continue

            recovery_class, explanation = _classify_journal_state(state)
            findings.append(
                {
                    "action_id": action_id,
                    "journal_state": state.value,
                    "recovery_class": recovery_class.value,
                    "explanation": explanation,
                    "envelope": self.envelope(action_id),
                }
            )
        return findings

    def mark_unknown(
        self,
        action_id: str,
        *,
        write_context: Any,
        reason: str,
    ) -> dict[str, Any]:
        """Record that an action's outcome could not be established."""

        self._record(
            write_context=write_context,
            action_id=action_id,
            state=EffectJournalState.UNKNOWN_EFFECT_STATE,
            detail={
                "reason": reason,
                "recovery_class": EffectRecoveryClass.UNKNOWN_EFFECT_STATE.value,
            },
        )
        return {
            "action_id": action_id,
            "state": EffectJournalState.UNKNOWN_EFFECT_STATE.value,
            "recovery_class": EffectRecoveryClass.UNKNOWN_EFFECT_STATE.value,
        }


def _classify_journal_state(
    state: EffectJournalState | None,
) -> tuple[EffectRecoveryClass, str]:
    """Map an open journal state to what it says about the world.

    One function so that recovery scanning and idempotency-key refusal cannot drift
    apart: an action that recovery calls unknown must also be an action the broker
    refuses to repeat.
    """

    if state in (
        EffectJournalState.REQUEST_RECEIVED,
        EffectJournalState.POLICY_AUTHORIZED,
        EffectJournalState.PREPARED,
    ):
        return (
            EffectRecoveryClass.DEFINITELY_NO_EFFECT,
            "The journal stops before EFFECT_STARTED, so no effect can have been attempted.",
        )
    if state is EffectJournalState.EFFECT_STARTED:
        return (
            EffectRecoveryClass.UNKNOWN_EFFECT_STATE,
            "EFFECT_STARTED is recorded but no evidence was ever observed, so whether the "
            "effect reached the world is unknown.",
        )
    if state in (
        EffectJournalState.EFFECT_EVIDENCE_OBSERVED,
        EffectJournalState.RESULT_PERSISTED,
    ):
        return (
            EffectRecoveryClass.CONFIRMED_EFFECT,
            "Evidence was observed but the action was never reconciled, so the effect "
            "happened and only its bookkeeping is incomplete.",
        )
    if state is EffectJournalState.UNKNOWN_EFFECT_STATE:
        return (
            EffectRecoveryClass.UNKNOWN_EFFECT_STATE,
            "The action was explicitly recorded as having an unestablished outcome.",
        )
    return (
        EffectRecoveryClass.UNKNOWN_EFFECT_STATE,
        f"Journal state {state.value if state else 'missing'} has no recovery classification.",
    )


def sha256_hex_bytes(data: bytes | None) -> str | None:
    if data is None:
        return None
    import hashlib

    return hashlib.sha256(data).hexdigest()


def _evidence_matches(expected: dict[str, Any], observed: TargetObservation) -> bool:
    actual = observed.to_dict()
    return all(actual.get(key) == value for key, value in expected.items())


def _resolved_path_from_journal(entries: Sequence[dict[str, Any]]) -> str | None:
    for entry in entries:
        if entry["state"] == EffectJournalState.EFFECT_STARTED.value:
            path = entry["detail"].get("resolved_path")
            if path:
                return str(path)
    return None
