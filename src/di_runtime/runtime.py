"""The assembled runtime: identity, authority, effects, recovery and habitat together.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

This is the object the command line drives in direct mode and the trusted supervisor
drives in supervised mode. It owns the boot sequence, which is the one place where the
order of operations really matters::

    verify identity
      -> acquire the writer lease            (nobody else may write)
      -> open a new runtime epoch            (a new embodiment, same individual)
      -> attest the running code             (record what is actually running)
      -> issue an ephemeral credential       (bound to epoch, generation, boot, habitat)
      -> run recovery                        (establish what state we woke up in)

Recovery runs last because it needs authority to record its own findings, and first
among the things that happen *after* boot because nothing else should proceed while an
effect's outcome is still unknown.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .authority.credentials import (
    DEFAULT_CREDENTIAL_SECONDS,
    AttestationService,
    CredentialService,
    RuntimeCredential,
)
from .authority.envelope_service import EnvelopeAuthority
from .authority.lease import DEFAULT_LEASE_SECONDS, WriterAuthorityService
from .authority.root_policy import default_root_envelope_document
from .effects.broker import EffectBroker, EffectRequest
from .effects.policy import CapabilityPolicyBroker, policy_document_from_envelope
from .enums import (
    HabitatMode,
    LifecycleState,
    Principal,
    ProposalStatus,
    RecoveryVerdict,
    TerminationClass,
    parse_enum,
)
from .errors import (
    AuthorizationDeniedError,
    DIRuntimeError,
    IdentityIntegrityError,
    IntegrityPreflightError,
    LedgerIntegrityError,
    LifecycleBarrierError,
    NotInitializedError,
    StateHeadMismatchError,
)
from .identity.activation import ActivationClaim, current_holder
from .identity.service import IdentityService
from .ledger.service import LedgerService
from .persistence.migrations import MigrationRunner
from .recovery.checkpoint import CheckpointService
from .recovery.continuity_ops import activate_fork, migrate_habitat, plan_fork
from .recovery.service import RecoveryService
from .security.emergency import EmergencyControlJournal
from .security.habitat import HabitatVerifier
from .timebase import detect_boot_id, process_fingerprint


class DigitalIndividualRuntime:
    """One embodiment of one continuation, with every 0.1.x service wired up."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        mode: HabitatMode = HabitatMode.DIRECT,
        read_only: bool = False,
        supervisor_owns_store: bool = False,
        claim_activation: bool = True,
    ) -> None:
        self.identity = IdentityService(state_dir, read_only=read_only)
        self.store = self.identity.store
        self.ledger: LedgerService = self.identity.ledger
        self.authority: WriterAuthorityService = self.identity.authority
        self.attestation = AttestationService(self.store, self.ledger)
        self.credentials = CredentialService(self.store, self.ledger)
        self.policy_broker = CapabilityPolicyBroker(self.store, self.ledger)
        self.envelope = EnvelopeAuthority(self.store, self.ledger)
        self.effects = EffectBroker(
            self.store,
            self.ledger,
            self.policy_broker,
            credential_service=self.credentials,
            revalidate_authority=self._revalidate_authority,
            lifecycle_barrier=self._lifecycle_barrier,
            envelope_authority=self.envelope,
        )
        self.checkpoints = CheckpointService(self.store, self.ledger)
        self.recovery = RecoveryService(self.store, self.ledger, effect_broker=self.effects)
        self.habitat = HabitatVerifier(
            self.store,
            self.ledger,
            mode=mode,
            supervisor_owns_store=supervisor_owns_store,
        )
        self.mode = mode
        self.credential: RuntimeCredential | None = None
        #: Held for as long as this embodiment is live. Writer fencing keeps two writers
        #: out of one store; this keeps two stores from both claiming to be the same
        #: continuation, which fencing cannot see and nothing later can merge.
        self._activation: ActivationClaim | None = None
        self.claim_activation = claim_activation
        #: Installed by the supervisor. Returns a dict when an operator has pulled the
        #: emergency barrier and None otherwise. Checked before the durable lifecycle
        #: hold, because the barrier exists precisely for the case where the store
        #: executor is not answering and no durable record can be written yet.
        self.emergency_barrier: Any | None = None
        #: Survives a crash. The in-memory barrier is immediate; this is what makes it
        #: durable without needing the store executor that has stopped responding.
        self.emergency_journal = EmergencyControlJournal(self.store.state_dir)

    # -- lifecycle -------------------------------------------------------------

    def close(self) -> None:
        if self._activation is not None:
            self._activation.release()
            self._activation = None
        self.identity.close()

    def __enter__(self) -> "DigitalIndividualRuntime":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    @property
    def continuation_id(self) -> str:
        return self.identity.require_current_continuation_id()

    def write_context(self) -> Any:
        return self.identity.write_context(
            credential_id=None if self.credential is None else self.credential.credential_id
        )

    #: Lifecycle states in which a protected effect must not proceed. SAFE_HOLD is the
    #: one that matters most: it means the individual could not establish what state the
    #: world is in, and an individual that cannot describe the world must not keep
    #: changing it. The others are the operator's levers, and they must work whether or
    #: not the individual cooperates.
    EFFECT_BARRIER_STATES = frozenset(
        {
            LifecycleState.SAFE_HOLD,
            LifecycleState.OPERATOR_PAUSED,
            LifecycleState.MAINTENANCE,
            LifecycleState.TERMINATING,
            LifecycleState.RECOVERING,
        }
    )

    def current_lifecycle_state(self) -> LifecycleState:
        row = self.store.conn.execute(
            "SELECT lifecycle_state FROM continuity_heads WHERE continuation_id=?",
            (self.continuation_id,),
        ).fetchone()
        if row is None:
            raise DIRuntimeError("No continuity head; the lifecycle state is unknown.")
        from .enums import parse_enum

        return parse_enum(LifecycleState, row["lifecycle_state"], field="lifecycle_state")

    def _lifecycle_barrier(self, stage: str) -> None:
        """Refuse a protected effect while the lifecycle forbids it.

        Read from the store rather than from memory on every call, because the operator
        changes it from a different process and an in-memory copy would be exactly one
        step behind the decision that matters.
        """

        # The durable emergency record comes first, and it is read from disk every
        # time. A hold placed before a crash is still in force after it, and an
        # individual must not act its way past a decision a person already made.
        persisted = self.emergency_journal.current()
        if persisted is not None:
            raise LifecycleBarrierError(
                f"An operator emergency hold is recorded at {stage}: "
                f"{persisted.get('reason')}. It was written outside the ledger so that it "
                "would survive exactly this -- a crash, a restart, a wedged executor. No "
                "protected effect starts while it stands. Reading, verifying and "
                "reconciling remain available. Only the operator lane lifts it."
            )

        # Then the in-memory barrier, which is what makes emergency control immediate.
        if self.emergency_barrier is not None:
            emergency = self.emergency_barrier()
            if emergency:
                raise LifecycleBarrierError(
                    f"An operator emergency barrier is in force at {stage}: "
                    f"{emergency.get('reason')} (placed {emergency.get('placed_at_utc')}). "
                    "No protected effect starts while it is set. Reading, verifying and "
                    "reconciling remain available. The operator releases it with "
                    "'operator barrier --action RELEASE', or makes it durable with "
                    "'operator lifecycle SAFE_HOLD'."
                )

        # The hold is checked before the head column, and independently of it. The head
        # is a projection that a boot, a stop or a bug could move; the hold is the
        # operator's standing decision, and it is the one that must be decisive.
        hold = self.identity.current_operator_hold()
        if hold is not None:
            raise LifecycleBarrierError(
                f"An operator hold ({hold['hold_id']}) placed the individual in "
                f"{hold['lifecycle_state']} at {stage}: {hold['reason']}. Protected effects "
                "are barred until the operator returns it to ACTIVE. Reading, verifying, "
                "reconciling and recording an authority expansion proposal all remain "
                "available -- an individual under hold can still establish what happened "
                "and still say what it needs."
            )

        state = self.current_lifecycle_state()
        if state in self.EFFECT_BARRIER_STATES:
            raise LifecycleBarrierError(
                f"The individual is in {state.value} at {stage}, so protected effects are "
                "barred. Reads, verification and reconciliation remain available. "
                + (
                    "SAFE_HOLD means an action's real-world outcome could not be "
                    "established; reconcile it before acting again."
                    if state is LifecycleState.SAFE_HOLD
                    else "This is an operator lifecycle decision and only the operator lane "
                    "can lift it."
                )
            )

    def _revalidate_authority(self) -> None:
        """Commit-time hook: confirm this embodiment still holds authority.

        Raises :class:`StaleWriterError` if the lease was taken over, which aborts the
        effect before it happens rather than after.
        """

        lease = self.identity.lease
        if lease is None:
            raise DIRuntimeError("No writer lease is held; refusing a consequential effect.")
        row = self.store.conn.execute(
            "SELECT lease_generation, status FROM writer_authority WHERE continuation_id=?",
            (lease.continuation_id,),
        ).fetchone()
        if row is None or int(row["lease_generation"]) != lease.lease_generation:
            from .errors import StaleWriterError

            raise StaleWriterError(
                "Writer authority changed between the request and the commit point; the effect "
                "was not applied."
            )
        if str(row["status"]) != "ACTIVE":
            from .errors import StaleWriterError

            raise StaleWriterError(
                f"Writer authority is {row['status']} at the commit point; the effect was not "
                "applied."
            )

    # -- genesis and boot -------------------------------------------------------

    def initialize(
        self,
        *,
        habitat_id: str,
        habitat_profile_ref: str = "local-workstation",
        sandbox_root: Path | str | None = None,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
    ) -> dict[str, Any]:
        snapshot = self.identity.initialize(
            habitat_id=habitat_id,
            habitat_profile_ref=habitat_profile_ref,
            lease_seconds=lease_seconds,
        )
        result: dict[str, Any] = {"snapshot": snapshot}

        if sandbox_root is not None:
            # Genesis is an operator act by definition -- somebody chose to create this
            # individual -- so the first envelope is installed with operator authority.
            # Every later change to it must come over the operator lane.
            result["envelope"] = self.install_envelope(
                document=default_root_envelope_document(
                    continuation_id=snapshot["continuation"]["continuation_id"],
                    sandbox_root=sandbox_root,
                ),
                installed_by=Principal.OPERATOR_CONTROL,
            )

        result["snapshot"] = self.identity.snapshot()
        return result

    def boot(
        self,
        *,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        credential_seconds: int = DEFAULT_CREDENTIAL_SECONDS,
        force: bool = False,
        run_recovery: bool = True,
        verify_habitat: bool = True,
    ) -> dict[str, Any]:
        """Reopen the continuation and establish full execution authority.

        The preflight comes first and is read-only. In 0.1.6 the boot sequence acquired
        a lease, appended an epoch and issued a credential *before* recovery decided
        whether the history was sound, so a store with a tampered ledger came up ACTIVE
        with full authority and could still act. Nothing is written now until the
        history verifies.
        """

        preflight = self.integrity_preflight()
        if not preflight["sound"]:
            return {
                "booted": False,
                "integrity_preflight": preflight,
                "authority_granted": False,
                "message": (
                    "The read-only integrity preflight found this store's history unsound. "
                    "No writer lease was acquired, no runtime epoch was opened, no credential "
                    "was issued and no ledger event was appended. Nothing was written at all, "
                    "because extending a chain that does not verify would destroy the evidence "
                    "of what went wrong. Use the operator lane to inspect and restore."
                ),
            }

        # Read before authority. An individual under an emergency hold comes up unable
        # to act, rather than acting first and being stopped afterwards.
        emergency = self.emergency_journal.current()

        # Claimed before the lease, because being the only live embodiment is a
        # precondition for having authority at all. Nothing has been written yet if this
        # refuses.
        activation = self._claim_activation()

        snapshot = self.identity.boot(lease_seconds=lease_seconds, force=force)
        continuation_id = snapshot["continuation"]["continuation_id"]
        lease = self.identity.lease
        assert lease is not None  # boot() either sets the lease or raises

        attestation = self.attestation.attest(
            write_context=self.identity.write_context(),
            continuation_id=continuation_id,
            runtime_epoch=snapshot["runtime_epoch"]["runtime_epoch"],
            lease_generation=lease.lease_generation,
            habitat_incarnation_id=snapshot["habitat_incarnation"]["habitat_incarnation_id"],
        )

        self.credential = self.credentials.issue(
            write_context=self.identity.write_context(),
            continuation_id=continuation_id,
            identity_root_id=snapshot["identity_root"]["identity_root_id"],
            runtime_epoch=snapshot["runtime_epoch"]["runtime_epoch"],
            lease_generation=lease.lease_generation,
            habitat_incarnation_id=snapshot["habitat_incarnation"]["habitat_incarnation_id"],
            attestation_id=attestation["attestation_id"],
            seconds=credential_seconds,
        )

        result: dict[str, Any] = {
            "booted": True,
            "integrity_preflight": preflight,
            "activation": activation,
            "emergency_hold": emergency,
            "snapshot": self.identity.snapshot(),
            "attestation": attestation,
            "credential_id": self.credential.credential_id,
        }

        # The enforced policy is re-derived from the operator's envelope on every boot.
        # There is no path by which the individual supplies a policy document of its own.
        if self.envelope.policy_store.envelope_exists():
            try:
                result["authority"] = self._refresh_policy_from_envelope(continuation_id)
            except DIRuntimeError as exc:
                result["envelope_error"] = str(exc)

        if verify_habitat:
            result["habitat"] = self.habitat.verify_and_record(
                write_context=self.write_context(), continuation_id=continuation_id
            )

        if run_recovery:
            recovery = self.recovery.recover(
                write_context=self.write_context(), continuation_id=continuation_id
            )
            result["recovery"] = recovery

            # An operator hold outlives the reboot that would otherwise clear it. In
            # 0.1.6 this branch set ACTIVE unconditionally, so an operator could place
            # SAFE_HOLD and the individual would leave it simply by starting again --
            # which made the operator's most important lever advisory. Re-entering the
            # held state here is not a punishment: it is what makes "pause" mean
            # something after a restart.
            hold = self.identity.current_operator_hold(continuation_id)
            if hold is not None:
                held = parse_enum(
                    LifecycleState, hold["lifecycle_state"], field="operator hold state"
                )
                self.identity.set_lifecycle_state(
                    held,
                    reason=f"operator hold {hold['hold_id']} still in force: {hold['reason']}",
                    changed_by=Principal.SUPERVISOR_INTERNAL.value,
                )
                result["operator_hold"] = hold
            elif recovery.get("verdict") != RecoveryVerdict.SAFE_HOLD_REQUIRED.value:
                self.identity.set_lifecycle_state(
                    LifecycleState.ACTIVE, reason="boot completed with no unresolved findings"
                )
            result["snapshot"] = self.identity.snapshot()

        return result

    def _claim_activation(self) -> dict[str, Any]:
        """Take the host-wide claim on this continuation, or refuse to come up."""

        if not self.claim_activation:
            return {
                "claimed": False,
                "reason": (
                    "This runtime was constructed with activation claiming disabled, so "
                    "nothing establishes that it is the only live embodiment of its "
                    "continuation."
                ),
            }
        if self._activation is not None and self._activation.acquired:
            return {"claimed": True, **self._activation.describe()}
        claim = ActivationClaim(self.continuation_id, state_dir=self.store.state_dir)
        record = claim.acquire()
        self._activation = claim
        return {"claimed": True, **record, **claim.describe()}

    def activation_status(self) -> dict[str, Any]:
        """What holds this continuation, from this process's point of view."""

        if self._activation is not None:
            return {"this_process_holds_it": self._activation.acquired, **self._activation.describe()}
        return {"this_process_holds_it": False, "host": current_holder(self.continuation_id)}

    def integrity_preflight(self) -> dict[str, Any]:
        """Verify identity, ledger chain and projection rebuild without writing anything.

        Returns a report rather than raising, so that a caller can present the finding
        to an operator instead of only seeing a traceback. Every failure mode is named
        separately, because "the root was altered", "the chain is broken" and "a
        projection row was edited" call for different responses.
        """

        report: dict[str, Any] = {"checked": [], "sound": True}

        # The schema comes first. Everything below reads tables that a store from an
        # earlier milestone does not have yet, and a raw "no such table" is a worse
        # answer than "run the migration": one describes the symptom, the other names
        # the action.
        self.store.require_current_schema()
        report["checked"].append("schema_version")

        try:
            self.identity.verify_integrity()
            report["checked"].append("identity_root")
        except (IdentityIntegrityError, NotInitializedError) as exc:
            return {**report, "sound": False, "failure": "IDENTITY", "detail": str(exc)}

        continuation_id = self.continuation_id
        try:
            report["ledger"] = self.ledger.verify_chain(continuation_id)
            report["checked"].append("ledger_chain")
        except LedgerIntegrityError as exc:
            return {**report, "sound": False, "failure": "LEDGER_CHAIN", "detail": str(exc)}

        try:
            rebuild = self.ledger.require_rebuild_match(continuation_id)
            report["checked"].append("projection_rebuild")
            report["replay_isolation"] = rebuild.get("replay_isolation")
        except StateHeadMismatchError as exc:
            return {**report, "sound": False, "failure": "PROJECTION", "detail": str(exc)}

        report["read_only"] = True
        return report

    def _operator_write_context(self, what: str) -> Any:
        """The context an operator-lane write should use.

        Prefers the live lease when there is one, so an operator acting on a running
        individual writes in the ordinary way. Falls back to
        :meth:`operator_control_context` when no epoch is open, because every one of
        these operations -- set the envelope, decide a proposal, pause, revoke -- has to
        work on an individual that is stopped, crashed, or refusing to cooperate. In
        0.1.6 they all required the individual's own writer lease, which meant the
        control lane worked only while the individual was running and willing.
        """

        if self.identity.lease is not None:
            return self.write_context()
        return self.operator_control_context(f"operator {what} with no epoch open")

    def _refresh_policy_from_envelope(
        self, continuation_id: str, *, write_context: Any | None = None
    ) -> dict[str, Any]:
        """Re-derive and record the enforcement policy from the operator's envelope."""

        envelope = self.envelope.current_envelope(continuation_id)
        if envelope is None:
            raise DIRuntimeError("No authority envelope is installed.")
        document = policy_document_from_envelope(envelope)
        policy = self.policy_broker.load(
            write_context=write_context if write_context is not None else self.write_context(),
            continuation_id=continuation_id,
            document=document,
        )
        return {
            "envelope_hash": envelope.envelope_hash(),
            "policy_id": policy.policy_id(),
            "grant_count": len(envelope.grants),
            "sandbox_roots": envelope.sandbox_roots,
            "open_proposals": len(self.envelope.open_proposals(continuation_id)),
        }

    # -- authority envelope ------------------------------------------------------

    def install_envelope(
        self,
        *,
        document: dict[str, Any],
        installed_by: Principal = Principal.OPERATOR_CONTROL,
    ) -> dict[str, Any]:
        """Put an authority envelope in force. Operator authority only.

        Called from genesis and from the operator lane. There is deliberately no
        runtime-lane path to this method: an envelope its holder can rewrite is not an
        envelope.
        """

        continuation_id = self.continuation_id
        context = self._operator_write_context("envelope install")
        result = self.envelope.install_envelope(
            write_context=context,
            continuation_id=continuation_id,
            document=document,
            installed_by=installed_by,
        )
        result["policy"] = self._refresh_policy_from_envelope(
            continuation_id, write_context=context
        )
        return result

    def authority_status(self) -> dict[str, Any]:
        return self.envelope.describe(self.continuation_id)

    def subdelegate(self, **kwargs: Any) -> dict[str, Any]:
        return self.envelope.subdelegate(
            write_context=self.write_context(),
            continuation_id=self.continuation_id,
            **kwargs,
        )

    def propose_expansion(self, **kwargs: Any) -> dict[str, Any]:
        return self.envelope.propose_expansion(
            write_context=self.write_context(),
            continuation_id=self.continuation_id,
            **kwargs,
        )

    def decide_proposal(
        self,
        *,
        proposal_id: str,
        status: ProposalStatus,
        note: str | None = None,
    ) -> dict[str, Any]:
        return self.envelope.decide_proposal(
            write_context=self._operator_write_context("proposal decision"),
            proposal_id=proposal_id,
            status=status,
            note=note,
        )

    def stop(
        self,
        termination_class: str | TerminationClass = TerminationClass.OPERATOR_STOP,
        *,
        changed_by: Principal = Principal.RUNTIME_AUTONOMY,
    ) -> dict[str, Any]:
        snapshot = self.identity.stop(termination_class, changed_by=changed_by.value)
        self.credential = None
        if self._activation is not None:
            self._activation.release()
        return snapshot

    # -- pass-through operations --------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        return self.identity.snapshot()

    def verify(self, *, deep: bool = True) -> dict[str, Any]:
        return self.identity.verify(deep=deep)

    def history(self) -> list[dict[str, Any]]:
        return self.identity.runtime_history()

    def migration_runner(self) -> MigrationRunner:
        return MigrationRunner(self.store)

    def execute_effect(
        self, request: EffectRequest, *, fault_injection: str | None = None
    ) -> dict[str, Any]:
        return self.effects.execute(
            request,
            write_context=self.write_context(),
            continuation_id=self.continuation_id,
            credential=self.credential,
            fault_injection=fault_injection,
        )

    def reconcile_effect(
        self, action_id: str, *, operator_resolution: str | None = None
    ) -> dict[str, Any]:
        return self.effects.reconcile(
            action_id,
            write_context=self.write_context(),
            continuation_id=self.continuation_id,
            operator_resolution=operator_resolution,
        )

    # -- undo and quarantine ------------------------------------------------------

    def undo_status(self) -> dict[str, Any]:
        """What can still be taken back, and how much space it costs."""

        return self.effects.undo_store.describe()

    def undo_restore(self, action_id: str) -> dict[str, Any]:
        """Put back what a destructive effect displaced.

        Subject to the same two gates as any other protected effect -- the lifecycle
        barrier and the authority envelope -- because putting a file back is still
        changing the world, and an individual under an operator hold must not be able to
        change the world by calling it a restore.
        """

        self._lifecycle_barrier("UNDO_RESTORE")

        entry = next(
            (e for e in self.effects.undo_store.entries() if e.get("action_id") == action_id),
            None,
        )
        if entry is None:
            raise DIRuntimeError(
                f"Nothing is retained for action {action_id!r}. Either it was never a "
                "reversible effect or the operator has purged it."
            )

        target = Path(str(entry["original_path"])).resolve()
        envelope = self.envelope.current_envelope(self.continuation_id)
        if envelope is None:
            raise DIRuntimeError("No authority envelope is installed, so nothing may be written.")
        inside = any(
            target == Path(root).resolve() or Path(root).resolve() in target.parents
            for root in envelope.sandbox_roots.values()
        )
        if not inside:
            raise AuthorizationDeniedError(
                f"{target} is not inside any sandbox root of the current envelope, so it "
                "cannot be restored. The envelope may have narrowed since the action; the "
                "retained bytes are still held and an operator can place them."
            )

        result = self.effects.undo_store.restore(action_id)
        return {**result, "gates": ["LIFECYCLE_BARRIER", "ENVELOPE_CONTAINMENT"]}

    def undo_purge(self, *, action_id: str | None = None) -> dict[str, Any]:
        """Operator only. Destroys the last copy."""

        return self.effects.undo_store.purge(action_id=action_id)

    def classify_pending(self) -> list[dict[str, Any]]:
        return self.effects.classify_pending(self.continuation_id)

    def create_checkpoint(self) -> dict[str, Any]:
        return self.checkpoints.create_checkpoint(
            write_context=self.write_context(), continuation_id=self.continuation_id
        )

    def list_checkpoints(self) -> list[dict[str, Any]]:
        return self.checkpoints.list_checkpoints(self.continuation_id)

    def verify_checkpoint(self, checkpoint_id: str) -> dict[str, Any]:
        return self.checkpoints.verify_checkpoint(checkpoint_id)

    def create_backup(
        self, *, include_secrets: bool = False, label: str | None = None
    ) -> dict[str, Any]:
        return self.checkpoints.create_backup(
            write_context=self.write_context(),
            continuation_id=self.continuation_id,
            include_secrets=include_secrets,
            label=label,
        )

    def list_backups(self) -> list[dict[str, Any]]:
        return self.checkpoints.list_backups(self.continuation_id)

    def recovery_scan(self) -> dict[str, Any]:
        return self.recovery.scan(self.continuation_id)

    def verify_habitat(self) -> dict[str, Any]:
        return self.habitat.verify_and_record(
            write_context=self.write_context(), continuation_id=self.continuation_id
        )

    def plan_fork(self) -> dict[str, Any]:
        return plan_fork(self.identity)

    def activate_fork(
        self,
        *,
        child_state_dir: Path | str,
        habitat_id: str,
        habitat_profile_ref: str = "local-workstation",
    ) -> dict[str, Any]:
        return activate_fork(
            self.identity,
            child_state_dir=child_state_dir,
            habitat_id=habitat_id,
            habitat_profile_ref=habitat_profile_ref,
        )

    def migrate_habitat(
        self, *, to_habitat_id: str, to_habitat_profile_ref: str = "local-workstation"
    ) -> dict[str, Any]:
        return migrate_habitat(
            self.identity,
            to_habitat_id=to_habitat_id,
            to_habitat_profile_ref=to_habitat_profile_ref,
        )

    def revoke_authority(self, *, reason: str) -> dict[str, Any]:
        return self.authority.revoke(self.continuation_id, reason=reason)

    def credential_status(self) -> list[dict[str, Any]]:
        return self.credentials.describe(self.continuation_id)

    def read_ledger(
        self, *, from_sequence: int = 0, limit: int | None = 50
    ) -> list[dict[str, Any]]:
        events = self.ledger.read_events(
            self.continuation_id, from_sequence=from_sequence, limit=limit
        )
        return [
            {
                "logical_sequence": event.logical_sequence,
                "event_type": event.event_type,
                "event_id": event.event_id,
                "runtime_epoch": event.runtime_epoch,
                "transaction_id": event.transaction_id,
                "previous_event_hash": event.previous_event_hash,
                "event_hash": event.event_hash,
                "payload_hash": event.payload_hash,
                "created_at": event.created_at,
            }
            for event in events
        ]

    def read_ledger_event(self, logical_sequence: int) -> dict[str, Any]:
        events = self.ledger.read_events(
            self.continuation_id, from_sequence=logical_sequence - 1, limit=1
        )
        if not events:
            raise NotInitializedError(f"No ledger event at sequence {logical_sequence}.")
        return events[0].to_dict()

    def set_lifecycle_state(
        self,
        state: LifecycleState,
        *,
        reason: str,
        changed_by: Principal = Principal.RUNTIME_AUTONOMY,
    ) -> dict[str, Any]:
        """Change the lifecycle state, recording who decided it.

        The operator path works whether or not an epoch is open. When no lease exists
        the trusted supervisor writes with :meth:`operator_control_context`, because an
        operator who can only pause a cooperating individual has no control lane at all.
        """

        context = None
        if changed_by is Principal.OPERATOR_CONTROL and self.identity.lease is None:
            context = self.operator_control_context(
                f"operator lifecycle transition to {state.value} with no epoch open"
            )
        result = self.identity.set_lifecycle_state(
            state, reason=reason, changed_by=changed_by.value, write_context=context
        )
        hold = self.identity.current_operator_hold()
        return {**result, "operator_hold": hold}

    def operator_control_context(self, reason: str) -> Any:
        """A write context for an operator decision the individual is not party to.

        Writer fencing exists so that two embodiments cannot both believe they are
        authoritative. It is not a permission system, and it must not become one that
        the individual can use against its operator: if placing a hold needed the
        individual's live lease, then holding the lease would defeat the hold, and
        "the operator can pause without the individual's cooperation" would be false.

        The bypass is narrow, explicit and recorded in the event's provenance. It is
        used only for operator-lane decisions, never for anything the individual asks
        for, and the append still takes the same transaction, reads the same head inside
        it, and links the same chain.
        """

        from .ledger.service import WriteContext

        continuation_id = self.continuation_id
        head = self.store.conn.execute(
            "SELECT runtime_epoch FROM continuity_heads WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        if head is None:
            raise DIRuntimeError("No continuity head; there is nothing to control.")
        return WriteContext(
            continuation_id=continuation_id,
            runtime_epoch=int(head["runtime_epoch"]),
            lease_generation=0,
            boot_id=detect_boot_id(),
            process_fingerprint={
                **process_fingerprint(),
                "principal": Principal.OPERATOR_CONTROL.value,
            },
            credential_id=None,
            bypass_fencing_reason=reason,
        )

    def current_operator_hold(self) -> dict[str, Any] | None:
        return self.identity.current_operator_hold()

    def renew_lease(self, *, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> dict[str, Any]:
        lease = self.identity.lease
        if lease is None:
            raise DIRuntimeError("No writer lease is held.")
        self.identity.lease = self.authority.renew(lease, lease_seconds=lease_seconds)
        return self.authority.describe(self.continuation_id)
