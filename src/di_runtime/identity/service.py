"""Genesis, reopen, lifecycle and integrity verification.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

This is the service the command line and the supervisor both drive. It owns the
sequence that turns "a directory on disk" into "the same individual, running again":
verify what is there, take writer authority, open a new runtime epoch, and record all
of it in the ledger.

Restart is not identity change. The only thing a reopen adds is a new
``RuntimeEpochRecord``; the identity root, continuation and lineage are read, checked
and left exactly as they were.
"""

from __future__ import annotations

import os
import socket
import uuid
from pathlib import Path
from typing import Any, Final

from ..canonical import SERIALIZATION_FORMAT, ZERO_HASH, canonical_text, sha256_hex
from ..enums import (
    ContinuationStatus,
    HabitatIncarnationStatus,
    LifecycleState,
    LineageStatus,
    TerminationClass,
    parse_enum,
)
from ..errors import (
    ActiveRuntimeError,
    AlreadyInitializedError,
    IdentityIntegrityError,
    NotInitializedError,
)
from ..ledger.events import EventType
from ..ledger.service import LedgerService, WriteContext, migration_context
from ..persistence.migrations import (
    ARCHITECTURE_VERSION,
    RUNTIME_VERSION,
    MigrationRunner,
    bootstrap_schema,
)
from ..persistence.store import ContinuityStore
from ..timebase import continuity_time, detect_boot_id, process_fingerprint, utc_now_iso
from ..authority.lease import (
    DEFAULT_LEASE_SECONDS,
    WriterAuthorityService,
    WriterLease,
    pid_alive,
)

#: Serialization marker used by DI-RUNTIME 0.1.0 for its genesis hash. Preserved so
#: that a migrated root still verifies against the value it was born with.
BOOTSTRAP_SERIALIZATION: Final[str] = "DI-BOOTSTRAP-IDENTITY-0.1.0"


def _uuid() -> str:
    """Create an identifier.

    Only called from genesis, fork activation and migration. Never from replay: the
    coding rules forbid generating a random identifier during deterministic replay,
    and every identifier that replay needs is derived instead.
    """

    return str(uuid.uuid4())


class IdentityService:
    """Identity, continuity and lifecycle for one state directory."""

    def __init__(self, state_dir: Path | str, *, read_only: bool = False) -> None:
        self.store = ContinuityStore(state_dir, read_only=read_only)
        self.ledger = LedgerService(self.store)
        self.authority = WriterAuthorityService(self.store, self.ledger)
        self.lease: WriterLease | None = None

    def close(self) -> None:
        self.store.close()

    def __enter__(self) -> "IdentityService":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    # -- genesis ---------------------------------------------------------------

    def initialize(
        self,
        *,
        habitat_id: str,
        habitat_profile_ref: str = "local-workstation",
        creator_provenance: dict[str, Any] | None = None,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
    ) -> dict[str, Any]:
        """Create one immutable root and exactly one initial continuation.

        Genesis is one-time. Reopening an existing individual is :meth:`boot`, and
        running genesis against an initialised store is refused rather than treated as
        an idempotent no-op, because silently doing nothing would hide the fact that
        the caller believed it was creating a new individual.
        """

        if not habitat_id.strip():
            raise ValueError("habitat_id must be non-empty")

        if self.store.schema_version() is None:
            bootstrap_schema(self.store)
        else:
            self.store.require_current_schema()

        existing = self.store.conn.execute("SELECT COUNT(*) AS c FROM identity_roots").fetchone()
        if int(existing["c"]):
            raise AlreadyInitializedError(
                "This state directory already contains an IdentityRoot. Genesis is one-time; "
                "use 'boot' to reopen the existing individual, or choose another state directory."
            )

        identity_root_id = _uuid()
        continuation_id = _uuid()
        lineage_id = _uuid()
        habitat_incarnation_id = _uuid()
        ledger_root_id = _uuid()
        runtime_epoch = 1
        boot_id = detect_boot_id()
        created_at_utc = utc_now_iso()

        provenance = creator_provenance or {
            "kind": "operator_initialized",
            "runtime_version": RUNTIME_VERSION,
            "architecture_version": ARCHITECTURE_VERSION,
        }
        genesis_material = {
            "serialization": SERIALIZATION_FORMAT,
            "identity_root_id": identity_root_id,
            "created_at_utc": created_at_utc,
            "ledger_root_id": ledger_root_id,
            "origin_lineage_id": lineage_id,
            "architecture_birth_version": ARCHITECTURE_VERSION,
            "creator_provenance": provenance,
        }
        genesis_hash = sha256_hex(genesis_material)
        genesis_time = continuity_time(
            runtime_epoch=runtime_epoch, logical_sequence=1, boot_id=boot_id
        )
        time_json = canonical_text(genesis_time)

        with self.store.immediate_transaction() as conn:
            self.store.set_meta("current_continuation_id", continuation_id)
            self.store.set_meta("genesis_serialization", SERIALIZATION_FORMAT)
            self.store.set_meta("last_known_state_dir", str(self.store.state_dir))

            self.ledger.append_in_open_transaction(
                conn,
                migration_context(continuation_id, runtime_epoch, "identity genesis"),
                [
                    (
                        EventType.LEDGER_INITIALIZED,
                        {
                            "ledger_root_id": ledger_root_id,
                            "identity_root_id": identity_root_id,
                            "continuation_id": continuation_id,
                            "origin": "GENESIS",
                            "schema_set_version": "di-runtime-0.1.x/8",
                            "recorded_at_utc": created_at_utc,
                        },
                    ),
                    (
                        EventType.IDENTITY_GENESIS,
                        {
                            "identity_root": {
                                "identity_root_id": identity_root_id,
                                "created_at_utc": created_at_utc,
                                "genesis_hash": genesis_hash,
                                "ledger_root_id": ledger_root_id,
                                "origin_lineage_id": lineage_id,
                                "architecture_birth_version": ARCHITECTURE_VERSION,
                                "creator_provenance_json": canonical_text(provenance),
                            },
                            "continuation": {
                                "continuation_id": continuation_id,
                                "identity_root_id": identity_root_id,
                                "parent_continuation_id": None,
                                "fork_record_id": None,
                                "created_at_json": time_json,
                                "status": ContinuationStatus.ACTIVE_BRANCH.value,
                            },
                            "lineage": {
                                "lineage_id": lineage_id,
                                "identity_root_id": identity_root_id,
                                "continuation_id": continuation_id,
                                "parent_lineage_id": None,
                                "fork_record_id": None,
                                "shared_history_until_sequence": None,
                                "created_at_json": time_json,
                                "ancestry_refs_json": canonical_text([]),
                                "status": LineageStatus.CURRENT.value,
                            },
                            "habitat_incarnation": {
                                "habitat_incarnation_id": habitat_incarnation_id,
                                "continuation_id": continuation_id,
                                "lineage_id": lineage_id,
                                "habitat_id": habitat_id,
                                "habitat_profile_ref": habitat_profile_ref,
                                "started_at_json": time_json,
                                "ended_at_json": None,
                                "migration_record_id": None,
                                "status": HabitatIncarnationStatus.ACTIVE.value,
                            },
                            "continuity_head": {
                                "continuation_id": continuation_id,
                                "identity_root_id": identity_root_id,
                                "lineage_id": lineage_id,
                                "habitat_incarnation_id": habitat_incarnation_id,
                                "runtime_epoch": runtime_epoch,
                                "ledger_head": ZERO_HASH,
                                "state_head": ZERO_HASH,
                                "last_logical_sequence": 0,
                                "lease_generation": 0,
                                "lifecycle_state": LifecycleState.BOOTSTRAPPING.value,
                                "updated_at_json": time_json,
                            },
                        },
                    ),
                ],
                purpose="identity-genesis",
            )

        self.lease = self.authority.acquire(
            continuation_id=continuation_id,
            runtime_epoch=runtime_epoch,
            lease_seconds=lease_seconds,
        )
        self._open_epoch_record(
            continuation_id=continuation_id,
            runtime_epoch=runtime_epoch,
            habitat_incarnation_id=habitat_incarnation_id,
            boot_id=boot_id,
        )
        return self.snapshot()

    # -- reopen ------------------------------------------------------------------

    def boot(
        self,
        *,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        force: bool = False,
    ) -> dict[str, Any]:
        """Reopen the same continuation in the next runtime epoch."""

        self.store.require_current_schema()
        self.verify_integrity()
        continuation_id = self.require_current_continuation_id()

        head = self._head_row(continuation_id)
        previous_epoch = int(head["runtime_epoch"])
        previous = self.store.conn.execute(
            "SELECT * FROM runtime_epochs WHERE continuation_id=? AND runtime_epoch=?",
            (continuation_id, previous_epoch),
        ).fetchone()
        if previous is None:
            raise IdentityIntegrityError("ContinuityHead points to a missing RuntimeEpochRecord.")

        # A store that was just restored from a passive backup carries process
        # fingerprints and a lease holder that describe a process on the machine the
        # backup came from. Probing those on this host would be meaningless: a pid that
        # happens to match here belongs to an unrelated program. Restoring is itself the
        # operator's statement that the original is not running, which the archive's
        # RESTORE_NOTICE spells out, so the first boot after a restore proceeds and says
        # so rather than refusing on evidence that does not apply.
        restored_from = self.store.get_meta("restored_from_backup")
        effective_force = force or restored_from is not None

        previous_open = previous["ended_at_json"] is None
        if previous_open and not effective_force:
            self._refuse_if_previous_epoch_live(previous, previous_epoch)

        new_epoch = previous_epoch + 1
        boot_id = detect_boot_id()

        self.lease = self.authority.acquire(
            continuation_id=continuation_id,
            runtime_epoch=new_epoch,
            lease_seconds=lease_seconds,
            force=effective_force,
        )

        if restored_from is not None:
            from ..recovery.checkpoint import record_restore

            record_restore(
                ledger=self.ledger,
                write_context=self.lease.write_context(),
                restore_result={
                    "restored_from": restored_from,
                    "through_logical_sequence": int(head["last_logical_sequence"]),
                },
            )
            with self.store.immediate_transaction():
                self.store.set_meta("restored_from_backup", "")
                self.store.conn.execute(
                    "DELETE FROM metadata WHERE key='restored_from_backup'"
                )

        if previous_open:
            self._finalize_epoch(
                continuation_id=continuation_id,
                runtime_epoch=previous_epoch,
                termination_class=TerminationClass.UNKNOWN,
                note=(
                    "Finalized during reopen. The previous embodiment did not record a "
                    "termination, so its ending is UNKNOWN rather than assumed clean."
                ),
            )

        self._open_epoch_record(
            continuation_id=continuation_id,
            runtime_epoch=new_epoch,
            habitat_incarnation_id=str(head["habitat_incarnation_id"]),
            boot_id=boot_id,
        )
        self.store.set_meta("last_known_state_dir", str(self.store.state_dir))
        return self.snapshot()

    def _refuse_if_previous_epoch_live(self, previous: Any, previous_epoch: int) -> None:
        fingerprint = self.store.json_load(previous["process_fingerprint_json"]) or {}
        previous_pid = int(fingerprint.get("pid") or 0)
        previous_host = str(fingerprint.get("hostname") or "")
        same_boot = str(previous["boot_id"] or "") == detect_boot_id()
        if previous_host == socket.gethostname() and same_boot and pid_alive(previous_pid):
            raise ActiveRuntimeError(
                f"Runtime epoch {previous_epoch} still appears live as pid {previous_pid} on "
                f"{previous_host}. Refusing to create a second embodiment of the same "
                "continuation. Stop that process first, or pass --force if it is known to be gone."
            )

    def _open_epoch_record(
        self,
        *,
        continuation_id: str,
        runtime_epoch: int,
        habitat_incarnation_id: str,
        boot_id: str,
    ) -> None:
        lease = self._require_lease()
        fingerprint = process_fingerprint()
        started_at = continuity_time(
            runtime_epoch=runtime_epoch, logical_sequence=0, boot_id=boot_id
        )
        self.ledger.append_one(
            lease.write_context(),
            EventType.RUNTIME_EPOCH_OPENED,
            {
                "runtime_epoch_row": {
                    "continuation_id": continuation_id,
                    "runtime_epoch": int(runtime_epoch),
                    "habitat_incarnation_id": habitat_incarnation_id,
                    "boot_id": boot_id,
                    "process_fingerprint_json": canonical_text(fingerprint),
                    "lease_generation": lease.lease_generation,
                    "started_at_json": canonical_text(started_at),
                    "ended_at_json": None,
                    "termination_class": None,
                },
                "lifecycle_state": LifecycleState.ACTIVE.value,
                "created_at_json": canonical_text(started_at),
            },
            purpose="runtime-epoch-open",
        )

    # -- lifecycle -----------------------------------------------------------------

    def current_operator_hold(self, continuation_id: str | None = None) -> dict[str, Any] | None:
        """The operator hold in force, if there is one.

        Read from the store on every call. The operator changes it from another process,
        and an in-memory copy would be exactly one step behind the decision that matters.
        """

        target = continuation_id or self.require_current_continuation_id()
        row = self.store.conn.execute(
            "SELECT hold_id, lifecycle_state, reason, placed_by, placed_at_json "
            "FROM operator_holds WHERE continuation_id=? AND status='IN_FORCE' "
            "ORDER BY placed_at_json DESC LIMIT 1",
            (target,),
        ).fetchone()
        if row is None:
            return None
        return {
            "hold_id": str(row["hold_id"]),
            "lifecycle_state": str(row["lifecycle_state"]),
            "reason": str(row["reason"]),
            "placed_by": str(row["placed_by"]),
            "placed_at": self.store.json_load(row["placed_at_json"]),
        }

    def set_lifecycle_state(
        self,
        state: LifecycleState,
        *,
        reason: str,
        changed_by: str = "RUNTIME_AUTONOMY",
        write_context: WriteContext | None = None,
    ) -> dict[str, Any]:
        """Move the individual to another lifecycle state.

        ``changed_by`` is recorded in the event and decides two things. An operator
        transition into SAFE_HOLD, OPERATOR_PAUSED or MAINTENANCE places a hold that
        outlives every subsequent boot; an operator transition to anything else lifts it.
        A runtime transition cannot leave a hold at all -- not as a matter of policy
        checked somewhere else, but here, at the only place the state can change.

        ``write_context`` lets the trusted supervisor record an operator decision while
        no epoch is open. Requiring the individual's writer lease for that would mean the
        operator could only pause an individual that was already running and willing to
        keep running, which is the opposite of what a control lane is for.
        """

        continuation_id = self.require_current_continuation_id()
        head = self._head_row(continuation_id)

        hold = self.current_operator_hold(continuation_id)
        if hold is not None and changed_by == "RUNTIME_AUTONOMY":
            # Ending is always allowed, and so is restating the held state. Neither is an
            # escape: after a stop the hold is still in force, and the next boot enters
            # it again.
            if state.value not in (hold["lifecycle_state"], LifecycleState.TERMINATING.value):
                from ..errors import LifecycleBarrierError

                raise LifecycleBarrierError(
                    f"The individual is under an operator hold in {hold['lifecycle_state']} "
                    f"({hold['reason']}), so it cannot move itself to {state.value}. Reading, "
                    "verifying, reconciling and recording an authority expansion proposal all "
                    "remain available. Only the operator lane lifts the hold."
                )

        context = write_context if write_context is not None else self._require_lease().write_context()
        now = continuity_time(
            runtime_epoch=int(head["runtime_epoch"]),
            logical_sequence=0,
            boot_id=context.boot_id,
        )
        self.ledger.append_one(
            context,
            EventType.LIFECYCLE_STATE_CHANGED,
            {
                "from_state": str(head["lifecycle_state"]),
                "to_state": state.value,
                "reason": reason,
                "changed_by": changed_by,
                "created_at_json": canonical_text(now),
            },
            purpose="lifecycle-transition",
        )
        return self.snapshot()

    def stop(
        self,
        termination_class: str | TerminationClass = TerminationClass.OPERATOR_STOP,
        *,
        changed_by: str = "RUNTIME_AUTONOMY",
    ) -> dict[str, Any]:
        """Finalize the open runtime epoch and give up writer authority."""

        parsed = parse_enum(TerminationClass, termination_class, field="termination_class")
        continuation_id = self.require_current_continuation_id()
        head = self._head_row(continuation_id)
        epoch = int(head["runtime_epoch"])

        row = self.store.conn.execute(
            "SELECT ended_at_json FROM runtime_epochs WHERE continuation_id=? AND runtime_epoch=?",
            (continuation_id, epoch),
        ).fetchone()
        if row is None:
            raise IdentityIntegrityError("Current RuntimeEpochRecord is missing.")

        if row["ended_at_json"] is None and self.lease is not None:
            self._finalize_epoch(
                continuation_id=continuation_id,
                runtime_epoch=epoch,
                termination_class=parsed,
                note="Finalized by an explicit stop.",
            )
            self.set_lifecycle_state(
                LifecycleState.TERMINATING,
                reason=f"stop({parsed.value})",
                changed_by=changed_by,
            )

        snapshot = self.snapshot()
        if self.lease is not None:
            self.authority.release(self.lease)
            self.lease = None
        return snapshot

    def _finalize_epoch(
        self,
        *,
        continuation_id: str,
        runtime_epoch: int,
        termination_class: TerminationClass,
        note: str,
    ) -> None:
        lease = self._require_lease()
        ended_at = continuity_time(
            runtime_epoch=runtime_epoch, logical_sequence=0, boot_id=lease.boot_id
        )
        self.ledger.append_one(
            lease.write_context(),
            EventType.RUNTIME_EPOCH_FINALIZED,
            {
                "runtime_epoch": int(runtime_epoch),
                "ended_at_json": canonical_text(ended_at),
                "termination_class": termination_class.value,
                "note": note,
            },
            purpose="runtime-epoch-finalize",
        )

    # -- verification ------------------------------------------------------------

    def verify_integrity(self) -> None:
        """Check the immutable root and the references that hang from it."""

        roots = self.store.conn.execute("SELECT * FROM identity_roots").fetchall()
        if not roots:
            raise NotInitializedError("No IdentityRoot exists in this state directory. Run 'init'.")
        if len(roots) != 1:
            raise IdentityIntegrityError(
                f"Expected exactly one IdentityRoot, found {len(roots)}."
            )

        root = roots[0]
        serialization = (
            self.store.get_meta("genesis_serialization")
            or self.store.get_meta("bootstrap_serialization")
            or BOOTSTRAP_SERIALIZATION
        )
        material = {
            "serialization": serialization,
            "identity_root_id": root["identity_root_id"],
            "created_at_utc": root["created_at_utc"],
            "ledger_root_id": root["ledger_root_id"],
            "origin_lineage_id": root["origin_lineage_id"],
            "architecture_birth_version": root["architecture_birth_version"],
            "creator_provenance": self.store.json_load(root["creator_provenance_json"]),
        }
        if sha256_hex(material) != root["genesis_hash"]:
            raise IdentityIntegrityError(
                "IdentityRoot genesis_hash does not match its stored contents. The root has "
                "been altered outside the runtime."
            )

        continuation_id = self.require_current_continuation_id()
        continuation = self.store.conn.execute(
            "SELECT * FROM continuations WHERE continuation_id=?", (continuation_id,)
        ).fetchone()
        head = self.store.conn.execute(
            "SELECT * FROM continuity_heads WHERE continuation_id=?", (continuation_id,)
        ).fetchone()
        if continuation is None or head is None:
            raise IdentityIntegrityError("The current continuation or its head is missing.")
        if continuation["identity_root_id"] != root["identity_root_id"]:
            raise IdentityIntegrityError("Continuation points to a different IdentityRoot.")
        if head["identity_root_id"] != root["identity_root_id"]:
            raise IdentityIntegrityError("ContinuityHead points to a different IdentityRoot.")

    def verify(self, *, deep: bool = True) -> dict[str, Any]:
        """Verify identity, then optionally the whole ledger chain and a full rebuild."""

        self.store.require_current_schema()
        self.verify_integrity()
        continuation_id = self.require_current_continuation_id()

        result: dict[str, Any] = {
            "state_dir": str(self.store.state_dir),
            "schema_version": self.store.schema_version(),
            "runtime_version": RUNTIME_VERSION,
            "identity_verified": True,
            "continuation_id": continuation_id,
        }
        result["ledger"] = self.ledger.verify_chain(continuation_id)
        if deep:
            result["rebuild"] = self.ledger.require_rebuild_match(continuation_id)
        return result

    # -- reporting ------------------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        self.verify_integrity()
        continuation_id = self.require_current_continuation_id()
        conn = self.store.conn

        root = conn.execute("SELECT * FROM identity_roots").fetchone()
        continuation = conn.execute(
            "SELECT * FROM continuations WHERE continuation_id=?", (continuation_id,)
        ).fetchone()
        lineage = conn.execute(
            "SELECT * FROM lineages WHERE continuation_id=? AND status='CURRENT'",
            (continuation_id,),
        ).fetchone()
        head = self._head_row(continuation_id)
        habitat = conn.execute(
            "SELECT * FROM habitat_incarnations WHERE habitat_incarnation_id=?",
            (head["habitat_incarnation_id"],),
        ).fetchone()
        epoch = conn.execute(
            "SELECT * FROM runtime_epochs WHERE continuation_id=? AND runtime_epoch=?",
            (continuation_id, head["runtime_epoch"]),
        ).fetchone()
        if None in (root, continuation, lineage, habitat, epoch):
            raise IdentityIntegrityError("One or more canonical identity records are missing.")

        load = self.store.json_load
        return {
            "runtime_version": RUNTIME_VERSION,
            "architecture_version": ARCHITECTURE_VERSION,
            "schema_version": self.store.schema_version(),
            "state_dir": str(self.store.state_dir),
            "identity_root": {
                "identity_root_id": root["identity_root_id"],
                "created_at_utc": root["created_at_utc"],
                "genesis_hash": root["genesis_hash"],
                "ledger_root_id": root["ledger_root_id"],
                "origin_lineage_id": root["origin_lineage_id"],
                "architecture_birth_version": root["architecture_birth_version"],
                "creator_provenance": load(root["creator_provenance_json"]),
            },
            "continuation": {
                "continuation_id": continuation["continuation_id"],
                "identity_root_id": continuation["identity_root_id"],
                "parent_continuation_id": continuation["parent_continuation_id"],
                "fork_record_id": continuation["fork_record_id"],
                "created_at": load(continuation["created_at_json"]),
                "status": continuation["status"],
            },
            "lineage": {
                "lineage_id": lineage["lineage_id"],
                "parent_lineage_id": lineage["parent_lineage_id"],
                "fork_record_id": lineage["fork_record_id"],
                "shared_history_until_sequence": lineage["shared_history_until_sequence"],
                "ancestry_refs": load(lineage["ancestry_refs_json"]),
                "status": lineage["status"],
            },
            "habitat_incarnation": {
                "habitat_incarnation_id": habitat["habitat_incarnation_id"],
                "habitat_id": habitat["habitat_id"],
                "habitat_profile_ref": habitat["habitat_profile_ref"],
                "started_at": load(habitat["started_at_json"]),
                "ended_at": load(habitat["ended_at_json"]),
                "migration_record_id": habitat["migration_record_id"],
                "status": habitat["status"],
            },
            "runtime_epoch": {
                "runtime_epoch": epoch["runtime_epoch"],
                "boot_id": epoch["boot_id"],
                "process_fingerprint": load(epoch["process_fingerprint_json"]),
                "lease_generation": epoch["lease_generation"],
                "started_at": load(epoch["started_at_json"]),
                "ended_at": load(epoch["ended_at_json"]),
                "termination_class": epoch["termination_class"],
            },
            "continuity_head": {
                "runtime_epoch": head["runtime_epoch"],
                "ledger_head": head["ledger_head"],
                "state_head": head["state_head"],
                "last_logical_sequence": head["last_logical_sequence"],
                "lease_generation": head["lease_generation"],
                "lifecycle_state": head["lifecycle_state"],
                "updated_at": load(head["updated_at_json"]),
            },
            "writer_authority": self.authority.describe(continuation_id),
        }

    def runtime_history(self) -> list[dict[str, Any]]:
        self.verify_integrity()
        continuation_id = self.require_current_continuation_id()
        rows = self.store.conn.execute(
            "SELECT * FROM runtime_epochs WHERE continuation_id=? ORDER BY runtime_epoch",
            (continuation_id,),
        ).fetchall()
        return [
            {
                "runtime_epoch": row["runtime_epoch"],
                "boot_id": row["boot_id"],
                "lease_generation": row["lease_generation"],
                "process_fingerprint": self.store.json_load(row["process_fingerprint_json"]),
                "started_at": self.store.json_load(row["started_at_json"]),
                "ended_at": self.store.json_load(row["ended_at_json"]),
                "termination_class": row["termination_class"],
            }
            for row in rows
        ]

    # -- helpers -----------------------------------------------------------------------

    def require_current_continuation_id(self) -> str:
        value = self.store.get_meta("current_continuation_id")
        if not value:
            raise NotInitializedError("No current continuation is registered in this store.")
        return value

    def _head_row(self, continuation_id: str) -> Any:
        row = self.store.conn.execute(
            "SELECT * FROM continuity_heads WHERE continuation_id=?", (continuation_id,)
        ).fetchone()
        if row is None:
            raise IdentityIntegrityError("ContinuityHead is missing.")
        return row

    def _require_lease(self) -> WriterLease:
        if self.lease is None:
            raise IdentityIntegrityError(
                "This embodiment holds no writer lease. Call boot() before writing."
            )
        return self.lease

    def write_context(self, *, credential_id: str | None = None) -> WriteContext:
        return self._require_lease().write_context(credential_id=credential_id)

    def migration_runner(self) -> MigrationRunner:
        return MigrationRunner(self.store)
