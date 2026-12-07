"""Fork activation and habitat migration.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

These are the two operations that are easiest to get wrong, because both involve a
second location on disk and only one of them creates a second individual.

A **fork** is explicit and creates a new ``ContinuationID``. Parent and child share
ancestry up to a recorded sequence and have independent biographies afterwards. Copying
a directory never produces this; only :func:`activate_fork` does.

A **habitat migration** moves the same continuation into a different habitat. The
``ContinuationID``, the lineage and the whole ledger stay; one
``HabitatIncarnationRecord`` ends and another begins. It must never look like a fork,
so it never creates a continuation record and never touches lineage.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from ..canonical import canonical_text, sha256_hex
from ..enums import (
    ContinuationStatus,
    ForkActivationStatus,
    HabitatIncarnationStatus,
    LifecycleState,
    LineageStatus,
)
from ..errors import ForkError, MigrationIdentityError
from ..ledger.events import EventType
from ..ledger.service import migration_context
from ..persistence.migrations import bootstrap_schema
from ..persistence.store import ContinuityStore
from ..timebase import continuity_time, detect_boot_id, process_fingerprint, utc_now_iso


def plan_fork(service: Any) -> dict[str, Any]:
    """Describe the fork that would be created, without creating anything."""

    continuation_id = service.require_current_continuation_id()
    current = service.ledger.current_state_head(continuation_id)
    if current is None:
        raise ForkError("This continuation has no state head yet; nothing to fork from.")
    through, state_head, manifest = current
    return {
        "parent_continuation_id": continuation_id,
        "shared_history_until_sequence": through,
        "parent_state_head": state_head,
        "parent_ledger_head": manifest["ledger_head"],
        "activation_status": ForkActivationStatus.PLANNED.value,
        "note": (
            "Nothing has been created. A fork exists only after 'fork activate', which writes a "
            "new ContinuationID into a separate state directory. Copying this directory produces "
            "a second embodiment of the same continuation, not a second individual."
        ),
    }


def activate_fork(
    service: Any,
    *,
    child_state_dir: Path | str,
    habitat_id: str,
    habitat_profile_ref: str = "local-workstation",
) -> dict[str, Any]:
    """Create a genuinely separate continuation with recorded shared ancestry."""

    child_dir = Path(child_state_dir).expanduser().resolve()
    if child_dir.exists() and any(child_dir.iterdir()):
        raise ForkError(
            f"Refusing to activate a fork into {child_dir}: it is not empty. A fork must begin "
            "in its own state directory."
        )

    parent_continuation_id = service.require_current_continuation_id()
    parent_snapshot = service.snapshot()
    current = service.ledger.current_state_head(parent_continuation_id)
    if current is None:
        raise ForkError("This continuation has no state head yet; nothing to fork from.")
    shared_until, parent_state_head, parent_manifest = current
    parent_ledger_head = str(parent_manifest["ledger_head"])

    parent_root_row = service.store.conn.execute(
        "SELECT * FROM identity_roots"
    ).fetchone()
    parent_lineage_row = service.store.conn.execute(
        "SELECT * FROM lineages WHERE continuation_id=? AND status='CURRENT'",
        (parent_continuation_id,),
    ).fetchone()
    if parent_root_row is None or parent_lineage_row is None:
        raise ForkError("Parent identity records are incomplete; refusing to fork.")

    child_continuation_id = str(uuid.uuid4())
    child_lineage_id = str(uuid.uuid4())
    child_habitat_incarnation_id = str(uuid.uuid4())
    fork_record_id = "frk-" + sha256_hex(
        {
            "parent_continuation_id": parent_continuation_id,
            "child_continuation_id": child_continuation_id,
            "shared_history_until_sequence": shared_until,
            "parent_state_head": parent_state_head,
        }
    )[:32]

    fork_row = {
        "fork_record_id": fork_record_id,
        "parent_continuation_id": parent_continuation_id,
        "child_continuation_id": child_continuation_id,
        "shared_history_until_sequence": int(shared_until),
        "parent_state_head": parent_state_head,
        "parent_ledger_head": parent_ledger_head,
        "activation_status": ForkActivationStatus.ACTIVATED.value,
        "child_state_dir": str(child_dir),
        "created_at_json": canonical_text(
            continuity_time(
                runtime_epoch=int(parent_snapshot["runtime_epoch"]["runtime_epoch"]),
                logical_sequence=0,
                boot_id=detect_boot_id(),
            )
        ),
    }

    # -- parent side -------------------------------------------------------------
    service.ledger.append_one(
        service.write_context(),
        EventType.CONTINUATION_FORKED,
        {
            "role": "PARENT_RECORD",
            "fork_record": fork_row,
            "note": (
                "A divergent continuation was activated from this state. The two are separate "
                "individuals with shared ancestry; this store's biography is unaffected."
            ),
        },
        purpose="fork-activate-parent",
    )

    # -- child side ---------------------------------------------------------------
    child_store = ContinuityStore(child_dir)
    try:
        bootstrap_schema(child_store)
        from ..ledger.service import LedgerService

        child_ledger = LedgerService(child_store)
        child_time = continuity_time(runtime_epoch=1, logical_sequence=1, boot_id=detect_boot_id())
        child_time_json = canonical_text(child_time)

        identity_root_row = {
            key: parent_root_row[key] for key in parent_root_row.keys()
        }
        ancestry = list(
            service.store.json_load(parent_lineage_row["ancestry_refs_json"]) or []
        ) + [str(parent_lineage_row["lineage_id"])]

        with child_store.immediate_transaction() as conn:
            child_store.set_meta("current_continuation_id", child_continuation_id)
            child_store.set_meta(
                "genesis_serialization",
                service.store.get_meta("genesis_serialization")
                or service.store.get_meta("bootstrap_serialization")
                or "DI-BOOTSTRAP-IDENTITY-0.1.0",
            )
            child_store.set_meta("last_known_state_dir", str(child_dir))
            child_store.set_meta("forked_from_continuation_id", parent_continuation_id)

            child_ledger.append_in_open_transaction(
                conn,
                migration_context(child_continuation_id, 1, "fork child origin"),
                [
                    (
                        EventType.LEDGER_INITIALIZED,
                        {
                            "ledger_root_id": str(parent_root_row["ledger_root_id"]),
                            "identity_root_id": str(parent_root_row["identity_root_id"]),
                            "continuation_id": child_continuation_id,
                            "origin": "FORK",
                            "schema_set_version": "di-runtime-0.1.x/8",
                            "recorded_at_utc": utc_now_iso(),
                        },
                    ),
                    (
                        EventType.CONTINUATION_FORKED,
                        {
                            "role": "CHILD_ORIGIN",
                            "identity_root": identity_root_row,
                            "continuation": {
                                "continuation_id": child_continuation_id,
                                "identity_root_id": str(parent_root_row["identity_root_id"]),
                                "parent_continuation_id": parent_continuation_id,
                                "fork_record_id": fork_record_id,
                                "created_at_json": child_time_json,
                                "status": ContinuationStatus.ACTIVE_BRANCH.value,
                            },
                            "lineage": {
                                "lineage_id": child_lineage_id,
                                "identity_root_id": str(parent_root_row["identity_root_id"]),
                                "continuation_id": child_continuation_id,
                                "parent_lineage_id": str(parent_lineage_row["lineage_id"]),
                                "fork_record_id": fork_record_id,
                                "shared_history_until_sequence": int(shared_until),
                                "created_at_json": child_time_json,
                                "ancestry_refs_json": canonical_text(ancestry),
                                "status": LineageStatus.CURRENT.value,
                            },
                            "habitat_incarnation": {
                                "habitat_incarnation_id": child_habitat_incarnation_id,
                                "continuation_id": child_continuation_id,
                                "lineage_id": child_lineage_id,
                                "habitat_id": habitat_id,
                                "habitat_profile_ref": habitat_profile_ref,
                                "started_at_json": child_time_json,
                                "ended_at_json": None,
                                "migration_record_id": None,
                                "status": HabitatIncarnationStatus.ACTIVE.value,
                            },
                            "fork_record": fork_row,
                            # The child's first runtime epoch is the moment of its
                            # activation, which really happened inside the parent's
                            # process. It is recorded as already finalized: the child
                            # was created, it was not yet running. Its first live
                            # embodiment will be epoch 2.
                            "origin_runtime_epoch": {
                                "continuation_id": child_continuation_id,
                                "runtime_epoch": 1,
                                "habitat_incarnation_id": child_habitat_incarnation_id,
                                "boot_id": detect_boot_id(),
                                "process_fingerprint_json": canonical_text(
                                    process_fingerprint()
                                ),
                                "lease_generation": 0,
                                "started_at_json": child_time_json,
                                "ended_at_json": child_time_json,
                                "termination_class": "CLEAN",
                            },
                            "continuity_head": {
                                "continuation_id": child_continuation_id,
                                "identity_root_id": str(parent_root_row["identity_root_id"]),
                                "lineage_id": child_lineage_id,
                                "habitat_incarnation_id": child_habitat_incarnation_id,
                                "runtime_epoch": 1,
                                "ledger_head": "0" * 64,
                                "state_head": "0" * 64,
                                "last_logical_sequence": 0,
                                "lease_generation": 0,
                                "lifecycle_state": LifecycleState.BOOTSTRAPPING.value,
                                "updated_at_json": child_time_json,
                            },
                            "parent_state_head": parent_state_head,
                            "parent_ledger_head": parent_ledger_head,
                            "shared_history_until_sequence": int(shared_until),
                        },
                    ),
                ],
                purpose="fork-child-origin",
            )
    finally:
        child_store.close()

    return {
        "fork_record_id": fork_record_id,
        "parent_continuation_id": parent_continuation_id,
        "child_continuation_id": child_continuation_id,
        "child_state_dir": str(child_dir),
        "shared_history_until_sequence": shared_until,
        "parent_state_head": parent_state_head,
        "activation_status": ForkActivationStatus.ACTIVATED.value,
        "note": (
            "Two individuals with shared ancestry now exist. Their future biographies are "
            "independent; nothing is synchronised between them."
        ),
    }


def migrate_habitat(
    service: Any,
    *,
    to_habitat_id: str,
    to_habitat_profile_ref: str = "local-workstation",
) -> dict[str, Any]:
    """Move this continuation into a different habitat without forking it."""

    if not to_habitat_id.strip():
        raise ValueError("to_habitat_id must be non-empty")

    continuation_id = service.require_current_continuation_id()
    snapshot = service.snapshot()
    from_incarnation_id = snapshot["habitat_incarnation"]["habitat_incarnation_id"]
    from_habitat_id = snapshot["habitat_incarnation"]["habitat_id"]
    lineage_id = snapshot["lineage"]["lineage_id"] if "lineage_id" in snapshot["lineage"] else None
    if lineage_id is None:
        row = service.store.conn.execute(
            "SELECT lineage_id FROM continuity_heads WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        lineage_id = str(row["lineage_id"])

    if from_habitat_id == to_habitat_id:
        raise MigrationIdentityError(
            f"The current habitat is already {to_habitat_id!r}. A migration that changes nothing "
            "would add a habitat incarnation without a corresponding change in the world."
        )

    runtime_epoch = int(snapshot["runtime_epoch"]["runtime_epoch"])
    now = continuity_time(
        runtime_epoch=runtime_epoch, logical_sequence=0, boot_id=detect_boot_id()
    )
    now_json = canonical_text(now)

    to_incarnation_id = str(uuid.uuid4())
    migration_record_id = "mig-" + sha256_hex(
        {
            "continuation_id": continuation_id,
            "from": from_incarnation_id,
            "to": to_incarnation_id,
        }
    )[:32]

    service.ledger.append_one(
        service.write_context(),
        EventType.HABITAT_MIGRATED,
        {
            "from_habitat_incarnation_id": from_incarnation_id,
            "ended_at_json": now_json,
            "created_at_json": now_json,
            "to_habitat_incarnation": {
                "habitat_incarnation_id": to_incarnation_id,
                "continuation_id": continuation_id,
                "lineage_id": lineage_id,
                "habitat_id": to_habitat_id,
                "habitat_profile_ref": to_habitat_profile_ref,
                "started_at_json": now_json,
                "ended_at_json": None,
                "migration_record_id": migration_record_id,
                "status": HabitatIncarnationStatus.ACTIVE.value,
            },
            "migration": {
                "migration_record_id": migration_record_id,
                "continuation_id": continuation_id,
                "from_habitat_incarnation_id": from_incarnation_id,
                "to_habitat_incarnation_id": to_incarnation_id,
                "from_habitat_id": from_habitat_id,
                "to_habitat_id": to_habitat_id,
                "created_at_json": now_json,
            },
            "created_new_continuation": False,
            "note": (
                "The ContinuationID and lineage are unchanged. Only the physical placement "
                "changed, so this is a habitat migration and not a fork."
            ),
        },
        purpose="habitat-migrate",
    )

    return {
        "migration_record_id": migration_record_id,
        "continuation_id": continuation_id,
        "from_habitat_id": from_habitat_id,
        "to_habitat_id": to_habitat_id,
        "from_habitat_incarnation_id": from_incarnation_id,
        "to_habitat_incarnation_id": to_incarnation_id,
        "created_new_continuation": False,
    }
