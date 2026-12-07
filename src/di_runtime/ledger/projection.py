"""Deterministic projection of ledger events onto the state tables.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Every projection in this runtime is built by exactly one function, :func:`apply_event`,
and both the live append path and the offline rebuild path call it. That is what makes
"rebuild yields the same authoritative projection" a structural property rather than a
hope: there is no second implementation that could drift from the first.

Purity requirements
-------------------
:func:`apply_event` may read and write the connection it is given. It must not read
the clock, generate randomness, touch the filesystem, or consult any state outside the
event payload and the rows previous events already produced. Consequently every fact a
projection needs is carried in the payload, even when that duplicates something the
appending process already had in memory.

Circularity of the state head
-----------------------------
``continuity_heads.state_head`` is derived from a hash that covers the projection
tables, and ``continuity_heads`` is one of those tables. The column is therefore
excluded from its own family snapshot; see :data:`FAMILY_EXCLUDED_COLUMNS`. Nothing
else is excluded, and the exclusion is applied identically on both paths.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Callable, Final, Mapping

from ..canonical import sha256_hex
from ..errors import IdentityIntegrityError, LedgerIntegrityError
from ..persistence.schema import FAMILY_EXCLUDED_COLUMNS, RECORD_FAMILIES
from .events import EventType, LedgerEvent

__all__ = ["FAMILY_EXCLUDED_COLUMNS", "apply_event", "HANDLERS", "LEGACY_IMPORT_TABLES"]

#: Tables the 0.1.0 importer is allowed to write, in dependency order.
LEGACY_IMPORT_TABLES: Final[tuple[str, ...]] = (
    "identity_roots",
    "continuations",
    "lineages",
    "habitat_incarnations",
    "runtime_epochs",
    "continuity_heads",
)


# ---------------------------------------------------------------------------
# low level table operations
# ---------------------------------------------------------------------------


def _quote(identifier: str) -> str:
    if not identifier.replace("_", "").isalnum():
        raise ValueError(f"unsafe SQL identifier {identifier!r}")
    return identifier


def insert_exact(
    conn: sqlite3.Connection,
    table: str,
    key_columns: tuple[str, ...],
    row: Mapping[str, Any],
) -> None:
    """Insert an immutable row, tolerating an identical row that already exists.

    Idempotence matters because the same event is applied once while it is being
    appended and again during any later rebuild. A row that already exists with
    different content is a corruption finding, not something to overwrite.
    """

    table = _quote(table)
    where = " AND ".join(f"{_quote(column)}=?" for column in key_columns)
    existing = conn.execute(
        f"SELECT * FROM {table} WHERE {where}",
        tuple(row[column] for column in key_columns),
    ).fetchone()

    if existing is not None:
        differing = {
            column: (existing[column], value)
            for column, value in row.items()
            if existing[column] != value
        }
        if differing:
            raise IdentityIntegrityError(
                f"{table}: an immutable row already exists with different content "
                f"in columns {sorted(differing)}."
            )
        return

    columns = list(row.keys())
    placeholders = ", ".join("?" for _ in columns)
    conn.execute(
        f"INSERT INTO {table} ({', '.join(_quote(c) for c in columns)}) VALUES ({placeholders})",
        tuple(row[column] for column in columns),
    )


def upsert_projection(
    conn: sqlite3.Connection,
    table: str,
    key_columns: tuple[str, ...],
    row: Mapping[str, Any],
) -> None:
    """Insert or overwrite a mutable projection row."""

    table = _quote(table)
    columns = list(row.keys())
    placeholders = ", ".join("?" for _ in columns)
    assignments = ", ".join(
        f"{_quote(c)}=excluded.{_quote(c)}" for c in columns if c not in key_columns
    )
    conflict = ", ".join(_quote(c) for c in key_columns)
    statement = (
        f"INSERT INTO {table} ({', '.join(_quote(c) for c in columns)}) VALUES ({placeholders}) "
        f"ON CONFLICT({conflict}) DO UPDATE SET {assignments}"
    )
    conn.execute(statement, tuple(row[column] for column in columns))


def update_projection(
    conn: sqlite3.Connection,
    table: str,
    key: Mapping[str, Any],
    values: Mapping[str, Any],
) -> None:
    table = _quote(table)
    assignments = ", ".join(f"{_quote(c)}=?" for c in values)
    where = " AND ".join(f"{_quote(c)}=?" for c in key)
    cursor = conn.execute(
        f"UPDATE {table} SET {assignments} WHERE {where}",
        tuple(values.values()) + tuple(key.values()),
    )
    if cursor.rowcount == 0:
        raise IdentityIntegrityError(
            f"{table}: no row matched {dict(key)} during projection update."
        )


def _head_semantic_update(
    conn: sqlite3.Connection,
    continuation_id: str,
    values: Mapping[str, Any],
) -> None:
    """Update the semantic columns of the continuity head, if the head exists yet."""

    row = conn.execute(
        "SELECT 1 FROM continuity_heads WHERE continuation_id=?", (continuation_id,)
    ).fetchone()
    if row is None:
        return
    update_projection(conn, "continuity_heads", {"continuation_id": continuation_id}, values)


def _journal_entry_id(action_id: str, ordinal: int) -> str:
    return "jrn-" + sha256_hex({"action_id": action_id, "ordinal": int(ordinal)})[:32]


def _append_journal(
    conn: sqlite3.Connection,
    *,
    action_id: str,
    state: str,
    detail: dict[str, Any],
    created_at_json: str,
) -> None:
    """Append one effect journal entry and refresh the action's current state.

    The ordinal comes from the number of existing entries rather than from a counter
    in the payload, so a rebuild reproduces the same ordinals in the same order.
    """

    row = conn.execute(
        "SELECT COALESCE(MAX(ordinal), 0) AS last FROM effect_journal WHERE action_id=?",
        (action_id,),
    ).fetchone()
    ordinal = int(row["last"]) + 1
    from ..canonical import canonical_text

    conn.execute(
        "INSERT INTO effect_journal"
        "(journal_entry_id, action_id, ordinal, state, detail_json, recorded_at_json) "
        "VALUES(?,?,?,?,?,?)",
        (
            _journal_entry_id(action_id, ordinal),
            action_id,
            ordinal,
            state,
            canonical_text(detail),
            created_at_json,
        ),
    )
    upsert_projection(
        conn,
        "action_states",
        ("action_id",),
        {
            "action_id": action_id,
            "current_state": state,
            "recovery_class": detail.get("recovery_class"),
            "last_ordinal": ordinal,
            "updated_at_json": created_at_json,
        },
    )


# ---------------------------------------------------------------------------
# per event type handlers
# ---------------------------------------------------------------------------


def _apply_ledger_initialized(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    """The ledger's own origin marker. It projects nothing."""


def _apply_schema_migrated(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    """Records that a schema step ran. Schema shape is not a projected record family."""


def _apply_identity_genesis(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    insert_exact(conn, "identity_roots", ("identity_root_id",), payload["identity_root"])
    insert_exact(conn, "continuations", ("continuation_id",), payload["continuation"])
    insert_exact(conn, "lineages", ("lineage_id",), payload["lineage"])
    insert_exact(
        conn,
        "habitat_incarnations",
        ("habitat_incarnation_id",),
        payload["habitat_incarnation"],
    )
    upsert_projection(conn, "continuity_heads", ("continuation_id",), payload["continuity_head"])


def _apply_legacy_import(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    """Reinstate rows captured verbatim from a DI-RUNTIME 0.1.0 store.

    The payload holds the original column values exactly as SQLite returned them,
    including the floating point ``monotonic_time`` inside legacy ``ContinuityTime``
    blobs, which is why those blobs travel as opaque strings. Nothing is reformatted,
    renumbered or re-dated: the import asserts only that these rows existed, which is
    the one thing the migration actually knows.
    """

    tables = event.payload["tables"]
    for table in LEGACY_IMPORT_TABLES:
        captured = tables.get(table)
        if captured is None:
            continue
        columns: list[str] = captured["columns"]
        key_columns = _primary_key_for(table)
        for values in captured["rows"]:
            row = dict(zip(columns, values))
            if table == "continuity_heads":
                upsert_projection(conn, table, key_columns, row)
            else:
                insert_exact(conn, table, key_columns, row)


def _primary_key_for(table: str) -> tuple[str, ...]:
    for name, key in RECORD_FAMILIES:
        if name == table:
            return tuple(key)
    raise ValueError(f"{table} is not a projected record family")


def _apply_runtime_epoch_opened(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    insert_exact(
        conn,
        "runtime_epochs",
        ("continuation_id", "runtime_epoch"),
        payload["runtime_epoch_row"],
    )
    _head_semantic_update(
        conn,
        event.continuation_id,
        {
            "runtime_epoch": int(payload["runtime_epoch_row"]["runtime_epoch"]),
            "habitat_incarnation_id": payload["runtime_epoch_row"]["habitat_incarnation_id"],
            "lifecycle_state": payload["lifecycle_state"],
            "updated_at_json": payload["created_at_json"],
        },
    )


def _apply_runtime_epoch_finalized(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    update_projection(
        conn,
        "runtime_epochs",
        {
            "continuation_id": event.continuation_id,
            "runtime_epoch": int(payload["runtime_epoch"]),
        },
        {
            "ended_at_json": payload["ended_at_json"],
            "termination_class": payload["termination_class"],
        },
    )


#: Lifecycle states that, when the operator puts the individual into one, become a hold
#: that survives restarts. The individual cannot leave them by itself.
OPERATOR_HOLD_STATES: Final[frozenset[str]] = frozenset(
    {"SAFE_HOLD", "OPERATOR_PAUSED", "MAINTENANCE"}
)


def _apply_lifecycle_state_changed(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    """Update the head, and maintain the operator hold that outlives a reboot.

    The hold is derived from the event rather than written separately, so a rebuild from
    the ledger reproduces it exactly. ``changed_by`` is absent from records written
    before schema 8; those are treated as RUNTIME_AUTONOMY, which is what they were --
    0.1.6 had no principal on this event and no operator lane to set one.
    """

    payload = event.payload
    _head_semantic_update(
        conn,
        event.continuation_id,
        {
            "lifecycle_state": payload["to_state"],
            "updated_at_json": payload["created_at_json"],
        },
    )

    # Only a person creates or lifts a hold. SUPERVISOR_INTERNAL appears on the event
    # the supervisor writes when it re-enters a held state at boot: that is enforcement
    # of a decision already made, and it must not be mistaken for a new one.
    changed_by = str(payload.get("changed_by", "RUNTIME_AUTONOMY"))
    if changed_by != "OPERATOR_CONTROL":
        return

    to_state = str(payload["to_state"])
    if to_state in OPERATOR_HOLD_STATES:
        # Derived from the event, never supplied by the caller: an identifier a caller
        # could choose is an identifier a caller could reuse to overwrite an earlier
        # hold's row.
        hold_id = "hld-" + sha256_hex(
            {
                "continuation_id": event.continuation_id,
                "event_id": event.event_id,
                "to_state": to_state,
            }
        )[:32]
        upsert_projection(
            conn,
            "operator_holds",
            ("hold_id",),
            {
                "hold_id": hold_id,
                "continuation_id": event.continuation_id,
                "lifecycle_state": to_state,
                "reason": str(payload.get("reason", "")),
                "placed_by": changed_by,
                "placed_at_json": payload["created_at_json"],
                "status": "IN_FORCE",
                "released_at_json": None,
                "released_reason": None,
            },
        )
        return

    # A hold is lifted only by an explicit operator return to ACTIVE. Every other
    # operator transition -- stopping, going dormant -- leaves it in force, so a hold
    # cannot be cleared as a side effect of something else the operator was doing.
    if to_state != "ACTIVE":
        return
    conn.execute(
        "UPDATE operator_holds SET status='RELEASED', released_at_json=?, released_reason=? "
        "WHERE continuation_id=? AND status='IN_FORCE'",
        (
            payload["created_at_json"],
            f"released to {to_state}: {payload.get('reason', '')}",
            event.continuation_id,
        ),
    )


def _apply_writer_lease_acquired(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    upsert_projection(conn, "writer_authority", ("continuation_id",), payload["writer_authority"])
    _head_semantic_update(
        conn,
        event.continuation_id,
        {
            "lease_generation": int(payload["writer_authority"]["lease_generation"]),
            "updated_at_json": payload["writer_authority"]["acquired_at_json"],
        },
    )


def _apply_writer_lease_status(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    values: dict[str, Any] = {"status": payload["status"]}
    if "renewed_at_json" in payload:
        values["renewed_at_json"] = payload["renewed_at_json"]
    if "expires_at_json" in payload:
        values["expires_at_json"] = payload["expires_at_json"]
    update_projection(
        conn, "writer_authority", {"continuation_id": event.continuation_id}, values
    )


def _apply_attestation(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    insert_exact(conn, "runtime_attestations", ("attestation_id",), event.payload["attestation"])


def _apply_credential_issued(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    insert_exact(conn, "runtime_credentials", ("credential_id",), event.payload["credential"])


def _apply_credential_revoked(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    for credential_id in payload["credential_ids"]:
        update_projection(
            conn,
            "runtime_credentials",
            {"credential_id": credential_id},
            {"status": payload["status"]},
        )


def _apply_policy_loaded(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    conn.execute(
        "UPDATE capability_policies SET active=0 WHERE continuation_id=? AND active=1",
        (event.continuation_id,),
    )
    insert_exact(conn, "capability_policies", ("policy_id",), payload["policy"])


def _apply_action_requested(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    insert_exact(conn, "action_envelopes", ("action_id",), payload["envelope"])
    _append_journal(
        conn,
        action_id=payload["envelope"]["action_id"],
        state="REQUEST_RECEIVED",
        detail=payload["detail"],
        created_at_json=payload["created_at_json"],
    )


def _journal_only(state: str) -> Callable[[sqlite3.Connection, LedgerEvent], None]:
    def handler(conn: sqlite3.Connection, event: LedgerEvent) -> None:
        payload = event.payload
        _append_journal(
            conn,
            action_id=payload["action_id"],
            state=state,
            detail=payload["detail"],
            created_at_json=payload["created_at_json"],
        )

    return handler


def _apply_habitat_enforcement(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    insert_exact(
        conn, "habitat_enforcement_reports", ("report_id",), event.payload["report"]
    )


def _apply_checkpoint(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    insert_exact(conn, "checkpoints", ("checkpoint_id",), event.payload["checkpoint"])


def _apply_backup_created(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    insert_exact(conn, "backups", ("backup_id",), event.payload["backup"])


def _apply_backup_restored(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    """A restore is a historical fact about this store, not a projected record.

    Restoring a passive backup deliberately creates no continuation, no lineage entry
    and no writer authority. It only says: this embodiment resumed from a copy.
    """


def _apply_continuation_forked(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    role = payload["role"]
    if role == "PARENT_RECORD":
        insert_exact(conn, "fork_records", ("fork_record_id",), payload["fork_record"])
        return
    if role == "CHILD_ORIGIN":
        insert_exact(conn, "identity_roots", ("identity_root_id",), payload["identity_root"])
        insert_exact(conn, "continuations", ("continuation_id",), payload["continuation"])
        insert_exact(conn, "lineages", ("lineage_id",), payload["lineage"])
        insert_exact(
            conn,
            "habitat_incarnations",
            ("habitat_incarnation_id",),
            payload["habitat_incarnation"],
        )
        insert_exact(conn, "fork_records", ("fork_record_id",), payload["fork_record"])
        insert_exact(
            conn,
            "runtime_epochs",
            ("continuation_id", "runtime_epoch"),
            payload["origin_runtime_epoch"],
        )
        upsert_projection(
            conn, "continuity_heads", ("continuation_id",), payload["continuity_head"]
        )
        return
    raise LedgerIntegrityError(f"CONTINUATION_FORKED carries unknown role {role!r}")


def _apply_habitat_migrated(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    update_projection(
        conn,
        "habitat_incarnations",
        {"habitat_incarnation_id": payload["from_habitat_incarnation_id"]},
        {
            "ended_at_json": payload["ended_at_json"],
            "status": "ENDED",
            "migration_record_id": payload["migration"]["migration_record_id"],
        },
    )
    insert_exact(
        conn,
        "habitat_incarnations",
        ("habitat_incarnation_id",),
        payload["to_habitat_incarnation"],
    )
    insert_exact(conn, "habitat_migrations", ("migration_record_id",), payload["migration"])
    _head_semantic_update(
        conn,
        event.continuation_id,
        {
            "habitat_incarnation_id": payload["to_habitat_incarnation"]["habitat_incarnation_id"],
            "updated_at_json": payload["created_at_json"],
        },
    )


def _apply_recovery_completed(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    insert_exact(conn, "recovery_reports", ("recovery_id",), payload["report"])
    _head_semantic_update(
        conn,
        event.continuation_id,
        {
            "lifecycle_state": payload["lifecycle_state"],
            "updated_at_json": payload["created_at_json"],
        },
    )


def _apply_root_envelope_installed(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    """Record the envelope the operator put in force.

    Previous revisions stay, deactivated. The individual's biography should show what
    it was entrusted with at every point, not only what it holds now.
    """

    conn.execute(
        "UPDATE root_envelope_revisions SET active=0 WHERE continuation_id=? AND active=1",
        (event.continuation_id,),
    )
    insert_exact(
        conn, "root_envelope_revisions", ("envelope_revision_id",), event.payload["revision"]
    )


def _apply_expansion_proposed(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    insert_exact(
        conn, "authority_expansion_proposals", ("proposal_id",), event.payload["proposal"]
    )


def _apply_expansion_decided(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    payload = event.payload
    update_projection(
        conn,
        "authority_expansion_proposals",
        {"proposal_id": payload["proposal_id"]},
        {
            "status": payload["status"],
            "decided_at_json": payload["decided_at_json"],
            "decided_by": payload["decided_by"],
            "decision_note": payload.get("decision_note"),
        },
    )


def _apply_subdelegation_created(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    insert_exact(conn, "subdelegations", ("subdelegation_id",), event.payload["subdelegation"])


def _apply_operator_control(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    insert_exact(conn, "operator_actions", ("operator_action_id",), event.payload["action"])


def _apply_no_projection(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    """A refusal is a historical fact about what did *not* happen.

    Both the integrity preflight refusal and the effect barrier refusal are recorded so
    that the biography shows where the individual was stopped, and by what. Neither
    changes any projection, because nothing changed.
    """


HANDLERS: Final[dict[str, Callable[[sqlite3.Connection, LedgerEvent], None]]] = {
    EventType.LEDGER_INITIALIZED: _apply_ledger_initialized,
    EventType.IDENTITY_GENESIS: _apply_identity_genesis,
    EventType.IDENTITY_MIGRATED_FROM_0_1_0: _apply_legacy_import,
    EventType.SCHEMA_MIGRATED: _apply_schema_migrated,
    EventType.RUNTIME_EPOCH_OPENED: _apply_runtime_epoch_opened,
    EventType.RUNTIME_EPOCH_FINALIZED: _apply_runtime_epoch_finalized,
    EventType.LIFECYCLE_STATE_CHANGED: _apply_lifecycle_state_changed,
    EventType.WRITER_LEASE_ACQUIRED: _apply_writer_lease_acquired,
    EventType.WRITER_LEASE_RENEWED: _apply_writer_lease_status,
    EventType.WRITER_LEASE_RELEASED: _apply_writer_lease_status,
    EventType.WRITER_LEASE_SUPERSEDED: _apply_writer_lease_status,
    EventType.WRITER_LEASE_REVOKED: _apply_writer_lease_status,
    EventType.RUNTIME_ATTESTATION_RECORDED: _apply_attestation,
    EventType.RUNTIME_CREDENTIAL_ISSUED: _apply_credential_issued,
    EventType.RUNTIME_CREDENTIAL_REVOKED: _apply_credential_revoked,
    EventType.CAPABILITY_POLICY_LOADED: _apply_policy_loaded,
    EventType.ACTION_REQUESTED: _apply_action_requested,
    EventType.ACTION_AUTHORIZED: _journal_only("POLICY_AUTHORIZED"),
    EventType.ACTION_PREPARED: _journal_only("PREPARED"),
    EventType.ACTION_EFFECT_STARTED: _journal_only("EFFECT_STARTED"),
    EventType.ACTION_EFFECT_EVIDENCE: _journal_only("EFFECT_EVIDENCE_OBSERVED"),
    EventType.ACTION_RESULT_PERSISTED: _journal_only("RESULT_PERSISTED"),
    EventType.ACTION_RECONCILED: _journal_only("RECONCILED"),
    EventType.ACTION_FAILED: _journal_only("FAILED"),
    EventType.ACTION_UNKNOWN_EFFECT_STATE: _journal_only("UNKNOWN_EFFECT_STATE"),
    EventType.HABITAT_ENFORCEMENT_VERIFIED: _apply_habitat_enforcement,
    EventType.CHECKPOINT_CREATED: _apply_checkpoint,
    EventType.BACKUP_CREATED: _apply_backup_created,
    EventType.BACKUP_RESTORED: _apply_backup_restored,
    EventType.CONTINUATION_FORKED: _apply_continuation_forked,
    EventType.HABITAT_MIGRATED: _apply_habitat_migrated,
    EventType.RECOVERY_COMPLETED: _apply_recovery_completed,
    EventType.ROOT_ENVELOPE_INSTALLED: _apply_root_envelope_installed,
    EventType.AUTHORITY_EXPANSION_PROPOSED: _apply_expansion_proposed,
    EventType.AUTHORITY_EXPANSION_DECIDED: _apply_expansion_decided,
    EventType.SUBDELEGATION_CREATED: _apply_subdelegation_created,
    EventType.OPERATOR_CONTROL_EXERCISED: _apply_operator_control,
    EventType.INTEGRITY_PREFLIGHT_REFUSED: _apply_no_projection,
    EventType.EFFECT_BARRIER_REFUSED: _apply_no_projection,
}


def apply_event(conn: sqlite3.Connection, event: LedgerEvent) -> None:
    """Project one event. Called identically when appending and when rebuilding."""

    handler = HANDLERS.get(event.event_type)
    if handler is None:
        raise LedgerIntegrityError(
            f"No projection handler for event type {event.event_type!r}. "
            "Refusing to rebuild a projection from history this runtime cannot interpret."
        )
    handler(conn, event)
