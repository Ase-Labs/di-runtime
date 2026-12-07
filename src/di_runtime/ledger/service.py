"""Append, verify and rebuild the canonical ledger.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Append discipline
-----------------
All events of one logical step are written in a single ``BEGIN IMMEDIATE``
transaction, and the continuity head only advances once every member of that
transaction is durable. Writer fencing is checked twice inside it: once when the
transaction opens and again immediately before commit. The second check is what makes
a takeover that happens while a slow transaction is in flight take effect rather than
being overtaken by the stale writer.

Replay discipline
-----------------
Replay and rebuild execute no external effects. They read stored events, apply the
shared projection handlers and compare hashes. Nothing in this module opens a network
connection, launches a process, calls a cognitive tool or writes outside the scratch
database it created for the comparison. Where a later milestone stores the result of a
tool call, replay reproduces the stored result and never recomputes it.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator, Sequence

from ..canonical import ZERO_HASH, canonical_text, sha256_hex
from ..errors import (
    IdentityIntegrityError,
    LedgerIntegrityError,
    StaleWriterError,
    StateHeadMismatchError,
)
from ..persistence.schema import RECORD_FAMILIES, SCHEMA_STEPS
from ..persistence.store import ContinuityStore
from ..timebase import compare_monotonic_deadline, continuity_time, detect_boot_id
from .events import (
    EventType,
    LedgerEvent,
    build_event,
    build_state_head_manifest,
    derive_transaction_id,
)
from .projection import apply_event


@dataclass(frozen=True, slots=True)
class WriteContext:
    """Everything an append needs to know about who is writing.

    ``lease_generation`` is the fencing token. It is compared against the stored
    writer authority inside the transaction, so a process holding a superseded
    generation cannot append even if it still has an open connection.
    """

    continuation_id: str
    runtime_epoch: int
    lease_generation: int
    boot_id: str
    process_fingerprint: dict[str, Any]
    credential_id: str | None = None
    #: Set only by schema migration and genesis, which run before any lease exists
    #: for the schema being created. Documented in docs/WRITER_FENCING.md.
    bypass_fencing_reason: str | None = None


@dataclass
class _PendingEvent:
    event_type: str
    payload: dict[str, Any]
    causal_parent_ids: list[str] = field(default_factory=list)


class LedgerTransaction:
    """Collects events for one logical step and appends them atomically."""

    def __init__(self, service: "LedgerService", context: WriteContext, purpose: str) -> None:
        self._service = service
        self._context = context
        self._purpose = purpose
        self._pending: list[_PendingEvent] = []
        self.appended: list[LedgerEvent] = []

    def append(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        causal_parent_ids: Sequence[str] = (),
    ) -> None:
        self._pending.append(
            _PendingEvent(
                event_type=event_type,
                payload=payload,
                causal_parent_ids=list(causal_parent_ids),
            )
        )

    def _flush(self, conn: sqlite3.Connection) -> None:
        self.appended = self._service._write_events(
            conn, self._context, self._pending, self._purpose
        )


class LedgerService:
    """The authoritative append and verification surface for one state store."""

    def __init__(self, store: ContinuityStore) -> None:
        self.store = store

    # -- fencing -------------------------------------------------------------

    def _check_fencing(self, conn: sqlite3.Connection, context: WriteContext) -> None:
        if context.bypass_fencing_reason is not None:
            return

        row = conn.execute(
            "SELECT lease_generation, status, expires_at_json FROM writer_authority "
            "WHERE continuation_id=?",
            (context.continuation_id,),
        ).fetchone()
        if row is None:
            raise StaleWriterError(
                "No writer authority exists for this continuation. Acquire a lease before writing."
            )

        stored_generation = int(row["lease_generation"])
        if stored_generation != context.lease_generation:
            raise StaleWriterError(
                f"Writer lease generation {context.lease_generation} is no longer authoritative; "
                f"the store is at generation {stored_generation}. This embodiment must not write."
            )
        if str(row["status"]) != "ACTIVE":
            raise StaleWriterError(
                f"Writer authority for generation {stored_generation} is {row['status']}, not ACTIVE."
            )

        # A holder that slept past its own expiry has stopped being authoritative even
        # if nobody has taken over yet. Refusing here is what makes a stale wake-up fail
        # in the case where no competing writer ever appeared to raise the generation.
        expires = self.store.json_load(row["expires_at_json"])
        expired, basis = compare_monotonic_deadline(
            deadline_monotonic_ns=expires.get("monotonic_ns"),
            deadline_boot_id=expires.get("boot_id"),
            deadline_wall_utc=expires["wall_time_utc"],
            current_boot_id=context.boot_id,
        )
        if expired:
            raise StaleWriterError(
                f"Writer lease generation {stored_generation} expired (decided by {basis}). "
                "Renew or re-acquire the lease before writing."
            )

    # -- sequence and head ----------------------------------------------------

    def _sequence_row(self, conn: sqlite3.Connection, continuation_id: str) -> tuple[int, str]:
        row = conn.execute(
            "SELECT last_logical_sequence, ledger_head FROM continuation_sequence "
            "WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        if row is None:
            seed = self.store.get_meta(f"sequence_seed:{continuation_id}")
            return (int(seed) if seed else 0), ZERO_HASH
        return int(row["last_logical_sequence"]), str(row["ledger_head"])

    def _write_events(
        self,
        conn: sqlite3.Connection,
        context: WriteContext,
        pending: Sequence[_PendingEvent],
        purpose: str,
    ) -> list[LedgerEvent]:
        if not pending:
            return []

        self._check_fencing(conn, context)

        last_sequence, ledger_head = self._sequence_row(conn, context.continuation_id)
        transaction_id = derive_transaction_id(
            context.continuation_id, last_sequence + 1, purpose
        )

        written: list[LedgerEvent] = []
        provenance = canonical_text(context.process_fingerprint)

        for entry in pending:
            sequence = last_sequence + 1
            created_at = continuity_time(
                runtime_epoch=context.runtime_epoch,
                logical_sequence=sequence,
                boot_id=context.boot_id,
            )
            event = build_event(
                event_type=entry.event_type,
                continuation_id=context.continuation_id,
                runtime_epoch=context.runtime_epoch,
                logical_sequence=sequence,
                transaction_id=transaction_id,
                causal_parent_ids=entry.causal_parent_ids,
                previous_event_hash=ledger_head,
                created_at=created_at,
                payload=entry.payload,
            )
            self._insert_event(conn, event)
            conn.execute(
                "INSERT INTO ledger_event_provenance"
                "(event_id, lease_generation, runtime_epoch, boot_id, "
                " process_fingerprint_json, credential_id) VALUES(?,?,?,?,?,?)",
                (
                    event.event_id,
                    context.lease_generation,
                    context.runtime_epoch,
                    context.boot_id,
                    provenance,
                    context.credential_id,
                ),
            )
            apply_event(conn, event)

            written.append(event)
            last_sequence = sequence
            ledger_head = event.event_hash

        self._advance_sequence(conn, context.continuation_id, last_sequence, ledger_head)
        self._refresh_state_head(conn, context.continuation_id, written[-1])

        # Commit-time revalidation. A takeover that happened while this transaction was
        # being assembled must win, so the fencing token is checked again here rather
        # than trusted from the opening check.
        self._check_fencing(conn, context)
        return written

    def _insert_event(self, conn: sqlite3.Connection, event: LedgerEvent) -> None:
        conn.execute(
            "INSERT INTO ledger_events"
            "(event_id, event_type, schema_name, schema_version, continuation_id,"
            " runtime_epoch, logical_sequence, transaction_id, causal_parent_ids_json,"
            " previous_event_hash, payload_hash, event_hash, serialization_format,"
            " created_at_json, payload_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                event.event_id,
                event.event_type,
                event.schema_name,
                event.schema_version,
                event.continuation_id,
                event.runtime_epoch,
                event.logical_sequence,
                event.transaction_id,
                canonical_text(event.causal_parent_ids),
                event.previous_event_hash,
                event.payload_hash,
                event.event_hash,
                event.serialization_format,
                canonical_text(event.created_at),
                canonical_text(event.payload),
            ),
        )

    def _advance_sequence(
        self,
        conn: sqlite3.Connection,
        continuation_id: str,
        last_sequence: int,
        ledger_head: str,
    ) -> None:
        conn.execute(
            "INSERT INTO continuation_sequence(continuation_id, last_logical_sequence, ledger_head)"
            " VALUES(?,?,?) ON CONFLICT(continuation_id) DO UPDATE SET"
            " last_logical_sequence=excluded.last_logical_sequence,"
            " ledger_head=excluded.ledger_head",
            (continuation_id, last_sequence, ledger_head),
        )

    def _refresh_state_head(
        self,
        conn: sqlite3.Connection,
        continuation_id: str,
        last_event: LedgerEvent,
    ) -> None:
        """Recompute the state head after all transaction members are durable.

        The order matters. ``ledger_head`` and ``last_logical_sequence`` are written
        first because they are inputs to the hash; ``state_head`` is written last and
        is excluded from its own family snapshot.
        """

        head_exists = conn.execute(
            "SELECT 1 FROM continuity_heads WHERE continuation_id=?", (continuation_id,)
        ).fetchone()
        if head_exists is None:
            raise IdentityIntegrityError(
                "No ContinuityHead exists for this continuation, so the state head cannot be "
                "computed. An origin transaction must create the head in the same transaction "
                "as its first event."
            )

        conn.execute(
            "UPDATE continuity_heads SET ledger_head=?, last_logical_sequence=?, updated_at_json=?"
            " WHERE continuation_id=?",
            (
                last_event.event_hash,
                last_event.logical_sequence,
                canonical_text(last_event.created_at),
                continuation_id,
            ),
        )

        manifest = build_state_head_manifest(
            continuation_id=continuation_id,
            through_logical_sequence=last_event.logical_sequence,
            ledger_head=last_event.event_hash,
            record_family_heads=_family_heads(conn),
            artifact_manifest_hash=self.store.artifact_manifest_hash(),
            created_at=last_event.created_at,
        )
        state_head = manifest.state_head()

        conn.execute(
            "UPDATE continuity_heads SET state_head=? WHERE continuation_id=?",
            (state_head, continuation_id),
        )
        conn.execute(
            "INSERT INTO state_head_current"
            "(continuation_id, through_logical_sequence, manifest_json, state_head)"
            " VALUES(?,?,?,?) ON CONFLICT(continuation_id) DO UPDATE SET"
            " through_logical_sequence=excluded.through_logical_sequence,"
            " manifest_json=excluded.manifest_json,"
            " state_head=excluded.state_head",
            (
                continuation_id,
                last_event.logical_sequence,
                canonical_text(manifest.to_dict()),
                state_head,
            ),
        )

    # -- public append surface -------------------------------------------------

    @contextmanager
    def transaction(self, context: WriteContext, purpose: str) -> Iterator[LedgerTransaction]:
        """Open one atomic ledger step."""

        txn = LedgerTransaction(self, context, purpose)
        with self.store.immediate_transaction() as conn:
            yield txn
            txn._flush(conn)

    def append_one(
        self,
        context: WriteContext,
        event_type: str,
        payload: dict[str, Any],
        *,
        purpose: str,
        causal_parent_ids: Sequence[str] = (),
    ) -> LedgerEvent:
        with self.transaction(context, purpose) as txn:
            txn.append(event_type, payload, causal_parent_ids=causal_parent_ids)
        return txn.appended[0]

    def append_in_open_transaction(
        self,
        conn: sqlite3.Connection,
        context: WriteContext,
        entries: Sequence[tuple[str, dict[str, Any]]],
        *,
        purpose: str,
    ) -> list[LedgerEvent]:
        """Append inside a transaction the caller already opened.

        Used where a decision must be made from the same consistent read that the
        append depends on, such as a writer takeover.
        """

        pending = [_PendingEvent(event_type=name, payload=payload) for name, payload in entries]
        return self._write_events(conn, context, pending, purpose)

    # -- reading ---------------------------------------------------------------

    def event_count(self, continuation_id: str) -> int:
        row = self.store.conn.execute(
            "SELECT COUNT(*) AS c FROM ledger_events WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        return int(row["c"])

    def read_events(
        self,
        continuation_id: str,
        *,
        from_sequence: int = 0,
        limit: int | None = None,
    ) -> list[LedgerEvent]:
        sql = (
            "SELECT * FROM ledger_events WHERE continuation_id=? AND logical_sequence>? "
            "ORDER BY logical_sequence"
        )
        params: list[Any] = [continuation_id, from_sequence]
        if limit is not None:
            sql += " LIMIT ?"
            params.append(limit)
        return [_row_to_event(row) for row in self.store.conn.execute(sql, params).fetchall()]

    def current_state_head(self, continuation_id: str) -> tuple[int, str, dict[str, Any]] | None:
        row = self.store.conn.execute(
            "SELECT through_logical_sequence, state_head, manifest_json FROM state_head_current"
            " WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        if row is None:
            return None
        return (
            int(row["through_logical_sequence"]),
            str(row["state_head"]),
            self.store.json_load(row["manifest_json"]),
        )

    # -- verification -----------------------------------------------------------

    def verify_chain(self, continuation_id: str) -> dict[str, Any]:
        """Walk the whole chain and recompute every hash.

        Detects: a payload that no longer matches its ``payload_hash``, a header that
        no longer matches its ``event_hash``, a broken ``previous_event_hash`` link, a
        sequence that is not strictly increasing by one, and a stored id that does not
        match its own derivation.
        """

        events = self.read_events(continuation_id)
        if not events:
            # An empty ledger is only consistent with a store that has recorded nothing
            # at all. Returning success here without looking further would make total
            # erasure -- the most destructive tamper there is -- the one case that
            # passes verification, while every partial tamper is caught.
            self._assert_empty_ledger_is_consistent(continuation_id)
            return {
                "continuation_id": continuation_id,
                "event_count": 0,
                "verified": True,
                "ledger_head": ZERO_HASH,
                "note": (
                    "No ledger events exist for this continuation, and no stored head or "
                    "sequence contradicts that."
                ),
            }

        previous_hash = ZERO_HASH
        expected_sequence: int | None = None

        for event in events:
            if event.serialization_format != "DI-CANONICAL-JSON-1":
                raise LedgerIntegrityError(
                    f"event {event.event_id} declares serialization {event.serialization_format!r}"
                )
            if expected_sequence is None:
                expected_sequence = event.logical_sequence
            elif event.logical_sequence != expected_sequence:
                raise LedgerIntegrityError(
                    f"logical sequence discontinuity: expected {expected_sequence}, "
                    f"found {event.logical_sequence} at event {event.event_id}"
                )

            actual_payload_hash = event.computed_payload_hash()
            if actual_payload_hash != event.payload_hash:
                raise LedgerIntegrityError(
                    f"payload of event {event.event_id} at sequence {event.logical_sequence} "
                    "does not match its recorded payload_hash"
                )
            if event.previous_event_hash != previous_hash:
                raise LedgerIntegrityError(
                    f"chain break at sequence {event.logical_sequence}: event {event.event_id} "
                    f"expects previous hash {event.previous_event_hash} but the chain is at "
                    f"{previous_hash}"
                )
            actual_event_hash = event.computed_event_hash()
            if actual_event_hash != event.event_hash:
                raise LedgerIntegrityError(
                    f"event {event.event_id} at sequence {event.logical_sequence} does not match "
                    "its recorded event_hash"
                )

            previous_hash = event.event_hash
            expected_sequence += 1

        stored = self.store.conn.execute(
            "SELECT ledger_head, last_logical_sequence FROM continuation_sequence"
            " WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        if stored is not None:
            if str(stored["ledger_head"]) != previous_hash:
                raise LedgerIntegrityError(
                    "continuation_sequence.ledger_head does not match the verified chain head"
                )
            if int(stored["last_logical_sequence"]) != events[-1].logical_sequence:
                raise LedgerIntegrityError(
                    "continuation_sequence.last_logical_sequence does not match the last event"
                )

        return {
            "continuation_id": continuation_id,
            "event_count": len(events),
            "first_logical_sequence": events[0].logical_sequence,
            "last_logical_sequence": events[-1].logical_sequence,
            "ledger_head": previous_hash,
            "verified": True,
        }

    def _assert_empty_ledger_is_consistent(self, continuation_id: str) -> None:
        """Refuse an empty ledger that other stored state says should not be empty."""

        sequence = self.store.conn.execute(
            "SELECT last_logical_sequence, ledger_head FROM continuation_sequence "
            "WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        if sequence is not None and (
            int(sequence["last_logical_sequence"]) != 0
            or str(sequence["ledger_head"]) != ZERO_HASH
        ):
            raise LedgerIntegrityError(
                f"The ledger for {continuation_id} is empty, but continuation_sequence records "
                f"last_logical_sequence={sequence['last_logical_sequence']} and ledger_head="
                f"{sequence['ledger_head']}. History has been erased."
            )

        head = self.store.conn.execute(
            "SELECT last_logical_sequence, ledger_head, state_head FROM continuity_heads "
            "WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        if head is not None and (
            int(head["last_logical_sequence"]) != 0
            or str(head["ledger_head"]) != ZERO_HASH
        ):
            raise LedgerIntegrityError(
                f"The ledger for {continuation_id} is empty, but its ContinuityHead records "
                f"last_logical_sequence={head['last_logical_sequence']} and ledger_head="
                f"{head['ledger_head']}. History has been erased."
            )

        stored_state_head = self.store.conn.execute(
            "SELECT state_head FROM state_head_current WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        if stored_state_head is not None:
            raise LedgerIntegrityError(
                f"The ledger for {continuation_id} is empty, but a state head is recorded for "
                "it. History has been erased."
            )

    def rebuild_projection(self, continuation_id: str) -> dict[str, Any]:
        """Rebuild every projection from the ledger into a scratch database.

        Executes no external effect. The scratch database lives in memory and is
        discarded; the live store is opened read-only for the artifact manifest hash
        that the state head binds.
        """

        events = self.read_events(continuation_id)
        scratch = sqlite3.connect(":memory:")
        scratch.row_factory = sqlite3.Row
        try:
            scratch.execute("PRAGMA foreign_keys=ON")

            # Checked rather than assumed. If the scratch database ever acquired a file
            # backing, a rebuild could write to disk, and the claim that replay touches
            # nothing would quietly stop being true.
            attached = [
                (str(row[1]), str(row[2] or ""))
                for row in scratch.execute("PRAGMA database_list").fetchall()
            ]
            on_disk = [name for name, file in attached if file]
            if on_disk:
                raise IdentityIntegrityError(
                    f"The rebuild scratch database is backed by a file ({on_disk}); refusing to "
                    "replay where a write could reach the filesystem."
                )
            for version in sorted(SCHEMA_STEPS):
                scratch.executescript(SCHEMA_STEPS[version])

            for event in events:
                apply_event(scratch, event)

            if not events:
                # Same reasoning as verify_chain: an empty ledger must still be checked
                # against everything that claims to describe a non-empty one, or
                # erasing the whole biography would be reported as a match.
                self._assert_empty_ledger_is_consistent(continuation_id)
                return {
                    "continuation_id": continuation_id,
                    "rebuilt_events": 0,
                    "state_head": None,
                    "stored_state_head": None,
                    "live_state_head": None,
                    "matches_stored": True,
                    "note": "No events and no stored head; nothing contradicts nothing.",
                }

            last = events[-1]
            scratch.execute(
                "UPDATE continuity_heads SET ledger_head=?, last_logical_sequence=?,"
                " updated_at_json=? WHERE continuation_id=?",
                (
                    last.event_hash,
                    last.logical_sequence,
                    canonical_text(last.created_at),
                    continuation_id,
                ),
            )
            artifact_hash = self.store.artifact_manifest_hash()

            def _manifest_for(heads: dict[str, str]) -> Any:
                return build_state_head_manifest(
                    continuation_id=continuation_id,
                    through_logical_sequence=last.logical_sequence,
                    ledger_head=last.event_hash,
                    record_family_heads=heads,
                    artifact_manifest_hash=artifact_hash,
                    created_at=last.created_at,
                )

            rebuilt_heads = _family_heads(scratch)
            manifest = _manifest_for(rebuilt_heads)
            rebuilt_head = manifest.state_head()

            # Three values must agree, and each catches a different failure.
            #
            #   rebuilt  - what the ledger says the projection should be
            #   stored   - the state head that was recorded when it was last written
            #   live     - what the projection tables actually contain right now
            #
            # Comparing only the first two would miss a projection row edited directly
            # in the database, because that edit changes neither the ledger nor the
            # recorded number.
            live_head = _manifest_for(_family_heads(self.store.conn)).state_head()
            stored = self.current_state_head(continuation_id)

            matches = (
                stored is not None
                and stored[1] == rebuilt_head
                and live_head == rebuilt_head
            )

            result = {
                "continuation_id": continuation_id,
                "rebuilt_events": len(events),
                "replay_isolation": {
                    "scratch_database": "memory-only",
                    "attached_files": [],
                    "basis": (
                        "Verified during this rebuild by PRAGMA database_list. The rebuild path "
                        "constructs no effect provider, so no effect can be reached from it."
                    ),
                },
                "through_logical_sequence": last.logical_sequence,
                "ledger_head": last.event_hash,
                "state_head": rebuilt_head,
                "stored_state_head": None if stored is None else stored[1],
                "live_state_head": live_head,
                "matches_stored": matches,
                "record_family_heads": manifest.record_family_heads,
            }
            if not matches:
                result["diverging_families"] = _family_differences(self.store.conn, scratch)
            return result
        finally:
            scratch.close()

    def require_rebuild_match(self, continuation_id: str) -> dict[str, Any]:
        result = self.rebuild_projection(continuation_id)
        if not result["matches_stored"]:
            raise StateHeadMismatchError(
                "Rebuilding the projection from the ledger did not reproduce the stored state "
                f"head. Diverging record families: {result.get('diverging_families')}"
            )
        return result


def _family_heads(conn: sqlite3.Connection) -> dict[str, str]:
    """Hash record families from an arbitrary connection.

    Duplicated from :meth:`ContinuityStore.record_family_heads` on purpose: the
    rebuild path must hash a scratch connection that is not a store.
    """

    from ..persistence.schema import FAMILY_EXCLUDED_COLUMNS

    heads: dict[str, str] = {}
    for table, order_by in RECORD_FAMILIES:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
        if exists is None:
            heads[table] = sha256_hex({"table": table, "columns": [], "rows": []})
            continue
        excluded = set(FAMILY_EXCLUDED_COLUMNS.get(table, ()))
        columns = [
            str(row["name"])
            for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
            if str(row["name"]) not in excluded
        ]
        rows = conn.execute(
            f"SELECT * FROM {table} ORDER BY {', '.join(order_by)}"
        ).fetchall()
        materialized = []
        for row in rows:
            values = []
            for column in columns:
                value = row[column]
                if isinstance(value, (float, bytes)):
                    raise IdentityIntegrityError(
                        f"{table}.{column} holds a non-canonical storage type"
                    )
                values.append(value)
            materialized.append(values)
        heads[table] = sha256_hex(
            {"table": table, "columns": columns, "rows": materialized}
        )
    return heads


def _family_differences(
    live: sqlite3.Connection, scratch: sqlite3.Connection
) -> list[str]:
    live_heads = _family_heads(live)
    scratch_heads = _family_heads(scratch)
    return sorted(
        table for table in live_heads if live_heads[table] != scratch_heads.get(table)
    )


def _row_to_event(row: sqlite3.Row) -> LedgerEvent:
    from ..canonical import decode_canonical

    return LedgerEvent(
        event_id=str(row["event_id"]),
        event_type=str(row["event_type"]),
        schema_name=str(row["schema_name"]),
        schema_version=int(row["schema_version"]),
        continuation_id=str(row["continuation_id"]),
        runtime_epoch=int(row["runtime_epoch"]),
        logical_sequence=int(row["logical_sequence"]),
        transaction_id=str(row["transaction_id"]),
        causal_parent_ids=list(decode_canonical(row["causal_parent_ids_json"])),
        previous_event_hash=str(row["previous_event_hash"]),
        payload_hash=str(row["payload_hash"]),
        event_hash=str(row["event_hash"]),
        serialization_format=str(row["serialization_format"]),
        created_at=decode_canonical(row["created_at_json"]),
        payload=decode_canonical(row["payload_json"]),
    )


def migration_context(
    continuation_id: str,
    runtime_epoch: int,
    reason: str,
) -> WriteContext:
    """Build the context used by schema migration and genesis.

    Both run before a writer lease exists for the schema they are creating, so they
    carry an explicit, recorded bypass reason instead of a generation. See
    ``docs/WRITER_FENCING.md`` for why this is not a hole in the fencing contract.
    """

    from ..timebase import process_fingerprint

    return WriteContext(
        continuation_id=continuation_id,
        runtime_epoch=runtime_epoch,
        lease_generation=0,
        boot_id=detect_boot_id(),
        process_fingerprint=process_fingerprint(),
        credential_id=None,
        bypass_fencing_reason=reason,
    )


__all__ = [
    "EventType",
    "LedgerService",
    "LedgerTransaction",
    "WriteContext",
    "migration_context",
]
