"""Writer authority: monotonic lease generations and stale-write fencing.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Writer authority is separate from identity. An individual continues to exist while no
process holds the right to write on its behalf, and two processes may legitimately
compete for that right after a crash. What must never happen is both of them writing.

The mechanism is a generation counter that only ever increases. A takeover raises it;
every append carries the generation its holder believes is current; and the store
compares the two inside the same transaction as the write. A process that slept
through a takeover therefore fails at its next append rather than corrupting history,
including when it wakes hours later with an open connection and a stale in-memory view.

Why a takeover is not itself fenced
-----------------------------------
Acquiring a lease cannot require already holding one, or no first acquisition and no
recovery from a crashed holder would ever be possible. The lease transition events
therefore carry an explicit recorded bypass reason. This is not a gap in the fencing
contract: fencing protects *data writes*, and the protection against an unauthorised
process attempting a takeover at all is the trusted supervisor, the credential and the
operating system ACLs, not the counter itself.
"""

from __future__ import annotations

import os
import socket
import sqlite3
from dataclasses import dataclass
from typing import Any

from ..canonical import canonical_text
from ..enums import WriterStatus
from ..errors import LeaseExpiredError, LeaseUnavailableError, WriterAuthorityError
from ..ledger.events import EventType
from ..ledger.service import LedgerService, WriteContext
from ..persistence.store import ContinuityStore
from ..timebase import (
    compare_monotonic_deadline,
    continuity_time,
    deadline_from_now,
    detect_boot_id,
    process_fingerprint,
)

#: How long a freshly acquired lease is valid without renewal.
DEFAULT_LEASE_SECONDS = 300

#: A live process is asked to renew well before the lease would lapse.
DEFAULT_RENEW_INTERVAL_SECONDS = 60

LEASE_TRANSITION_BYPASS = "writer-lease-transition"


@dataclass(frozen=True, slots=True)
class WriterLease:
    """The in-memory token a process holds while it is the authoritative writer."""

    continuation_id: str
    runtime_epoch: int
    lease_generation: int
    boot_id: str
    acquired_at: dict[str, Any]
    expires_at: dict[str, Any]
    holder_fingerprint: dict[str, Any]

    def write_context(self, *, credential_id: str | None = None) -> WriteContext:
        return WriteContext(
            continuation_id=self.continuation_id,
            runtime_epoch=self.runtime_epoch,
            lease_generation=self.lease_generation,
            boot_id=self.boot_id,
            process_fingerprint=self.holder_fingerprint,
            credential_id=credential_id,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "continuation_id": self.continuation_id,
            "runtime_epoch": self.runtime_epoch,
            "lease_generation": self.lease_generation,
            "boot_id": self.boot_id,
            "acquired_at": self.acquired_at,
            "expires_at": self.expires_at,
        }


def pid_alive(pid: int) -> bool:
    """Best-effort liveness probe for a process id on this host."""

    if pid <= 0:
        return False
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # The process exists but belongs to another account, which is exactly the
        # situation a separated-privilege habitat creates. Treat it as alive.
        return True
    except OSError:
        return False
    return True


class WriterAuthorityService:
    """Acquires, renews, releases and revokes the single writer lease."""

    def __init__(self, store: ContinuityStore, ledger: LedgerService) -> None:
        self.store = store
        self.ledger = ledger

    # -- reading --------------------------------------------------------------

    def current(self, continuation_id: str) -> dict[str, Any] | None:
        row = self.store.conn.execute(
            "SELECT * FROM writer_authority WHERE continuation_id=?", (continuation_id,)
        ).fetchone()
        if row is None:
            return None
        return _row_to_dict(row, self.store)

    def describe(self, continuation_id: str) -> dict[str, Any]:
        current = self.current(continuation_id)
        if current is None:
            return {
                "continuation_id": continuation_id,
                "held": False,
                "lease_generation": 0,
                "message": "No writer lease has ever been acquired for this continuation.",
            }
        expired, basis = self._expiry_state(current)
        return {
            "continuation_id": continuation_id,
            "held": current["status"] == WriterStatus.ACTIVE.value and not expired,
            "status": current["status"],
            "lease_generation": current["lease_generation"],
            "runtime_epoch": current["runtime_epoch"],
            "boot_id": current["boot_id"],
            "expired": expired,
            "expiry_basis": basis,
            "acquired_at": current["acquired_at"],
            "renewed_at": current["renewed_at"],
            "expires_at": current["expires_at"],
            "holder": current["holder_fingerprint"],
        }

    @staticmethod
    def _expiry_state(current: dict[str, Any]) -> tuple[bool, str]:
        expires = current["expires_at"]
        return compare_monotonic_deadline(
            deadline_monotonic_ns=expires.get("monotonic_ns"),
            deadline_boot_id=expires.get("boot_id"),
            deadline_wall_utc=expires["wall_time_utc"],
            current_boot_id=detect_boot_id(),
        )

    # -- acquisition -----------------------------------------------------------

    def acquire(
        self,
        *,
        continuation_id: str,
        runtime_epoch: int,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        force: bool = False,
    ) -> WriterLease:
        """Take writer authority, raising the generation.

        Refuses when the current holder is still within its lease and its process
        still appears to be running on this host, unless ``force`` is given. A holder
        on a different boot or a different machine cannot be probed, so its lease is
        respected until it expires.
        """

        boot_id = detect_boot_id()
        fingerprint = process_fingerprint()

        with self.store.immediate_transaction() as conn:
            row = conn.execute(
                "SELECT * FROM writer_authority WHERE continuation_id=?", (continuation_id,)
            ).fetchone()

            previous_generation = 0
            superseded: dict[str, Any] | None = None

            if row is not None:
                current = _row_to_dict(row, self.store)
                previous_generation = int(current["lease_generation"])
                if current["status"] == WriterStatus.ACTIVE.value:
                    expired, basis = self._expiry_state(current)
                    if not expired and not force:
                        self._refuse_if_holder_live(current, basis)
                    superseded = current

            new_generation = previous_generation + 1
            acquired_at = continuity_time(
                runtime_epoch=runtime_epoch,
                logical_sequence=0,
                boot_id=boot_id,
            )
            expires_at = deadline_from_now(lease_seconds)

            if superseded is not None:
                self.ledger.append_in_open_transaction(
                    conn,
                    _transition_context(continuation_id, runtime_epoch, previous_generation, boot_id, fingerprint),
                    [
                        (
                            EventType.WRITER_LEASE_SUPERSEDED,
                            {
                                "status": WriterStatus.SUPERSEDED.value,
                                "superseded_generation": previous_generation,
                                "superseded_runtime_epoch": superseded["runtime_epoch"],
                                "superseded_holder": superseded["holder_fingerprint"],
                                "taken_over_by_generation": new_generation,
                                "forced": bool(force),
                            },
                        )
                    ],
                    purpose="writer-lease-takeover",
                )

            authority_row = {
                "continuation_id": continuation_id,
                "runtime_epoch": int(runtime_epoch),
                "lease_generation": new_generation,
                "boot_id": boot_id,
                "holder_fingerprint_json": canonical_text(fingerprint),
                "acquired_at_json": canonical_text(acquired_at),
                "renewed_at_json": canonical_text(acquired_at),
                "expires_at_json": canonical_text(expires_at),
                "status": WriterStatus.ACTIVE.value,
            }
            _upsert_authority(conn, authority_row)

            self.ledger.append_in_open_transaction(
                conn,
                _transition_context(continuation_id, runtime_epoch, new_generation, boot_id, fingerprint),
                [
                    (
                        EventType.WRITER_LEASE_ACQUIRED,
                        {
                            "writer_authority": authority_row,
                            "previous_generation": previous_generation,
                            "lease_seconds": int(lease_seconds),
                            "forced": bool(force),
                        },
                    )
                ],
                purpose="writer-lease-acquire",
            )

        return WriterLease(
            continuation_id=continuation_id,
            runtime_epoch=runtime_epoch,
            lease_generation=new_generation,
            boot_id=boot_id,
            acquired_at=acquired_at,
            expires_at=expires_at,
            holder_fingerprint=fingerprint,
        )

    def _refuse_if_holder_live(self, current: dict[str, Any], basis: str) -> None:
        holder = current["holder_fingerprint"] or {}
        holder_host = str(holder.get("hostname") or "")
        holder_pid = int(holder.get("pid") or 0)
        same_boot = current["boot_id"] == detect_boot_id()

        if holder_host == socket.gethostname() and same_boot and pid_alive(holder_pid):
            raise LeaseUnavailableError(
                f"Writer generation {current['lease_generation']} is held by a live process "
                f"(pid {holder_pid} on {holder_host}) and its lease has not expired "
                f"(expiry decided by {basis}). Refusing to create overlapping writers. "
                "Stop that process, or pass --force if it is known to be gone."
            )
        if not same_boot:
            raise LeaseUnavailableError(
                f"Writer generation {current['lease_generation']} was acquired under boot "
                f"{current['boot_id']!r}, which is not this boot, and its lease has not yet "
                f"expired (expiry decided by {basis}). Wait for expiry or pass --force."
            )
        raise LeaseUnavailableError(
            f"Writer generation {current['lease_generation']} still holds an unexpired lease "
            f"(expiry decided by {basis}). Wait for expiry or pass --force."
        )

    # -- maintenance ------------------------------------------------------------

    def renew(self, lease: WriterLease, *, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> WriterLease:
        """Extend the held lease, refusing if it was already taken over."""

        with self.store.immediate_transaction() as conn:
            row = conn.execute(
                "SELECT * FROM writer_authority WHERE continuation_id=?",
                (lease.continuation_id,),
            ).fetchone()
            if row is None:
                raise WriterAuthorityError("Writer authority row disappeared.")
            current = _row_to_dict(row, self.store)
            if int(current["lease_generation"]) != lease.lease_generation:
                raise LeaseExpiredError(
                    f"Lease generation {lease.lease_generation} was superseded by "
                    f"{current['lease_generation']}; this embodiment can no longer renew."
                )
            if current["status"] != WriterStatus.ACTIVE.value:
                raise LeaseExpiredError(
                    f"Lease generation {lease.lease_generation} is {current['status']}."
                )

            renewed_at = continuity_time(
                runtime_epoch=lease.runtime_epoch, logical_sequence=0, boot_id=lease.boot_id
            )
            expires_at = deadline_from_now(lease_seconds)
            conn.execute(
                "UPDATE writer_authority SET renewed_at_json=?, expires_at_json=? "
                "WHERE continuation_id=?",
                (canonical_text(renewed_at), canonical_text(expires_at), lease.continuation_id),
            )
            self.ledger.append_in_open_transaction(
                conn,
                _transition_context(
                    lease.continuation_id,
                    lease.runtime_epoch,
                    lease.lease_generation,
                    lease.boot_id,
                    lease.holder_fingerprint,
                ),
                [
                    (
                        EventType.WRITER_LEASE_RENEWED,
                        {
                            "status": WriterStatus.ACTIVE.value,
                            "renewed_at_json": canonical_text(renewed_at),
                            "expires_at_json": canonical_text(expires_at),
                            "lease_generation": lease.lease_generation,
                            "lease_seconds": int(lease_seconds),
                        },
                    )
                ],
                purpose="writer-lease-renew",
            )

        return WriterLease(
            continuation_id=lease.continuation_id,
            runtime_epoch=lease.runtime_epoch,
            lease_generation=lease.lease_generation,
            boot_id=lease.boot_id,
            acquired_at=lease.acquired_at,
            expires_at=expires_at,
            holder_fingerprint=lease.holder_fingerprint,
        )

    def release(self, lease: WriterLease) -> None:
        """Give up authority cleanly so the next embodiment does not have to wait."""

        with self.store.immediate_transaction() as conn:
            row = conn.execute(
                "SELECT lease_generation, status FROM writer_authority WHERE continuation_id=?",
                (lease.continuation_id,),
            ).fetchone()
            if row is None or int(row["lease_generation"]) != lease.lease_generation:
                # Already superseded. There is nothing to release and nothing to record:
                # the takeover already wrote the superseding event.
                return
            if str(row["status"]) != WriterStatus.ACTIVE.value:
                return

            self.ledger.append_in_open_transaction(
                conn,
                _transition_context(
                    lease.continuation_id,
                    lease.runtime_epoch,
                    lease.lease_generation,
                    lease.boot_id,
                    lease.holder_fingerprint,
                ),
                [
                    (
                        EventType.WRITER_LEASE_RELEASED,
                        {
                            "status": WriterStatus.RELEASED.value,
                            "lease_generation": lease.lease_generation,
                            "runtime_epoch": lease.runtime_epoch,
                        },
                    )
                ],
                purpose="writer-lease-release",
            )

    def revoke(self, continuation_id: str, *, reason: str) -> dict[str, Any]:
        """Operator control: withdraw authority from whoever holds it.

        This is ``OPERATOR_CONTROL``, not an ``OPERATOR_REQUEST``. It acts on runtime
        authority and never enters the individual's concern or decision flow.
        """

        with self.store.immediate_transaction() as conn:
            row = conn.execute(
                "SELECT * FROM writer_authority WHERE continuation_id=?", (continuation_id,)
            ).fetchone()
            if row is None:
                raise WriterAuthorityError("No writer authority exists to revoke.")
            current = _row_to_dict(row, self.store)
            self.ledger.append_in_open_transaction(
                conn,
                _transition_context(
                    continuation_id,
                    int(current["runtime_epoch"]),
                    int(current["lease_generation"]),
                    str(current["boot_id"]),
                    process_fingerprint(),
                ),
                [
                    (
                        EventType.WRITER_LEASE_REVOKED,
                        {
                            "status": WriterStatus.REVOKED.value,
                            "lease_generation": int(current["lease_generation"]),
                            "reason": reason,
                            "operator_control": "REVOKE_AUTHORITY",
                        },
                    )
                ],
                purpose="writer-lease-revoke",
            )
        return self.describe(continuation_id)


def _transition_context(
    continuation_id: str,
    runtime_epoch: int,
    lease_generation: int,
    boot_id: str,
    fingerprint: dict[str, Any],
) -> WriteContext:
    return WriteContext(
        continuation_id=continuation_id,
        runtime_epoch=runtime_epoch,
        lease_generation=lease_generation,
        boot_id=boot_id,
        process_fingerprint=fingerprint,
        bypass_fencing_reason=LEASE_TRANSITION_BYPASS,
    )


def _upsert_authority(conn: sqlite3.Connection, row: dict[str, Any]) -> None:
    columns = list(row.keys())
    placeholders = ", ".join("?" for _ in columns)
    assignments = ", ".join(f"{c}=excluded.{c}" for c in columns if c != "continuation_id")
    conn.execute(
        f"INSERT INTO writer_authority ({', '.join(columns)}) VALUES ({placeholders}) "
        f"ON CONFLICT(continuation_id) DO UPDATE SET {assignments}",
        tuple(row[column] for column in columns),
    )


def _row_to_dict(row: sqlite3.Row, store: ContinuityStore) -> dict[str, Any]:
    return {
        "continuation_id": str(row["continuation_id"]),
        "runtime_epoch": int(row["runtime_epoch"]),
        "lease_generation": int(row["lease_generation"]),
        "boot_id": str(row["boot_id"]),
        "holder_fingerprint": store.json_load(row["holder_fingerprint_json"]),
        "acquired_at": store.json_load(row["acquired_at_json"]),
        "renewed_at": store.json_load(row["renewed_at_json"]),
        "expires_at": store.json_load(row["expires_at_json"]),
        "status": str(row["status"]),
    }
