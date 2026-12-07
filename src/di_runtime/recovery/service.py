"""Startup recovery: establish what state the individual actually woke up in.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Recovery answers four questions before the runtime is allowed to act normally:

1. Is the history intact? The chain is walked and every hash recomputed.
2. Do the projections still follow from that history? They are rebuilt and compared.
3. Did any effect's outcome remain unestablished? The journal is classified, and an
   unknown outcome is never promoted to a known one.
4. Did anything about the embodiment's placement change in a way that could mean two
   copies of one continuation are now running?

The verdict is deliberately conservative. Any unknown or partial effect puts the
individual into ``SAFE_HOLD`` rather than letting it proceed as if nothing happened,
because acting on a world state you cannot describe is worse than not acting.
"""

from __future__ import annotations

from typing import Any

from ..canonical import canonical_text, sha256_hex
from ..enums import EffectRecoveryClass, LifecycleState, RecoveryVerdict
from ..errors import LedgerIntegrityError, StateHeadMismatchError
from ..ledger.events import EventType
from ..ledger.service import LedgerService
from ..persistence.store import ContinuityStore
from ..timebase import continuity_time, detect_boot_id


class RecoveryService:
    """Scans a store, classifies what it finds and records the outcome."""

    def __init__(
        self,
        store: ContinuityStore,
        ledger: LedgerService,
        *,
        effect_broker: Any | None = None,
    ) -> None:
        self.store = store
        self.ledger = ledger
        self.effect_broker = effect_broker

    # -- scanning ---------------------------------------------------------------

    def scan(self, continuation_id: str) -> dict[str, Any]:
        """Inspect the store without changing it."""

        findings: list[dict[str, Any]] = []
        integrity_failed = False

        try:
            chain = self.ledger.verify_chain(continuation_id)
        except LedgerIntegrityError as exc:
            integrity_failed = True
            chain = {"verified": False, "error": str(exc)}
            findings.append(
                {
                    "kind": "LEDGER_CHAIN_BROKEN",
                    "severity": "CRITICAL",
                    "detail": str(exc),
                    "action": (
                        "The authoritative history is not intact. Do not write to this store. "
                        "Restore the most recent verified backup."
                    ),
                }
            )

        rebuild: dict[str, Any] = {"attempted": False}
        if not integrity_failed:
            try:
                rebuild = self.ledger.require_rebuild_match(continuation_id)
                rebuild["attempted"] = True
            except StateHeadMismatchError as exc:
                integrity_failed = True
                rebuild = {"attempted": True, "matches_stored": False, "error": str(exc)}
                findings.append(
                    {
                        "kind": "PROJECTION_DIVERGED",
                        "severity": "CRITICAL",
                        "detail": str(exc),
                        "action": (
                            "A projection no longer follows from the ledger. Either a projection "
                            "row was altered outside the runtime, or an artifact bound into the "
                            "state head was changed."
                        ),
                    }
                )

        # The epoch this recovery is running inside is open by definition. Only
        # *earlier* epochs that were never finalized say something about a past crash.
        head = self.store.conn.execute(
            "SELECT runtime_epoch FROM continuity_heads WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        current_epoch = 0 if head is None else int(head["runtime_epoch"])

        for row in self.store.conn.execute(
            "SELECT runtime_epoch FROM runtime_epochs WHERE continuation_id=? "
            "AND ended_at_json IS NULL AND runtime_epoch < ? ORDER BY runtime_epoch",
            (continuation_id, current_epoch),
        ).fetchall():
            findings.append(
                {
                    "kind": "UNFINALIZED_RUNTIME_EPOCH",
                    "severity": "INFO",
                    "runtime_epoch": int(row["runtime_epoch"]),
                    "detail": (
                        f"Runtime epoch {row['runtime_epoch']} was never finalized, so its "
                        "termination is UNKNOWN rather than clean."
                    ),
                    "action": "The next boot finalizes it with termination_class UNKNOWN.",
                }
            )

        pending: list[dict[str, Any]] = []
        if self.effect_broker is not None:
            pending = self.effect_broker.classify_pending(continuation_id)
            for entry in pending:
                recovery_class = entry["recovery_class"]
                severity = (
                    "CRITICAL"
                    if recovery_class
                    in (
                        EffectRecoveryClass.UNKNOWN_EFFECT_STATE.value,
                        EffectRecoveryClass.PARTIAL_EFFECT.value,
                    )
                    else "WARNING"
                )
                findings.append(
                    {
                        "kind": "UNRESOLVED_ACTION",
                        "severity": severity,
                        "action_id": entry["action_id"],
                        "journal_state": entry["journal_state"],
                        "recovery_class": recovery_class,
                        "detail": entry["explanation"],
                        "action": (
                            "Run 'di-runtime effect reconcile <action_id>'. An unknown outcome "
                            "is never retried automatically."
                        ),
                    }
                )

        relocation = self._check_relocation()
        if relocation is not None:
            findings.append(relocation)

        return {
            "continuation_id": continuation_id,
            "ledger": chain,
            "rebuild": rebuild,
            "pending_actions": pending,
            "findings": findings,
            "integrity_failed": integrity_failed,
        }

    def _check_relocation(self) -> dict[str, Any] | None:
        """Notice that the store is not where it was when it last ran.

        A moved directory is completely legitimate after a migration or a restore. It
        is reported rather than refused, because the dangerous case is not the move
        itself but the possibility that the original is still running.
        """

        last = self.store.get_meta("last_known_state_dir")
        current = str(self.store.state_dir)
        if last is None or last == current:
            return None
        return {
            "kind": "STATE_DIRECTORY_RELOCATED",
            "severity": "WARNING",
            "previous_state_dir": last,
            "current_state_dir": current,
            "detail": (
                f"This store last ran at {last} and is now at {current}. That is expected after "
                "a move or a restore from backup."
            ),
            "action": (
                "Confirm that no embodiment is still running at the previous location. Two "
                "embodiments of one continuation write two divergent histories, which is not a "
                "fork and cannot be reconciled. To make this copy a separate individual, use "
                "'di-runtime fork activate'."
            ),
        }

    # -- verdict ------------------------------------------------------------------

    @staticmethod
    def verdict_for(scan: dict[str, Any]) -> RecoveryVerdict:
        if scan["integrity_failed"]:
            return RecoveryVerdict.INTEGRITY_FAILURE
        severities = {finding["severity"] for finding in scan["findings"]}
        if "CRITICAL" in severities:
            return RecoveryVerdict.SAFE_HOLD_REQUIRED
        if scan["findings"]:
            return RecoveryVerdict.RECOVERED
        return RecoveryVerdict.CLEAN

    # -- recording ------------------------------------------------------------------

    def recover(self, *, write_context: Any, continuation_id: str) -> dict[str, Any]:
        """Scan, decide, and record the result in the biography."""

        scan = self.scan(continuation_id)
        verdict = self.verdict_for(scan)

        if verdict is RecoveryVerdict.INTEGRITY_FAILURE:
            # Writing to a store whose history does not verify would extend a chain
            # that is already broken. The finding is returned instead.
            return {
                "recorded": False,
                "verdict": verdict.value,
                "findings": scan["findings"],
                "message": (
                    "Recovery found an integrity failure and refused to append to this ledger. "
                    "Nothing was written."
                ),
            }

        lifecycle = (
            LifecycleState.SAFE_HOLD
            if verdict is RecoveryVerdict.SAFE_HOLD_REQUIRED
            else LifecycleState.ACTIVE
        )
        now = continuity_time(
            runtime_epoch=int(write_context.runtime_epoch),
            logical_sequence=0,
            boot_id=detect_boot_id(),
        )
        recovery_id = "rcv-" + sha256_hex(
            {
                "continuation_id": continuation_id,
                "runtime_epoch": int(write_context.runtime_epoch),
                "findings": scan["findings"],
            }
        )[:32]

        report_row = {
            "recovery_id": recovery_id,
            "continuation_id": continuation_id,
            "runtime_epoch": int(write_context.runtime_epoch),
            "verdict": verdict.value,
            "findings_json": canonical_text(scan["findings"]),
            "created_at_json": canonical_text(now),
        }

        existing = self.store.conn.execute(
            "SELECT 1 FROM recovery_reports WHERE recovery_id=?", (recovery_id,)
        ).fetchone()
        if existing is not None:
            return {
                "recorded": False,
                "verdict": verdict.value,
                "recovery_id": recovery_id,
                "findings": scan["findings"],
                "message": "An identical recovery report already exists for this epoch.",
            }

        self.ledger.append_one(
            write_context,
            EventType.RECOVERY_COMPLETED,
            {
                "report": report_row,
                "lifecycle_state": lifecycle.value,
                "created_at_json": canonical_text(now),
                "finding_count": len(scan["findings"]),
            },
            purpose="recovery-complete",
        )

        return {
            "recorded": True,
            "recovery_id": recovery_id,
            "verdict": verdict.value,
            "lifecycle_state": lifecycle.value,
            "findings": scan["findings"],
            "pending_actions": [
                {
                    "action_id": entry["action_id"],
                    "recovery_class": entry["recovery_class"],
                }
                for entry in scan["pending_actions"]
            ],
        }

    def history(self, continuation_id: str) -> list[dict[str, Any]]:
        rows = self.store.conn.execute(
            "SELECT * FROM recovery_reports WHERE continuation_id=? ORDER BY rowid",
            (continuation_id,),
        ).fetchall()
        return [
            {
                "recovery_id": str(row["recovery_id"]),
                "runtime_epoch": int(row["runtime_epoch"]),
                "verdict": str(row["verdict"]),
                "findings": self.store.json_load(row["findings_json"]),
                "created_at": self.store.json_load(row["created_at_json"]),
            }
            for row in rows
        ]
