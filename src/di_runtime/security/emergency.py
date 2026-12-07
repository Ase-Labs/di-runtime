"""The emergency control sidecar: an operator hold that survives a crash.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The gap this closes
-------------------
0.1.9 RC1 made the emergency barrier immediate by keeping it in memory. That was the right
half of the answer: the store executor is exactly what has stopped responding when an
operator needs the barrier, so requiring a durable ledger append would make emergency
control depend on the thing that has failed.

But it left the sequence:

    executor wedges -> operator sets HOLD -> supervisor crashes -> restart

with the hold gone. The individual comes back up with full authority, and the last thing a
person did to it has been forgotten. For a coexistence boundary that is not good enough:
"the operator can stop it" must not mean "until something crashes".

Why a sidecar rather than the ledger
------------------------------------
The ledger is append-only, hash-chained and written through the store executor. Every one
of those properties is worth having and none of them is available when the executor is
stuck. This file is deliberately the opposite: one small document, written atomically with
``os.replace``, by whichever thread has the emergency in hand.

It is not a second source of truth about the individual's history. It records exactly one
thing -- whether a person has pulled the emergency stop -- and the ledger records the same
decision as soon as the executor can write it, so the biography stays complete. If the two
disagree, this file wins, because it is the one written at the moment the person acted.

Where it lives
--------------
``state/protected/``. On an enforced habitat the runtime account is denied there, so the
individual cannot clear its own emergency hold. That is the whole point: this survives a
crash *and* it survives the individual.

Read before authority
---------------------
``boot()`` consults it before the writer lease, so an individual under an emergency hold
comes up unable to act rather than acting first and being stopped afterwards.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Final

from ..timebase import utc_now_iso

EMERGENCY_FILENAME: Final[str] = "emergency_control.json"
SCHEMA: Final[str] = "di.emergency_control/1"

STATE_HOLD: Final[str] = "HOLD"
STATE_RELEASED: Final[str] = "RELEASED"


class EmergencyControlJournal:
    """One atomically written document recording whether an emergency stop is in force."""

    def __init__(self, state_dir: Path | str) -> None:
        self.path = Path(state_dir).expanduser().resolve() / "protected" / EMERGENCY_FILENAME

    # -- writing ---------------------------------------------------------------

    def place_hold(self, *, reason: str, placed_by: dict[str, Any] | None = None) -> dict[str, Any]:
        """Record an emergency hold. Must work when nothing else does."""

        record = {
            "schema": SCHEMA,
            "state": STATE_HOLD,
            "reason": str(reason),
            "placed_at_utc": utc_now_iso(),
            "placed_by": placed_by or {},
            "supervisor_pid": os.getpid(),
            "note": (
                "Written outside the ledger on purpose: the store executor is what has "
                "stopped responding when this is needed. The ledger records the same "
                "decision as soon as it can, and this file is authoritative until it does."
            ),
        }
        self._write(record)
        return record

    def release(self, *, reason: str) -> dict[str, Any]:
        """Lift the emergency hold. Only an operator reaches this."""

        record = {
            "schema": SCHEMA,
            "state": STATE_RELEASED,
            "reason": str(reason),
            "released_at_utc": utc_now_iso(),
            "supervisor_pid": os.getpid(),
        }
        self._write(record)
        return record

    def _write(self, record: dict[str, Any]) -> None:
        """Atomic: a torn emergency record would be worse than none.

        Written with ``os.replace`` after an fsync, so a crash during the write leaves
        either the previous state or the new one -- never half of either.
        """

        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(
            dir=str(self.path.parent), prefix=".di-emergency-", suffix=".tmp"
        )
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                json.dump(record, stream, ensure_ascii=False, sort_keys=True, indent=2)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            try:
                directory = os.open(str(self.path.parent), os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            except OSError:
                # Directory fsync is unavailable on some platforms. The replace is still
                # atomic; only the durability of the rename itself is weaker.
                pass
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # -- reading ---------------------------------------------------------------

    def current(self) -> dict[str, Any] | None:
        """The hold in force, or ``None``.

        An unreadable or malformed file is treated as a hold in force, not as absent. The
        alternative is to let a corrupted emergency record grant authority, and between
        "refuse to act because the record is unreadable" and "act because the record is
        unreadable", only one of those is safe.
        """

        if not self.path.exists():
            return None
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return {
                "state": STATE_HOLD,
                "reason": (
                    f"The emergency control record at {self.path} could not be read "
                    f"({exc}). It is treated as a hold in force: a record that cannot be "
                    "read must not be read as permission."
                ),
                "unreadable": True,
            }
        if not isinstance(document, dict):
            return {"state": STATE_HOLD, "reason": "Malformed emergency record.", "unreadable": True}
        if str(document.get("state")) != STATE_HOLD:
            return None
        return document

    def describe(self) -> dict[str, Any]:
        held = self.current()
        return {
            "path": str(self.path),
            "in_force": held is not None,
            "record": held,
            "mechanism": "atomic sidecar in the protected directory, written without the store executor",
            "survives": ["supervisor crash", "power loss", "restart"],
            "cleared_by": "the operator only, on the operator lane",
        }
