"""Concrete effect providers.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

DI-RUNTIME 0.1.x implements exactly one effect family: bounded local filesystem
mutation inside a policy-declared sandbox. It is a real effect with real consequences,
which is what the effect broker needs in order to be more than a diagram, and it is
small enough that its evidence and its reconciliation are unambiguous.

Process execution, network mutation, GUI mutation, external API mutation and device
interaction are deliberately absent. They belong to the capability fabric milestones,
and adding them here to make the broker look more capable would be exactly the kind of
milestone-jumping the master plan forbids.

Observation, not assumption
---------------------------
The provider never reports what it *intended* to do. Every result is read back from the
filesystem after the fact, so the difference between "the write returned without an
exception" and "the bytes are on disk" is visible to the broker rather than hidden.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from ..canonical import sha256_hex
from ..effects.policy import (
    OPERATION_DIRECTORY_CREATE,
    OPERATION_FILE_DELETE,
    OPERATION_FILE_WRITE,
)
from ..errors import EffectError
from ..persistence.store import atomic_write_bytes

#: Marker used when a target does not exist. A distinct constant rather than ``None``
#: so that "absent" is a positive observation in the evidence record.
ABSENT: Final[str] = "ABSENT"


@dataclass(frozen=True, slots=True)
class TargetObservation:
    """What the filesystem says about a target right now."""

    exists: bool
    kind: str
    sha256: str | None
    byte_size: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "exists": self.exists,
            "kind": self.kind,
            "sha256": self.sha256,
            "byte_size": self.byte_size,
        }

    def fingerprint(self) -> str:
        return sha256_hex(self.to_dict())


def observe(path: str | Path) -> TargetObservation:
    """Read the current state of a target without changing it."""

    target = Path(path)
    if not target.exists():
        return TargetObservation(exists=False, kind=ABSENT, sha256=None, byte_size=None)
    if target.is_dir():
        return TargetObservation(exists=True, kind="DIRECTORY", sha256=None, byte_size=None)
    if target.is_file():
        data = target.read_bytes()
        import hashlib

        return TargetObservation(
            exists=True,
            kind="FILE",
            sha256=hashlib.sha256(data).hexdigest(),
            byte_size=len(data),
        )
    return TargetObservation(exists=True, kind="OTHER", sha256=None, byte_size=None)


class LocalFilesystemProvider:
    """Bounded filesystem mutation. The broker owns authorization; this owns doing it."""

    capability_id = "capability.filesystem.local"

    def expected_effect(
        self, *, operation: str, content: bytes | None
    ) -> dict[str, Any]:
        """Describe what the target should look like if the effect succeeds.

        Recorded in the action envelope *before* anything happens, so that a later
        reconciliation compares against a prediction the runtime committed to rather
        than against whatever it happens to find.
        """

        if operation == OPERATION_FILE_WRITE:
            if content is None:
                raise EffectError("FILE_WRITE requires content.")
            import hashlib

            return {
                "exists": True,
                "kind": "FILE",
                "sha256": hashlib.sha256(content).hexdigest(),
                "byte_size": len(content),
            }
        if operation == OPERATION_FILE_DELETE:
            return {"exists": False, "kind": ABSENT, "sha256": None, "byte_size": None}
        if operation == OPERATION_DIRECTORY_CREATE:
            return {"exists": True, "kind": "DIRECTORY", "sha256": None, "byte_size": None}
        raise EffectError(f"Unsupported operation {operation!r}")

    def apply(
        self,
        *,
        operation: str,
        path: str | Path,
        content: bytes | None,
        already_quarantined: bool = False,
    ) -> None:
        """Perform the effect. Raises on failure; never reports success it did not see.

        ``already_quarantined`` says the broker has already *moved* the target into the
        protected undo store, which is how a delete is performed when the effect was
        recorded as reversible. The file is gone from the sandbox either way; the
        difference is whether the bytes still exist somewhere the individual cannot
        reach. Calling ``unlink`` here as well would be harmless but dishonest -- it
        would suggest this method destroyed something it did not.
        """

        target = Path(path)
        if operation == OPERATION_FILE_WRITE:
            if content is None:
                raise EffectError("FILE_WRITE requires content.")
            atomic_write_bytes(target, content)
            return
        if operation == OPERATION_FILE_DELETE:
            if target.is_dir():
                raise EffectError(
                    f"{target} is a directory; FILE_DELETE removes files only."
                )
            if already_quarantined:
                if target.exists():
                    raise EffectError(
                        f"{target} was quarantined but is still present, so the delete did "
                        "not complete. Refusing to report an effect that did not happen."
                    )
                return
            target.unlink(missing_ok=True)
            return
        if operation == OPERATION_DIRECTORY_CREATE:
            target.mkdir(parents=True, exist_ok=True)
            return
        raise EffectError(f"Unsupported operation {operation!r}")

    def undo_hint(self, *, operation: str, before: TargetObservation) -> dict[str, Any]:
        """Describe how an effect could be undone from recorded evidence alone.

        Kept for the offline recovery path, which reads a journal without a broker. The
        live path uses :meth:`EffectBroker._reversibility`, which is stronger: it decides
        the effect class from whether the bytes *will actually be retained*, rather than
        describing an undo nobody stored the material for. That gap between the label and
        the implementation is the defect this method used to embody.
        """

        if operation == OPERATION_FILE_WRITE and not before.exists:
            return {"strategy": "DELETE_CREATED_FILE", "guaranteed": True}
        if operation in (OPERATION_FILE_WRITE, OPERATION_FILE_DELETE) and before.exists:
            return {
                "strategy": "RESTORE_FROM_UNDO_STORE",
                "previous_sha256": before.sha256,
                "guaranteed": False,
                "note": (
                    "Evidence alone identifies the previous content but does not contain "
                    "it. Whether it can be restored depends on the undo store, which this "
                    "offline view cannot see."
                ),
            }
        if operation == OPERATION_DIRECTORY_CREATE and not before.exists:
            return {"strategy": "REMOVE_CREATED_DIRECTORY", "guaranteed": True}
        return {"strategy": "NO_CHANGE_TO_UNDO", "guaranteed": True}


#: Fault injection points, used only by the recovery tests to prove that a crash at the
#: worst possible moment produces UNKNOWN_EFFECT_STATE rather than a silent retry.
FAULT_AFTER_JOURNAL_EFFECT_STARTED: Final[str] = "AFTER_JOURNAL_EFFECT_STARTED"
FAULT_AFTER_EFFECT_BEFORE_EVIDENCE: Final[str] = "AFTER_EFFECT_BEFORE_EVIDENCE"

FAULT_POINTS: Final[frozenset[str]] = frozenset(
    {FAULT_AFTER_JOURNAL_EFFECT_STARTED, FAULT_AFTER_EFFECT_BEFORE_EVIDENCE}
)


class InjectedFault(BaseException):
    """Raised by a fault injection point.

    Derives from ``BaseException`` rather than ``Exception`` so that no ordinary
    ``except Exception`` handler in the broker can turn a simulated crash into a
    handled failure, which would make the test prove the wrong thing.
    """
