"""The undo store: what makes "reversible" a fact rather than an adjective.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The 0.1.6 defect
----------------
Every filesystem effect was labelled ``REVERSIBLE_LOCAL``, and an overwrite recorded an
undo hint that said, in as many words, "previous content is identified but not stored, so
this is a description, not a guarantee". A delete was labelled reversible while calling
``unlink``. The label was doing work the implementation was not.

What 0.1.7 does instead
-----------------------
Before an overwrite, the previous bytes are copied here. Before a delete, the file is
*moved* here rather than unlinked. Either way the effect becomes genuinely reversible,
and when the bytes cannot be retained the effect is not called reversible -- it is
labelled ``IRREVERSIBLE_LOCAL`` and the individual can see that before it acts.

Where this lives, and why
-------------------------
Inside the protected state directory. In an enforced habitat the runtime account is
denied there, so the individual cannot delete its own undo artifacts, and "reversible"
does not depend on the good behaviour of the thing whose action is being reversed. It is
outside ``artifacts/``, so it does not enter the artifact manifest hash and a quarantined
file does not perturb the state head.

Purging is an operator operation
--------------------------------
Quarantine costs disk, so it has to be emptied eventually. Emptying it destroys the only
copy of something, which is the one genuinely irreversible act in this whole subsystem --
so it lives on the operator lane. The individual may see what it has quarantined and may
ask for space back; it cannot make the last copy disappear.
"""

from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from ..canonical import canonical_text, sha256_hex
from ..errors import EffectError

UNDO_SUBDIR: Final[str] = "undo"
UNDO_MANIFEST_FILENAME: Final[str] = "entry.json"

#: An artifact larger than this is not retained, and the effect that would have produced
#: it is not called reversible. A ceiling is necessary -- an unbounded undo store fills
#: the disk, which is itself a way of damaging the system -- and stating it plainly is
#: better than silently keeping a partial copy.
DEFAULT_MAX_UNDO_BYTES: Final[int] = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class UndoArtifact:
    """One retained copy, and everything needed to put it back."""

    action_id: str
    kind: str
    original_path: str
    stored_relpath: str
    sha256: str
    byte_size: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "kind": self.kind,
            "original_path": self.original_path,
            "stored_relpath": self.stored_relpath,
            "sha256": self.sha256,
            "byte_size": self.byte_size,
        }


class UndoStore:
    """Retains the bytes a destructive effect would otherwise destroy."""

    #: Retained because the effect overwrote an existing file.
    KIND_OVERWRITE: Final[str] = "OVERWRITTEN_CONTENT"
    #: Retained because the effect deleted a file; the file was moved, not unlinked.
    KIND_QUARANTINE: Final[str] = "QUARANTINED_FILE"

    def __init__(self, state_dir: Path | str, *, max_bytes: int = DEFAULT_MAX_UNDO_BYTES) -> None:
        self.root = Path(state_dir).expanduser().resolve() / UNDO_SUBDIR
        self.max_bytes = int(max_bytes)

    # -- retaining ------------------------------------------------------------

    def would_retain(self, *, byte_size: int | None) -> bool:
        """Whether an artifact of this size would be kept.

        Asked *before* the effect, so the effect class recorded in the action envelope
        reflects what will actually be true rather than what was hoped for.
        """

        if byte_size is None:
            return False
        return int(byte_size) <= self.max_bytes

    def retain_copy(self, *, action_id: str, source: Path) -> UndoArtifact:
        """Copy the current contents of ``source`` before it is overwritten."""

        return self._retain(action_id=action_id, source=source, kind=self.KIND_OVERWRITE, move=False)

    def quarantine(self, *, action_id: str, source: Path) -> UndoArtifact:
        """Move ``source`` here instead of unlinking it.

        A move rather than a copy-then-delete: after this returns, the file is gone from
        the sandbox exactly as a delete requires, and the only copy is somewhere the
        individual cannot reach.
        """

        return self._retain(action_id=action_id, source=source, kind=self.KIND_QUARANTINE, move=True)

    def _retain(self, *, action_id: str, source: Path, kind: str, move: bool) -> UndoArtifact:
        if not source.is_file():
            raise EffectError(f"{source} is not a regular file, so it cannot be retained.")
        data_size = source.stat().st_size
        if data_size > self.max_bytes:
            raise EffectError(
                f"{source} is {data_size} bytes, above the {self.max_bytes} byte undo "
                "ceiling, so the previous contents cannot be retained. The effect must not "
                "be recorded as reversible."
            )

        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        directory = self.root / _safe_component(action_id)
        directory.mkdir(parents=True, exist_ok=True)
        destination = directory / "content.bin"

        if move:
            shutil.move(str(source), str(destination))
        else:
            shutil.copy2(str(source), str(destination))

        artifact = UndoArtifact(
            action_id=action_id,
            kind=kind,
            original_path=str(source),
            stored_relpath=str(destination.relative_to(self.root)).replace("\\", "/"),
            sha256=digest,
            byte_size=int(data_size),
        )
        (directory / UNDO_MANIFEST_FILENAME).write_text(
            canonical_text(artifact.to_dict()), encoding="utf-8"
        )
        return artifact

    # -- reading --------------------------------------------------------------

    def entries(self) -> list[dict[str, Any]]:
        """Everything currently retained, so the individual can see what it can recover."""

        import json

        if not self.root.is_dir():
            return []
        found: list[dict[str, Any]] = []
        for manifest in sorted(self.root.glob(f"*/{UNDO_MANIFEST_FILENAME}")):
            try:
                entry = json.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                found.append({"action_id": manifest.parent.name, "unreadable": str(exc)})
                continue
            content = self.root / str(entry.get("stored_relpath", ""))
            entry["present"] = content.is_file()
            entry["intact"] = (
                content.is_file()
                and hashlib.sha256(content.read_bytes()).hexdigest() == entry.get("sha256")
            )
            found.append(entry)
        return found

    def artifact_path(self, action_id: str) -> Path | None:
        directory = self.root / _safe_component(action_id)
        content = directory / "content.bin"
        return content if content.is_file() else None

    def total_bytes(self) -> int:
        if not self.root.is_dir():
            return 0
        return sum(path.stat().st_size for path in self.root.rglob("*") if path.is_file())

    def describe(self) -> dict[str, Any]:
        entries = self.entries()
        return {
            "root": str(self.root),
            "entry_count": len(entries),
            "total_bytes": self.total_bytes(),
            "max_artifact_bytes": self.max_bytes,
            "entries": entries,
            "note": (
                "Everything here can still be put back. Emptying it is an operator "
                "operation, because emptying it destroys the last copy."
            ),
        }

    # -- restoring and purging --------------------------------------------------

    def restore(self, action_id: str, *, into: Path | None = None) -> dict[str, Any]:
        """Put a retained artifact back where it came from.

        Verifies the hash before writing anything. A restore that put back different
        bytes than were taken would be worse than no restore at all, because it would
        look like a recovery.
        """

        import json

        directory = self.root / _safe_component(action_id)
        manifest_path = directory / UNDO_MANIFEST_FILENAME
        if not manifest_path.is_file():
            raise EffectError(f"No undo artifact is retained for action {action_id!r}.")
        entry = json.loads(manifest_path.read_text(encoding="utf-8"))
        content = self.root / str(entry["stored_relpath"])
        if not content.is_file():
            raise EffectError(f"The retained content for {action_id!r} is missing.")

        data = content.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != entry["sha256"]:
            raise EffectError(
                f"The retained content for {action_id!r} hashes to {digest}, not the "
                f"recorded {entry['sha256']}. Refusing to restore bytes that changed while "
                "they were in storage."
            )

        target = Path(into) if into is not None else Path(str(entry["original_path"]))
        target.parent.mkdir(parents=True, exist_ok=True)
        from ..persistence.store import atomic_write_bytes

        atomic_write_bytes(target, data)
        return {
            "action_id": action_id,
            "restored_to": str(target),
            "sha256": digest,
            "byte_size": len(data),
            "kind": entry.get("kind"),
        }

    def purge(self, *, action_id: str | None = None) -> dict[str, Any]:
        """Destroy retained artifacts. Operator authority only.

        The one genuinely irreversible operation in this subsystem, which is exactly why
        the runtime lane does not offer it.
        """

        removed: list[str] = []
        freed = 0
        targets = (
            [self.root / _safe_component(action_id)]
            if action_id
            else sorted(p for p in self.root.glob("*") if p.is_dir())
            if self.root.is_dir()
            else []
        )
        for directory in targets:
            if not directory.is_dir():
                continue
            freed += sum(p.stat().st_size for p in directory.rglob("*") if p.is_file())
            shutil.rmtree(directory)
            removed.append(directory.name)
        return {
            "purged_action_ids": removed,
            "freed_bytes": freed,
            "remaining_entries": len(self.entries()),
            "irreversible": True,
        }


def _safe_component(value: str) -> str:
    """A directory name derived from an action id, never taken from it verbatim.

    An identifier that reached the filesystem unaltered would be a path the caller
    controls, and the audit's A7 was exactly that mistake in the restore path.
    """

    text = str(value)
    if text and all(character.isalnum() or character in "-_" for character in text):
        return text
    return "act-" + sha256_hex({"action_id": text})[:32]
