"""Checkpoints and passive backups.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

A checkpoint names one exact position in history: "through logical sequence N, the
ledger head was H and the projected state hashed to S". It is a claim that can be
checked later, not a copy of anything.

A backup is a copy. The master plan is unambiguous that a backup is passive: restoring
it resumes the same continuation, creates no new individual and grants no writer
authority. The restored copy has to acquire a lease like any other embodiment, and the
restore is recorded so that the resumed biography says where it resumed from.

The signing key is excluded from a backup by default. Credentials are bound to a lease
generation that a restore cannot inherit, so nothing is lost by leaving the key behind,
and copying long-lived key material into every archive would be the more dangerous
default.
"""

from __future__ import annotations

import shutil
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import tempfile
from pathlib import PurePath

from ..canonical import canonical_text, decode_canonical, sha256_hex, strict_decode
from ..enums import BackupKind
from ..errors import BackupError
from ..ledger.events import EventType
from ..ledger.service import LedgerService
from ..persistence.schema import DB_FILENAME
from ..persistence.store import ContinuityStore, atomic_write_text
from ..timebase import continuity_time, detect_boot_id, utc_now_iso

CHECKPOINT_SUBDIR: Final[str] = "checkpoints"
BACKUP_MANIFEST_FILENAME: Final[str] = "BACKUP_MANIFEST.json"
RESTORE_NOTICE_FILENAME: Final[str] = "RESTORE_NOTICE.txt"

RESTORE_NOTICE: Final[str] = """\
DI-RUNTIME PASSIVE BACKUP

Restoring this archive resumes THE SAME continuation. It does not create a new
individual, it does not create a new ContinuationID, and it grants no writer
authority: the restored embodiment must acquire a writer lease like any other.

Running the restored copy while the original is still running produces two
embodiments of one continuation writing two divergent histories. That is not a
fork and cannot be reconciled afterwards. Either stop the original first, or
create a real fork with 'di-runtime fork activate', which produces a distinct
ContinuationID with its own future biography and a recorded shared ancestry.

The runtime signing key is NOT included unless the backup was taken with
--include-secrets. Credentials issued under the original lease generation are
not valid for a restored embodiment in any case.
"""


@dataclass(frozen=True, slots=True)
class CheckpointRecord:
    checkpoint_id: str
    continuation_id: str
    through_logical_sequence: int
    ledger_head: str
    state_head: str
    manifest: dict[str, Any]
    created_at: dict[str, Any]

    def checkpoint_hash(self) -> str:
        return sha256_hex(
            {
                "checkpoint_id": self.checkpoint_id,
                "continuation_id": self.continuation_id,
                "through_logical_sequence": int(self.through_logical_sequence),
                "ledger_head": self.ledger_head,
                "state_head": self.state_head,
                "manifest": self.manifest,
            }
        )

    def to_row(self) -> dict[str, Any]:
        return {
            "checkpoint_id": self.checkpoint_id,
            "continuation_id": self.continuation_id,
            "through_logical_sequence": int(self.through_logical_sequence),
            "ledger_head": self.ledger_head,
            "state_head": self.state_head,
            "manifest_json": canonical_text(self.manifest),
            "checkpoint_hash": self.checkpoint_hash(),
            "created_at_json": canonical_text(self.created_at),
        }


class CheckpointService:
    """Creates and verifies checkpoints and passive backups."""

    def __init__(self, store: ContinuityStore, ledger: LedgerService) -> None:
        self.store = store
        self.ledger = ledger

    # -- checkpoints -------------------------------------------------------------

    def checkpoint_dir(self) -> Path:
        path = self.store.state_dir / CHECKPOINT_SUBDIR
        path.mkdir(parents=True, exist_ok=True)
        return path

    def create_checkpoint(
        self, *, write_context: Any, continuation_id: str
    ) -> dict[str, Any]:
        current = self.ledger.current_state_head(continuation_id)
        if current is None:
            raise BackupError("This continuation has no state head yet; nothing to checkpoint.")
        through, state_head, manifest = current

        record = CheckpointRecord(
            checkpoint_id="ckp-" + sha256_hex(
                {
                    "continuation_id": continuation_id,
                    "through_logical_sequence": through,
                    "state_head": state_head,
                }
            )[:32],
            continuation_id=continuation_id,
            through_logical_sequence=through,
            ledger_head=str(manifest["ledger_head"]),
            state_head=state_head,
            manifest=manifest,
            created_at=continuity_time(
                runtime_epoch=int(write_context.runtime_epoch),
                logical_sequence=0,
                boot_id=detect_boot_id(),
            ),
        )

        existing = self.store.conn.execute(
            "SELECT checkpoint_id FROM checkpoints WHERE checkpoint_id=?",
            (record.checkpoint_id,),
        ).fetchone()
        if existing is not None:
            return {
                "checkpoint_id": record.checkpoint_id,
                "created": False,
                "note": "A checkpoint already exists at this exact position.",
            }

        # Written outside the artifact directory on purpose: the artifact manifest hash
        # is an input to the state head, and a checkpoint file describing that state
        # head must not change it.
        path = self.checkpoint_dir() / f"{record.checkpoint_id}.json"
        atomic_write_text(path, canonical_text(record.to_row()))

        self.ledger.append_one(
            write_context,
            EventType.CHECKPOINT_CREATED,
            {"checkpoint": record.to_row(), "file_relpath": f"{CHECKPOINT_SUBDIR}/{path.name}"},
            purpose="checkpoint-create",
        )
        return {
            "checkpoint_id": record.checkpoint_id,
            "created": True,
            "through_logical_sequence": through,
            "state_head": state_head,
            "checkpoint_hash": record.checkpoint_hash(),
            "file": str(path),
        }

    def list_checkpoints(self, continuation_id: str) -> list[dict[str, Any]]:
        rows = self.store.conn.execute(
            "SELECT * FROM checkpoints WHERE continuation_id=? ORDER BY through_logical_sequence",
            (continuation_id,),
        ).fetchall()
        return [
            {
                "checkpoint_id": str(row["checkpoint_id"]),
                "through_logical_sequence": int(row["through_logical_sequence"]),
                "ledger_head": str(row["ledger_head"]),
                "state_head": str(row["state_head"]),
                "checkpoint_hash": str(row["checkpoint_hash"]),
                "created_at": self.store.json_load(row["created_at_json"]),
            }
            for row in rows
        ]

    def verify_checkpoint(self, checkpoint_id: str) -> dict[str, Any]:
        """Recompute a checkpoint's hash and re-derive its state head from the ledger."""

        row = self.store.conn.execute(
            "SELECT * FROM checkpoints WHERE checkpoint_id=?", (checkpoint_id,)
        ).fetchone()
        if row is None:
            raise BackupError(f"No checkpoint {checkpoint_id!r}.")

        manifest = self.store.json_load(row["manifest_json"])
        record = CheckpointRecord(
            checkpoint_id=str(row["checkpoint_id"]),
            continuation_id=str(row["continuation_id"]),
            through_logical_sequence=int(row["through_logical_sequence"]),
            ledger_head=str(row["ledger_head"]),
            state_head=str(row["state_head"]),
            manifest=manifest,
            created_at=self.store.json_load(row["created_at_json"]),
        )
        hash_matches = record.checkpoint_hash() == str(row["checkpoint_hash"])
        manifest_state_head = sha256_hex(manifest)
        state_head_matches = manifest_state_head == str(row["state_head"])

        events = self.ledger.read_events(
            record.continuation_id, limit=None
        )
        at_position = [
            event
            for event in events
            if event.logical_sequence == record.through_logical_sequence
        ]
        ledger_head_matches = bool(at_position) and at_position[0].event_hash == record.ledger_head

        return {
            "checkpoint_id": checkpoint_id,
            "checkpoint_hash_matches": hash_matches,
            "state_head_matches_manifest": state_head_matches,
            "ledger_head_matches_event": ledger_head_matches,
            "verified": hash_matches and state_head_matches and ledger_head_matches,
        }

    # -- backups ----------------------------------------------------------------

    def create_backup(
        self,
        *,
        write_context: Any,
        continuation_id: str,
        include_secrets: bool = False,
        label: str | None = None,
    ) -> dict[str, Any]:
        """Take a consistent passive copy of the whole state directory."""

        current = self.ledger.current_state_head(continuation_id)
        if current is None:
            raise BackupError("This continuation has no state head yet; nothing to back up.")
        through, state_head, _manifest = current

        stamp = utc_now_iso().replace(":", "").replace("-", "").replace(".", "")
        name = f"backup-seq{through}-{stamp}" + (f"-{label}" if label else "")
        target = self.store.backup_dir() / name
        if target.exists():
            raise BackupError(f"Backup directory {target} already exists.")
        target.mkdir(parents=True)

        destination = sqlite3.connect(target / DB_FILENAME)
        try:
            self.store.conn.backup(destination)
        finally:
            destination.close()

        protected_source = self.store.state_dir / "protected"
        if protected_source.exists():
            protected_target = target / "protected"
            protected_target.mkdir(parents=True, exist_ok=True)
            for item in sorted(protected_source.iterdir()):
                if not item.is_file():
                    continue
                if item.name == "root_secret.key" and not include_secrets:
                    continue
                shutil.copy2(item, protected_target / item.name)

        artifacts_source = self.store.state_dir / "artifacts"
        if artifacts_source.exists():
            shutil.copytree(artifacts_source, target / "artifacts", dirs_exist_ok=True)

        atomic_write_text(target / RESTORE_NOTICE_FILENAME, RESTORE_NOTICE)

        files = _hash_tree(target, skip={RESTORE_NOTICE_FILENAME, BACKUP_MANIFEST_FILENAME})
        manifest_document = {
            "kind": BackupKind.PASSIVE_BACKUP.value,
            "continuation_id": continuation_id,
            "through_logical_sequence": through,
            "source_state_head": state_head,
            "created_at_utc": utc_now_iso(),
            "includes_root_secret": bool(include_secrets),
            "files": files,
        }
        atomic_write_text(
            target / BACKUP_MANIFEST_FILENAME, canonical_text(manifest_document)
        )

        artifact_sha256 = sha256_hex(manifest_document)
        byte_size = sum(int(entry["byte_size"]) for entry in files)
        backup_id = "bkp-" + sha256_hex(
            {"continuation_id": continuation_id, "name": name, "manifest": artifact_sha256}
        )[:32]

        row = {
            "backup_id": backup_id,
            "continuation_id": continuation_id,
            "kind": BackupKind.PASSIVE_BACKUP.value,
            "source_state_head": state_head,
            "through_logical_sequence": int(through),
            "artifact_relpath": f"backups/{name}",
            "artifact_sha256": artifact_sha256,
            "byte_size": int(byte_size),
            "created_at_json": canonical_text(
                continuity_time(
                    runtime_epoch=int(write_context.runtime_epoch),
                    logical_sequence=0,
                    boot_id=detect_boot_id(),
                )
            ),
        }
        self.ledger.append_one(
            write_context,
            EventType.BACKUP_CREATED,
            {
                "backup": row,
                "file_count": len(files),
                "includes_root_secret": bool(include_secrets),
                "passive": True,
                "note": (
                    "A passive backup creates no continuation and grants no writer authority. "
                    "Restoring it resumes this same continuation."
                ),
            },
            purpose="backup-create",
        )
        return {
            "backup_id": backup_id,
            "path": str(target),
            "through_logical_sequence": through,
            "state_head": state_head,
            "file_count": len(files),
            "includes_root_secret": include_secrets,
        }

    def verify_backup(self, backup_path: Path | str) -> dict[str, Any]:
        path = Path(backup_path)
        manifest_file = path / BACKUP_MANIFEST_FILENAME
        if not manifest_file.exists():
            raise BackupError(f"{path} has no {BACKUP_MANIFEST_FILENAME}.")
        manifest = strict_decode(
            manifest_file.read_text(encoding="utf-8"), label=str(manifest_file)
        )

        recorded = {entry["relpath"]: entry for entry in manifest["files"]}
        actual = {
            entry["relpath"]: entry
            for entry in _hash_tree(path, skip={RESTORE_NOTICE_FILENAME, BACKUP_MANIFEST_FILENAME})
        }

        missing = sorted(set(recorded) - set(actual))
        unexpected = sorted(set(actual) - set(recorded))
        altered = sorted(
            relpath
            for relpath in set(recorded) & set(actual)
            if recorded[relpath]["sha256"] != actual[relpath]["sha256"]
        )
        return {
            "path": str(path),
            "continuation_id": manifest["continuation_id"],
            "through_logical_sequence": manifest["through_logical_sequence"],
            "missing": missing,
            "unexpected": unexpected,
            "altered": altered,
            # An unexpected file fails verification. A restore copies only what the
            # manifest lists, so a file nobody recorded is either a mistake or something
            # placed there deliberately, and neither is a thing to shrug at.
            "verified": not (missing or altered or unexpected),
        }

    def list_backups(self, continuation_id: str) -> list[dict[str, Any]]:
        rows = self.store.conn.execute(
            "SELECT * FROM backups WHERE continuation_id=? ORDER BY rowid", (continuation_id,)
        ).fetchall()
        return [
            {
                "backup_id": str(row["backup_id"]),
                "kind": str(row["kind"]),
                "through_logical_sequence": int(row["through_logical_sequence"]),
                "source_state_head": str(row["source_state_head"]),
                "artifact_relpath": str(row["artifact_relpath"]),
                "artifact_sha256": str(row["artifact_sha256"]),
                "created_at": self.store.json_load(row["created_at_json"]),
            }
            for row in rows
        ]


def _validated_relpath(raw: str, *, root: Path, index: int) -> Path:
    """Turn a manifest entry into a path that provably stays inside ``root``.

    A backup manifest is data, and in 0.1.6 it was trusted: a manifest entry of
    ``../payload.txt`` wrote outside the restore target before the restore later failed
    for an unrelated reason. Anything a manifest says about where a file goes is checked
    here, before a single byte is copied.
    """

    text = str(raw).replace("\\", "/")
    if not text or text in (".", ".."):
        raise BackupError(f"Backup manifest entry {index} has an empty or meaningless path.")
    if text.startswith("/") or PurePath(text).drive:
        raise BackupError(
            f"Backup manifest entry {index} has the absolute path {text!r}. Manifest paths are "
            "always relative to the archive."
        )
    if any(part == ".." for part in PurePath(text).parts):
        raise BackupError(
            f"Backup manifest entry {index} contains a parent reference: {text!r}. This is the "
            "path traversal a manifest must never be able to express."
        )

    resolved = (root / text).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        raise BackupError(
            f"Backup manifest entry {index} resolves to {resolved}, outside {root}."
        ) from None
    return resolved


def _assert_no_symlinks(source: Path, relpath: str) -> None:
    """Refuse a source entry that is, or is reached through, a symbolic link."""

    current = source
    for part in PurePath(relpath).parts:
        current = current / part
        if current.is_symlink():
            raise BackupError(
                f"Backup entry {relpath!r} is reached through the symbolic link {current}. A "
                "restore follows no links: the archive must contain the real files."
            )


def restore_backup(backup_path: Path | str, target_state_dir: Path | str) -> dict[str, Any]:
    """Copy a passive backup into a new state directory, verifying before writing.

    Three properties the 0.1.6 implementation did not have.

    *Nothing is trusted from the manifest.* Every path is validated for traversal,
    absoluteness and symbolic links before any copy begins.

    *Verification precedes writing.* The archive is checked against its own manifest
    first. In 0.1.6 the copy ran first and the verification came afterwards, which meant
    a bad archive had already written files by the time it was rejected.

    *The restore is staged.* Files land in a temporary directory beside the target and
    are moved into place only once every one of them is present and correct, so an
    interrupted restore leaves no half-populated state directory behind.
    """

    source = Path(backup_path).resolve()
    target = Path(target_state_dir)
    manifest_file = source / BACKUP_MANIFEST_FILENAME
    if not manifest_file.exists():
        raise BackupError(f"{source} is not a DI-RUNTIME backup ({BACKUP_MANIFEST_FILENAME} missing).")
    if target.exists() and any(target.iterdir()):
        raise BackupError(
            f"Refusing to restore into {target}: it already contains files. Restore into an "
            "empty directory so that nothing is silently merged."
        )

    manifest = strict_decode(
        manifest_file.read_text(encoding="utf-8"), label=str(manifest_file)
    )
    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        raise BackupError("Backup manifest lists no files.")

    # -- validate every path and hash before writing anything -------------------
    import hashlib

    planned: list[tuple[str, Path]] = []
    for index, entry in enumerate(entries):
        relpath = str(entry["relpath"])
        _validated_relpath(relpath, root=source, index=index)
        _assert_no_symlinks(source, relpath)
        origin = source / relpath
        if not origin.is_file():
            raise BackupError(f"Backup manifest entry {index} names a missing file: {relpath}")
        data = origin.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != str(entry["sha256"]):
            raise BackupError(
                f"Backup entry {relpath} does not match its recorded hash. The archive is "
                "altered or corrupt; nothing was restored."
            )
        planned.append((relpath, origin))

    # -- stage, then activate atomically -----------------------------------------
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=str(target.parent), prefix=".di-restore-"))
    try:
        for relpath, origin in planned:
            destination = _validated_relpath(relpath, root=staging, index=-1)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(origin, destination)
        (staging / RESTORE_NOTICE_FILENAME).write_text(RESTORE_NOTICE, encoding="utf-8")

        if target.exists():
            target.rmdir()
        staging.replace(target)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    # Mark the copy so its first boot knows what it is. Every process fingerprint and
    # lease holder recorded inside it describes a process on the machine the backup
    # came from, so probing those pids here would be meaningless: a matching pid on
    # this host belongs to an unrelated program. Restoring is itself the operator's
    # statement that the original is not running, which the RESTORE_NOTICE spells out.
    from ..persistence.store import ContinuityStore

    store = ContinuityStore(target)
    try:
        with store.immediate_transaction():
            store.set_meta("restored_from_backup", str(source))
    finally:
        store.close()

    return {
        "restored_from": str(source),
        "state_dir": str(target),
        "continuation_id": manifest["continuation_id"],
        "through_logical_sequence": manifest["through_logical_sequence"],
        "includes_root_secret": bool(manifest.get("includes_root_secret")),
        "passive": True,
        "next_step": (
            "Run 'di-runtime --state-dir <target> boot'. The restored embodiment resumes the "
            "same continuation and must acquire its own writer lease."
        ),
    }


def record_restore(
    *, ledger: LedgerService, write_context: Any, restore_result: dict[str, Any]
) -> None:
    """Record in the resumed biography that this embodiment came from a backup."""

    ledger.append_one(
        write_context,
        EventType.BACKUP_RESTORED,
        {
            "restored_from": restore_result["restored_from"],
            "through_logical_sequence": int(restore_result["through_logical_sequence"]),
            "passive": True,
            "created_new_continuation": False,
            "recorded_at_utc": utc_now_iso(),
        },
        purpose="backup-restore",
    )


def _hash_tree(root: Path, *, skip: set[str]) -> list[dict[str, Any]]:
    import hashlib

    entries: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relpath = path.relative_to(root).as_posix()
        if relpath in skip:
            continue
        data = path.read_bytes()
        entries.append(
            {
                "relpath": relpath,
                "byte_size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return entries
