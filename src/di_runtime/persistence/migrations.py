"""Ordered schema migrations for DI-RUNTIME 0.1.x.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The rule that shapes this module is that a migration must preserve historical meaning
without inventing history. A DI-RUNTIME 0.1.0 store has no ledger at all, so there is
no honest way to produce the ledger events that "would have been" written for its past
runtime epochs. Fabricating them would create a chain of hashes attesting to facts that
were never recorded that way.

What the 0.1.0 import does instead is narrow and true: it captures the store's rows
exactly as SQLite returns them and records one event whose meaning is "at migration
time, these exact rows existed in a schema version 1 store". Timestamps, sequence
numbers, epoch numbers and process fingerprints all travel unchanged, including the
floating point ``monotonic_time`` inside legacy ``ContinuityTime`` blobs, which is why
those blobs are carried as opaque strings rather than re-encoded.

Identity is untouched. The same ``identity_root_id``, ``continuation_id`` and
``lineage_id`` continue after migration, and the logical sequence counter resumes from
the legacy value so that no new event can claim a position the old store already used.
"""

from __future__ import annotations

import shutil
import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Final

from ..canonical import canonical_text, sha256_hex
from ..errors import SchemaMigrationError
from ..ledger.events import EventType
from ..ledger.projection import LEGACY_IMPORT_TABLES
from ..timebase import utc_now_iso
from .schema import CURRENT_SCHEMA_VERSION, SCHEMA_MILESTONES, SCHEMA_STEPS
from .store import ContinuityStore, execute_ddl_script

RUNTIME_VERSION: Final[str] = "DI-RUNTIME 0.1.9"
ARCHITECTURE_VERSION: Final[str] = "DI-PROJECT v0.6.1"


@dataclass(frozen=True, slots=True)
class MigrationStep:
    from_version: int
    to_version: int
    description: str
    apply: Callable[["MigrationRunner", sqlite3.Connection], list[tuple[str, dict[str, Any]]]]


class MigrationRunner:
    """Applies pending schema steps under one exclusive transaction per step."""

    def __init__(self, store: ContinuityStore) -> None:
        self.store = store

    # -- planning ------------------------------------------------------------

    def pending_steps(self) -> list[MigrationStep]:
        current = self.store.schema_version()
        if current is None:
            return []
        if current > CURRENT_SCHEMA_VERSION:
            raise SchemaMigrationError(
                f"Store schema version {current} is newer than this runtime ({CURRENT_SCHEMA_VERSION})."
            )
        return [step for step in STEPS if step.from_version >= current]

    def plan(self) -> dict[str, Any]:
        current = self.store.schema_version()
        steps = self.pending_steps()
        return {
            "state_dir": str(self.store.state_dir),
            "current_schema_version": current,
            "target_schema_version": CURRENT_SCHEMA_VERSION,
            "pending": [
                {
                    "from_version": step.from_version,
                    "to_version": step.to_version,
                    "milestone": SCHEMA_MILESTONES[step.to_version],
                    "description": step.description,
                }
                for step in steps
            ],
        }

    # -- backup ---------------------------------------------------------------

    def backup_before_migration(self) -> Path:
        """Take a consistent copy of the database before changing it.

        Uses SQLite's own backup API rather than a file copy so that a live WAL does
        not leave the copy torn.
        """

        version = self.store.schema_version()
        stamp = utc_now_iso().replace(":", "").replace("-", "").replace(".", "")
        target_dir = self.store.backup_dir() / f"pre-migration-v{version}-{stamp}"
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / "continuity.sqlite3"

        destination = sqlite3.connect(target)
        try:
            self.store.conn.backup(destination)
        finally:
            destination.close()

        readme = target_dir / "README.txt"
        readme.write_text(
            "Automatic pre-migration backup taken by DI-RUNTIME.\n"
            f"Source state directory: {self.store.state_dir}\n"
            f"Schema version at backup time: {version}\n"
            f"Taken at: {utc_now_iso()}\n\n"
            "This is a PASSIVE BACKUP. Restoring it resumes the same continuation.\n"
            "It does not create a new individual and grants no writer authority.\n",
            encoding="utf-8",
        )
        return target_dir

    # -- execution -------------------------------------------------------------

    def migrate(self, *, take_backup: bool = True) -> dict[str, Any]:
        current = self.store.schema_version()
        if current is None:
            raise SchemaMigrationError(
                "This state directory contains no initialised store; there is nothing to migrate."
            )
        steps = self.pending_steps()
        if not steps:
            return {
                "migrated": False,
                "schema_version": current,
                "message": "Store is already at the current schema version.",
            }

        backup_path = self.backup_before_migration() if take_backup else None
        applied: list[dict[str, Any]] = []

        for step in steps:
            applied.append(self._apply_step(step))

        return {
            "migrated": True,
            "from_schema_version": current,
            "schema_version": self.store.schema_version(),
            "backup": None if backup_path is None else str(backup_path),
            "steps": applied,
        }

    def _apply_step(self, step: MigrationStep) -> dict[str, Any]:
        from ..ledger.service import LedgerService, migration_context

        with self.store.immediate_transaction() as conn:
            observed = self.store.schema_version()
            if observed != step.from_version:
                raise SchemaMigrationError(
                    f"Expected schema version {step.from_version} but found {observed}."
                )

            execute_ddl_script(conn, SCHEMA_STEPS[step.to_version])
            events = step.apply(self, conn)
            self.store.set_meta("schema_version", str(step.to_version))
            self.store.set_meta("runtime_version", RUNTIME_VERSION)
            self.store.set_meta("architecture_version", ARCHITECTURE_VERSION)

            if events:
                continuation_id = self.store.get_meta("current_continuation_id")
                if continuation_id is None:
                    raise SchemaMigrationError(
                        "Cannot record a migration event without a current continuation."
                    )
                epoch_row = conn.execute(
                    "SELECT runtime_epoch FROM continuity_heads WHERE continuation_id=?",
                    (continuation_id,),
                ).fetchone()
                runtime_epoch = 1 if epoch_row is None else int(epoch_row["runtime_epoch"])
                service = LedgerService(self.store)
                service.append_in_open_transaction(
                    conn,
                    migration_context(
                        continuation_id,
                        runtime_epoch,
                        f"schema migration v{step.from_version} to v{step.to_version}",
                    ),
                    events,
                    purpose=f"schema-migration-v{step.to_version}",
                )

        return {
            "from_version": step.from_version,
            "to_version": step.to_version,
            "milestone": SCHEMA_MILESTONES[step.to_version],
            "recorded_events": [name for name, _ in events],
        }


# ---------------------------------------------------------------------------
# individual steps
# ---------------------------------------------------------------------------


def _capture_legacy_tables(conn: sqlite3.Connection) -> dict[str, Any]:
    """Read the version 1 tables verbatim.

    Values are taken exactly as SQLite returns them. Nothing is parsed, normalised or
    re-serialised, because the only claim the import is entitled to make is that these
    rows were present.
    """

    captured: dict[str, Any] = {}
    for table in LEGACY_IMPORT_TABLES:
        columns = [
            str(row["name"]) for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
        ]
        rows = conn.execute(f"SELECT * FROM {table}").fetchall()
        materialized: list[list[Any]] = []
        for row in rows:
            values: list[Any] = []
            for column in columns:
                value = row[column]
                if isinstance(value, float):
                    raise SchemaMigrationError(
                        f"Legacy column {table}.{column} holds a REAL value. The importer "
                        "carries JSON columns as opaque text and cannot canonicalise a float."
                    )
                if isinstance(value, bytes):
                    raise SchemaMigrationError(
                        f"Legacy column {table}.{column} holds a BLOB, which the importer "
                        "does not accept."
                    )
                values.append(value)
            materialized.append(values)

        # Ordering by primary key is not available generically here, so the rows are
        # sorted by their canonical form to keep the payload stable across runs.
        materialized.sort(key=lambda values: canonical_text(values))
        captured[table] = {
            "columns": columns,
            "rows": materialized,
            "row_count": len(materialized),
            "rows_sha256": sha256_hex(materialized),
        }
    return captured


def _step_v1_to_v2(
    runner: MigrationRunner, conn: sqlite3.Connection
) -> list[tuple[str, dict[str, Any]]]:
    """Introduce the canonical ledger over an existing 0.1.0 identity."""

    store = runner.store
    root = conn.execute("SELECT * FROM identity_roots").fetchone()
    if root is None:
        raise SchemaMigrationError(
            "Schema version 1 store has no IdentityRoot; refusing to migrate an empty store."
        )
    continuation_id = store.get_meta("current_continuation_id")
    if continuation_id is None:
        raise SchemaMigrationError("Schema version 1 store has no current continuation.")

    legacy_sequence = int(store.get_meta("logical_sequence") or "0")
    captured = _capture_legacy_tables(conn)

    # The new per-continuation counter resumes where the legacy global counter stopped,
    # so no ledger event can occupy a logical position the old store already used.
    store.set_meta(f"sequence_seed:{continuation_id}", str(legacy_sequence))
    store.set_meta("legacy_logical_sequence_at_migration", str(legacy_sequence))

    if store.get_meta("state_store_id") is None:
        store.set_meta("state_store_id", str(uuid.uuid4()))

    return [
        (
            EventType.LEDGER_INITIALIZED,
            {
                "ledger_root_id": str(root["ledger_root_id"]),
                "identity_root_id": str(root["identity_root_id"]),
                "continuation_id": continuation_id,
                "origin": "MIGRATED_FROM_SCHEMA_V1",
                "schema_set_version": "di-runtime-0.1.x/8",
                "recorded_at_utc": utc_now_iso(),
            },
        ),
        (
            EventType.IDENTITY_MIGRATED_FROM_0_1_0,
            {
                "source_runtime_version": "DI-RUNTIME 0.1.0",
                "source_schema_version": 1,
                "legacy_logical_sequence": legacy_sequence,
                "identity_root_id": str(root["identity_root_id"]),
                "continuation_id": continuation_id,
                "tables": captured,
                "invented_history": False,
                "note": (
                    "Rows captured verbatim from a schema version 1 store at migration time. "
                    "No ledger event was reconstructed for any past runtime epoch, because "
                    "schema version 1 recorded none."
                ),
                "recorded_at_utc": utc_now_iso(),
            },
        ),
        (
            EventType.SCHEMA_MIGRATED,
            {
                "from_schema_version": 1,
                "to_schema_version": 2,
                "milestone": SCHEMA_MILESTONES[2],
                "runtime_version": RUNTIME_VERSION,
                "recorded_at_utc": utc_now_iso(),
            },
        ),
    ]


def _plain_step(from_version: int, to_version: int) -> Callable[..., list[tuple[str, dict[str, Any]]]]:
    """Build a step that only adds tables and records that it ran."""

    def apply(
        runner: MigrationRunner, conn: sqlite3.Connection
    ) -> list[tuple[str, dict[str, Any]]]:
        if runner.store.get_meta("current_continuation_id") is None:
            return []
        return [
            (
                EventType.SCHEMA_MIGRATED,
                {
                    "from_schema_version": from_version,
                    "to_schema_version": to_version,
                    "milestone": SCHEMA_MILESTONES[to_version],
                    "runtime_version": RUNTIME_VERSION,
                    "recorded_at_utc": utc_now_iso(),
                },
            )
        ]

    return apply


STEPS: Final[list[MigrationStep]] = [
    MigrationStep(
        from_version=1,
        to_version=2,
        description=(
            "Add the canonical ledger, per-continuation sequence, writer authority and "
            "state head. Import the existing identity verbatim without inventing history."
        ),
        apply=_step_v1_to_v2,
    ),
    MigrationStep(
        from_version=2,
        to_version=3,
        description="Add supervisor session and protected artifact tables.",
        apply=_plain_step(2, 3),
    ),
    MigrationStep(
        from_version=3,
        to_version=4,
        description="Add runtime attestation and ephemeral credential tables.",
        apply=_plain_step(3, 4),
    ),
    MigrationStep(
        from_version=4,
        to_version=5,
        description="Add capability policy, action envelope and effect journal tables.",
        apply=_plain_step(4, 5),
    ),
    MigrationStep(
        from_version=5,
        to_version=6,
        description="Add habitat enforcement report table.",
        apply=_plain_step(5, 6),
    ),
    MigrationStep(
        from_version=6,
        to_version=7,
        description="Add checkpoint, backup, fork, habitat migration and recovery tables.",
        apply=_plain_step(6, 7),
    ),
    MigrationStep(
        from_version=7,
        to_version=8,
        description=(
            "Add the operator-owned authority envelope, expansion proposals, "
            "sub-delegations and the operator action audit."
        ),
        apply=_plain_step(7, 8),
    ),
]


def bootstrap_schema(store: ContinuityStore) -> None:
    """Create a brand new store at the current schema version.

    A fresh store is created at version 7 directly rather than being walked through
    the intermediate versions, because there is no earlier history to preserve.
    """

    with store.immediate_transaction() as conn:
        for version in sorted(SCHEMA_STEPS):
            execute_ddl_script(conn, SCHEMA_STEPS[version])
        store.set_meta("schema_version", str(CURRENT_SCHEMA_VERSION))
        store.set_meta("runtime_version", RUNTIME_VERSION)
        store.set_meta("architecture_version", ARCHITECTURE_VERSION)
        if store.get_meta("state_store_id") is None:
            store.set_meta("state_store_id", str(uuid.uuid4()))


def copy_state_dir(source: Path, target: Path) -> None:
    """Copy a whole state directory. Used by fork preparation and backup restore."""

    shutil.copytree(source, target, dirs_exist_ok=False)
