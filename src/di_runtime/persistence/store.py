"""SQLite state store, transaction discipline and projection hashing.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Durability settings follow the master plan: WAL journalling, ``synchronous=FULL`` for
protected commits, and atomic replacement for files written outside the database.

Projection hashing
------------------
A record family head is the SHA-256 of the canonical form of that table's raw stored
columns, ordered by primary key. Hashing the *raw* column values rather than parsed
ones matters for one specific reason: rows imported verbatim from a DI-RUNTIME 0.1.0
store contain a floating point ``monotonic_time``, which DI-CANONICAL-JSON-1 rejects.
Those rows must be preserved byte for byte rather than reformatted, because rewriting
them to fit a newer convention would be inventing history. Treating every JSON column
as an opaque string keeps them hashable without touching them.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Sequence

from ..canonical import CanonicalizationError, canonical_text, decode_canonical, sha256_hex
from ..errors import IdentityIntegrityError, SchemaMigrationError
from .schema import (
    CURRENT_SCHEMA_VERSION,
    DB_FILENAME,
    FAMILY_EXCLUDED_COLUMNS,
    RECORD_FAMILIES,
)

#: Files the store owns inside the state directory.
PROTECTED_SUBDIR = "protected"
ARTIFACT_SUBDIR = "artifacts"
BACKUP_SUBDIR = "backups"


class ContinuityStore:
    """Owns the SQLite connection and the invariants that protect it.

    The store is deliberately unaware of what the runtime is doing. It provides
    transactions, raw row access and hashing; deciding whether a write is authorised
    belongs to the authority layer, and deciding what a write means belongs to the
    ledger layer.
    """

    def __init__(
        self,
        state_dir: Path | str,
        *,
        allow_migration: bool = False,
        read_only: bool = False,
    ) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.read_only = read_only
        if not read_only:
            self.state_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.state_dir / DB_FILENAME

        if read_only:
            uri = f"file:{self.db_path.as_posix()}?mode=ro"
            self.conn = sqlite3.connect(uri, uri=True, timeout=30.0, isolation_level=None)
        else:
            self.conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)

        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        if not read_only:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=FULL")
        self._allow_migration = allow_migration
        #: Resolved lazily. A store that no 0.1.0 import ever touched has no reason to
        #: contain a non-canonical value, so it gets the strict loader unconditionally.
        self._legacy_tolerated: bool | None = None
        #: Every value the permissive loader had to accept, so "some legacy rows are
        #: read leniently" is a number rather than an impression.
        self.legacy_decodes: list[str] = []

    # -- lifecycle ----------------------------------------------------------

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "ContinuityStore":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    @contextmanager
    def immediate_transaction(self) -> Iterator[sqlite3.Connection]:
        """Run a write transaction that takes the reserved lock immediately.

        ``BEGIN IMMEDIATE`` rather than the default deferred begin, so that two
        concurrent writers collide at the start of the transaction instead of at its
        commit, when part of the work would already have been done.
        """

        if self.read_only:
            raise IdentityIntegrityError("This store was opened read-only.")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        else:
            self.conn.execute("COMMIT")

    # -- schema -------------------------------------------------------------

    def schema_version(self) -> int | None:
        try:
            row = self.conn.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()
        except sqlite3.OperationalError:
            return None
        return None if row is None else int(row["value"])

    def require_current_schema(self) -> None:
        version = self.schema_version()
        if version is None:
            raise SchemaMigrationError(
                "This state directory contains no initialised store. Run 'di-runtime init'."
            )
        if version < CURRENT_SCHEMA_VERSION:
            raise SchemaMigrationError(
                f"State store is at schema version {version}; this runtime requires "
                f"{CURRENT_SCHEMA_VERSION}. Run 'di-runtime migrate' first. "
                "The migration takes a backup before it changes anything."
            )
        if version > CURRENT_SCHEMA_VERSION:
            raise SchemaMigrationError(
                f"State store is at schema version {version}, which is newer than this "
                f"runtime understands ({CURRENT_SCHEMA_VERSION}). Refusing to open it: "
                "an older runtime cannot safely interpret a newer history."
            )

    # -- metadata -----------------------------------------------------------

    def get_meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM metadata WHERE key=?", (key,)).fetchone()
        return None if row is None else str(row["value"])

    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO metadata(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )

    def require_meta(self, key: str) -> str:
        value = self.get_meta(key)
        if value is None:
            raise IdentityIntegrityError(f"Required store metadata {key!r} is missing.")
        return value

    # -- serialization helpers ----------------------------------------------

    @staticmethod
    def json_dump(value: Any) -> str:
        """Serialize a value for storage using the canonical contract."""

        return canonical_text(value)

    def tolerates_legacy_json(self) -> bool:
        """Whether this store was ever fed rows written by DI-RUNTIME 0.1.0.

        0.1.0 wrote a float into every ``ContinuityTime``, which DI-CANONICAL-JSON-1
        refuses, and the migration carries those rows across verbatim rather than
        reformatting them -- rewriting a past record to suit a newer convention would be
        the runtime editing its own biography. Such a store therefore has to be readable
        leniently. A store that never saw one does not, and gets no leniency at all.
        """

        if self._legacy_tolerated is None:
            try:
                self._legacy_tolerated = (
                    self.get_meta("legacy_logical_sequence_at_migration") is not None
                    or self.get_meta("bootstrap_serialization") is not None
                )
            except sqlite3.OperationalError:
                self._legacy_tolerated = False
        return bool(self._legacy_tolerated)

    def json_load(self, value: str | None) -> Any:
        """Parse a stored JSON column, strictly unless this store contains legacy rows.

        In 0.1.6 the permissive fallback applied to every store and every column, so any
        non-canonical value the *current* runtime managed to write was read back without
        complaint -- which made the canonical contract advisory for exactly the data it
        was meant to govern. The fallback now applies only where legacy rows can actually
        exist, and every use of it is recorded in :attr:`legacy_decodes`.
        """

        if value is None:
            return None
        try:
            return decode_canonical(value)
        except CanonicalizationError as exc:
            if not self.tolerates_legacy_json():
                raise CanonicalizationError(
                    f"A stored value is not in DI-CANONICAL-JSON-1 form and this store "
                    f"contains no imported 0.1.0 rows, so nothing should have written it: "
                    f"{exc}"
                ) from exc
            import json as _json

            parsed = _json.loads(value)
            self.legacy_decodes.append(str(value)[:120])
            return parsed

    @staticmethod
    def json_load_permissive(value: str | None) -> Any:
        """Parse without the canonical check. For the 0.1.0 importer only.

        Separate and named, so that reading a legacy row is a decision at the call site
        rather than a silent property of every read in the runtime.
        """

        if value is None:
            return None
        import json as _json

        return _json.loads(value)

    # -- projection hashing --------------------------------------------------

    def _table_exists(self, table: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
        return row is not None

    def table_snapshot(self, table: str, order_by: Sequence[str]) -> dict[str, Any]:
        """Return a canonical, order-stable snapshot of one table's raw rows."""

        if not self._table_exists(table):
            return {"table": table, "columns": [], "rows": []}

        excluded = set(FAMILY_EXCLUDED_COLUMNS.get(table, ()))
        columns = [
            str(row["name"])
            for row in self.conn.execute(f"PRAGMA table_info({table})").fetchall()
            if str(row["name"]) not in excluded
        ]
        order = ", ".join(order_by)
        rows = self.conn.execute(f"SELECT * FROM {table} ORDER BY {order}").fetchall()

        materialized: list[list[Any]] = []
        for row in rows:
            values: list[Any] = []
            for column in columns:
                value = row[column]
                if isinstance(value, float):
                    raise IdentityIntegrityError(
                        f"{table}.{column} holds a REAL value; the projection schema "
                        "declares no REAL columns and a float cannot be canonicalised."
                    )
                if isinstance(value, bytes):
                    raise IdentityIntegrityError(
                        f"{table}.{column} holds a BLOB; the projection schema declares "
                        "no BLOB columns."
                    )
                values.append(value)
            materialized.append(values)

        return {"table": table, "columns": columns, "rows": materialized}

    def family_head(self, table: str, order_by: Sequence[str]) -> str:
        return sha256_hex(self.table_snapshot(table, order_by))

    def record_family_heads(self) -> dict[str, str]:
        """Hash every projected record family.

        The result feeds :class:`~di_runtime.ledger.events.StateHeadManifest`, so any
        difference between a live projection and a rebuilt one surfaces as a changed
        state head rather than as a silent divergence.
        """

        return {table: self.family_head(table, order_by) for table, order_by in RECORD_FAMILIES}

    # -- protected file handling ---------------------------------------------

    def protected_dir(self) -> Path:
        path = self.state_dir / PROTECTED_SUBDIR
        path.mkdir(parents=True, exist_ok=True)
        return path

    def artifact_dir(self) -> Path:
        path = self.state_dir / ARTIFACT_SUBDIR
        path.mkdir(parents=True, exist_ok=True)
        return path

    def backup_dir(self) -> Path:
        path = self.state_dir / BACKUP_SUBDIR
        path.mkdir(parents=True, exist_ok=True)
        return path

    def artifact_manifest_hash(self) -> str:
        """Hash the artifact directory listing.

        Artifacts are files the runtime wrote outside the database. The manifest
        binds them into the state head so that deleting one is detectable.
        """

        directory = self.state_dir / ARTIFACT_SUBDIR
        if not directory.exists():
            return sha256_hex([])
        entries: list[dict[str, Any]] = []
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            data = path.read_bytes()
            entries.append(
                {
                    "relpath": path.relative_to(directory).as_posix(),
                    "byte_size": len(data),
                    "sha256": sha256_hex_bytes(data),
                }
            )
        return sha256_hex(entries)


def sha256_hex_bytes(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def execute_ddl_script(conn: sqlite3.Connection, script: str) -> None:
    """Run a multi-statement DDL script inside the caller's open transaction.

    ``Connection.executescript`` cannot be used here: it issues an implicit COMMIT
    before it runs, which would silently end the surrounding ``BEGIN IMMEDIATE`` and
    split an atomic migration into two. Statements are therefore accumulated with
    ``sqlite3.complete_statement``, which understands that the semicolons inside a
    ``CREATE TRIGGER ... BEGIN ... END`` body do not terminate the statement.
    """

    buffer = ""
    for line in script.splitlines(keepends=True):
        buffer += line
        if buffer.strip() and sqlite3.complete_statement(buffer):
            conn.execute(buffer)
            buffer = ""
    remainder = buffer.strip()
    if remainder:
        conn.execute(remainder)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write a file so that a crash leaves either the old content or the new one.

    The temporary file is created in the destination directory so that ``os.replace``
    stays within one filesystem, and the directory entry is flushed on POSIX so the
    rename itself is durable. On Windows ``os.replace`` is atomic for an existing
    destination and no directory handle is available, which is noted rather than
    worked around.
    """

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".di-tmp-")
    temp_path = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise

    if os.name != "nt":
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def atomic_write_text(path: Path, text: str) -> None:
    atomic_write_bytes(path, text.encode("utf-8"))
