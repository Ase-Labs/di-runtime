"""Shared fixtures for the DI-RUNTIME test suite.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Tests support implementation claims. They are engineering evidence, not the purpose of
the runtime, and nothing in the runtime optimises for passing them.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any

from di_runtime.effects.policy import (
    CAPABILITY_LOCAL_FILESYSTEM,
    OPERATION_FILE_WRITE,
    default_policy_document,
)
from di_runtime.effects.broker import EffectRequest
from di_runtime.enums import TerminationClass
from di_runtime.persistence.schema import SCHEMA_V1
from di_runtime.runtime import DigitalIndividualRuntime


class RuntimeTestCase(unittest.TestCase):
    """Base case that gives each test its own state directory and sandbox."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.state_dir = self.base / "state"
        self.sandbox = self.base / "sandbox"
        self.sandbox.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # -- helpers ----------------------------------------------------------------

    def genesis(self, *, habitat_id: str = "test-habitat", with_policy: bool = True) -> dict[str, Any]:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            result = runtime.initialize(
                habitat_id=habitat_id,
                sandbox_root=self.sandbox if with_policy else None,
            )
            runtime.stop(TerminationClass.CLEAN)
        return result

    def booted(self, **kwargs: Any) -> DigitalIndividualRuntime:
        """Return a booted runtime. The caller is responsible for stopping it."""

        runtime = DigitalIndividualRuntime(self.state_dir)
        runtime.boot(**kwargs)
        return runtime

    def write_effect(
        self,
        runtime: DigitalIndividualRuntime,
        *,
        path: str,
        content: bytes,
        key: str,
        fault_injection: str | None = None,
    ) -> dict[str, Any]:
        return runtime.execute_effect(
            EffectRequest(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operation=OPERATION_FILE_WRITE,
                sandbox_root="workspace",
                relative_path=path,
                idempotency_key=key,
                content=content,
            ),
            fault_injection=fault_injection,
        )

    def assert_fully_verified(self, runtime: DigitalIndividualRuntime) -> dict[str, Any]:
        report = runtime.verify(deep=True)
        self.assertTrue(report["identity_verified"])
        self.assertTrue(report["ledger"]["verified"])
        self.assertTrue(
            report["rebuild"]["matches_stored"],
            msg=f"diverging families: {report['rebuild'].get('diverging_families')}",
        )
        return report


def build_legacy_0_1_0_store(state_dir: Path) -> dict[str, Any]:
    """Create a schema version 1 store shaped exactly like DI-RUNTIME 0.1.0 wrote them.

    The ``ContinuityTime`` blobs deliberately contain a floating point
    ``monotonic_time``, because that is what 0.1.0 stored and because the migration's
    central claim is that such rows travel unchanged rather than being reformatted to
    suit a newer convention.
    """

    from di_runtime.canonical import sha256_hex
    from di_runtime.persistence.store import execute_ddl_script

    state_dir.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(state_dir / "continuity.sqlite3", isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")

    identity_root_id = str(uuid.uuid4())
    continuation_id = str(uuid.uuid4())
    lineage_id = str(uuid.uuid4())
    habitat_incarnation_id = str(uuid.uuid4())
    ledger_root_id = str(uuid.uuid4())
    created_at_utc = "2026-01-02T03:04:05.678901Z"
    architecture = "DI-PROJECT v0.6.1"
    provenance = {
        "kind": "operator_initialized",
        "runtime_version": "DI-RUNTIME 0.1.0",
        "architecture_version": architecture,
    }

    def legacy_json(value: Any) -> str:
        # Exactly the encoder DI-RUNTIME 0.1.0 used for its JSON columns.
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    genesis_material = {
        "serialization": "DI-BOOTSTRAP-IDENTITY-0.1.0",
        "identity_root_id": identity_root_id,
        "created_at_utc": created_at_utc,
        "ledger_root_id": ledger_root_id,
        "origin_lineage_id": lineage_id,
        "architecture_birth_version": architecture,
        "creator_provenance": provenance,
    }
    genesis_hash = sha256_hex(genesis_material)

    def legacy_time(sequence: int, epoch: int) -> str:
        return legacy_json(
            {
                "wall_time_utc": created_at_utc,
                # A float, as 0.1.0 wrote it.
                "monotonic_time": 1603.709720941 + sequence,
                "boot_id": "legacy-boot-id",
                "runtime_epoch": epoch,
                "logical_sequence": sequence,
                "clock_source": "system_utc+python_monotonic",
                "time_uncertainty": {"classification": "UNQUANTIFIED"},
            }
        )

    execute_ddl_script(connection, SCHEMA_V1)
    connection.execute(
        "INSERT INTO metadata(key,value) VALUES('schema_version','1')"
    )
    connection.execute(
        "INSERT INTO metadata(key,value) VALUES('current_continuation_id',?)",
        (continuation_id,),
    )
    connection.execute("INSERT INTO metadata(key,value) VALUES('logical_sequence','6')")
    connection.execute(
        "INSERT INTO metadata(key,value) VALUES('bootstrap_serialization','DI-BOOTSTRAP-IDENTITY-0.1.0')"
    )
    connection.execute(
        "INSERT INTO identity_roots VALUES(?,?,?,?,?,?,?)",
        (
            identity_root_id,
            created_at_utc,
            genesis_hash,
            ledger_root_id,
            lineage_id,
            architecture,
            legacy_json(provenance),
        ),
    )
    connection.execute(
        "INSERT INTO continuations VALUES(?,?,?,?,?,?)",
        (continuation_id, identity_root_id, None, None, legacy_time(1, 1), "ACTIVE_BRANCH"),
    )
    connection.execute(
        "INSERT INTO lineages VALUES(?,?,?,?,?,?,?,?,?)",
        (
            lineage_id,
            identity_root_id,
            continuation_id,
            None,
            None,
            None,
            legacy_time(1, 1),
            legacy_json([]),
            "CURRENT",
        ),
    )
    connection.execute(
        "INSERT INTO habitat_incarnations VALUES(?,?,?,?,?,?,?,?,?)",
        (
            habitat_incarnation_id,
            continuation_id,
            lineage_id,
            "legacy-workstation",
            "local-workstation",
            legacy_time(1, 1),
            None,
            None,
            "ACTIVE",
        ),
    )
    for epoch, sequence in ((1, 1), (2, 4)):
        connection.execute(
            "INSERT INTO runtime_epochs VALUES(?,?,?,?,?,?,?,?,?)",
            (
                continuation_id,
                epoch,
                habitat_incarnation_id,
                "legacy-boot-id",
                legacy_json({"pid": 4242, "hostname": "legacy-host", "python": "3.10.11"}),
                0,
                legacy_time(sequence, epoch),
                legacy_time(sequence + 1, epoch),
                "CLEAN",
            ),
        )
    connection.execute(
        "INSERT INTO continuity_heads VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (
            continuation_id,
            identity_root_id,
            lineage_id,
            habitat_incarnation_id,
            2,
            "0" * 64,
            "a" * 64,
            6,
            0,
            "TERMINATING",
            legacy_time(6, 2),
        ),
    )
    connection.close()

    return {
        "identity_root_id": identity_root_id,
        "continuation_id": continuation_id,
        "lineage_id": lineage_id,
        "habitat_incarnation_id": habitat_incarnation_id,
        "genesis_hash": genesis_hash,
        "legacy_logical_sequence": 6,
        "runtime_epochs": [1, 2],
    }


__all__ = [
    "RuntimeTestCase",
    "build_legacy_0_1_0_store",
    "CAPABILITY_LOCAL_FILESYSTEM",
    "OPERATION_FILE_WRITE",
    "default_policy_document",
]
