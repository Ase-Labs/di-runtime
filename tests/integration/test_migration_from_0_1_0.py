"""Migration from a DI-RUNTIME 0.1.0 store.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The central claim under test is the master plan's: a migration must upgrade a 0.1.0
store *without fabricating history*. Concretely that means the identity is unchanged,
the legacy rows are carried verbatim including their floating point ``monotonic_time``,
no ledger event is invented for a past runtime epoch, and the logical sequence resumes
where the old counter stopped.
"""

from __future__ import annotations

import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.enums import TerminationClass
from di_runtime.errors import SchemaMigrationError
from di_runtime.ledger.events import EventType
from di_runtime.persistence.migrations import MigrationRunner
from di_runtime.persistence.schema import CURRENT_SCHEMA_VERSION
from di_runtime.persistence.store import ContinuityStore
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase, build_legacy_0_1_0_store


class MigrationTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.legacy = build_legacy_0_1_0_store(self.state_dir)

    def _migrate(self) -> dict:
        with ContinuityStore(self.state_dir, allow_migration=True) as store:
            return MigrationRunner(store).migrate()

    # -- preconditions ---------------------------------------------------------

    def test_an_unmigrated_store_is_refused_with_a_clear_instruction(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            with self.assertRaises(SchemaMigrationError) as ctx:
                runtime.boot()
        self.assertIn("di-runtime migrate", str(ctx.exception))

    def test_plan_lists_every_pending_step(self) -> None:
        with ContinuityStore(self.state_dir) as store:
            plan = MigrationRunner(store).plan()
        self.assertEqual(plan["current_schema_version"], 1)
        self.assertEqual(plan["target_schema_version"], CURRENT_SCHEMA_VERSION)
        self.assertEqual(
            [(step["from_version"], step["to_version"]) for step in plan["pending"]],
            [(1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 8)],
        )

    # -- identity preservation ---------------------------------------------------

    def test_migration_preserves_identity_exactly(self) -> None:
        self._migrate()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            snapshot = runtime.snapshot()
        self.assertEqual(
            snapshot["identity_root"]["identity_root_id"], self.legacy["identity_root_id"]
        )
        self.assertEqual(
            snapshot["continuation"]["continuation_id"], self.legacy["continuation_id"]
        )
        self.assertEqual(snapshot["lineage"]["lineage_id"], self.legacy["lineage_id"])
        self.assertEqual(
            snapshot["identity_root"]["genesis_hash"], self.legacy["genesis_hash"]
        )

    def test_the_migrated_root_still_verifies_against_its_original_genesis_hash(self) -> None:
        self._migrate()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.identity.verify_integrity()  # must not raise

    def test_runtime_epochs_are_not_renumbered(self) -> None:
        self._migrate()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            epochs = [row["runtime_epoch"] for row in runtime.history()]
        self.assertEqual(epochs, self.legacy["runtime_epochs"])

    # -- no invented history -------------------------------------------------------

    def test_no_ledger_event_is_invented_for_a_past_runtime_epoch(self) -> None:
        self._migrate()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            events = runtime.ledger.read_events(runtime.continuation_id)

        types = [event.event_type for event in events]
        self.assertNotIn(EventType.RUNTIME_EPOCH_OPENED, types)
        self.assertNotIn(EventType.RUNTIME_EPOCH_FINALIZED, types)
        self.assertNotIn(EventType.IDENTITY_GENESIS, types)
        self.assertEqual(types[0], EventType.LEDGER_INITIALIZED)
        self.assertEqual(types[1], EventType.IDENTITY_MIGRATED_FROM_0_1_0)

    def test_the_import_event_declares_that_it_invented_nothing(self) -> None:
        self._migrate()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            events = runtime.ledger.read_events(runtime.continuation_id)
        payload = events[1].payload
        self.assertFalse(payload["invented_history"])
        self.assertEqual(payload["source_runtime_version"], "DI-RUNTIME 0.1.0")
        self.assertEqual(payload["source_schema_version"], 1)

    def test_legacy_rows_travel_verbatim_including_their_float(self) -> None:
        """A legacy ContinuityTime carries a float that canonical JSON rejects.

        The importer must therefore carry the column as opaque text rather than
        re-encoding it, or the migration would silently rewrite a recorded fact.
        """

        connection = sqlite3.connect(self.state_dir / "continuity.sqlite3")
        connection.row_factory = sqlite3.Row
        before = connection.execute(
            "SELECT created_at_json FROM continuations"
        ).fetchone()["created_at_json"]
        connection.close()
        self.assertIn("monotonic_time", before)

        self._migrate()

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            after = runtime.store.conn.execute(
                "SELECT created_at_json FROM continuations"
            ).fetchone()["created_at_json"]
            events = runtime.ledger.read_events(runtime.continuation_id)

        self.assertEqual(after, before)
        captured = events[1].payload["tables"]["continuations"]
        column_index = captured["columns"].index("created_at_json")
        self.assertEqual(captured["rows"][0][column_index], before)

    def test_the_logical_sequence_resumes_after_the_legacy_counter(self) -> None:
        self._migrate()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            events = runtime.ledger.read_events(runtime.continuation_id)
        self.assertEqual(
            events[0].logical_sequence, self.legacy["legacy_logical_sequence"] + 1
        )

    # -- post-migration behaviour ------------------------------------------------------

    def test_the_migrated_store_verifies_and_rebuilds(self) -> None:
        self._migrate()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            self.assert_fully_verified(runtime)

    def test_the_migrated_store_boots_and_continues_the_same_individual(self) -> None:
        self._migrate()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            snapshot = runtime.boot()["snapshot"]
            self.assertEqual(
                snapshot["continuation"]["continuation_id"], self.legacy["continuation_id"]
            )
            self.assertEqual(snapshot["runtime_epoch"]["runtime_epoch"], 3)
            self.assertEqual(snapshot["continuity_head"]["lease_generation"], 1)
            self.assert_fully_verified(runtime)
            runtime.stop(TerminationClass.CLEAN)

    def test_migration_takes_a_backup_before_changing_anything(self) -> None:
        result = self._migrate()
        backup = Path(str(result["backup"]))
        self.assertTrue(backup.is_dir())
        self.assertTrue((backup / "continuity.sqlite3").is_file())

        restored = ContinuityStore(backup)
        try:
            self.assertEqual(restored.schema_version(), 1)
        finally:
            restored.close()

    def test_migration_is_idempotent(self) -> None:
        self._migrate()
        second = self._migrate()
        self.assertFalse(second["migrated"])
        self.assertEqual(second["schema_version"], CURRENT_SCHEMA_VERSION)

    def test_a_newer_schema_is_refused_rather_than_guessed_at(self) -> None:
        self._migrate()
        with ContinuityStore(self.state_dir) as store:
            store.set_meta("schema_version", str(CURRENT_SCHEMA_VERSION + 1))
        with self.assertRaises(SchemaMigrationError) as ctx:
            with ContinuityStore(self.state_dir) as store:
                store.require_current_schema()
        self.assertIn("newer", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
