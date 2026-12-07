"""Identity survives restart; a restart is not a new individual.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).
"""

from __future__ import annotations

import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.enums import TerminationClass
from di_runtime.errors import AlreadyInitializedError, IdentityIntegrityError
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase


class GenesisTests(RuntimeTestCase):
    def test_genesis_creates_one_root_and_one_continuation(self) -> None:
        result = self.genesis()
        snapshot = result["snapshot"]
        self.assertEqual(snapshot["continuation"]["status"], "ACTIVE_BRANCH")
        self.assertEqual(snapshot["runtime_epoch"]["runtime_epoch"], 1)
        self.assertEqual(
            snapshot["identity_root"]["identity_root_id"],
            snapshot["continuation"]["identity_root_id"],
        )
        self.assertIsNone(snapshot["continuation"]["parent_continuation_id"])

    def test_second_genesis_is_refused(self) -> None:
        self.genesis()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            with self.assertRaises(AlreadyInitializedError):
                runtime.initialize(habitat_id="test-habitat")

    def test_identity_root_update_and_delete_are_blocked_by_the_database(self) -> None:
        self.genesis()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            root_id = runtime.snapshot()["identity_root"]["identity_root_id"]
            with self.assertRaises(sqlite3.IntegrityError):
                runtime.store.conn.execute(
                    "UPDATE identity_roots SET architecture_birth_version='tampered' "
                    "WHERE identity_root_id=?",
                    (root_id,),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                runtime.store.conn.execute(
                    "DELETE FROM identity_roots WHERE identity_root_id=?", (root_id,)
                )

    def test_a_second_identity_root_cannot_be_inserted(self) -> None:
        self.genesis()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            with self.assertRaises(sqlite3.IntegrityError):
                runtime.store.conn.execute(
                    "INSERT INTO identity_roots VALUES('x','y','z','w','v','u','{}')"
                )


class ReopenTests(RuntimeTestCase):
    def test_reopen_keeps_identity_and_continuation(self) -> None:
        first = self.genesis()["snapshot"]
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            second = runtime.boot()["snapshot"]
            self.assertEqual(
                second["identity_root"]["identity_root_id"],
                first["identity_root"]["identity_root_id"],
            )
            self.assertEqual(
                second["continuation"]["continuation_id"],
                first["continuation"]["continuation_id"],
            )
            self.assertEqual(
                second["lineage"]["lineage_id"], first["lineage"]["lineage_id"]
            )
            self.assertEqual(second["runtime_epoch"]["runtime_epoch"], 2)
            runtime.stop(TerminationClass.CLEAN)

    def test_only_the_runtime_epoch_advances_across_reopen(self) -> None:
        self.genesis()
        epochs = []
        for _ in range(4):
            with DigitalIndividualRuntime(self.state_dir) as runtime:
                epochs.append(runtime.boot()["snapshot"]["runtime_epoch"]["runtime_epoch"])
                runtime.stop(TerminationClass.CLEAN)
        self.assertEqual(epochs, [2, 3, 4, 5])

    def test_runtime_history_accumulates_terminations(self) -> None:
        self.genesis()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.OPERATOR_STOP)
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            history = runtime.history()
        self.assertEqual([row["runtime_epoch"] for row in history], [1, 2])
        self.assertEqual(history[0]["termination_class"], "CLEAN")
        self.assertEqual(history[1]["termination_class"], "OPERATOR_STOP")

    def test_an_unfinalized_epoch_is_recorded_as_unknown_not_assumed_clean(self) -> None:
        self.genesis()
        # Boot without stopping, then drop the runtime object to simulate a crash.
        runtime = DigitalIndividualRuntime(self.state_dir)
        runtime.boot()
        runtime.close()

        with DigitalIndividualRuntime(self.state_dir) as second:
            second.boot(force=True)
            history = second.history()
            second.stop(TerminationClass.CLEAN)
        self.assertEqual(history[1]["runtime_epoch"], 2)
        self.assertEqual(history[1]["termination_class"], "UNKNOWN")


class IntegrityTests(RuntimeTestCase):
    def test_genesis_hash_detects_a_tampered_root(self) -> None:
        self.genesis()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.store.conn.execute("DROP TRIGGER identity_roots_no_update")
            runtime.store.conn.execute(
                "UPDATE identity_roots SET architecture_birth_version='forged'"
            )
            with self.assertRaises(IdentityIntegrityError):
                runtime.identity.verify_integrity()


if __name__ == "__main__":
    unittest.main()
