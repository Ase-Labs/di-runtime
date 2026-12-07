"""Longitudinal: one individual across many epochs.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The master plan's decisive end-to-end demonstration belongs to a much later milestone:
it requires decisions, predictions, experiences and retrieval, none of which exist in
0.1.x. What can be demonstrated now is the substrate that demonstration will stand on
-- one ContinuationID that survives many restarts while its history stays verifiable
and its projections stay derivable.

These tests deliberately claim nothing about learning or development.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.enums import TerminationClass
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase

EPOCHS = 12


class ManyEpochTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis(habitat_id="longitudinal-host")

    def test_identity_survives_many_restarts_with_a_verifiable_history(self) -> None:
        first = None
        state_heads: list[str] = []

        for index in range(EPOCHS):
            with DigitalIndividualRuntime(self.state_dir) as runtime:
                snapshot = runtime.boot()["snapshot"]
                if first is None:
                    first = snapshot
                else:
                    self.assertEqual(
                        snapshot["continuation"]["continuation_id"],
                        first["continuation"]["continuation_id"],
                    )
                    self.assertEqual(
                        snapshot["identity_root"]["identity_root_id"],
                        first["identity_root"]["identity_root_id"],
                    )

                self.write_effect(
                    runtime,
                    path=f"epoch-{index}.txt",
                    content=f"written in epoch {index}".encode("utf-8"),
                    key=f"epoch-{index}",
                )
                report = self.assert_fully_verified(runtime)
                state_heads.append(report["rebuild"]["state_head"])
                runtime.stop(TerminationClass.CLEAN)

        # Every epoch produced a distinct state head, and none repeated.
        self.assertEqual(len(state_heads), EPOCHS)
        self.assertEqual(len(set(state_heads)), EPOCHS)

    def test_the_epoch_and_generation_counters_only_move_forward(self) -> None:
        for _ in range(EPOCHS):
            with DigitalIndividualRuntime(self.state_dir) as runtime:
                runtime.boot()
                runtime.stop(TerminationClass.CLEAN)

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            history = runtime.history()

        epochs = [row["runtime_epoch"] for row in history]
        generations = [row["lease_generation"] for row in history]
        self.assertEqual(epochs, list(range(1, EPOCHS + 2)))
        self.assertEqual(generations, sorted(generations))

    def test_the_ledger_stays_contiguous_across_every_epoch(self) -> None:
        for index in range(EPOCHS):
            with DigitalIndividualRuntime(self.state_dir) as runtime:
                runtime.boot()
                runtime.create_checkpoint()
                runtime.stop(TerminationClass.CLEAN)

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            events = runtime.ledger.read_events(runtime.continuation_id)
            report = runtime.ledger.verify_chain(runtime.continuation_id)

        self.assertTrue(report["verified"])
        self.assertEqual(
            [event.logical_sequence for event in events],
            list(range(1, len(events) + 1)),
        )

    def test_every_checkpoint_still_verifies_at_the_end(self) -> None:
        for _ in range(6):
            with DigitalIndividualRuntime(self.state_dir) as runtime:
                runtime.boot()
                runtime.create_checkpoint()
                runtime.stop(TerminationClass.CLEAN)

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            checkpoints = runtime.list_checkpoints()
            for checkpoint in checkpoints:
                report = runtime.verify_checkpoint(checkpoint["checkpoint_id"])
                self.assertTrue(report["verified"], checkpoint["checkpoint_id"])

        self.assertGreaterEqual(len(checkpoints), 6)

    def test_a_backup_taken_mid_life_still_restores_the_same_individual(self) -> None:
        from di_runtime.recovery.checkpoint import restore_backup

        backup = None
        for index in range(6):
            with DigitalIndividualRuntime(self.state_dir) as runtime:
                runtime.boot()
                self.write_effect(
                    runtime, path=f"e{index}.txt", content=b"x", key=f"e{index}"
                )
                if index == 2:
                    backup = runtime.create_backup(label="midlife")
                runtime.stop(TerminationClass.CLEAN)

        assert backup is not None
        target = self.base / "restored-midlife"
        restore_backup(backup["path"], target)

        with DigitalIndividualRuntime(self.state_dir) as current:
            current_id = current.continuation_id
            current_sequence = current.snapshot()["continuity_head"]["last_logical_sequence"]

        with DigitalIndividualRuntime(target) as restored:
            self.assertEqual(restored.continuation_id, current_id)
            self.assert_fully_verified(restored)
            restored_sequence = restored.snapshot()["continuity_head"]["last_logical_sequence"]

        # Same individual, earlier point in its life.
        self.assertLess(restored_sequence, current_sequence)


if __name__ == "__main__":
    unittest.main()
