"""REVERSIBLE_LOCAL has to mean the bytes still exist somewhere.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The 0.1.6 audit's block I. Every filesystem effect was labelled ``REVERSIBLE_LOCAL``
while an overwrite merely *identified* the previous content -- the undo hint said so in
as many words -- and a delete called ``unlink``. The label was doing work the
implementation was not, which is the specific failure mode this whole runtime is built to
avoid: a record that describes something the world does not contain.

What is tested here is therefore not "can it undo", but "does the label match what is
actually retained", in both directions: reversible effects really are reversible, and an
effect whose previous content could not be kept is not called reversible.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.effects.broker import EffectRequest
from di_runtime.effects.policy import (
    CAPABILITY_LOCAL_FILESYSTEM,
    OPERATION_FILE_DELETE,
    OPERATION_FILE_WRITE,
)
from di_runtime.effects.undo import UndoStore
from di_runtime.enums import EffectClass, LifecycleState, Principal, TerminationClass
from di_runtime.errors import EffectError, LifecycleBarrierError
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase


class ReversibilityTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def delete_effect(self, runtime: DigitalIndividualRuntime, *, path: str, key: str) -> dict:
        return runtime.execute_effect(
            EffectRequest(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operation=OPERATION_FILE_DELETE,
                sandbox_root="workspace",
                relative_path=path,
                idempotency_key=key,
            )
        )

    # -- creation --------------------------------------------------------------

    def test_creating_a_new_file_is_reversible_by_removing_it(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            result = self.write_effect(runtime, path="new.txt", content=b"fresh", key="c1")
            self.assertEqual(result["effect_class"], EffectClass.REVERSIBLE_LOCAL.value)
            self.assertEqual(result["undo"]["strategy"], "DELETE_CREATED_FILE")
            self.assertTrue(result["undo"]["guaranteed"])
            # Nothing was destroyed, so nothing needed retaining.
            self.assertIsNone(result["undo"]["retained"])
            runtime.stop(TerminationClass.CLEAN)

    # -- overwrite -------------------------------------------------------------

    def test_an_overwrite_retains_the_previous_bytes(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="notes.txt", content=b"original", key="o1")
            result = self.write_effect(runtime, path="notes.txt", content=b"replaced", key="o2")

            self.assertEqual(result["effect_class"], EffectClass.REVERSIBLE_LOCAL.value)
            self.assertTrue(result["undo"]["reversible"])
            retained = result["undo"]["retained"]
            self.assertEqual(retained["kind"], UndoStore.KIND_OVERWRITE)
            self.assertEqual(retained["byte_size"], len(b"original"))

            self.assertEqual((self.sandbox / "notes.txt").read_bytes(), b"replaced")
            runtime.undo_restore(retained["action_id"])
            self.assertEqual((self.sandbox / "notes.txt").read_bytes(), b"original")
            runtime.stop(TerminationClass.CLEAN)

    def test_an_overwrite_too_large_to_retain_is_not_called_reversible(self) -> None:
        """The label follows the implementation, not the other way round."""

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.effects.undo_store = UndoStore(self.state_dir, max_bytes=4)
            self.write_effect(runtime, path="big.txt", content=b"0123456789", key="b1")
            result = self.write_effect(runtime, path="big.txt", content=b"replaced!!", key="b2")

            self.assertEqual(result["effect_class"], EffectClass.IRREVERSIBLE_LOCAL.value)
            self.assertFalse(result["undo"]["reversible"])
            self.assertIn("exceeds", result["undo"]["reason"])
            self.assertIsNone(result["undo"]["retained"])
            # And the effect still happened: refusing to lie about it is not refusing to
            # do it.
            self.assertEqual((self.sandbox / "big.txt").read_bytes(), b"replaced!!")
            runtime.stop(TerminationClass.CLEAN)

    # -- delete ----------------------------------------------------------------

    def test_a_delete_quarantines_instead_of_unlinking(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="doomed.txt", content=b"still here", key="d1")
            result = self.delete_effect(runtime, path="doomed.txt", key="d2")

            self.assertEqual(result["effect_class"], EffectClass.REVERSIBLE_LOCAL.value)
            self.assertFalse((self.sandbox / "doomed.txt").exists())

            retained = result["undo"]["retained"]
            self.assertEqual(retained["kind"], UndoStore.KIND_QUARANTINE)
            runtime.undo_restore(retained["action_id"])
            self.assertEqual((self.sandbox / "doomed.txt").read_bytes(), b"still here")
            runtime.stop(TerminationClass.CLEAN)

    def test_quarantined_bytes_live_inside_the_protected_state_directory(self) -> None:
        """So that an undo does not depend on the good behaviour of what is being undone."""

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="q.txt", content=b"bytes", key="q1")
            self.delete_effect(runtime, path="q.txt", key="q2")
            root = runtime.effects.undo_store.root.resolve()
            runtime.stop(TerminationClass.CLEAN)

        self.assertIn(self.state_dir.resolve(), root.parents)
        # Not inside artifacts/, so a quarantined file does not move the state head.
        self.assertNotIn("artifacts", root.parts)

    # -- reading and restoring -------------------------------------------------

    def test_the_individual_can_see_what_it_can_still_take_back(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="a.txt", content=b"one", key="s1")
            self.write_effect(runtime, path="a.txt", content=b"two", key="s2")
            self.delete_effect(runtime, path="a.txt", key="s3")

            status = runtime.undo_status()
            kinds = sorted(entry["kind"] for entry in status["entries"])
            self.assertEqual(
                kinds, [UndoStore.KIND_OVERWRITE, UndoStore.KIND_QUARANTINE]
            )
            self.assertTrue(all(entry["intact"] for entry in status["entries"]))
            runtime.stop(TerminationClass.CLEAN)

    def test_a_restore_refuses_when_the_retained_bytes_changed(self) -> None:
        """A restore that put back different bytes would look like a recovery."""

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="t.txt", content=b"trusted", key="t1")
            result = self.delete_effect(runtime, path="t.txt", key="t2")
            action_id = result["undo"]["retained"]["action_id"]

            stored = runtime.effects.undo_store.artifact_path(action_id)
            self.assertIsNotNone(stored)
            stored.write_bytes(b"tampered")

            with self.assertRaises(EffectError) as ctx:
                runtime.undo_restore(action_id)
            self.assertIn("hashes to", str(ctx.exception))
            self.assertFalse((self.sandbox / "t.txt").exists())
            runtime.stop(TerminationClass.CLEAN)

    def test_a_restore_is_barred_by_an_operator_hold_like_any_other_effect(self) -> None:
        """Putting a file back is still changing the world."""

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="h.txt", content=b"held", key="h1")
            result = self.delete_effect(runtime, path="h.txt", key="h2")
            action_id = result["undo"]["retained"]["action_id"]

            runtime.set_lifecycle_state(
                LifecycleState.SAFE_HOLD,
                reason="probe: a restore is an effect",
                changed_by=Principal.OPERATOR_CONTROL,
            )
            with self.assertRaises(LifecycleBarrierError):
                runtime.undo_restore(action_id)
            self.assertFalse((self.sandbox / "h.txt").exists())

            runtime.set_lifecycle_state(
                LifecycleState.ACTIVE,
                reason="probe: release",
                changed_by=Principal.OPERATOR_CONTROL,
            )
            runtime.undo_restore(action_id)
            self.assertEqual((self.sandbox / "h.txt").read_bytes(), b"held")
            runtime.stop(TerminationClass.CLEAN)

    # -- purging ---------------------------------------------------------------

    def test_purging_frees_the_space_and_says_it_is_irreversible(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="p.txt", content=b"purge me", key="p1")
            self.delete_effect(runtime, path="p.txt", key="p2")
            self.assertEqual(runtime.undo_status()["entry_count"], 1)

            purged = runtime.undo_purge()
            self.assertTrue(purged["irreversible"])
            self.assertGreater(purged["freed_bytes"], 0)
            self.assertEqual(runtime.undo_status()["entry_count"], 0)
            runtime.stop(TerminationClass.CLEAN)

    def test_history_still_verifies_after_all_of_it(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="v.txt", content=b"one", key="v1")
            self.write_effect(runtime, path="v.txt", content=b"two", key="v2")
            result = self.delete_effect(runtime, path="v.txt", key="v3")
            runtime.undo_restore(result["undo"]["retained"]["action_id"])
            runtime.undo_purge()
            self.assert_fully_verified(runtime)
            runtime.stop(TerminationClass.CLEAN)


if __name__ == "__main__":
    unittest.main()
