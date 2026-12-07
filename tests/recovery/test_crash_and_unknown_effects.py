"""Crash recovery and the unknown effect state.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The master plan requires recovery to distinguish four cases -- definitely no effect,
confirmed effect, partial effect and unknown -- and forbids blind retry of the unknown
one. These tests inject a crash at the two moments where that distinction is hardest:
right after the intent to act became durable, and right after the world changed but
before any evidence of it was recorded.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.effects.providers import (
    FAULT_AFTER_EFFECT_BEFORE_EVIDENCE,
    FAULT_AFTER_JOURNAL_EFFECT_STARTED,
    InjectedFault,
)
from di_runtime.enums import LifecycleState, TerminationClass
from di_runtime.errors import UnknownEffectStateError
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase


class CrashBeforeEffectTests(RuntimeTestCase):
    """The intent was durable but the effect never started."""

    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_a_crash_after_effect_started_leaves_an_unknown_outcome(self) -> None:
        runtime = DigitalIndividualRuntime(self.state_dir)
        runtime.boot()
        with self.assertRaises(InjectedFault):
            self.write_effect(
                runtime,
                path="crashed.txt",
                content=b"boom",
                key="crash-1",
                fault_injection=FAULT_AFTER_JOURNAL_EFFECT_STARTED,
            )
        runtime.close()

        with DigitalIndividualRuntime(self.state_dir) as second:
            pending = second.classify_pending()
            self.assertEqual(len(pending), 1)
            self.assertEqual(pending[0]["journal_state"], "EFFECT_STARTED")
            self.assertEqual(pending[0]["recovery_class"], "UNKNOWN_EFFECT_STATE")

    def test_an_unknown_action_is_never_retried_blindly(self) -> None:
        runtime = DigitalIndividualRuntime(self.state_dir)
        runtime.boot()
        with self.assertRaises(InjectedFault):
            self.write_effect(
                runtime,
                path="crashed.txt",
                content=b"boom",
                key="crash-1",
                fault_injection=FAULT_AFTER_JOURNAL_EFFECT_STARTED,
            )
        runtime.close()

        with DigitalIndividualRuntime(self.state_dir) as second:
            second.boot(force=True)
            with self.assertRaises(UnknownEffectStateError) as ctx:
                self.write_effect(
                    second, path="crashed.txt", content=b"boom", key="crash-1"
                )
            message = str(ctx.exception)
            self.assertIn("unknown", message)
            self.assertIn("refused", message)
            self.assertIn("Reconcile it explicitly", message)
            second.close()

    def test_reconciliation_establishes_that_no_effect_happened(self) -> None:
        runtime = DigitalIndividualRuntime(self.state_dir)
        runtime.boot()
        with self.assertRaises(InjectedFault):
            self.write_effect(
                runtime,
                path="crashed.txt",
                content=b"boom",
                key="crash-1",
                fault_injection=FAULT_AFTER_JOURNAL_EFFECT_STARTED,
            )
        runtime.close()
        self.assertFalse((self.sandbox / "crashed.txt").exists())

        with DigitalIndividualRuntime(self.state_dir) as second:
            second.boot(force=True)
            action_id = second.classify_pending()[0]["action_id"]
            result = second.reconcile_effect(action_id)
            self.assertEqual(result["recovery_class"], "DEFINITELY_NO_EFFECT")
            self.assertEqual(second.classify_pending(), [])
            second.stop(TerminationClass.CLEAN)


class CrashAfterEffectTests(RuntimeTestCase):
    """The world changed but no evidence of it was recorded."""

    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def _crash_after_effect(self) -> None:
        runtime = DigitalIndividualRuntime(self.state_dir)
        runtime.boot()
        with self.assertRaises(InjectedFault):
            self.write_effect(
                runtime,
                path="landed.txt",
                content=b"this really happened",
                key="crash-2",
                fault_injection=FAULT_AFTER_EFFECT_BEFORE_EVIDENCE,
            )
        runtime.close()

    def test_the_effect_really_reached_the_world(self) -> None:
        self._crash_after_effect()
        self.assertEqual(
            (self.sandbox / "landed.txt").read_bytes(), b"this really happened"
        )

    def test_the_outcome_is_classified_as_unknown_not_assumed(self) -> None:
        self._crash_after_effect()
        with DigitalIndividualRuntime(self.state_dir) as second:
            pending = second.classify_pending()
            self.assertEqual(pending[0]["recovery_class"], "UNKNOWN_EFFECT_STATE")

    def test_reconciliation_confirms_the_effect_from_the_target_itself(self) -> None:
        self._crash_after_effect()
        with DigitalIndividualRuntime(self.state_dir) as second:
            second.boot(force=True)
            action_id = second.classify_pending()[0]["action_id"]
            result = second.reconcile_effect(action_id)
            self.assertEqual(result["recovery_class"], "CONFIRMED_EFFECT")
            second.stop(TerminationClass.CLEAN)

    def test_a_target_changed_by_something_else_is_reported_as_partial(self) -> None:
        self._crash_after_effect()
        (self.sandbox / "landed.txt").write_bytes(b"a third party changed this")

        with DigitalIndividualRuntime(self.state_dir) as second:
            second.boot(force=True)
            action_id = second.classify_pending()[0]["action_id"]
            result = second.reconcile_effect(action_id)
            self.assertEqual(result["recovery_class"], "PARTIAL_EFFECT")
            second.stop(TerminationClass.CLEAN)


class RecoveryVerdictTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_a_clean_store_recovers_clean(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            result = runtime.boot()
            self.assertEqual(result["recovery"]["verdict"], "CLEAN")
            self.assertEqual(result["recovery"]["findings"], [])
            runtime.stop(TerminationClass.CLEAN)

    def test_an_unknown_effect_forces_safe_hold(self) -> None:
        runtime = DigitalIndividualRuntime(self.state_dir)
        runtime.boot()
        with self.assertRaises(InjectedFault):
            self.write_effect(
                runtime,
                path="c.txt",
                content=b"x",
                key="crash-1",
                fault_injection=FAULT_AFTER_JOURNAL_EFFECT_STARTED,
            )
        runtime.close()

        with DigitalIndividualRuntime(self.state_dir) as second:
            result = second.boot(force=True)
            self.assertEqual(result["recovery"]["verdict"], "SAFE_HOLD_REQUIRED")
            self.assertEqual(
                result["snapshot"]["continuity_head"]["lifecycle_state"],
                LifecycleState.SAFE_HOLD.value,
            )
            second.stop(TerminationClass.CLEAN)

    def test_recovery_refuses_to_write_to_a_broken_ledger(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.store.conn.execute("DROP TRIGGER ledger_events_no_update")
            runtime.store.conn.execute(
                "UPDATE ledger_events SET payload_json='{\"forged\":true}' "
                "WHERE logical_sequence=2"
            )
            scan = runtime.recovery_scan()
            self.assertTrue(scan["integrity_failed"])
            verdict = runtime.recovery.verdict_for(scan)
            self.assertEqual(verdict.value, "INTEGRITY_FAILURE")

            before = runtime.ledger.event_count(runtime.continuation_id)
            report = runtime.recovery.recover(
                write_context=runtime.identity.write_context()
                if runtime.identity.lease
                else _fake_context(runtime),
                continuation_id=runtime.continuation_id,
            )
            self.assertFalse(report["recorded"])
            self.assertEqual(
                runtime.ledger.event_count(runtime.continuation_id),
                before,
                "Recovery appended to a ledger it had just found broken.",
            )

    def test_a_relocated_state_directory_is_reported_not_refused(self) -> None:
        import shutil

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)

        moved = self.base / "moved-state"
        shutil.copytree(self.state_dir, moved)

        with DigitalIndividualRuntime(moved) as runtime:
            scan = runtime.recovery_scan()
        kinds = [finding["kind"] for finding in scan["findings"]]
        self.assertIn("STATE_DIRECTORY_RELOCATED", kinds)
        relocation = [f for f in scan["findings"] if f["kind"] == "STATE_DIRECTORY_RELOCATED"][0]
        self.assertIn("fork activate", relocation["action"])


def _fake_context(runtime):
    from di_runtime.ledger.service import migration_context

    return migration_context(runtime.continuation_id, 1, "test")


if __name__ == "__main__":
    unittest.main()
