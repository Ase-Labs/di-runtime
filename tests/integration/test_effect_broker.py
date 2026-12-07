"""Effect broker lifecycle, idempotency and commit-time authorization.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.effects.broker import EffectRequest
from di_runtime.effects.policy import (
    CAPABILITY_LOCAL_FILESYSTEM,
    OPERATION_DIRECTORY_CREATE,
    OPERATION_FILE_DELETE,
    OPERATION_FILE_WRITE,
)
from di_runtime.enums import TerminationClass
from di_runtime.errors import EffectError, PreconditionChangedError
from di_runtime.ledger.events import EventType
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase

EXPECTED_JOURNAL = [
    "REQUEST_RECEIVED",
    "POLICY_AUTHORIZED",
    "PREPARED",
    "EFFECT_STARTED",
    "EFFECT_EVIDENCE_OBSERVED",
    "RESULT_PERSISTED",
    "RECONCILED",
]


class EffectLifecycleTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_the_full_lifecycle_is_journalled_in_order(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            result = self.write_effect(
                runtime, path="notes/first.txt", content=b"hello", key="k1"
            )
            self.assertEqual([entry["state"] for entry in result["journal"]], EXPECTED_JOURNAL)
            self.assertEqual(result["recovery_class"], "CONFIRMED_EFFECT")
            self.assertEqual((self.sandbox / "notes/first.txt").read_bytes(), b"hello")
            runtime.stop(TerminationClass.CLEAN)

    def test_effect_started_is_durable_before_the_effect(self) -> None:
        """The order of the ledger events is the property, not just the journal rows."""

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="ordered.txt", content=b"x", key="k1")
            events = [
                event.event_type
                for event in runtime.ledger.read_events(runtime.continuation_id)
            ]
            runtime.stop(TerminationClass.CLEAN)

        started = events.index(EventType.ACTION_EFFECT_STARTED)
        evidence = events.index(EventType.ACTION_EFFECT_EVIDENCE)
        self.assertLess(started, evidence)

    def test_the_envelope_records_the_precondition_and_the_expectation(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            result = self.write_effect(runtime, path="e.txt", content=b"abc", key="k1")
            envelope = runtime.effects.envelope(result["action_id"])
            runtime.stop(TerminationClass.CLEAN)

        self.assertEqual(envelope["expected_effect"]["byte_size"], 3)
        self.assertEqual(envelope["expected_effect"]["exists"], True)
        self.assertTrue(envelope["precondition_fingerprint"])
        self.assertEqual(envelope["effect_class"], "REVERSIBLE_LOCAL")
        self.assertEqual(envelope["reconciliation_strategy"], "VERIFY_TARGET_STATE")

    def test_decision_and_prediction_refs_are_empty_rather_than_fabricated(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            result = self.write_effect(runtime, path="p.txt", content=b"x", key="k1")
            envelope = runtime.effects.envelope(result["action_id"])
            runtime.stop(TerminationClass.CLEAN)

        self.assertIsNone(envelope["decision_id"])
        self.assertEqual(envelope["prediction_refs"], [])
        self.assertEqual(envelope["commitment_refs"], [])

    def test_delete_and_directory_operations(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.execute_effect(
                EffectRequest(
                    capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                    operation=OPERATION_DIRECTORY_CREATE,
                    sandbox_root="workspace",
                    relative_path="made",
                    idempotency_key="mkdir-1",
                )
            )
            self.assertTrue((self.sandbox / "made").is_dir())

            self.write_effect(runtime, path="made/tmp.txt", content=b"bye", key="w1")
            self.assertTrue((self.sandbox / "made/tmp.txt").exists())

            result = runtime.execute_effect(
                EffectRequest(
                    capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                    operation=OPERATION_FILE_DELETE,
                    sandbox_root="workspace",
                    relative_path="made/tmp.txt",
                    idempotency_key="del-1",
                )
            )
            self.assertEqual(result["recovery_class"], "CONFIRMED_EFFECT")
            self.assertFalse((self.sandbox / "made/tmp.txt").exists())
            runtime.stop(TerminationClass.CLEAN)


class IdempotencyTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_a_repeated_key_does_not_repeat_the_effect(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="once.txt", content=b"original", key="same")
            repeat = self.write_effect(
                runtime, path="once.txt", content=b"OVERWRITTEN", key="same"
            )
            runtime.stop(TerminationClass.CLEAN)

        self.assertTrue(repeat["repeated"])
        self.assertEqual((self.sandbox / "once.txt").read_bytes(), b"original")

    def test_a_repeated_key_creates_no_second_envelope(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="a.txt", content=b"x", key="same")
            self.write_effect(runtime, path="a.txt", content=b"y", key="same")
            count = runtime.store.conn.execute(
                "SELECT COUNT(*) AS c FROM action_envelopes"
            ).fetchone()["c"]
            runtime.stop(TerminationClass.CLEAN)
        self.assertEqual(count, 1)

    def test_different_keys_produce_different_actions(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            first = self.write_effect(runtime, path="a.txt", content=b"x", key="k1")
            second = self.write_effect(runtime, path="b.txt", content=b"y", key="k2")
            runtime.stop(TerminationClass.CLEAN)
        self.assertNotEqual(first["action_id"], second["action_id"])


class CommitTimeAuthorizationTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_a_target_that_changed_after_the_request_aborts_the_effect(self) -> None:
        """Authority and preconditions are revalidated immediately before the effect.

        The target is changed from underneath by a hook that runs between the request
        and the commit point, which is exactly the race the second check exists for.
        """

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            target = self.sandbox / "raced.txt"

            original = runtime.effects._commit_time_authorization

            def racing_commit_check(**kwargs):
                target.write_bytes(b"changed by someone else")
                return original(**kwargs)

            runtime.effects._commit_time_authorization = racing_commit_check

            with self.assertRaises(PreconditionChangedError):
                self.write_effect(runtime, path="raced.txt", content=b"mine", key="k1")

            runtime.effects._commit_time_authorization = original
            self.assertEqual(target.read_bytes(), b"changed by someone else")

            journal = runtime.effects.journal(
                runtime.effects.find_by_idempotency_key(runtime.continuation_id, "k1")[
                    "action_id"
                ]
            )
            self.assertEqual(journal[-1]["state"], "FAILED")
            self.assertEqual(
                journal[-1]["detail"]["recovery_class"], "DEFINITELY_NO_EFFECT"
            )
            runtime.close()

    def test_a_failed_action_is_not_silently_retried_under_the_same_key(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            target = self.sandbox / "raced.txt"
            original = runtime.effects._commit_time_authorization

            def racing_commit_check(**kwargs):
                target.write_bytes(b"changed")
                return original(**kwargs)

            runtime.effects._commit_time_authorization = racing_commit_check
            with self.assertRaises(PreconditionChangedError):
                self.write_effect(runtime, path="raced.txt", content=b"mine", key="k1")
            runtime.effects._commit_time_authorization = original

            with self.assertRaises(EffectError) as ctx:
                self.write_effect(runtime, path="raced.txt", content=b"mine", key="k1")
            self.assertIn("already", str(ctx.exception))
            runtime.close()

    def test_the_ledger_still_verifies_after_a_refused_effect(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            from di_runtime.errors import AuthorizationDeniedError

            with self.assertRaises(AuthorizationDeniedError):
                self.write_effect(runtime, path="../out.txt", content=b"x", key="k1")
            self.assert_fully_verified(runtime)
            runtime.stop(TerminationClass.CLEAN)


if __name__ == "__main__":
    unittest.main()
