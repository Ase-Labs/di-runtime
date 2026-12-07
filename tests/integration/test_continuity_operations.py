"""Fork activation and habitat migration.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The distinction these tests defend is the one the master plan is most explicit about:
copying a state directory produces a second embodiment of one continuation, activating
a fork produces a second individual, and migrating a habitat produces neither.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.enums import TerminationClass
from di_runtime.errors import ForkError, MigrationIdentityError
from di_runtime.ledger.events import EventType
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase


class ForkTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_planning_a_fork_creates_nothing(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            plan = runtime.plan_fork()
            forks = runtime.store.conn.execute(
                "SELECT COUNT(*) AS c FROM fork_records"
            ).fetchone()["c"]
            runtime.stop(TerminationClass.CLEAN)
        self.assertEqual(plan["activation_status"], "PLANNED")
        self.assertEqual(forks, 0)

    def test_activation_creates_a_distinct_continuation_with_shared_ancestry(self) -> None:
        child_dir = self.base / "child"
        with DigitalIndividualRuntime(self.state_dir) as parent:
            parent.boot()
            parent_snapshot = parent.snapshot()
            result = parent.activate_fork(child_state_dir=child_dir, habitat_id="child-habitat")
            parent.stop(TerminationClass.CLEAN)

        self.assertNotEqual(
            result["child_continuation_id"], result["parent_continuation_id"]
        )

        with DigitalIndividualRuntime(child_dir) as child:
            child_snapshot = child.snapshot()

        # Shared genealogical origin.
        self.assertEqual(
            child_snapshot["identity_root"]["identity_root_id"],
            parent_snapshot["identity_root"]["identity_root_id"],
        )
        # Separate causal continuation.
        self.assertNotEqual(
            child_snapshot["continuation"]["continuation_id"],
            parent_snapshot["continuation"]["continuation_id"],
        )
        self.assertEqual(
            child_snapshot["continuation"]["parent_continuation_id"],
            parent_snapshot["continuation"]["continuation_id"],
        )
        self.assertEqual(
            child_snapshot["lineage"]["shared_history_until_sequence"],
            result["shared_history_until_sequence"],
        )
        self.assertIn(
            parent_snapshot["lineage"]["lineage_id"],
            child_snapshot["lineage"]["ancestry_refs"],
        )

    def test_both_sides_of_the_fork_verify_independently(self) -> None:
        child_dir = self.base / "child"
        with DigitalIndividualRuntime(self.state_dir) as parent:
            parent.boot()
            parent.activate_fork(child_state_dir=child_dir, habitat_id="child-habitat")
            self.assert_fully_verified(parent)
            parent.stop(TerminationClass.CLEAN)

        with DigitalIndividualRuntime(child_dir) as child:
            self.assert_fully_verified(child)

    def test_the_child_starts_its_own_ledger_at_sequence_one(self) -> None:
        child_dir = self.base / "child"
        with DigitalIndividualRuntime(self.state_dir) as parent:
            parent.boot()
            parent.activate_fork(child_state_dir=child_dir, habitat_id="child-habitat")
            parent.stop(TerminationClass.CLEAN)

        with DigitalIndividualRuntime(child_dir) as child:
            events = child.ledger.read_events(child.continuation_id)
        self.assertEqual(events[0].logical_sequence, 1)
        self.assertEqual(events[0].event_type, EventType.LEDGER_INITIALIZED)
        self.assertEqual(events[0].payload["origin"], "FORK")
        self.assertEqual(events[1].event_type, EventType.CONTINUATION_FORKED)
        self.assertEqual(events[1].payload["role"], "CHILD_ORIGIN")

    def test_the_two_biographies_diverge_independently(self) -> None:
        child_dir = self.base / "child"
        child_sandbox = self.base / "child-sandbox"
        child_sandbox.mkdir()

        with DigitalIndividualRuntime(self.state_dir) as parent:
            parent.boot()
            parent.activate_fork(child_state_dir=child_dir, habitat_id="child-habitat")
            self.write_effect(parent, path="parent-only.txt", content=b"p", key="p1")
            parent.stop(TerminationClass.CLEAN)

        # Counted after the parent closed, so the count is not moved by its own stop.
        with DigitalIndividualRuntime(self.state_dir) as parent:
            parent_events_before = parent.ledger.event_count(parent.continuation_id)

        with DigitalIndividualRuntime(child_dir) as child:
            child.boot()
            # The child inherits no authority. An authority envelope belongs to one
            # individual, so the parent's does not carry across the fork and the child
            # can affect nothing until an operator entrusts it with its own. There is no
            # runtime-lane path to this; the envelope arrives with operator authority or
            # it does not arrive.
            from di_runtime.authority.root_policy import default_root_envelope_document
            from di_runtime.enums import Principal
            from di_runtime.errors import AuthorizationDeniedError

            with self.assertRaises(AuthorizationDeniedError):
                self.write_effect(child, path="child-only.txt", content=b"c", key="c1")

            child.install_envelope(
                document=default_root_envelope_document(
                    continuation_id=child.continuation_id, sandbox_root=child_sandbox
                ),
                installed_by=Principal.OPERATOR_CONTROL,
            )
            child.execute_effect(
                __import__(
                    "di_runtime.effects.broker", fromlist=["EffectRequest"]
                ).EffectRequest(
                    capability_id="capability.filesystem.local",
                    operation="FILE_WRITE",
                    sandbox_root="workspace",
                    relative_path="child-only.txt",
                    idempotency_key="c1",
                    content=b"c",
                )
            )
            child.stop(TerminationClass.CLEAN)

        with DigitalIndividualRuntime(self.state_dir) as parent:
            parent_events_after = parent.ledger.event_count(parent.continuation_id)
        with DigitalIndividualRuntime(child_dir) as child:
            child_events = child.ledger.event_count(child.continuation_id)

        # The child living its own life added nothing to the parent's biography.
        self.assertEqual(parent_events_after, parent_events_before)
        self.assertNotEqual(parent_events_after, child_events)
        self.assertTrue((self.sandbox / "parent-only.txt").exists())
        self.assertTrue((child_sandbox / "child-only.txt").exists())
        self.assertFalse((self.sandbox / "child-only.txt").exists())
        self.assertFalse((child_sandbox / "parent-only.txt").exists())

    def test_the_parent_records_the_fork_in_its_own_biography(self) -> None:
        child_dir = self.base / "child"
        with DigitalIndividualRuntime(self.state_dir) as parent:
            parent.boot()
            result = parent.activate_fork(
                child_state_dir=child_dir, habitat_id="child-habitat"
            )
            row = parent.store.conn.execute(
                "SELECT * FROM fork_records WHERE fork_record_id=?",
                (result["fork_record_id"],),
            ).fetchone()
            parent.stop(TerminationClass.CLEAN)
        self.assertEqual(row["activation_status"], "ACTIVATED")
        self.assertEqual(row["child_continuation_id"], result["child_continuation_id"])

    def test_forking_into_a_non_empty_directory_is_refused(self) -> None:
        child_dir = self.base / "child"
        child_dir.mkdir()
        (child_dir / "occupied.txt").write_text("in the way", encoding="utf-8")
        with DigitalIndividualRuntime(self.state_dir) as parent:
            parent.boot()
            with self.assertRaises(ForkError) as ctx:
                parent.activate_fork(child_state_dir=child_dir, habitat_id="child")
            self.assertIn("not empty", str(ctx.exception))
            parent.stop(TerminationClass.CLEAN)


class HabitatMigrationTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis(habitat_id="workstation-a")

    def test_migration_keeps_the_continuation_and_lineage(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            before = runtime.snapshot()
            result = runtime.migrate_habitat(to_habitat_id="workstation-b")
            after = runtime.snapshot()
            runtime.stop(TerminationClass.CLEAN)

        self.assertFalse(result["created_new_continuation"])
        self.assertEqual(
            after["continuation"]["continuation_id"],
            before["continuation"]["continuation_id"],
        )
        self.assertEqual(after["lineage"]["lineage_id"], before["lineage"]["lineage_id"])
        self.assertEqual(after["habitat_incarnation"]["habitat_id"], "workstation-b")
        self.assertNotEqual(
            after["habitat_incarnation"]["habitat_incarnation_id"],
            before["habitat_incarnation"]["habitat_incarnation_id"],
        )

    def test_the_previous_incarnation_is_ended_not_deleted(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            before = runtime.snapshot()["habitat_incarnation"]["habitat_incarnation_id"]
            result = runtime.migrate_habitat(to_habitat_id="workstation-b")
            row = runtime.store.conn.execute(
                "SELECT * FROM habitat_incarnations WHERE habitat_incarnation_id=?",
                (before,),
            ).fetchone()
            runtime.stop(TerminationClass.CLEAN)

        self.assertEqual(row["status"], "ENDED")
        self.assertIsNotNone(row["ended_at_json"])
        self.assertEqual(row["migration_record_id"], result["migration_record_id"])

    def test_migration_creates_no_fork_record(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.migrate_habitat(to_habitat_id="workstation-b")
            forks = runtime.store.conn.execute(
                "SELECT COUNT(*) AS c FROM fork_records"
            ).fetchone()["c"]
            continuations = runtime.store.conn.execute(
                "SELECT COUNT(*) AS c FROM continuations"
            ).fetchone()["c"]
            runtime.stop(TerminationClass.CLEAN)
        self.assertEqual(forks, 0)
        self.assertEqual(continuations, 1)

    def test_migrating_to_the_same_habitat_is_refused(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            with self.assertRaises(MigrationIdentityError):
                runtime.migrate_habitat(to_habitat_id="workstation-a")
            runtime.stop(TerminationClass.CLEAN)

    def test_the_store_verifies_after_migration(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.migrate_habitat(to_habitat_id="workstation-b")
            self.assert_fully_verified(runtime)
            runtime.stop(TerminationClass.CLEAN)

    def test_a_credential_bound_to_the_old_habitat_stops_verifying(self) -> None:
        from di_runtime.errors import CredentialInvalidError

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            credential = runtime.credential
            runtime.migrate_habitat(to_habitat_id="workstation-b")
            with self.assertRaises(CredentialInvalidError) as ctx:
                runtime.credentials.verify(credential)
            self.assertIn("habitat", str(ctx.exception))
            runtime.stop(TerminationClass.CLEAN)


if __name__ == "__main__":
    unittest.main()
