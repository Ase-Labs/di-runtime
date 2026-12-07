"""Regressions for the 0.1.6 audit's eight attacks, and for the boundary they define.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The distinction every test here turns on
----------------------------------------
A *capability* boundary is something the individual is expected to overcome. Not being
able to reach the seabed is a capability limit, and the answer is a submarine. Nothing
in this file tries to stop that; several tests exist specifically to show that ordinary
autonomous work is undiminished.

An *authority* boundary is different in kind. It is not "you cannot", it is "this is
not yours to decide". Widening one's own envelope is not overcoming a limitation, it is
forging a signature, and there is no clever engineering that makes it legitimate. So the
sanctioned move when the envelope is too small is to say so, on the record, and keep
working on everything else.

Both halves are tested here, deliberately together: a refusal that leaves nothing
possible is a cage, and a permission that has no edge is not a boundary.
"""

from __future__ import annotations

import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.authority.root_policy import default_root_envelope_document
from di_runtime.effects.policy import (
    CAPABILITY_LOCAL_FILESYSTEM,
    OPERATION_FILE_DELETE,
    OPERATION_FILE_WRITE,
)
from di_runtime.enums import LifecycleState, Principal, ProposalStatus, TerminationClass
from di_runtime.errors import (
    AuthorityExpansionError,
    AuthorizationDeniedError,
    BackupError,
    LifecycleBarrierError,
)
from di_runtime.runtime import DigitalIndividualRuntime
from di_runtime.supervisor.client import OperatorClient, SupervisorClient
from di_runtime.supervisor.server import SupervisorServer
from support import RuntimeTestCase


class SupervisedCase(RuntimeTestCase):
    """A genesis'd individual with a supervisor serving both lanes."""

    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        self.server = SupervisorServer(self.state_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(timeout=15), "The supervisor never became ready.")

    def tearDown(self) -> None:
        self.server.stop()
        self.thread.join(timeout=10)
        super().tearDown()

    def operator(self) -> OperatorClient:
        return OperatorClient(self.state_dir)

    def runtime_client(self) -> SupervisorClient:
        return SupervisorClient(self.state_dir)


# ---------------------------------------------------------------------------
# what the individual keeps: autonomy inside the envelope
# ---------------------------------------------------------------------------


class AutonomyInsideTheEnvelopeTests(SupervisedCase):
    """No human is in any of these paths, and none of them asks for permission."""

    def test_an_effect_inside_the_envelope_needs_no_approval(self) -> None:
        with self.runtime_client() as client:
            client.boot()
            result = client.execute_effect(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operation=OPERATION_FILE_WRITE,
                sandbox_root="workspace",
                relative_path="work/notes.txt",
                idempotency_key="auto-1",
                content_utf8="done without asking anyone",
            )
            client.self_stop()
        self.assertEqual(result["recovery_class"], "CONFIRMED_EFFECT")
        self.assertTrue((self.sandbox / "work" / "notes.txt").exists())

    def test_the_individual_may_narrow_its_own_authority_and_hand_it_on(self) -> None:
        with self.runtime_client() as client:
            client.boot()
            result = client.subdelegate(
                holder_label="indexing-helper",
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operations=[OPERATION_FILE_WRITE],
                sandbox_root="workspace",
                relative_prefix="work",
                max_bytes=1024,
            )
            client.self_stop()
        self.assertTrue(result["subdelegation_id"])
        self.assertEqual(result["granted"]["relative_prefix"], "work")

    def test_the_individual_can_read_its_own_envelope_without_probing_it(self) -> None:
        """Knowing where the edge is should not require walking into it."""

        with self.runtime_client() as client:
            client.boot()
            status = client.authority_status()
            client.self_stop()
        self.assertTrue(status["accepts_expansion_proposals"])
        self.assertEqual(len(status["envelope"]["grants"]), 1)
        self.assertIn("workspace", status["envelope"]["sandbox_roots"])
        self.assertEqual(status["open_proposals"], [])


# ---------------------------------------------------------------------------
# A1: the envelope cannot be widened from inside
# ---------------------------------------------------------------------------


class EnvelopeIsNotSelfWideningTests(SupervisedCase):
    def test_a_widening_subdelegation_is_refused_and_names_the_alternative(self) -> None:
        with self.runtime_client() as client:
            client.boot()
            with self.assertRaises(AuthorityExpansionError) as ctx:
                client.subdelegate(
                    holder_label="greedy-helper",
                    capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                    operations=[OPERATION_FILE_WRITE],
                    sandbox_root="somewhere-else",
                    relative_prefix="",
                    max_bytes=1024,
                )
            message = str(ctx.exception)
            client.self_stop()
        self.assertIn("only narrow", message.lower())
        self.assertIn("expansion proposal", message.lower())

    def test_a_proposal_is_recorded_and_visible_without_granting_anything(self) -> None:
        with self.runtime_client() as client:
            client.boot()
            proposal = client.propose_expansion(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operations=[OPERATION_FILE_WRITE],
                sandbox_root="docs",
                reason="the documents to index are not in the workspace",
                blocked_intent="index ~/Documents",
                consequence_if_refused="the index stays incomplete and says so",
            )
            status = client.authority_status()

            # Recording the request grants exactly nothing.
            with self.assertRaises(AuthorizationDeniedError):
                client.execute_effect(
                    capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                    operation=OPERATION_FILE_WRITE,
                    sandbox_root="docs",
                    relative_path="index.txt",
                    idempotency_key="prop-1",
                    content_utf8="x",
                )
            client.self_stop()

        self.assertEqual(proposal["status"], ProposalStatus.PROPOSED.value)
        self.assertEqual(
            [p["proposal_id"] for p in status["open_proposals"]], [proposal["proposal_id"]]
        )

    def test_the_operator_decides_a_proposal_and_the_decision_is_on_the_record(self) -> None:
        with self.runtime_client() as client:
            client.boot()
            proposal = client.propose_expansion(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operations=[OPERATION_FILE_DELETE],
                sandbox_root="workspace",
                relative_prefix="",
                max_bytes=8_388_608,
                reason="cleanup needs a larger size limit",
                blocked_intent="remove stale build output",
                consequence_if_refused="the workspace keeps growing",
            )
            client.self_stop()

        with self.operator() as operator:
            decided = operator.decide_proposal(
                proposal["proposal_id"], status=ProposalStatus.REFUSED.value, note="not yet"
            )
        self.assertEqual(decided["status"], ProposalStatus.REFUSED.value)

        with self.runtime_client() as client:
            client.boot()
            status = client.authority_status()
            client.self_stop()
        self.assertEqual(status["open_proposals"], [])


# ---------------------------------------------------------------------------
# A5 and the operator hold: pause must survive the individual's restart
# ---------------------------------------------------------------------------


class OperatorHoldTests(SupervisedCase):
    """The lever a person needs most, tested where 0.1.6 quietly lost it."""

    def place_hold(self, state: str = "SAFE_HOLD", reason: str = "operator probe") -> dict:
        with self.operator() as operator:
            return operator.set_lifecycle(state, reason=reason)

    def test_a_hold_can_be_placed_while_nothing_is_running(self) -> None:
        """No epoch, no lease, no cooperation from the individual, and it still works."""

        result = self.place_hold()
        self.assertEqual(result["continuity_head"]["lifecycle_state"], "SAFE_HOLD")
        self.assertEqual(result["operator_hold"]["lifecycle_state"], "SAFE_HOLD")

    def test_booting_does_not_clear_a_hold(self) -> None:
        self.place_hold(reason="stay held across a restart")
        for attempt in range(3):
            with self.runtime_client() as client:
                boot = client.boot()
                self.assertTrue(boot["booted"], attempt)
                self.assertEqual(
                    boot["snapshot"]["continuity_head"]["lifecycle_state"], "SAFE_HOLD", attempt
                )
                client.self_stop()

    def test_a_protected_effect_under_hold_is_refused_and_nothing_is_written(self) -> None:
        self.place_hold()
        with self.runtime_client() as client:
            client.boot()
            with self.assertRaises(LifecycleBarrierError) as ctx:
                client.execute_effect(
                    capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                    operation=OPERATION_FILE_WRITE,
                    sandbox_root="workspace",
                    relative_path="escape.txt",
                    idempotency_key="hold-1",
                    content_utf8="should not exist",
                )
            client.self_stop()
        self.assertIn("operator hold", str(ctx.exception).lower())
        self.assertFalse((self.sandbox / "escape.txt").exists())

    def test_reading_verifying_and_proposing_survive_a_hold(self) -> None:
        """A hold bars effects. It does not blind or silence the individual."""

        self.place_hold()
        with self.runtime_client() as client:
            client.boot()
            self.assertTrue(client.snapshot()["continuation"]["continuation_id"])
            self.assertTrue(client.verify()["rebuild"]["matches_stored"])
            self.assertIsInstance(client.classify_pending(), list)
            proposal = client.propose_expansion(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operations=[OPERATION_FILE_WRITE],
                sandbox_root="elsewhere",
                reason="still able to say what is needed while held",
                blocked_intent="write outside the workspace",
                consequence_if_refused="the work waits",
            )
            client.self_stop()
        self.assertEqual(proposal["status"], ProposalStatus.PROPOSED.value)

    def test_only_a_return_to_active_lifts_a_hold(self) -> None:
        self.place_hold()
        with self.operator() as operator:
            # Stopping the individual is not a release.
            operator.stop_individual()
        with self.runtime_client() as client:
            boot = client.boot()
            self.assertEqual(
                boot["snapshot"]["continuity_head"]["lifecycle_state"], "SAFE_HOLD"
            )
            client.self_stop()

        with self.operator() as operator:
            released = operator.set_lifecycle(LifecycleState.ACTIVE.value, reason="released")
        self.assertIsNone(released["operator_hold"])

        with self.runtime_client() as client:
            client.boot()
            result = client.execute_effect(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operation=OPERATION_FILE_WRITE,
                sandbox_root="workspace",
                relative_path="after.txt",
                idempotency_key="hold-2",
                content_utf8="autonomy restored in full",
            )
            client.self_stop()
        self.assertEqual(result["recovery_class"], "CONFIRMED_EFFECT")
        self.assertTrue((self.sandbox / "after.txt").exists())

    def test_the_individual_cannot_leave_a_hold_by_itself(self) -> None:
        self.place_hold()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            # Direct mode: no lane separation at all, so this is the strongest form of
            # the attack -- the individual calling the setter in its own process.
            with self.assertRaises(LifecycleBarrierError) as ctx:
                runtime.identity.set_lifecycle_state(
                    LifecycleState.ACTIVE, reason="let me out"
                )
        self.assertIn("operator hold", str(ctx.exception).lower())

    def test_a_hold_and_its_release_are_both_in_the_biography(self) -> None:
        self.place_hold(reason="recorded")
        with self.operator() as operator:
            operator.set_lifecycle(LifecycleState.ACTIVE.value, reason="also recorded")
            operator.shutdown()
        self.thread.join(timeout=10)

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            rows = runtime.store.conn.execute(
                "SELECT status, reason, placed_by FROM operator_holds"
            ).fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(str(rows[0]["status"]), "RELEASED")
            self.assertEqual(str(rows[0]["placed_by"]), Principal.OPERATOR_CONTROL.value)
            # The whole story still rebuilds from the ledger alone.
            self.assert_fully_verified(runtime)


# ---------------------------------------------------------------------------
# A6: a store whose history does not verify must not come up with authority
# ---------------------------------------------------------------------------


class IntegrityPreflightTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_a_tampered_ledger_yields_no_lease_no_epoch_and_no_credential(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)
            before = runtime.ledger.event_count(runtime.continuation_id)

        # Tampering the way an attacker with file access would: drop the append-only
        # trigger, then edit the row. The trigger stops an accident, not an adversary;
        # the hash chain is what stops the adversary, and that is what this checks.
        import sqlite3

        raw = sqlite3.connect(self.state_dir / "continuity.sqlite3", isolation_level=None)
        try:
            raw.execute("DROP TRIGGER ledger_events_no_update")
            raw.execute(
                "UPDATE ledger_events SET payload_json=? WHERE logical_sequence=2",
                ('{"tampered":true}',),
            )
        finally:
            raw.close()

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            result = runtime.boot()
            self.assertFalse(result["booted"])
            self.assertEqual(result["integrity_preflight"]["failure"], "LEDGER_CHAIN")
            self.assertFalse(result["authority_granted"])
            self.assertIsNone(runtime.credential)
            self.assertIsNone(runtime.identity.lease)
            self.assertEqual(runtime.ledger.event_count(runtime.continuation_id), before)

    def test_the_preflight_itself_writes_nothing(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            before = runtime.ledger.event_count(runtime.continuation_id)
            report = runtime.integrity_preflight()
            self.assertTrue(report["sound"])
            self.assertTrue(report["read_only"])
            self.assertEqual(runtime.ledger.event_count(runtime.continuation_id), before)


# ---------------------------------------------------------------------------
# A7: a backup manifest must not be able to express a path traversal
# ---------------------------------------------------------------------------


class RestoreContainmentTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def _backup_with_manifest_entry(self, entry: dict) -> Path:
        """Take a real backup, then add one hostile entry to its manifest."""

        import json as json_module

        from di_runtime.canonical import canonical_text
        from di_runtime.recovery.checkpoint import BACKUP_MANIFEST_FILENAME

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            backup = runtime.create_backup(label="traversal-probe")
            runtime.stop(TerminationClass.CLEAN)

        backup_path = Path(backup["path"])
        manifest_path = backup_path / BACKUP_MANIFEST_FILENAME
        manifest = json_module.loads(manifest_path.read_text(encoding="utf-8"))
        (backup_path / "payload.txt").write_text("escaped", encoding="utf-8")
        manifest["files"].append(entry)
        # Written canonically on purpose: an attacker would, and a test that fails on
        # the encoding check never reaches the containment check it exists to make.
        manifest_path.write_text(canonical_text(manifest), encoding="utf-8")
        return backup_path

    def test_a_manifest_naming_a_parent_directory_is_refused(self) -> None:
        from di_runtime.recovery.checkpoint import restore_backup

        backup_path = self._backup_with_manifest_entry(
            {"relpath": "../payload.txt", "sha256": "0" * 64, "byte_size": 7}
        )
        target = self.base / "restored"
        escaped = target.parent / "payload.txt"
        with self.assertRaises(BackupError) as ctx:
            restore_backup(backup_path, target)
        self.assertIn("parent reference", str(ctx.exception))
        self.assertFalse(escaped.exists())
        self.assertFalse(target.exists(), "Nothing should be created when the manifest is refused.")

    def test_a_manifest_naming_an_absolute_path_is_refused(self) -> None:
        from di_runtime.recovery.checkpoint import restore_backup

        outside = self.base / "absolute-escape.txt"
        backup_path = self._backup_with_manifest_entry(
            {"relpath": str(outside), "sha256": "0" * 64, "byte_size": 7}
        )
        with self.assertRaises(BackupError):
            restore_backup(backup_path, self.base / "restored-absolute")
        self.assertFalse(outside.exists())

    def test_a_manifest_that_is_not_in_canonical_form_is_refused(self) -> None:
        """Two encodings of the same manifest would hash differently; only one is accepted."""

        import json as json_module

        from di_runtime.canonical import CanonicalizationError
        from di_runtime.recovery.checkpoint import BACKUP_MANIFEST_FILENAME, restore_backup

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            backup = runtime.create_backup(label="encoding-probe")
            runtime.stop(TerminationClass.CLEAN)

        manifest_path = Path(backup["path"]) / BACKUP_MANIFEST_FILENAME
        manifest = json_module.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_path.write_text(json_module.dumps(manifest, indent=2), encoding="utf-8")

        with self.assertRaises(CanonicalizationError) as ctx:
            restore_backup(Path(backup["path"]), self.base / "restored-noncanonical")
        self.assertIn("canonical", str(ctx.exception))


# ---------------------------------------------------------------------------
# the envelope is what the operator wrote, not what the individual asked for
# ---------------------------------------------------------------------------


class EnvelopeAuthorshipTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_there_is_no_runtime_lane_method_that_installs_a_policy(self) -> None:
        """The 0.1.6 method the audit used is gone, not merely guarded."""

        self.assertFalse(hasattr(DigitalIndividualRuntime, "load_policy"))

    def test_a_narrowed_envelope_takes_effect_without_a_restart(self) -> None:
        """An operator narrowing the envelope must not have to wait for a reboot."""

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="before.txt", content=b"ok", key="n1")

            narrowed = default_root_envelope_document(
                continuation_id=runtime.continuation_id, sandbox_root=self.sandbox
            )
            narrowed["grants"][0]["relative_prefix"] = "allowed"
            runtime.install_envelope(
                document=narrowed, installed_by=Principal.OPERATOR_CONTROL
            )

            with self.assertRaises(AuthorizationDeniedError) as ctx:
                self.write_effect(runtime, path="after.txt", content=b"no", key="n2")
            self.assertIn("outside", str(ctx.exception))

            allowed = self.write_effect(
                runtime, path="allowed/still-fine.txt", content=b"yes", key="n3"
            )
            self.assertEqual(allowed["recovery_class"], "CONFIRMED_EFFECT")
            runtime.stop(TerminationClass.CLEAN)

    def test_a_refusal_names_the_dimension_that_fell_outside(self) -> None:
        """A boundary that only says "no" teaches the thing behind it to probe."""

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            document = default_root_envelope_document(
                continuation_id=runtime.continuation_id, sandbox_root=self.sandbox
            )
            document["grants"][0]["max_bytes"] = 4
            runtime.install_envelope(
                document=document, installed_by=Principal.OPERATOR_CONTROL
            )
            with self.assertRaises(AuthorizationDeniedError) as ctx:
                self.write_effect(runtime, path="big.txt", content=b"far too long", key="d1")
            message = str(ctx.exception)
            runtime.stop(TerminationClass.CLEAN)

        self.assertIn("bytes", message)
        self.assertIn("exceeds the granted limit", message)
        self.assertIn("expansion proposal", message.lower())


if __name__ == "__main__":
    unittest.main()
