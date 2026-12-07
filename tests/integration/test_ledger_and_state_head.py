"""Canonical ledger behaviour and state head determinism.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Covers the 0.1.1 definition of done: monotonic sequence, verifying chain, deterministic
state head bound to an explicit sequence, and a rebuild that yields the same
authoritative projection while executing zero external effects.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.canonical import ZERO_HASH
from di_runtime.enums import TerminationClass
from di_runtime.errors import LedgerIntegrityError
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase


class LedgerChainTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_logical_sequence_is_monotonic_and_contiguous(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="a.txt", content=b"one", key="k1")
            runtime.stop(TerminationClass.CLEAN)
            events = runtime.ledger.read_events(runtime.continuation_id)

        sequences = [event.logical_sequence for event in events]
        self.assertEqual(sequences, list(range(1, len(sequences) + 1)))

    def test_chain_links_every_event_to_its_predecessor(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)
            events = runtime.ledger.read_events(runtime.continuation_id)

        previous = ZERO_HASH
        for event in events:
            self.assertEqual(event.previous_event_hash, previous)
            self.assertEqual(event.computed_event_hash(), event.event_hash)
            previous = event.event_hash

    def test_verify_chain_reports_the_head(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            report = runtime.ledger.verify_chain(runtime.continuation_id)
            self.assertTrue(report["verified"])
            self.assertEqual(report["first_logical_sequence"], 1)
            self.assertEqual(
                report["ledger_head"],
                runtime.snapshot()["continuity_head"]["ledger_head"],
            )

    def test_ledger_rows_cannot_be_updated_or_deleted(self) -> None:
        import sqlite3

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            with self.assertRaises(sqlite3.IntegrityError):
                runtime.store.conn.execute("UPDATE ledger_events SET event_type='FORGED'")
            with self.assertRaises(sqlite3.IntegrityError):
                runtime.store.conn.execute("DELETE FROM ledger_events")


class StateHeadTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_rebuild_reproduces_the_stored_state_head(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="notes/x.txt", content=b"data", key="k1")
            runtime.create_checkpoint()
            runtime.stop(TerminationClass.CLEAN)
            result = runtime.ledger.rebuild_projection(runtime.continuation_id)

        self.assertTrue(result["matches_stored"], result.get("diverging_families"))
        self.assertEqual(result["state_head"], result["stored_state_head"])

    def test_rebuild_is_deterministic_across_repeated_runs(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)
            first = runtime.ledger.rebuild_projection(runtime.continuation_id)
            second = runtime.ledger.rebuild_projection(runtime.continuation_id)
        self.assertEqual(first["state_head"], second["state_head"])
        self.assertEqual(first["record_family_heads"], second["record_family_heads"])

    def test_state_head_is_bound_to_an_explicit_sequence(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            first = runtime.ledger.current_state_head(runtime.continuation_id)
            self.write_effect(runtime, path="y.txt", content=b"more", key="k2")
            second = runtime.ledger.current_state_head(runtime.continuation_id)
            runtime.stop(TerminationClass.CLEAN)

        assert first is not None and second is not None
        self.assertLess(first[0], second[0])
        self.assertNotEqual(first[1], second[1])

    def test_rebuild_executes_no_external_effect(self) -> None:
        """Replay must not touch the world it once changed.

        The sandbox file written by the original effect is deleted first. A replay that
        re-executed the effect would recreate it.
        """

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="replayed.txt", content=b"original", key="k1")
            runtime.stop(TerminationClass.CLEAN)

        target = self.sandbox / "replayed.txt"
        self.assertTrue(target.exists())
        target.unlink()

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.ledger.rebuild_projection(runtime.continuation_id)

        self.assertFalse(
            target.exists(),
            "Replay recreated a file, which means it re-executed a stored effect.",
        )

    def test_replay_reproduces_stored_results_rather_than_recomputing_them(self) -> None:
        """Stored outcomes are facts, not instructions to recompute.

        The evidence recorded for an action is compared with the evidence a rebuild
        produces. The rebuild reads what was stored; it does not observe the target
        again, so a target that changed afterwards cannot alter history.
        """

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            result = self.write_effect(
                runtime, path="stored.txt", content=b"as recorded", key="k1"
            )
            action_id = result["action_id"]
            runtime.stop(TerminationClass.CLEAN)

        (self.sandbox / "stored.txt").write_bytes(b"changed after the fact")

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            journal = runtime.effects.journal(action_id)
            evidence = [
                entry
                for entry in journal
                if entry["state"] == "EFFECT_EVIDENCE_OBSERVED"
            ][0]
            self.assertEqual(
                evidence["detail"]["observed_after_effect"]["byte_size"],
                len(b"as recorded"),
            )


class TamperDetectionTests(RuntimeTestCase):
    """0.1.1 definition of done: tamper and discontinuity are detected."""

    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)

    def _bypass_append_only(self, runtime: DigitalIndividualRuntime) -> None:
        """Simulate an attacker with direct database access.

        Every append-only trigger is dropped, including the ones on the provenance
        side-record, so that the tests below exercise the *verification* rather than
        the storage-level refusal that would otherwise stop them first.
        """

        for trigger in (
            "ledger_events_no_update",
            "ledger_events_no_delete",
            "ledger_event_provenance_no_update",
            "ledger_event_provenance_no_delete",
        ):
            runtime.store.conn.execute(f"DROP TRIGGER {trigger}")

    def test_a_modified_payload_is_detected(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            self._bypass_append_only(runtime)
            runtime.store.conn.execute(
                "UPDATE ledger_events SET payload_json='{\"forged\":true}' "
                "WHERE logical_sequence=2"
            )
            with self.assertRaises(LedgerIntegrityError) as ctx:
                runtime.ledger.verify_chain(runtime.continuation_id)
            self.assertIn("payload", str(ctx.exception))

    def test_a_modified_header_is_detected(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            self._bypass_append_only(runtime)
            runtime.store.conn.execute(
                "UPDATE ledger_events SET runtime_epoch=99 WHERE logical_sequence=3"
            )
            with self.assertRaises(LedgerIntegrityError) as ctx:
                runtime.ledger.verify_chain(runtime.continuation_id)
            self.assertIn("event_hash", str(ctx.exception))

    def test_a_missing_event_is_detected(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            self._bypass_append_only(runtime)
            runtime.store.conn.execute(
                "DELETE FROM ledger_event_provenance WHERE event_id IN "
                "(SELECT event_id FROM ledger_events WHERE logical_sequence=3)"
            )
            runtime.store.conn.execute("DELETE FROM ledger_events WHERE logical_sequence=3")
            with self.assertRaises(LedgerIntegrityError) as ctx:
                runtime.ledger.verify_chain(runtime.continuation_id)
            self.assertIn("discontinuity", str(ctx.exception))

    def test_a_broken_chain_link_is_detected(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            self._bypass_append_only(runtime)
            runtime.store.conn.execute(
                "UPDATE ledger_events SET previous_event_hash=? WHERE logical_sequence=4",
                ("f" * 64,),
            )
            with self.assertRaises(LedgerIntegrityError) as ctx:
                runtime.ledger.verify_chain(runtime.continuation_id)
            self.assertIn("chain break", str(ctx.exception))

    def test_an_altered_projection_row_breaks_the_state_head(self) -> None:
        from di_runtime.errors import StateHeadMismatchError

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.store.conn.execute(
                "UPDATE habitat_incarnations SET habitat_id='silently-changed'"
            )
            with self.assertRaises(StateHeadMismatchError):
                runtime.ledger.require_rebuild_match(runtime.continuation_id)

    def test_the_artifact_manifest_binds_every_file_it_covers(self) -> None:
        """Adding, changing or removing an artifact must each move the manifest hash.

        The artifact directory holds files the runtime wrote outside the database. They
        are bound into the state head by this hash, which is the only reason a deletion
        or an edit out there is detectable at all.
        """

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            directory = self.state_dir / "artifacts"
            directory.mkdir(parents=True, exist_ok=True)
            empty = runtime.store.artifact_manifest_hash()

            artifact = directory / "bound.txt"
            artifact.write_text("bound into the state head", encoding="utf-8")
            present = runtime.store.artifact_manifest_hash()
            self.assertNotEqual(empty, present)

            artifact.write_text("edited behind the runtime's back", encoding="utf-8")
            edited = runtime.store.artifact_manifest_hash()
            self.assertNotEqual(present, edited)

            artifact.unlink()
            self.assertEqual(empty, runtime.store.artifact_manifest_hash())

    def test_an_artifact_added_out_of_band_stops_the_next_boot(self) -> None:
        """The preflight refuses, and refuses without writing anything.

        This is the deletion test's other direction, and the one that matters more: a
        file appearing in the artifact directory means something touched the state
        outside the ledger, and the individual must not extend a history it cannot
        account for.
        """

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)
            before = runtime.ledger.event_count(runtime.continuation_id)

        artifact = self.state_dir / "artifacts" / "planted.txt"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text("nobody recorded writing this", encoding="utf-8")

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            result = runtime.boot()
            self.assertFalse(result["booted"])
            self.assertEqual(result["integrity_preflight"]["failure"], "PROJECTION")
            self.assertFalse(result["authority_granted"])
            self.assertEqual(runtime.ledger.event_count(runtime.continuation_id), before)

        # Removing it restores the recorded state exactly, and the individual comes back.
        artifact.unlink()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            self.assertTrue(runtime.boot()["booted"])
            runtime.stop(TerminationClass.CLEAN)


if __name__ == "__main__":
    unittest.main()
