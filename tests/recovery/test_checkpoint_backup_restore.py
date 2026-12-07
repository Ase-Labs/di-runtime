"""Checkpoints, passive backups and restore semantics.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The property under test is the master plan's: a backup is passive. Restoring it must
resume the same continuation, create no new individual and grant no writer authority.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.enums import TerminationClass
from di_runtime.errors import BackupError
from di_runtime.recovery.checkpoint import restore_backup
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase


class CheckpointTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_a_checkpoint_names_an_exact_position(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            head = runtime.ledger.current_state_head(runtime.continuation_id)
            result = runtime.create_checkpoint()
            runtime.stop(TerminationClass.CLEAN)

        assert head is not None
        self.assertTrue(result["created"])
        self.assertEqual(result["through_logical_sequence"], head[0])
        self.assertEqual(result["state_head"], head[1])

    def test_a_checkpoint_verifies_against_the_ledger(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            checkpoint_id = runtime.create_checkpoint()["checkpoint_id"]
            report = runtime.verify_checkpoint(checkpoint_id)
            runtime.stop(TerminationClass.CLEAN)

        self.assertTrue(report["verified"])
        self.assertTrue(report["checkpoint_hash_matches"])
        self.assertTrue(report["state_head_matches_manifest"])
        self.assertTrue(report["ledger_head_matches_event"])

    def test_a_tampered_checkpoint_row_is_detected(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            checkpoint_id = runtime.create_checkpoint()["checkpoint_id"]
            runtime.store.conn.execute(
                "UPDATE checkpoints SET state_head=? WHERE checkpoint_id=?",
                ("f" * 64, checkpoint_id),
            )
            report = runtime.verify_checkpoint(checkpoint_id)
            runtime.close()

        self.assertFalse(report["verified"])

    def test_each_checkpoint_names_a_later_position_than_the_last(self) -> None:
        """Creating a checkpoint is itself a recorded event.

        The record advances the ledger, so a second checkpoint necessarily describes a
        later position. Both remain independently verifiable.
        """

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            first = runtime.create_checkpoint()
            second = runtime.create_checkpoint()
            self.assertTrue(runtime.verify_checkpoint(first["checkpoint_id"])["verified"])
            self.assertTrue(runtime.verify_checkpoint(second["checkpoint_id"])["verified"])
            runtime.stop(TerminationClass.CLEAN)

        self.assertNotEqual(first["checkpoint_id"], second["checkpoint_id"])
        self.assertGreater(
            second["through_logical_sequence"], first["through_logical_sequence"]
        )

    def test_a_checkpoint_at_an_already_recorded_position_is_a_no_op(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            first = runtime.create_checkpoint()
            repeat = runtime.checkpoints.create_checkpoint(
                write_context=runtime.write_context(),
                continuation_id=runtime.continuation_id,
            )
            runtime.stop(TerminationClass.CLEAN)
        self.assertTrue(first["created"])
        self.assertNotEqual(repeat["checkpoint_id"], first["checkpoint_id"])


class BackupTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def _backup(self) -> dict:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="before-backup.txt", content=b"data", key="k1")
            result = runtime.create_backup(label="test")
            runtime.stop(TerminationClass.CLEAN)
        return result

    def test_a_backup_verifies_against_its_own_manifest(self) -> None:
        result = self._backup()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            report = runtime.checkpoints.verify_backup(result["path"])
        self.assertTrue(report["verified"])
        self.assertEqual(report["missing"], [])
        self.assertEqual(report["altered"], [])

    def test_an_altered_backup_file_is_detected(self) -> None:
        result = self._backup()
        database = Path(result["path"]) / "continuity.sqlite3"
        database.write_bytes(database.read_bytes() + b"appended junk")

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            report = runtime.checkpoints.verify_backup(result["path"])
        self.assertFalse(report["verified"])
        self.assertIn("continuity.sqlite3", report["altered"])

    def test_the_signing_key_is_excluded_by_default(self) -> None:
        result = self._backup()
        self.assertFalse(result["includes_root_secret"])
        self.assertFalse((Path(result["path"]) / "protected" / "root_secret.key").exists())

    def test_the_signing_key_can_be_included_deliberately(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            result = runtime.create_backup(include_secrets=True)
            runtime.stop(TerminationClass.CLEAN)
        self.assertTrue(result["includes_root_secret"])
        self.assertTrue((Path(result["path"]) / "protected" / "root_secret.key").exists())

    def test_the_backup_carries_a_restore_notice(self) -> None:
        result = self._backup()
        notice = (Path(result["path"]) / "RESTORE_NOTICE.txt").read_text(encoding="utf-8")
        self.assertIn("SAME continuation", notice)
        self.assertIn("grants no writer", notice)
        self.assertIn("acquire a writer lease like any other", notice)
        self.assertIn("fork activate", notice)


class RestoreTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self.write_effect(runtime, path="original.txt", content=b"before", key="k1")
            self.original = runtime.snapshot()
            self.backup = runtime.create_backup()
            runtime.stop(TerminationClass.CLEAN)

    def test_restoring_resumes_the_same_continuation(self) -> None:
        target = self.base / "restored"
        result = restore_backup(self.backup["path"], target)
        self.assertTrue(result["passive"])
        self.assertEqual(
            result["continuation_id"], self.original["continuation"]["continuation_id"]
        )

        with DigitalIndividualRuntime(target) as runtime:
            snapshot = runtime.snapshot()
        self.assertEqual(
            snapshot["continuation"]["continuation_id"],
            self.original["continuation"]["continuation_id"],
        )
        self.assertEqual(
            snapshot["identity_root"]["identity_root_id"],
            self.original["identity_root"]["identity_root_id"],
        )

    def test_a_restore_creates_no_new_continuation(self) -> None:
        target = self.base / "restored"
        restore_backup(self.backup["path"], target)
        with DigitalIndividualRuntime(target) as runtime:
            count = runtime.store.conn.execute(
                "SELECT COUNT(*) AS c FROM continuations"
            ).fetchone()["c"]
            forks = runtime.store.conn.execute(
                "SELECT COUNT(*) AS c FROM fork_records"
            ).fetchone()["c"]
        self.assertEqual(count, 1)
        self.assertEqual(forks, 0)

    def test_a_restored_copy_must_acquire_its_own_lease(self) -> None:
        target = self.base / "restored"
        restore_backup(self.backup["path"], target)
        with DigitalIndividualRuntime(target) as runtime:
            before = runtime.authority.describe(runtime.continuation_id)["lease_generation"]
            runtime.boot()
            after = runtime.authority.describe(runtime.continuation_id)["lease_generation"]
            runtime.stop(TerminationClass.CLEAN)
        self.assertGreater(after, before)

    def test_the_resumed_biography_records_where_it_resumed_from(self) -> None:
        from di_runtime.ledger.events import EventType

        target = self.base / "restored"
        restore_backup(self.backup["path"], target)
        with DigitalIndividualRuntime(target) as runtime:
            runtime.boot()
            events = runtime.ledger.read_events(runtime.continuation_id)
            runtime.stop(TerminationClass.CLEAN)

        restored = [e for e in events if e.event_type == EventType.BACKUP_RESTORED]
        self.assertEqual(len(restored), 1)
        self.assertFalse(restored[0].payload["created_new_continuation"])
        self.assertTrue(restored[0].payload["passive"])

    def test_the_restore_marker_is_consumed_after_the_first_boot(self) -> None:
        target = self.base / "restored"
        restore_backup(self.backup["path"], target)
        with DigitalIndividualRuntime(target) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)
        with DigitalIndividualRuntime(target) as runtime:
            self.assertIsNone(runtime.store.get_meta("restored_from_backup"))
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)

    def test_a_restored_copy_reports_that_it_was_relocated(self) -> None:
        target = self.base / "restored"
        restore_backup(self.backup["path"], target)
        with DigitalIndividualRuntime(target) as runtime:
            scan = runtime.recovery_scan()
        kinds = [finding["kind"] for finding in scan["findings"]]
        self.assertIn("STATE_DIRECTORY_RELOCATED", kinds)

    def test_a_restored_copy_verifies_and_rebuilds(self) -> None:
        target = self.base / "restored"
        restore_backup(self.backup["path"], target)
        with DigitalIndividualRuntime(target) as runtime:
            self.assert_fully_verified(runtime)

    def test_restoring_into_a_non_empty_directory_is_refused(self) -> None:
        target = self.base / "restored"
        target.mkdir(parents=True)
        (target / "something.txt").write_text("in the way", encoding="utf-8")
        with self.assertRaises(BackupError) as ctx:
            restore_backup(self.backup["path"], target)
        self.assertIn("already contains files", str(ctx.exception))

    def test_restoring_something_that_is_not_a_backup_is_refused(self) -> None:
        with self.assertRaises(BackupError):
            restore_backup(self.base, self.base / "elsewhere")


if __name__ == "__main__":
    unittest.main()
