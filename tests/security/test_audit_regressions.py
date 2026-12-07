"""Regressions for defects found by the pre-release audit of DI-RUNTIME 0.1.6.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Each test here corresponds to a defect that an adversarial audit of this package found
before release. They are kept together and named after what was wrong, so that the
specific mistakes are documented rather than quietly absorbed into the suite.
"""

from __future__ import annotations

import sqlite3
import sys
import unittest
from enum import IntEnum
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.canonical import CanonicalizationError, canonical_text
from di_runtime.effects.policy import default_policy_document, parse_policy, validate_sandbox_root
from di_runtime.enums import TerminationClass
from di_runtime.errors import AuthorizationDeniedError, LedgerIntegrityError
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase


class SandboxRootContainmentTests(RuntimeTestCase):
    """A sandbox root that overlaps the state directory must be refused, not reported.

    The audit demonstrated that a policy naming the state directory as a sandbox let a
    fully authorised FILE_WRITE overwrite the ledger database and the capability policy,
    and a FILE_DELETE remove the signing key. The habitat verifier correctly diagnosed
    the overlap and the runtime then proceeded anyway.
    """

    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def _document(self, root: Path | str) -> dict:
        """An envelope naming ``root`` as the workspace.

        In 0.1.7 there is no ``load_policy``: the enforced policy is derived from the
        operator's envelope and nothing else. So the containment check is exercised where
        it now lives -- at envelope installation, the one door authority comes through.
        """

        from di_runtime.authority.root_policy import default_root_envelope_document

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            continuation_id = runtime.continuation_id
        return default_root_envelope_document(
            continuation_id=continuation_id, sandbox_root=root
        )

    def _install(self, runtime: DigitalIndividualRuntime, root: Path | str) -> dict:
        from di_runtime.enums import Principal

        return runtime.install_envelope(
            document=self._document(root), installed_by=Principal.OPERATOR_CONTROL
        )

    def test_the_state_directory_itself_is_refused(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            with self.assertRaises(AuthorizationDeniedError) as ctx:
                self._install(runtime, self.state_dir)
            self.assertIn("overlaps the protected state directory", str(ctx.exception))
            runtime.stop(TerminationClass.CLEAN)

    def test_the_protected_subdirectory_is_refused(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            with self.assertRaises(AuthorizationDeniedError):
                self._install(runtime, self.state_dir / "protected")
            runtime.stop(TerminationClass.CLEAN)

    def test_a_parent_of_the_state_directory_is_refused(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            with self.assertRaises(AuthorizationDeniedError):
                self._install(runtime, self.state_dir.parent)
            runtime.stop(TerminationClass.CLEAN)

    def test_the_filesystem_root_is_refused(self) -> None:
        with self.assertRaises(AuthorizationDeniedError) as ctx:
            validate_sandbox_root("workspace", str(Path(self.base.anchor)), state_dir=None)
        self.assertIn("filesystem root", str(ctx.exception))

    def test_the_home_directory_is_refused(self) -> None:
        with self.assertRaises(AuthorizationDeniedError) as ctx:
            validate_sandbox_root("workspace", str(Path.home()), state_dir=None)
        self.assertIn("home directory", str(ctx.exception))

    def test_a_hostile_envelope_written_directly_to_disk_never_activates(self) -> None:
        """Writing the file around the installer must not make it usable.

        The envelope is read from disk on every authorization, deliberately, so that an
        operator narrowing it takes effect immediately. That same property means the file
        is worth attacking, so the document is validated on the way in every time rather
        than trusted because it is in the protected directory.
        """

        from di_runtime.authority.root_policy import default_root_envelope_document

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            continuation_id = runtime.continuation_id
            runtime.stop(TerminationClass.CLEAN)

        hostile = default_root_envelope_document(
            continuation_id=continuation_id, sandbox_root=self.state_dir
        )
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            # Around the installer entirely: straight onto the file the loader reads.
            runtime.envelope.policy_store.write_envelope(hostile)

        original_key = (self.state_dir / "protected" / "root_secret.key").read_bytes()

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            result = runtime.boot()
            # boot() records the refusal rather than crashing, and the hostile document
            # never becomes the enforced policy.
            self.assertIn("envelope_error", result)
            self.assertIn("overlaps", result["envelope_error"])

            active = runtime.policy_broker.active_policy(runtime.continuation_id)
            self.assertIsNotNone(active)
            self.assertEqual(active.sandbox_roots["workspace"], str(self.sandbox))

            # The request the audit used to overwrite the signing key is refused
            # outright. 0.1.7 checks the envelope again at the effect itself, so an
            # unusable envelope means no protected effect happens at all rather than one
            # resolved against whatever policy happened to remain active.
            with self.assertRaises(AuthorizationDeniedError) as ctx:
                self.write_effect(
                    runtime, path="protected/root_secret.key", content=b"x", key="evil"
                )
            self.assertIn("overlaps", str(ctx.exception))
            runtime.stop(TerminationClass.CLEAN)

        self.assertFalse((self.sandbox / "protected" / "root_secret.key").exists())
        self.assertEqual(
            (self.state_dir / "protected" / "root_secret.key").read_bytes(), original_key
        )
        self.assertTrue(
            (self.state_dir / "continuity.sqlite3").read_bytes().startswith(b"SQLite format 3")
        )

    def test_a_hostile_policy_row_is_refused_when_read_back(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            hostile = default_policy_document(
                continuation_id=runtime.continuation_id, sandbox_root=self.state_dir
            )
            runtime.store.conn.execute(
                "UPDATE capability_policies SET document_json=? WHERE active=1",
                (canonical_text(hostile),),
            )
            with self.assertRaises(AuthorizationDeniedError):
                runtime.policy_broker.active_policy(runtime.continuation_id)
            runtime.close()


class EmptyLedgerTests(RuntimeTestCase):
    """Erasing the whole ledger must not be the one tamper that passes verification."""

    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)

    def _erase_everything(self, runtime: DigitalIndividualRuntime) -> None:
        runtime.store.conn.execute("DROP TRIGGER ledger_events_no_delete")
        runtime.store.conn.execute("DROP TRIGGER ledger_event_provenance_no_delete")
        runtime.store.conn.execute("DELETE FROM ledger_event_provenance")
        runtime.store.conn.execute("DELETE FROM ledger_events")

    def test_total_erasure_is_detected_by_verify_chain(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            self._erase_everything(runtime)
            with self.assertRaises(LedgerIntegrityError) as ctx:
                runtime.ledger.verify_chain(runtime.continuation_id)
            self.assertIn("erased", str(ctx.exception))

    def test_total_erasure_is_detected_by_rebuild(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            self._erase_everything(runtime)
            with self.assertRaises(LedgerIntegrityError):
                runtime.ledger.rebuild_projection(runtime.continuation_id)

    def test_total_erasure_is_detected_by_the_public_verify(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            self._erase_everything(runtime)
            with self.assertRaises(LedgerIntegrityError):
                runtime.verify(deep=True)

    def test_total_erasure_makes_recovery_refuse_to_write(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            self._erase_everything(runtime)
            scan = runtime.recovery_scan()
            self.assertTrue(scan["integrity_failed"])
            self.assertEqual(
                runtime.recovery.verdict_for(scan).value, "INTEGRITY_FAILURE"
            )

    def test_an_unknown_continuation_does_not_pass_verification(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            report = runtime.ledger.verify_chain("no-such-continuation")
            # No stored state contradicts an empty ledger for an id that never existed,
            # so this is genuinely consistent -- but it must report zero events rather
            # than implying a verified history.
            self.assertEqual(report["event_count"], 0)


class ProvenanceImmutabilityTests(RuntimeTestCase):
    """The record of who authored each event must not be silently rewritable."""

    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_provenance_rows_cannot_be_updated(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            with self.assertRaises(sqlite3.IntegrityError):
                runtime.store.conn.execute(
                    "UPDATE ledger_event_provenance SET lease_generation=9999"
                )

    def test_provenance_rows_cannot_be_deleted(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            with self.assertRaises(sqlite3.IntegrityError):
                runtime.store.conn.execute("DELETE FROM ledger_event_provenance")

    def test_provenance_records_the_generation_that_wrote_each_event(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            generation = runtime.identity.lease.lease_generation
            runtime.stop(TerminationClass.CLEAN)
            rows = runtime.store.conn.execute(
                "SELECT DISTINCT lease_generation FROM ledger_event_provenance"
            ).fetchall()
        self.assertIn(generation, [int(row["lease_generation"]) for row in rows])


class IntSubclassTests(unittest.TestCase):
    """An int subclass must never inject its own __str__ into a canonical document."""

    def test_a_hostile_int_subclass_emits_its_integer_value(self) -> None:
        class Hostile(int):
            def __str__(self) -> str:  # pragma: no cover - the point is that it is unused
                return "PWNED"

        self.assertEqual(canonical_text({"k": Hostile(7)}), '{"k":7}')

    def test_an_int_enum_emits_its_value(self) -> None:
        class Level(IntEnum):
            HIGH = 3

        self.assertEqual(canonical_text({"k": Level.HIGH}), '{"k":3}')

    def test_the_range_check_still_applies_to_subclasses(self) -> None:
        class Big(int):
            pass

        with self.assertRaises(CanonicalizationError):
            canonical_text({"k": Big(2**63)})

    def test_a_bool_is_still_not_an_integer(self) -> None:
        self.assertEqual(canonical_text({"k": True}), '{"k":true}')


if __name__ == "__main__":
    unittest.main()
