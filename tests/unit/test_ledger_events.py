"""Ledger event construction and hashing.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).
"""

from __future__ import annotations

import unittest

from di_runtime.canonical import CanonicalizationError, ZERO_HASH, sha256_hex
from di_runtime.enums import parse_enum, TerminationClass
from di_runtime.ledger.events import (
    EventType,
    build_event,
    build_state_head_manifest,
    derive_event_id,
    derive_transaction_id,
)
from di_runtime.timebase import continuity_time


def _created_at(sequence: int = 1) -> dict:
    return continuity_time(runtime_epoch=1, logical_sequence=sequence, boot_id="test-boot")


class EventHashingTests(unittest.TestCase):
    def _event(self, payload: dict, *, sequence: int = 1, previous: str = ZERO_HASH):
        return build_event(
            event_type=EventType.LEDGER_INITIALIZED,
            continuation_id="cont-1",
            runtime_epoch=1,
            logical_sequence=sequence,
            transaction_id="txn-test",
            causal_parent_ids=[],
            previous_event_hash=previous,
            created_at=_created_at(sequence),
            payload=payload,
        )

    def test_payload_hash_is_the_canonical_digest_of_the_payload(self) -> None:
        payload = {"origin": "GENESIS", "n": 1}
        event = self._event(payload)
        self.assertEqual(event.payload_hash, sha256_hex(payload))
        self.assertEqual(event.computed_payload_hash(), event.payload_hash)

    def test_event_hash_covers_the_header_but_not_itself(self) -> None:
        event = self._event({"origin": "GENESIS"})
        self.assertEqual(event.computed_event_hash(), event.event_hash)
        self.assertNotIn("event_hash", event.header())
        self.assertNotIn("payload", event.header())

    def test_changing_the_payload_changes_the_event_hash(self) -> None:
        first = self._event({"origin": "GENESIS"})
        second = self._event({"origin": "FORK"})
        self.assertNotEqual(first.payload_hash, second.payload_hash)
        self.assertNotEqual(first.event_hash, second.event_hash)

    def test_changing_the_previous_hash_changes_the_event_hash(self) -> None:
        first = self._event({"origin": "GENESIS"})
        second = self._event({"origin": "GENESIS"}, previous="f" * 64)
        self.assertNotEqual(first.event_hash, second.event_hash)

    def test_event_id_is_derived_not_random(self) -> None:
        payload = {"origin": "GENESIS"}
        first = self._event(payload)
        second = self._event(payload)
        self.assertEqual(first.event_id, second.event_id)
        self.assertEqual(
            first.event_id,
            derive_event_id(
                continuation_id="cont-1",
                logical_sequence=1,
                payload_hash=first.payload_hash,
                previous_event_hash=ZERO_HASH,
            ),
        )

    def test_transaction_id_is_derived_not_random(self) -> None:
        self.assertEqual(
            derive_transaction_id("cont-1", 7, "boot"),
            derive_transaction_id("cont-1", 7, "boot"),
        )
        self.assertNotEqual(
            derive_transaction_id("cont-1", 7, "boot"),
            derive_transaction_id("cont-1", 7, "stop"),
        )

    def test_unknown_event_type_is_refused(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            build_event(
                event_type="INVENTED_EVENT",
                continuation_id="cont-1",
                runtime_epoch=1,
                logical_sequence=1,
                transaction_id="txn",
                causal_parent_ids=[],
                previous_event_hash=ZERO_HASH,
                created_at=_created_at(),
                payload={},
            )
        self.assertIn("INVENTED_EVENT", str(ctx.exception))

    def test_non_canonical_payload_fails_at_construction(self) -> None:
        with self.assertRaises(CanonicalizationError):
            self._event({"elapsed_seconds": 1.5})

    def test_serialization_format_is_declared_on_every_event(self) -> None:
        self.assertEqual(self._event({}).serialization_format, "DI-CANONICAL-JSON-1")


class StateHeadManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        # One timestamp, reused. The manifest is deterministic given its inputs; two
        # calls to the clock would be two different inputs.
        self.created_at = _created_at(12)

    def _manifest(self, **overrides):
        base = {
            "continuation_id": "cont-1",
            "through_logical_sequence": 12,
            "ledger_head": "a" * 64,
            "record_family_heads": {"identity_roots": "b" * 64},
            "artifact_manifest_hash": "c" * 64,
            "created_at": self.created_at,
        }
        base.update(overrides)
        return build_state_head_manifest(**base)

    def test_state_head_is_deterministic(self) -> None:
        self.assertEqual(self._manifest().state_head(), self._manifest().state_head())

    def test_state_head_is_bound_to_the_sequence(self) -> None:
        self.assertNotEqual(
            self._manifest().state_head(),
            self._manifest(through_logical_sequence=13).state_head(),
        )

    def test_state_head_changes_when_a_record_family_changes(self) -> None:
        self.assertNotEqual(
            self._manifest().state_head(),
            self._manifest(record_family_heads={"identity_roots": "d" * 64}).state_head(),
        )

    def test_state_head_changes_when_an_artifact_changes(self) -> None:
        self.assertNotEqual(
            self._manifest().state_head(),
            self._manifest(artifact_manifest_hash="e" * 64).state_head(),
        )


class EnumTests(unittest.TestCase):
    def test_unknown_enum_value_fails_explicitly(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            parse_enum(TerminationClass, "EXPLODED", field="termination_class")
        self.assertIn("EXPLODED", str(ctx.exception))
        self.assertIn("CLEAN", str(ctx.exception))

    def test_known_enum_value_parses(self) -> None:
        self.assertIs(
            parse_enum(TerminationClass, "CRASH", field="termination_class"),
            TerminationClass.CRASH,
        )


if __name__ == "__main__":
    unittest.main()
