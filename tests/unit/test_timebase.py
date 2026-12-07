"""Time primitives.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).
"""

from __future__ import annotations

import unittest

from di_runtime.canonical import canonical_text
from di_runtime.timebase import (
    DEADLINE_MONOTONIC,
    DEADLINE_WALL_FALLBACK,
    compare_monotonic_deadline,
    continuity_time,
    deadline_from_now,
    detect_boot_id,
    monotonic_ns,
    utc_now_iso,
)


class ContinuityTimeTests(unittest.TestCase):
    def test_continuity_time_is_canonical(self) -> None:
        value = continuity_time(runtime_epoch=3, logical_sequence=9, boot_id="boot-x")
        canonical_text(value)  # must not raise
        self.assertIsInstance(value["monotonic_ns"], int)
        self.assertEqual(value["runtime_epoch"], 3)
        self.assertEqual(value["logical_sequence"], 9)

    def test_no_float_reaches_a_hashed_record(self) -> None:
        value = continuity_time(runtime_epoch=1, logical_sequence=1, boot_id="boot-x")
        self.assertFalse(any(isinstance(entry, float) for entry in value.values()))

    def test_utc_timestamps_are_fixed_width_and_zulu(self) -> None:
        stamp = utc_now_iso()
        self.assertTrue(stamp.endswith("Z"))
        self.assertEqual(len(stamp), len("2026-01-01T00:00:00.000000Z"))


class DeadlineTests(unittest.TestCase):
    def test_same_boot_uses_the_monotonic_clock(self) -> None:
        boot_id = "not-weak-boot-id"
        expired, basis = compare_monotonic_deadline(
            deadline_monotonic_ns=monotonic_ns() + 10_000_000_000,
            deadline_boot_id=boot_id,
            deadline_wall_utc="1999-01-01T00:00:00.000000Z",
            current_boot_id=boot_id,
        )
        # The wall clock says long expired; the monotonic deadline says not yet. The
        # monotonic answer must win inside one boot.
        self.assertFalse(expired)
        self.assertEqual(basis, DEADLINE_MONOTONIC)

    def test_different_boot_falls_back_to_wall_clock_and_says_so(self) -> None:
        expired, basis = compare_monotonic_deadline(
            deadline_monotonic_ns=monotonic_ns() + 10_000_000_000,
            deadline_boot_id="boot-a",
            deadline_wall_utc="1999-01-01T00:00:00.000000Z",
            current_boot_id="boot-b",
        )
        self.assertTrue(expired)
        self.assertEqual(basis, DEADLINE_WALL_FALLBACK)

    def test_weak_boot_fingerprint_is_not_trusted_for_monotonic_comparison(self) -> None:
        weak = "weak-host-linux"
        _, basis = compare_monotonic_deadline(
            deadline_monotonic_ns=monotonic_ns() + 10_000_000_000,
            deadline_boot_id=weak,
            deadline_wall_utc="2999-01-01T00:00:00.000000Z",
            current_boot_id=weak,
        )
        self.assertEqual(basis, DEADLINE_WALL_FALLBACK)

    def test_expired_monotonic_deadline_is_detected(self) -> None:
        boot_id = detect_boot_id()
        expired, _ = compare_monotonic_deadline(
            deadline_monotonic_ns=monotonic_ns() - 1,
            deadline_boot_id=boot_id,
            deadline_wall_utc="1999-01-01T00:00:00.000000Z",
            current_boot_id=boot_id,
        )
        self.assertTrue(expired)

    def test_deadline_carries_both_clocks_and_is_canonical(self) -> None:
        deadline = deadline_from_now(30)
        canonical_text(deadline)
        self.assertIsInstance(deadline["monotonic_ns"], int)
        self.assertIn("wall_time_utc", deadline)
        self.assertIn("boot_id", deadline)

    def test_non_positive_deadline_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            deadline_from_now(0)


class BootIdTests(unittest.TestCase):
    def test_boot_id_is_stable_within_one_process(self) -> None:
        self.assertEqual(detect_boot_id(), detect_boot_id())

    def test_boot_id_is_never_a_process_identity(self) -> None:
        import os

        self.assertNotIn(str(os.getpid()), detect_boot_id())


if __name__ == "__main__":
    unittest.main()
