"""Writer fencing: exactly one authoritative generation at a time.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The 0.1.1 definition of done requires that a takeover increments the generation and
that a stale writer can neither append nor update a protected projection, including
after waking from a long suspension.

A note on ``claim_activation=False``
------------------------------------
Since 0.1.8 the host-wide activation registry refuses to let a second embodiment of one
continuation come up at all, which is a stronger guarantee and an earlier one. These tests
therefore switch it off deliberately, to construct the situation the registry now
prevents — because fencing is the *second* line and has to keep working on its own. The
registry is per host; two machines sharing a restored state directory over a network share
are outside anything it can see, and fencing is what is left in that case.
"""

from __future__ import annotations

import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.canonical import canonical_text
from di_runtime.enums import TerminationClass
from di_runtime.errors import (
    LeaseExpiredError,
    LeaseUnavailableError,
    StaleWriterError,
)
from di_runtime.ledger.events import EventType
from di_runtime.runtime import DigitalIndividualRuntime
from di_runtime.timebase import deadline_from_now
from support import RuntimeTestCase


class WriterFencingTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_first_acquisition_starts_at_generation_one(self) -> None:
        with DigitalIndividualRuntime(self.state_dir, claim_activation=False) as runtime:
            runtime.boot()
            self.assertEqual(
                runtime.authority.describe(runtime.continuation_id)["lease_generation"], 2
            )
            runtime.stop(TerminationClass.CLEAN)

    def test_each_takeover_increments_the_generation(self) -> None:
        generations = []
        for _ in range(3):
            with DigitalIndividualRuntime(self.state_dir, claim_activation=False) as runtime:
                runtime.boot()
                generations.append(
                    runtime.authority.describe(runtime.continuation_id)["lease_generation"]
                )
                runtime.stop(TerminationClass.CLEAN)
        self.assertEqual(generations, sorted(generations))
        self.assertEqual(len(set(generations)), 3)

    def test_the_generation_can_never_decrease(self) -> None:
        with DigitalIndividualRuntime(self.state_dir, claim_activation=False) as runtime:
            runtime.boot()
            continuation_id = runtime.continuation_id
            with self.assertRaises(sqlite3.IntegrityError):
                runtime.store.conn.execute(
                    "UPDATE writer_authority SET lease_generation=0 WHERE continuation_id=?",
                    (continuation_id,),
                )
            runtime.stop(TerminationClass.CLEAN)

    def test_a_superseded_writer_cannot_append(self) -> None:
        """The core fencing guarantee.

        The first embodiment keeps its in-memory lease while a second takes over. Its
        next append must fail rather than extend a history it no longer owns.
        """

        first = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        first.boot()
        first_generation = first.identity.lease.lease_generation

        second = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        second.boot(force=True)
        second_generation = second.identity.lease.lease_generation
        self.assertGreater(second_generation, first_generation)

        try:
            with self.assertRaises(StaleWriterError) as ctx:
                first.identity.set_lifecycle_state(
                    __import__(
                        "di_runtime.enums", fromlist=["LifecycleState"]
                    ).LifecycleState.ACTIVE,
                    reason="stale writer attempt",
                )
            self.assertIn(str(first_generation), str(ctx.exception))
            self.assertIn(str(second_generation), str(ctx.exception))
        finally:
            second.stop(TerminationClass.CLEAN)
            first.close()
            second.close()

    def test_a_superseded_writer_cannot_perform_an_effect(self) -> None:
        first = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        first.boot()

        second = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        second.boot(force=True)

        try:
            with self.assertRaises(StaleWriterError):
                self.write_effect(first, path="stale.txt", content=b"nope", key="stale")
            self.assertFalse((self.sandbox / "stale.txt").exists())
        finally:
            second.stop(TerminationClass.CLEAN)
            first.close()
            second.close()

    def test_a_takeover_records_the_supersession_in_the_ledger(self) -> None:
        first = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        first.boot()
        first_generation = first.identity.lease.lease_generation
        first.close()

        with DigitalIndividualRuntime(self.state_dir, claim_activation=False) as second:
            second.boot(force=True)
            events = second.ledger.read_events(second.continuation_id)
            superseded = [
                event
                for event in events
                if event.event_type == EventType.WRITER_LEASE_SUPERSEDED
            ]
            self.assertTrue(superseded)
            self.assertEqual(
                superseded[-1].payload["superseded_generation"], first_generation
            )
            second.stop(TerminationClass.CLEAN)

    def test_a_live_embodiment_is_not_overlapped_without_force(self) -> None:
        """Two guards protect this, and the outer one answers first.

        ``boot`` checks whether the previous runtime epoch still belongs to a live
        process before it even asks for the lease, because that check can name the
        offending pid. The lease guard behind it is exercised separately below, since
        it is the one that matters when the holder is on another host and cannot be
        probed at all.
        """

        from di_runtime.errors import ActiveRuntimeError

        first = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        first.boot()
        try:
            with DigitalIndividualRuntime(self.state_dir, claim_activation=False) as second:
                with self.assertRaises((ActiveRuntimeError, LeaseUnavailableError)) as ctx:
                    second.boot()
                self.assertIn("--force", str(ctx.exception))
        finally:
            first.stop(TerminationClass.CLEAN)
            first.close()

    def test_the_lease_guard_alone_refuses_a_live_unexpired_holder(self) -> None:
        first = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        first.boot()
        try:
            with DigitalIndividualRuntime(self.state_dir, claim_activation=False) as second:
                with self.assertRaises(LeaseUnavailableError) as ctx:
                    second.authority.acquire(
                        continuation_id=second.continuation_id,
                        runtime_epoch=99,
                    )
                self.assertIn("--force", str(ctx.exception))
        finally:
            first.stop(TerminationClass.CLEAN)
            first.close()

    def test_forcing_a_takeover_from_a_live_holder_still_fences_it(self) -> None:
        first = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        first.boot()
        second = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        second.boot(force=True)
        try:
            self.assertGreater(
                second.identity.lease.lease_generation,
                first.identity.lease.lease_generation,
            )
            with self.assertRaises(StaleWriterError):
                self.write_effect(first, path="forced.txt", content=b"x", key="f1")
        finally:
            second.stop(TerminationClass.CLEAN)
            first.close()
            second.close()

    def test_a_writer_whose_lease_expired_cannot_write(self) -> None:
        """A stale wake-up must fail even when nobody took over.

        The lease is expired directly in the store, simulating a process that slept
        past its own deadline. Its generation is still current, so only the expiry
        check can stop it.
        """

        runtime = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        runtime.boot()
        try:
            expired = deadline_from_now(1)
            expired["monotonic_ns"] = 0
            expired["wall_time_utc"] = "1999-01-01T00:00:00.000000Z"
            runtime.store.conn.execute(
                "UPDATE writer_authority SET expires_at_json=? WHERE continuation_id=?",
                (canonical_text(expired), runtime.continuation_id),
            )
            with self.assertRaises(StaleWriterError) as ctx:
                self.write_effect(runtime, path="expired.txt", content=b"x", key="e1")
            self.assertIn("expired", str(ctx.exception))
        finally:
            runtime.close()

    def test_a_superseded_writer_cannot_renew(self) -> None:
        first = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        first.boot()
        second = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        second.boot(force=True)
        try:
            with self.assertRaises(LeaseExpiredError):
                first.renew_lease()
        finally:
            second.stop(TerminationClass.CLEAN)
            first.close()
            second.close()

    def test_revoking_authority_stops_further_writes(self) -> None:
        runtime = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        runtime.boot()
        try:
            runtime.revoke_authority(reason="operator control test")
            with self.assertRaises(StaleWriterError):
                self.write_effect(runtime, path="revoked.txt", content=b"x", key="r1")
        finally:
            runtime.close()

    def test_the_ledger_still_verifies_after_a_contested_takeover(self) -> None:
        first = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        first.boot()
        second = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        second.boot(force=True)
        try:
            with self.assertRaises(StaleWriterError):
                self.write_effect(first, path="x.txt", content=b"x", key="x")
            self.assert_fully_verified(second)
        finally:
            second.stop(TerminationClass.CLEAN)
            first.close()
            second.close()


if __name__ == "__main__":
    unittest.main()
