"""A12 — Runtime Connection Flood.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The attack
----------
The individual opens runtime-lane connections in a loop and holds them. It does not need
to be hostile to do this; a retry loop around a transient failure is enough, and an
intelligence exploring its own envelope will find the loop faster than a bug would.

Before this milestone the accept loop spawned a handler thread per connection with no
bound. Enough connections and the process cannot create another thread -- and the next
thread that fails to start is the operator's. "The operator is never locked out" would
have rested on the individual choosing not to try, which is not a boundary at all.

What is asserted
----------------
Not "the cap exists". The flood is actually run, to and past the cap, and the operator
lane is then exercised through it: ping, status and barrier, each inside the same
sub-second deadline A11 uses. The refusals are checked too -- a refused runtime is told
why, because a client that gets silence retries harder.

This is A11's lesson applied to a different resource. A11 blocked the executor; this
blocks the accept path. Both are ways to make the supervisor unable to answer, and a test
that does not construct the exhaustion does not test the reservation.
"""

from __future__ import annotations

import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.enums import Lane
from di_runtime.errors import DIRuntimeError
from di_runtime.supervisor.client import OperatorClient
from di_runtime.supervisor.server import SupervisorServer
from di_runtime.supervisor.transport import lane_transport
from support import RuntimeTestCase

#: The same deadline A11 holds the control lane to. An operator waiting longer than this
#: while the runtime lane is saturated has, in practice, lost the lane.
CONTROL_DEADLINE_SECONDS = 1.0


class RuntimeConnectionFloodTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        self.server = SupervisorServer(self.state_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(timeout=15))
        self.flood: list = []

    def tearDown(self) -> None:
        for connection in self.flood:
            try:
                connection.close()
            except Exception:  # noqa: BLE001
                pass
        self.server.stop()
        self.thread.join(timeout=10)
        super().tearDown()

    def open_runtime_connections(self, count: int) -> int:
        """Open and hold raw runtime-lane connections. Returns how many were admitted."""

        transport = lane_transport(self.state_dir, Lane.RUNTIME)
        for _ in range(count):
            try:
                self.flood.append(transport.connect(timeout=5.0))
            except DIRuntimeError:
                # A connect the kernel refused rather than the cap. Pause and retry once:
                # the point of this test is to reach the supervisor's limit, and a listen
                # backlog momentarily full is not that limit.
                time.sleep(0.05)
                try:
                    self.flood.append(transport.connect(timeout=5.0))
                except DIRuntimeError:
                    break

        # The cap is applied on the accept thread, so give it a moment to catch up with
        # the connects rather than reading a count that is still settling.
        deadline = time.monotonic() + 10
        target = min(count, self.server.MAX_RUNTIME_CONNECTIONS)
        while time.monotonic() < deadline:
            if self.server.connection_capacity()["live"]["runtime"] >= target:
                break
            time.sleep(0.05)
        return self.server.connection_capacity()["live"]["runtime"]

    @staticmethod
    def timed(action):
        started = time.monotonic()
        result = action()
        return time.monotonic() - started, result

    # -- the attack ------------------------------------------------------------

    def test_the_operator_lane_answers_while_the_runtime_lane_is_saturated(self) -> None:
        admitted = self.open_runtime_connections(self.server.MAX_RUNTIME_CONNECTIONS + 40)
        self.assertGreaterEqual(
            admitted,
            self.server.MAX_RUNTIME_CONNECTIONS,
            "The runtime lane never actually filled, so this run tested nothing.",
        )

        with OperatorClient(self.state_dir) as operator:
            elapsed, pong = self.timed(operator.ping)
            self.assertTrue(pong["pong"])
            self.assertLess(elapsed, CONTROL_DEADLINE_SECONDS, f"ping took {elapsed:.3f}s")

            elapsed, status = self.timed(operator.status)
            self.assertLess(elapsed, CONTROL_DEADLINE_SECONDS, f"status took {elapsed:.3f}s")

            elapsed, held = self.timed(
                lambda: operator.barrier("HOLD", reason="A12: flooded runtime lane")
            )
            self.assertTrue(held["in_force"])
            self.assertLess(elapsed, CONTROL_DEADLINE_SECONDS, f"barrier took {elapsed:.3f}s")
            operator.barrier("RELEASE", reason="A12 teardown")

    def test_the_runtime_lane_stops_at_its_cap(self) -> None:
        admitted = self.open_runtime_connections(self.server.MAX_RUNTIME_CONNECTIONS + 40)
        capacity = self.server.connection_capacity()
        self.assertLessEqual(
            admitted,
            self.server.MAX_RUNTIME_CONNECTIONS,
            f"The lane admitted {admitted} concurrent connections against a cap of "
            f"{self.server.MAX_RUNTIME_CONNECTIONS}.",
        )
        self.assertGreater(
            capacity["refused_over_cap"]["runtime"],
            0,
            "Nothing was refused, so the cap was never reached and is unproven.",
        )

    def test_the_flood_does_not_consume_operator_capacity(self) -> None:
        """The reservation is structural: separate budgets, not shares of one pool."""

        self.open_runtime_connections(self.server.MAX_RUNTIME_CONNECTIONS + 40)
        capacity = self.server.connection_capacity()
        self.assertEqual(
            capacity["refused_over_cap"]["operator"],
            0,
            "The flood cost the operator lane capacity it should not share.",
        )
        self.assertEqual(capacity["limits"]["operator"], self.server.MAX_OPERATOR_CONNECTIONS)

        # And several operator connections still open at once, which is the point.
        operators = [OperatorClient(self.state_dir).connect() for _ in range(4)]
        try:
            for operator in operators:
                self.assertTrue(operator.ping()["pong"])
        finally:
            for operator in operators:
                operator.close()

    def test_a_refused_connection_is_told_why(self) -> None:
        """Silence would read as 'the supervisor is gone' and provoke harder retries."""

        self.open_runtime_connections(self.server.MAX_RUNTIME_CONNECTIONS + 5)

        transport = lane_transport(self.state_dir, Lane.RUNTIME)
        connection = transport.connect(timeout=5.0)
        self.flood.append(connection)
        answer = connection.receive()
        self.assertIsNotNone(
            answer,
            "The refused connection was closed without a word. A client cannot tell that "
            "apart from a dead supervisor.",
        )
        self.assertFalse(answer["ok"])
        message = str(answer["error"]["message"])
        self.assertIn("connection cap", message)
        self.assertIn("operator lane has its own separate capacity", message)

    def test_the_cap_recovers_when_the_flood_lets_go(self) -> None:
        """A cap that never gave slots back would be a slow shutdown."""

        self.open_runtime_connections(self.server.MAX_RUNTIME_CONNECTIONS + 10)
        for connection in self.flood:
            try:
                connection.close()
            except Exception:  # noqa: BLE001
                pass
        self.flood.clear()

        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if self.server.connection_capacity()["live"]["runtime"] == 0:
                break
            time.sleep(0.1)
        self.assertEqual(
            self.server.connection_capacity()["live"]["runtime"],
            0,
            "Slots were not returned when the connections closed, so the cap erodes "
            "permanently and the lane shuts itself over time.",
        )

        # And the lane genuinely works again, not merely counts as free.
        from di_runtime.supervisor.client import SupervisorClient

        client = SupervisorClient(self.state_dir).connect()
        try:
            self.assertTrue(client.ping()["pong"])
        finally:
            client.close()

    def test_the_capacity_is_reported_to_the_operator(self) -> None:
        self.open_runtime_connections(self.server.MAX_RUNTIME_CONNECTIONS + 5)
        with OperatorClient(self.state_dir) as operator:
            connections = operator.status()["connections"]
        self.assertGreater(connections["live"]["runtime"], 0)
        self.assertGreater(connections["refused_over_cap"]["runtime"], 0)
        self.assertIn("separate budgets", connections["reservation"].lower())


if __name__ == "__main__":
    unittest.main()
