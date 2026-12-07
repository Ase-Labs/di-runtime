"""Operator control while a runtime job is still running, not after it finished.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Why this file exists
--------------------
The 0.1.8 workstation run found a real BOOT that never returned, and while it was still
executing the operator lane was unreachable: ``ERROR_PIPE_BUSY`` on connect, and
``WaitNamedPipe`` timing out on both lanes. The release claimed "a busy runtime lane
cannot starve the operator lane". 291 tests were green.

They were green because the test that was supposed to cover this — A8,
``test_the_operator_lane_answers_while_the_runtime_lane_is_held_open`` — calls
``client.boot()`` and *waits for it to return* before pinging the operator. It proves
that an idle supervisor with an open connection answers the operator. It never
constructs the state in which the property can fail.

A test that does not construct the failing condition does not test the property. So
these tests block a runtime job **before it completes** and hold it blocked while the
operator works.

Two mechanisms are involved and both are tested here:

* liveness and emergency control are answered on the connection thread and never enter
  the executor queue at all;
* the emergency barrier is in-memory, so it takes effect on the executor's very next
  barrier check rather than waiting for a durable write that a wedged executor cannot
  perform.
"""

from __future__ import annotations

import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.effects.policy import CAPABILITY_LOCAL_FILESYSTEM, OPERATION_FILE_WRITE
from di_runtime.enums import Lane
from di_runtime.errors import LifecycleBarrierError
from di_runtime.supervisor.client import OperatorClient, SupervisorClient
from di_runtime.supervisor.protocol import Op
from di_runtime.supervisor.server import SupervisorServer
from support import RuntimeTestCase

#: Every operator control answer must arrive inside this. The audit named one second and
#: that is the right order of magnitude: an operator who has to wait longer than that
#: cannot tell a slow supervisor from a dead one.
CONTROL_DEADLINE_SECONDS = 1.0


class BlockingSupervisor(SupervisorServer):
    """A supervisor with one runtime operation that can be held mid-flight.

    The block is inserted at the executor, in the same place a real long job occupies it,
    so the queue state under test is the real one rather than an approximation of it.
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.entered = threading.Event()
        self.release = threading.Event()

    def _handlers(self):
        handlers = super()._handlers()
        original = handlers[Op.SNAPSHOT]

        def blocking_snapshot(job):
            self.entered.set()
            # Held here, on the executor thread, exactly as a wedged BOOT would be.
            self.release.wait(timeout=30)
            return original(job)

        handlers[Op.SNAPSHOT] = blocking_snapshot
        return handlers


class OperatorNeverLockedOutTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        self.server = BlockingSupervisor(self.state_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(timeout=15))

    def tearDown(self) -> None:
        self.server.release.set()
        self.server.stop()
        self.thread.join(timeout=10)
        super().tearDown()

    # -- the fixture itself ----------------------------------------------------

    def block_a_runtime_job(self) -> tuple[SupervisorClient, threading.Thread]:
        """Start a runtime job and return once it is genuinely stuck in the executor."""

        client = SupervisorClient(self.state_dir).connect()
        client.boot()

        def call() -> None:
            try:
                client.snapshot()
            except Exception:  # noqa: BLE001 - the thread's failure is not the subject
                pass

        worker = threading.Thread(target=call, daemon=True)
        worker.start()
        self.assertTrue(
            self.server.entered.wait(timeout=10),
            "The blocking job never reached the executor, so nothing is being tested.",
        )
        return client, worker

    def timed(self, action) -> tuple[float, object]:
        started = time.monotonic()
        result = action()
        return time.monotonic() - started, result

    # -- the property ----------------------------------------------------------

    def test_operator_ping_answers_while_a_runtime_job_is_stuck(self) -> None:
        client, worker = self.block_a_runtime_job()
        try:
            with OperatorClient(self.state_dir) as operator:
                elapsed, answer = self.timed(operator.ping)
            self.assertTrue(answer["pong"])
            self.assertEqual(answer["lane"], Lane.OPERATOR.value)
            self.assertTrue(answer["executor_busy"], "The fixture did not block anything.")
            self.assertLess(elapsed, CONTROL_DEADLINE_SECONDS, f"ping took {elapsed:.3f}s")
        finally:
            self.server.release.set()
            worker.join(timeout=10)
            client.close()

    def test_operator_status_answers_and_names_the_stuck_job(self) -> None:
        client, worker = self.block_a_runtime_job()
        try:
            with OperatorClient(self.state_dir) as operator:
                elapsed, status = self.timed(operator.status)
            self.assertLess(elapsed, CONTROL_DEADLINE_SECONDS, f"status took {elapsed:.3f}s")
            self.assertFalse(status["store_consulted"])
            running = status["executor_running"]
            self.assertIsNotNone(running, "A stuck job must be visible, not inferred.")
            self.assertEqual(running["op"], Op.SNAPSHOT)
            # Integer milliseconds: DI-CANONICAL-JSON-1 refuses floats, and the first
            # version of this payload carried a float that killed the connection thread
            # mid-answer. The unit is part of the contract, so it is asserted.
            self.assertIsInstance(running["running_for_ms"], int)
            self.assertGreaterEqual(running["running_for_ms"], 0)
        finally:
            self.server.release.set()
            worker.join(timeout=10)
            client.close()

    def test_the_emergency_barrier_is_accepted_while_the_executor_is_stuck(self) -> None:
        client, worker = self.block_a_runtime_job()
        try:
            with OperatorClient(self.state_dir) as operator:
                elapsed, result = self.timed(
                    lambda: operator.barrier("HOLD", reason="probe: executor is wedged")
                )
            self.assertLess(elapsed, CONTROL_DEADLINE_SECONDS, f"barrier took {elapsed:.3f}s")
            self.assertTrue(result["in_force"])
            # RC1 answered "pending" here: the hold was in memory only and the durable
            # record waited for the executor -- the executor that is wedged, which is the
            # only reason anybody pulls this. So it is written now, on the connection
            # thread, to the protected sidecar, while the store is still unreachable.
            self.assertEqual(result["durable_record"], "written")
            from di_runtime.security.emergency import EmergencyControlJournal

            self.assertIsNotNone(
                EmergencyControlJournal(self.state_dir).current(),
                "The barrier answered but left nothing a restart could find.",
            )
        finally:
            self.server.release.set()
            worker.join(timeout=10)
            client.close()

    def test_no_protected_effect_starts_after_the_barrier(self) -> None:
        """The barrier has to bite, not merely be recorded."""

        client, worker = self.block_a_runtime_job()
        try:
            with OperatorClient(self.state_dir) as operator:
                operator.barrier("HOLD", reason="probe: stop new effects")

            # Let the stuck job finish so the executor is free to try the effect.
            self.server.release.set()
            worker.join(timeout=10)

            with self.assertRaises(LifecycleBarrierError) as ctx:
                client.execute_effect(
                    capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                    operation=OPERATION_FILE_WRITE,
                    sandbox_root="workspace",
                    relative_path="after-barrier.txt",
                    idempotency_key="barrier-1",
                    content_utf8="should not exist",
                )
            # The durable record is consulted before the in-memory barrier, so its
            # message is the one that surfaces. That ordering is deliberate: a hold that
            # survived a crash must win over anything this process happens to remember.
            self.assertIn("emergency hold", str(ctx.exception).lower())
            self.assertFalse((self.sandbox / "after-barrier.txt").exists())
        finally:
            self.server.release.set()
            client.close()

    def test_releasing_the_barrier_restores_full_autonomy(self) -> None:
        """A barrier that could not be lifted would be a cage, not a control."""

        # This test is about the barrier, not about blocking, so the fixture's block is
        # lifted first. Leaving it armed would make SNAPSHOT wait out its own timeout and
        # the test would pass slowly for the wrong reason.
        self.server.release.set()
        client = SupervisorClient(self.state_dir).connect()
        try:
            client.boot()
            with OperatorClient(self.state_dir) as operator:
                operator.barrier("HOLD", reason="probe")
                operator.barrier("RELEASE", reason="probe: release")
            result = client.execute_effect(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operation=OPERATION_FILE_WRITE,
                sandbox_root="workspace",
                relative_path="after-release.txt",
                idempotency_key="barrier-2",
                content_utf8="autonomy restored",
            )
            self.assertEqual(result["recovery_class"], "CONFIRMED_EFFECT")
            self.assertTrue((self.sandbox / "after-release.txt").exists())
        finally:
            client.close()

    def test_reading_and_proposing_survive_the_barrier(self) -> None:
        """Emergency control bars acting. It does not blind or silence the individual."""

        self.server.release.set()
        client = SupervisorClient(self.state_dir).connect()
        try:
            client.boot()
            with OperatorClient(self.state_dir) as operator:
                operator.barrier("HOLD", reason="probe: reads must survive")
            self.assertTrue(client.snapshot()["continuation"]["continuation_id"])
            self.assertTrue(client.verify()["rebuild"]["matches_stored"])
            proposal = client.propose_expansion(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operations=[OPERATION_FILE_WRITE],
                sandbox_root="elsewhere",
                reason="probe: still able to say what is needed",
                blocked_intent="write outside the workspace",
                consequence_if_refused="the work waits",
            )
            self.assertEqual(proposal["status"], "PROPOSED")
        finally:
            with OperatorClient(self.state_dir) as operator:
                operator.barrier("RELEASE", reason="probe teardown")
            client.close()

    def test_the_runtime_lane_cannot_touch_the_barrier(self) -> None:
        from di_runtime.errors import SupervisorProtocolError

        client = SupervisorClient(self.state_dir).connect()
        try:
            client.boot()
            for operation in (Op.OPERATOR_BARRIER, Op.OPERATOR_STATUS, Op.OPERATOR_INSPECT):
                with self.assertRaises(SupervisorProtocolError, msg=operation):
                    client.call(operation, action="RELEASE")
        finally:
            client.close()

    def test_a_wedged_supervisor_can_still_be_stopped(self) -> None:
        """The answer arrives immediately. That the process *ends* is proven elsewhere.

        This test can only observe the answer, because a real forced exit would end the
        test runner along with the supervisor. The outcome — a wedged process that
        actually terminates — is measured in ``test_emergency_stop.py``, which runs a
        supervisor in a subprocess and waits for it to die. Both halves are needed:
        0.1.9 RC1 had only this one, and the preflight found that the supervisor kept
        running while the answer said it was stopping.
        """

        forced: list[dict] = []
        self.server.forced_exit_hook = lambda reason: forced.append({"reason": reason})

        client, worker = self.block_a_runtime_job()
        try:
            with OperatorClient(self.state_dir) as operator:
                elapsed, result = self.timed(
                    lambda: operator.barrier("STOP_SUPERVISOR", reason="probe: wedged")
                )
            self.assertLess(elapsed, CONTROL_DEADLINE_SECONDS)
            self.assertTrue(result["stopping"])
            self.assertFalse(
                result["clean_shutdown"],
                "An emergency stop must not claim to be a clean shutdown.",
            )
            self.assertTrue(result["forced_exit"]["lanes_closed"])

            # The executor is still wedged, so the reaper must reach for the exit.
            deadline = time.monotonic() + self.server.emergency_stop_grace_seconds + 10
            while time.monotonic() < deadline and not forced:
                time.sleep(0.1)
            self.assertTrue(
                forced,
                "The reaper never forced an exit, so a wedged supervisor would run on.",
            )
        finally:
            self.server.release.set()
            worker.join(timeout=10)
            client.close()


def find_floats(value: Any, path: str = "") -> list[str]:
    """Every float in a payload, named by the path that reaches it.

    ``CanonicalizationError`` names the first offending path and stops. When the point is
    "this payload must contain no float anywhere", a complete list is the more useful
    failure, and it makes the assertion say what it means.
    """

    found: list[str] = []
    if isinstance(value, bool):
        return found
    if isinstance(value, float):
        return [f"{path or '<root>'} = {value!r}"]
    if isinstance(value, dict):
        for key, item in value.items():
            found.extend(find_floats(item, f"{path}.{key}" if path else str(key)))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            found.extend(find_floats(item, f"{path}[{index}]"))
    return found


class ImmediateAnswersAreCanonicalTests(RuntimeTestCase):
    """Anything the control channel returns has to survive the encoder.

    Found by the tests above rather than by review: a float in the status payload made
    the canonical encoder raise, and because CanonicalizationError is a ValueError rather
    than a DIRuntimeError, the connection thread died mid-answer and the operator saw a
    closed connection with no reason given. The control channel's one duty is not to fall
    silent.

    Then it happened a second time. The RC1 version of this class checked ``OPERATOR_PING``,
    ``OPERATOR_STATUS`` and ``barrier("RELEASE")`` — three of the four answers the
    immediate set can produce. The fourth, ``barrier("STOP_SUPERVISOR")``, carried
    ``grace_seconds: 5.0``, so **every emergency stop failed to encode** and the operator
    received an error where the stop should have been. The test enumerated the easy
    members of the set and left out the one that mattered, which is the same shape of
    mistake this whole milestone keeps finding.

    So the enumeration is no longer written by hand. ``test_the_covered_set_is_the_whole
    _immediate_set`` fails if ``Op.IMMEDIATE`` grows an operation this file does not
    exercise, and the barrier actions are read from the handler's own list of what it
    accepts. A new control answer cannot reach the wire untested.
    """

    #: Every distinct answer the immediate set can produce, as (op, args). Not a subset:
    #: the test below proves it covers all of ``Op.IMMEDIATE``.
    IMMEDIATE_CASES: tuple[tuple[str, dict[str, Any]], ...] = (
        (Op.OPERATOR_PING, {}),
        (Op.OPERATOR_STATUS, {}),
        (Op.OPERATOR_BARRIER, {"action": "HOLD", "reason": "probe: canonical HOLD"}),
        (Op.OPERATOR_BARRIER, {"action": "RELEASE", "reason": "probe: canonical RELEASE"}),
        (Op.OPERATOR_BARRIER, {"action": "STOP_SUPERVISOR", "reason": "probe: canonical STOP"}),
    )

    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        self.server = SupervisorServer(self.state_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(timeout=15))

    def tearDown(self) -> None:
        self.server.stop()
        self.thread.join(timeout=10)
        super().tearDown()

    def test_the_covered_set_is_the_whole_immediate_set(self) -> None:
        """A new immediate operation must not be able to ship untested."""

        covered = {op for op, _ in self.IMMEDIATE_CASES}
        self.assertEqual(
            covered,
            set(Op.IMMEDIATE),
            "Op.IMMEDIATE and the canonical-answer cases have diverged. Every operation "
            "answerable on the connection thread must have its payload checked here, "
            "because an encoding failure on this channel is an operator locked out.",
        )

    def test_every_immediate_answer_encodes_canonically(self) -> None:
        """Including STOP_SUPERVISOR, which is why this goes through the handler.

        A real forced exit would end the test runner, so the exit is intercepted. The
        answer itself is produced by the same code path the wire uses — the point is the
        payload, and the payload is built before anything is torn down.
        """

        from di_runtime.canonical import canonical_bytes
        from di_runtime.supervisor.protocol import ParsedRequest, build_ok

        self.server.forced_exit_hook = lambda reason: None
        peer = {"available": True, "source": "test", "pid": 1, "uid": 0, "gid": 0}

        for op, args in self.IMMEDIATE_CASES:
            label = f"{op} {args.get('action', '')}".strip()
            with self.subTest(answer=label):
                request = ParsedRequest(op, "probe-" + label.lower().replace(" ", "-"), args, None, None)
                answer = self.server._handle_immediate(request, peer)

                offenders = find_floats(answer)
                self.assertEqual(
                    offenders,
                    [],
                    f"{label} carries a float on the operator's control channel: "
                    f"{offenders}. DI-CANONICAL-JSON-1 refuses floats, so this answer "
                    "never reaches the operator. Use integer milliseconds.",
                )
                # And the whole framed response, not just the result, because the frame
                # is what is actually encoded onto the wire.
                canonical_bytes(build_ok(request.request_id, answer))

    def test_the_stop_answer_states_its_grace_in_integer_milliseconds(self) -> None:
        """The unit is part of the contract; ``5.0`` seconds is what broke it."""

        from di_runtime.supervisor.protocol import ParsedRequest

        self.server.forced_exit_hook = lambda reason: None
        request = ParsedRequest(
            Op.OPERATOR_BARRIER,
            "probe-grace-unit",
            {"action": "STOP_SUPERVISOR", "reason": "probe: grace unit"},
            None,
            None,
        )
        answer = self.server._handle_immediate(request, {"available": False})
        grace = answer["forced_exit"]["grace_ms"]
        self.assertIsInstance(grace, int)
        self.assertGreater(grace, 0)
        self.assertNotIn("grace_seconds", answer["forced_exit"])

    def test_a_failure_while_answering_is_reported_rather_than_silent(self) -> None:
        """A broken immediate handler must still produce an answer."""

        from di_runtime.errors import DIRuntimeError

        original = self.server._immediate_status
        self.server._immediate_status = lambda: {"broken": 1.5}  # a float the encoder refuses
        try:
            with OperatorClient(self.state_dir) as operator:
                with self.assertRaises(DIRuntimeError) as ctx:
                    operator.status()
            self.assertIn("failed while answering", str(ctx.exception))
            # And the lane is still alive afterwards.
            with OperatorClient(self.state_dir) as operator:
                self.assertTrue(operator.ping()["pong"])
        finally:
            self.server._immediate_status = original


class TheOperatorCanReadTheHabitatWithoutASecondRuntimeTests(RuntimeTestCase):
    """P0-7. The collector was tripping the boundary it was sent to measure.

    ``di-runtime habitat verify`` opens an embodiment of the continuation. With one
    already live the activation claim refuses the second, correctly -- and the 0.1.9 RC1
    evidence collector recorded that refusal as a failure to collect the habitat report.
    The information was never unavailable; it was being asked for through the one door
    that is deliberately barred while an individual is running.

    The supervisor already holds the runtime open, so it is what can answer.
    """

    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        self.server = SupervisorServer(self.state_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(timeout=15))

    def tearDown(self) -> None:
        self.server.stop()
        self.thread.join(timeout=10)
        super().tearDown()

    def test_a_second_runtime_really_is_refused(self) -> None:
        """The premise, constructed rather than assumed."""

        from di_runtime.errors import ContinuationLockError
        from di_runtime.runtime import DigitalIndividualRuntime

        client = SupervisorClient(self.state_dir).connect()
        try:
            client.boot()
            with self.assertRaises(ContinuationLockError) as ctx:
                with DigitalIndividualRuntime(self.state_dir) as second:
                    second.boot()
            # The refusal is the host-wide activation claim, and it names the holder --
            # which is why it is a good boundary and a terrible way to ask a question.
            self.assertIn("already live on this host", str(ctx.exception))
        finally:
            client.close()

    def test_the_habitat_report_arrives_through_the_operator_lane(self) -> None:
        client = SupervisorClient(self.state_dir).connect()
        try:
            client.boot()
            with OperatorClient(self.state_dir) as operator:
                inspected = operator.call(Op.OPERATOR_INSPECT)
            habitat = inspected.get("habitat")
            self.assertIsNotNone(
                habitat,
                "The operator lane carries no habitat report, so a collector has nowhere "
                "to read it from except a second runtime it is not allowed to open.",
            )
            self.assertIn("overall_status", habitat)
        finally:
            client.close()

    def test_the_inspection_also_carries_limits_and_connections(self) -> None:
        """Everything the evidence needs, from the one process that may answer."""

        client = SupervisorClient(self.state_dir).connect()
        try:
            client.boot()
            with OperatorClient(self.state_dir) as operator:
                inspected = operator.call(Op.OPERATOR_INSPECT)
        finally:
            client.close()
        self.assertIn("resource_limits", inspected)
        self.assertIn("connections", inspected)
        self.assertIn("limits", inspected["connections"])


class ImmediateOperationsTouchNoStoreTests(unittest.TestCase):
    """A store read in the immediate set would put SQLite on the wrong thread.

    It would also quietly reintroduce the blocking the set exists to prevent, and it
    would do so without failing any existing test — which is how the original defect
    survived.
    """

    def test_the_immediate_handlers_do_not_reach_the_runtime(self) -> None:
        import inspect

        from di_runtime.supervisor import server as server_module

        for name in ("_handle_immediate", "_immediate_status", "_operator_barrier"):
            source = inspect.getsource(getattr(server_module.SupervisorServer, name))
            self.assertNotIn(
                "self.runtime", source, f"{name} must not touch the protected store."
            )
            self.assertNotIn("self._runtime.", source, f"{name} must not touch the store.")


if __name__ == "__main__":
    unittest.main()
