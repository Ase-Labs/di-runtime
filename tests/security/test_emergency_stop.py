"""A wedged supervisor really stops, and an emergency hold really survives a crash.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Two findings from the 0.1.9 RC1 preflight, and both are the same mistake in different
clothes: **a test asserted the answer instead of the outcome.**

``STOP_SUPERVISOR`` returned ``stopping: true`` and the RC1 test checked exactly that. The
auditor blocked a runtime job and watched the supervisor keep running until the job was
released. The flag had been set on a loop condition the wedged executor would never reach
again. So the test here runs a supervisor in a **real subprocess**, wedges it, sends the
stop, and measures whether the process is gone — because "did it stop" is not a claim any
in-process assertion can make.

The emergency hold was in-memory only, so the sequence *executor wedges → operator sets
HOLD → supervisor crashes → restart* lost it, and the individual came back with full
authority as though nobody had pulled the stop. The test for that kills the supervisor
with ``os._exit`` and then checks what the next boot does.

This is the third audit in a row to find the same shape of defect, which is why both tests
below construct the failing condition first and observe the world afterwards.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.effects.policy import CAPABILITY_LOCAL_FILESYSTEM, OPERATION_FILE_WRITE
from di_runtime.enums import TerminationClass
from di_runtime.errors import LifecycleBarrierError
from di_runtime.runtime import DigitalIndividualRuntime
from di_runtime.security.emergency import EmergencyControlJournal
from di_runtime.supervisor.client import OperatorClient, SupervisorClient
from di_runtime.supervisor.server import EXIT_EMERGENCY_STOP, SupervisorServer
from support import RuntimeTestCase

SRC = str(Path(__file__).resolve().parents[2] / "src")

#: A forced stop waits this long for the executor, then ends the process. The test allows
#: generous slack on top so a loaded machine does not produce a false failure -- but it is
#: still a *bounded* wait, which is the whole property.
STOP_DEADLINE_SECONDS = 25.0


def _supervisor_script(state_dir: Path, block_seconds: int = 600) -> str:
    """A supervisor whose SNAPSHOT wedges for ten minutes once entered."""

    return textwrap.dedent(
        f"""
        import sys, threading
        sys.path.insert(0, {SRC!r})
        from di_runtime.supervisor.server import SupervisorServer
        from di_runtime.supervisor.protocol import Op

        class Wedged(SupervisorServer):
            def _handlers(self):
                handlers = super()._handlers()
                stuck = threading.Event()
                def wedge(job):
                    print("WEDGED", flush=True)
                    stuck.wait(timeout={block_seconds})
                    return handlers[Op.SNAPSHOT](job)
                handlers[Op.SNAPSHOT] = wedge
                return handlers

        server = Wedged({str(state_dir)!r})
        # Serve on a thread so READY is printed only once both endpoints are listening.
        # Printing it before serve_forever would race the client against the socket that
        # does not exist yet.
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        server.ready.wait(timeout=30)
        print("READY", flush=True)
        worker.join()
        """
    ).strip()


class ForcedStopEndsAWedgedSupervisorTests(RuntimeTestCase):
    """The outcome, measured on a real process."""

    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        self.process: subprocess.Popen | None = None

    def tearDown(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=15)
        super().tearDown()

    def start_supervisor(self) -> subprocess.Popen:
        script = Path(self.base / "wedged_supervisor.py")
        script.write_text(_supervisor_script(self.state_dir), encoding="utf-8")
        process = subprocess.Popen(
            [sys.executable, str(script)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.process = process
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            line = process.stdout.readline()
            if "READY" in line:
                return process
            if process.poll() is not None:
                self.fail(f"The supervisor died at startup: {process.stderr.read()[:2000]}")
        self.fail("The supervisor never reported READY.")

    def wedge_it(self, process: subprocess.Popen) -> SupervisorClient:
        client = SupervisorClient(self.state_dir).connect()
        client.boot()
        threading.Thread(target=lambda: self._swallow(client.snapshot), daemon=True).start()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            line = process.stdout.readline()
            if "WEDGED" in line:
                return client
        self.fail("The blocking job never reached the executor.")

    @staticmethod
    def _swallow(action) -> None:
        try:
            action()
        except Exception:  # noqa: BLE001 - the wedged call is expected to fail or hang
            pass

    def test_a_wedged_supervisor_process_actually_ends(self) -> None:
        process = self.start_supervisor()
        client = self.wedge_it(process)
        try:
            with OperatorClient(self.state_dir) as operator:
                answer = operator.barrier("STOP_SUPERVISOR", reason="probe: really stop")
            self.assertTrue(answer["stopping"])
            self.assertFalse(answer["clean_shutdown"])
            self.assertIsInstance(answer["forced_exit"]["grace_ms"], int)

            started = time.monotonic()
            code = process.wait(timeout=STOP_DEADLINE_SECONDS)
            elapsed = time.monotonic() - started
        finally:
            client.close()

        self.assertEqual(
            code,
            EXIT_EMERGENCY_STOP,
            "The process must exit with the emergency-stop code, not by chance.",
        )
        self.assertLess(
            elapsed,
            STOP_DEADLINE_SECONDS,
            f"The supervisor took {elapsed:.1f}s to end while its executor was wedged.",
        )

    def test_the_stop_leaves_a_durable_emergency_hold(self) -> None:
        """A forced stop is also an operator decision, and it has to survive the stop."""

        process = self.start_supervisor()
        client = self.wedge_it(process)
        try:
            with OperatorClient(self.state_dir) as operator:
                operator.barrier("STOP_SUPERVISOR", reason="probe: durable after force")
            process.wait(timeout=STOP_DEADLINE_SECONDS)
        finally:
            client.close()

        held = EmergencyControlJournal(self.state_dir).current()
        self.assertIsNotNone(held, "The forced stop left no durable record of itself.")
        self.assertIn("emergency supervisor stop", held["reason"])


class EmergencyHoldSurvivesACrashTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_a_hold_written_before_a_crash_is_still_in_force_afterwards(self) -> None:
        """The sequence the RC1 preflight named: wedge, HOLD, crash, restart."""

        journal = EmergencyControlJournal(self.state_dir)
        journal.place_hold(reason="probe: pulled just before the crash")

        # A crash, not a shutdown: nothing gets to run on the way out.
        code = (
            "import sys, os\n"
            f"sys.path.insert(0, {SRC!r})\n"
            "from di_runtime.runtime import DigitalIndividualRuntime\n"
            f"r = DigitalIndividualRuntime({str(self.state_dir)!r})\n"
            "os._exit(7)\n"
        )
        completed = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=60)
        self.assertEqual(completed.returncode, 7)

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            result = runtime.boot()
            self.assertIsNotNone(
                result["emergency_hold"],
                "The individual came up with no record of the emergency hold.",
            )
            with self.assertRaises(LifecycleBarrierError) as ctx:
                self.write_effect(runtime, path="after-crash.txt", content=b"x", key="c1")
            self.assertIn("emergency hold", str(ctx.exception).lower())
            self.assertFalse((self.sandbox / "after-crash.txt").exists())
            runtime.stop(TerminationClass.CLEAN)

    def test_an_unreadable_record_is_treated_as_a_hold(self) -> None:
        """Between refusing to act and acting, only one of those is safe when in doubt."""

        journal = EmergencyControlJournal(self.state_dir)
        journal.place_hold(reason="probe")
        journal.path.write_text("{ this is not json", encoding="utf-8")

        held = journal.current()
        self.assertIsNotNone(held)
        self.assertTrue(held["unreadable"])
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            with self.assertRaises(LifecycleBarrierError):
                self.write_effect(runtime, path="x.txt", content=b"x", key="c2")
            runtime.stop(TerminationClass.CLEAN)

    def test_the_write_is_atomic(self) -> None:
        """A torn emergency record would be worse than no record."""

        journal = EmergencyControlJournal(self.state_dir)
        journal.place_hold(reason="probe: atomicity")
        leftovers = list(journal.path.parent.glob(".di-emergency-*"))
        self.assertEqual(leftovers, [], "A temporary file survived the write.")
        self.assertEqual(json.loads(journal.path.read_text())["state"], "HOLD")

    def test_only_a_release_lifts_it(self) -> None:
        journal = EmergencyControlJournal(self.state_dir)
        journal.place_hold(reason="probe")
        self.assertIsNotNone(journal.current())
        journal.release(reason="probe: released")
        self.assertIsNone(journal.current())

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            result = self.write_effect(runtime, path="after.txt", content=b"ok", key="c3")
            self.assertEqual(result["recovery_class"], "CONFIRMED_EFFECT")
            runtime.stop(TerminationClass.CLEAN)

    def test_the_hold_lives_in_the_protected_directory(self) -> None:
        """So an enforced habitat denies the individual any path to clearing it."""

        journal = EmergencyControlJournal(self.state_dir)
        self.assertEqual(journal.path.parent.name, "protected")
        self.assertIn(self.state_dir.resolve(), journal.path.parents)


class BarrierIsDurableThroughTheOperatorLaneTests(RuntimeTestCase):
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

    def test_hold_writes_the_sidecar_and_release_clears_it(self) -> None:
        journal = EmergencyControlJournal(self.state_dir)
        with OperatorClient(self.state_dir) as operator:
            placed = operator.barrier("HOLD", reason="probe: durable")
            self.assertEqual(placed["durable_record"], "written")
            self.assertIsNotNone(journal.current())

            released = operator.barrier("RELEASE", reason="probe: lift")
            self.assertEqual(released["durable_record"], "written")
            self.assertIsNone(journal.current())

    def test_the_status_reports_the_durable_hold(self) -> None:
        with OperatorClient(self.state_dir) as operator:
            operator.barrier("HOLD", reason="probe: visible")
            status = operator.status()
            self.assertTrue(status["emergency_hold"]["in_force"])
            self.assertIn("survives", status["emergency_hold"])
            operator.barrier("RELEASE", reason="probe teardown")


if __name__ == "__main__":
    unittest.main()
