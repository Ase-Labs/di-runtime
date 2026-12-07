"""The limits bind the runtime process, and the runtime cannot undo them.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Two defects shipped in 0.1.7, and both are the kind that pass a positive test and fail
the world.

*The wrong process was bounded.* The supervisor called
``AssignProcessToJobObject(job, GetCurrentProcess())`` and ``setrlimit`` on itself. Every
limit landed on the trusted side; the unprivileged runtime, in its own process under its
own account, was never in the job. A test that asserted "limits were applied" would have
passed.

*The limits were not hard.* Only the soft limit came down, so the bounded process could
raise it straight back to the hard limit — which is precisely what a process trying to
escape would do. Reproduced before the fix as ``(4096, 4096) -> (128, 4096) -> (4096,
4096)``.

So the tests here are written to fail if the fix regresses in either direction: they
check *which* process is bounded, and they attempt the escape rather than trusting that
it is impossible.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path

try:
    import resource
except ImportError:  # Windows has no POSIX ``resource`` module; the Linux-only classes skip.
    resource = None

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.security.resource_limits import (
    ResourceBudget,
    ResourceLimiter,
    read_posix_limits,
)
from di_runtime.supervisor.client import OperatorClient
from di_runtime.supervisor.server import SupervisorServer
from support import RuntimeTestCase

SRC = str(Path(__file__).resolve().parents[2] / "src")


@unittest.skipUnless(hasattr(resource, "prlimit"), "prlimit is Linux-only")
class BindsTheRightProcessTests(RuntimeTestCase):
    """A genuinely separate runtime process, bounded by the supervisor."""

    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        self.budget = ResourceBudget(max_open_files=128, max_file_bytes=32 * 1024 * 1024)
        self.server = SupervisorServer(self.state_dir, resource_budget=self.budget)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(timeout=15))

    def tearDown(self) -> None:
        self.server.stop()
        self.thread.join(timeout=10)
        super().tearDown()

    def run_child(self, body: str) -> dict:
        """Run a real second process that talks to the supervisor, and read its answer."""

        code = (
            "import json, os, resource, sys\n"
            f"sys.path.insert(0, {SRC!r})\n"
            "from di_runtime.supervisor.client import SupervisorClient\n"
            f"STATE = {str(self.state_dir)!r}\n" + body
        )
        completed = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, timeout=120
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        return json.loads(completed.stdout)

    def test_the_connecting_runtime_process_is_the_one_bounded(self) -> None:
        answer = self.run_child(
            """
before = resource.getrlimit(resource.RLIMIT_NOFILE)
with SupervisorClient(STATE) as client:
    boot = client.boot()
    after = resource.getrlimit(resource.RLIMIT_NOFILE)
    client.self_stop()
print(json.dumps({
    "pid": os.getpid(), "before": before, "after": after,
    "supervisor_said": boot["resource_limits"]["this_process"],
}))
"""
        )
        self.assertNotEqual(answer["pid"], os.getpid())
        self.assertTrue(answer["supervisor_said"]["bound"])
        self.assertEqual(answer["supervisor_said"]["mechanism"], "POSIX_PRLIMIT")
        self.assertEqual(answer["supervisor_said"]["pid"], answer["pid"])
        self.assertEqual(answer["after"][0], 128)

    def test_the_hard_limit_comes_down_too_so_the_escape_fails(self) -> None:
        answer = self.run_child(
            """
with SupervisorClient(STATE) as client:
    client.boot()
    after = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
        escape = {"raised": True, "now": resource.getrlimit(resource.RLIMIT_NOFILE)}
    except (ValueError, OSError) as exc:
        escape = {"raised": False, "error": type(exc).__name__}
    client.self_stop()
print(json.dumps({"after": after, "escape": escape}))
"""
        )
        soft, hard = answer["after"]
        self.assertEqual(soft, 128)
        self.assertEqual(hard, 128, "The hard limit must come down with the soft one.")
        self.assertFalse(
            answer["escape"]["raised"],
            "The bounded process raised its own limit back; the ceiling is not a ceiling.",
        )

    def test_the_supervisor_is_not_bounded_by_the_individuals_budget(self) -> None:
        """The 0.1.7 defect, asserted from the other side."""

        self.run_child(
            """
with SupervisorClient(STATE) as client:
    client.boot()
    client.self_stop()
print(json.dumps({"ok": True}))
"""
        )
        mine = read_posix_limits(None)["limits"]["open_files"]
        self.assertNotEqual(
            mine["soft"], 128, "The supervisor was bounded by the individual's budget."
        )

    def test_the_supervisor_refuses_to_bind_its_own_process(self) -> None:
        limiter = ResourceLimiter(ResourceBudget(max_open_files=16))
        limiter.prepare()
        outcome = limiter.bind(pid=os.getpid())
        self.assertFalse(outcome["bound"])
        self.assertIn("own process", outcome["reason"])
        # And nothing was changed as a side effect of refusing.
        self.assertNotEqual(read_posix_limits(None)["limits"]["open_files"]["soft"], 16)

    def test_the_binding_is_verified_against_the_kernel_not_assumed(self) -> None:
        answer = self.run_child(
            """
with SupervisorClient(STATE) as client:
    boot = client.boot()
    client.self_stop()
print(json.dumps({"said": boot["resource_limits"]["this_process"]}))
"""
        )
        verified = answer["said"]["verified"]
        self.assertTrue(verified["readable"])
        self.assertEqual(verified["limits"]["open_files"], {"soft": 128, "hard": 128})


@unittest.skipUnless(hasattr(resource, "prlimit"), "prlimit is Linux-only")
class LaunchModeTests(unittest.TestCase):
    """Launch mode leaves no unbounded window at all."""

    def test_a_launched_child_is_bounded_before_it_runs(self) -> None:
        limiter = ResourceLimiter(ResourceBudget(max_open_files=64))
        limiter.prepare()
        result = limiter.launch(
            [sys.executable, "-c", "import resource;print(resource.getrlimit(resource.RLIMIT_NOFILE))"],
            stdout=subprocess.PIPE,
            text=True,
        )
        out, _ = result["process"].communicate(timeout=60)
        self.assertEqual(out.strip(), "(64, 64)")
        self.assertTrue(result["binding"]["bound"])


class HonestReportingTests(unittest.TestCase):
    def test_the_report_names_the_target_and_the_known_gap(self) -> None:
        report = ResourceLimiter(ResourceBudget()).describe()
        self.assertIn("runtime process", report["target"])
        self.assertIn("unbounded between exec", report["known_gap"])
        self.assertEqual(report["supervisor_self_limits"]["status"], "NOT_APPLIED")

    def test_an_implausible_pid_is_refused(self) -> None:
        limiter = ResourceLimiter(ResourceBudget())
        self.assertFalse(limiter.bind(pid=0)["bound"])
        self.assertFalse(limiter.bind(pid=-1)["bound"])


if __name__ == "__main__":
    unittest.main()
