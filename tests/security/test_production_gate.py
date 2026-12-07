"""A13 — the production gate. Enforcement claimed must be enforcement confirmed.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Why this file did not exist before, and what that cost
------------------------------------------------------
``--require-enforced-habitat`` is the single gate that separates a production supervisor
from a development one. Until RC3 **it had no tests at all** — grep the RC2 package for
``require_enforced_habitat`` under ``tests/`` and nothing comes back.

That is the whole explanation for RC2-P0-04. The gate checked
``resources.get("bound")`` and stopped there, so it accepted "``AssignProcessToJobObject``
returned success" as proof that the kernel was enforcing the job. W018-23 raised exactly
that distinction one release earlier — the audit rejected ``IsProcessInJob(process, NULL)``
because it only says "in *some* job" — and the verification was duly computed, stored in
the boot result, exported in the evidence… and never consulted by the gate that exists to
act on it. The value was right there in ``resources["verified"]``.

The four questions
------------------
A production BOOT must answer yes to all four, and **unknown counts as no**:

1. Did the assignment succeed?
2. Does the kernel confirm it — the specific DI job on Windows, the limits read back on
   POSIX?
3. Is the bounded process the one that connected, by the pid the kernel reported?
4. Is the supervisor itself outside that job?

Each test below breaks exactly one of them and requires the boot to be refused. A gate
tested only in the passing direction is the thing this project keeps finding.
"""

from __future__ import annotations

import sys
import os
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.enums import TerminationClass
from di_runtime.errors import DIRuntimeError
from di_runtime.supervisor.client import SupervisorClient
from di_runtime.supervisor.server import SupervisorServer
from support import RuntimeTestCase


class ProductionGateCase(RuntimeTestCase):
    """A supervisor with the production gate on, and a habitat it accepts.

    The habitat half of the gate cannot pass on Linux — it wants Windows ACLs — so it is
    stubbed to ENFORCED. That is deliberate and it is the only stub: the point here is the
    *resource* half, and leaving the habitat check to fail first would mean these tests
    never reached the code they are about.
    """

    def setUp(self) -> None:
        super().setUp()
        self.genesis()

        # The habitat half of the gate wants Windows ACLs and a separate account, so on
        # Linux it reports NOT_ENFORCED and refuses first -- which would mean none of
        # these tests ever reached the resource half they are about. The habitat verifier
        # is patched at its source rather than a hook being added to the server: a
        # production override on the gate itself would be a way to disarm it, and this
        # gate is the one thing that must not have one.
        from di_runtime.security import habitat as habitat_module

        self._real_verify = habitat_module.HabitatVerifier.verify

        def enforced(inner_self, continuation_id):
            report = self._real_verify(inner_self, continuation_id)
            report["overall_status"] = "ENFORCED"
            report["test_note"] = "overall_status forced for the resource-gate tests"
            return report

        habitat_module.HabitatVerifier.verify = enforced
        self.addCleanup(setattr, habitat_module.HabitatVerifier, "verify", self._real_verify)

        self.server = SupervisorServer(self.state_dir, require_enforced_habitat=True)
        self.thread: threading.Thread | None = None

    def tearDown(self) -> None:
        if self.thread is not None:
            self.server.stop()
            self.thread.join(timeout=10)
        super().tearDown()

    def confirming_verify(self):
        """A read-back that genuinely confirms, in this platform's shape.

        Not a fixed dict: the POSIX branch of the gate compares against the budget that
        was applied, so a Windows-shaped ``{"in_job": True}`` would be refused here for
        the right reason and the test would never reach the check it is about.
        """

        import os as _os

        if _os.name == "nt":
            return lambda pid: {"pid": pid, "mechanism": "WINDOWS_JOB_OBJECT", "in_job": True}
        budget = self.server.resource_limiter.runtime_budget
        return lambda pid: {
            "pid": pid,
            "mechanism": "POSIX_PRLIMIT",
            "readable": True,
            "limits": {
                "open_files": {"soft": budget.max_open_files, "hard": budget.max_open_files},
                "address_space_bytes": {
                    "soft": budget.max_process_memory_bytes,
                    "hard": budget.max_process_memory_bytes,
                },
                "file_bytes": {"soft": budget.max_file_bytes, "hard": budget.max_file_bytes},
            },
        }

    def refusing_verify(self):
        """A read-back that says the limits are NOT in force, in this platform's shape."""

        import os as _os

        if _os.name == "nt":
            return lambda pid: {"pid": pid, "mechanism": "WINDOWS_JOB_OBJECT", "in_job": False}
        return lambda pid: {
            "pid": pid,
            "mechanism": "POSIX_PRLIMIT",
            "readable": True,
            "limits": {"open_files": {"soft": "unlimited", "hard": "unlimited"}},
        }

    def serve(self) -> None:
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(timeout=15))

    def boot(self):
        client = SupervisorClient(self.state_dir).connect()
        try:
            return client.boot()
        finally:
            client.close()

    def assert_boot_refused(self, *, because: str) -> str:
        with self.assertRaises(DIRuntimeError) as ctx:
            self.boot()
        message = str(ctx.exception)
        self.assertIn(because, message.lower())
        return message


class _StubJob:
    """Just enough of the connection object for ``_enforcement_refusal``."""

    def __init__(self, pid: int) -> None:
        self.peer = {"pid": pid}


class TheGateRefusesWhatItCannotConfirmTests(ProductionGateCase):
    def test_a_binding_that_failed_refuses_the_boot(self) -> None:
        """The one condition RC2 did check. It must keep working."""

        self.server.resource_limiter.bind_active = lambda pid, **kw: {
            "bound": False,
            "pid": pid,
            "reason": "probe: the assignment failed",
        }
        self.serve()
        self.assert_boot_refused(because="could not place the connecting runtime process")

    def test_a_binding_the_kernel_does_not_confirm_refuses_the_boot(self) -> None:
        """RC2-P0-04, constructed: the API says yes, the kernel says no."""

        limiter = self.server.resource_limiter
        limiter.bind_active = lambda pid, **kw: (
            limiter.set_active_runtime(pid) or {"bound": True, "pid": pid}
        )
        limiter.verify = self.refusing_verify()
        self.serve()
        message = self.assert_boot_refused(because="kernel did not confirm")
        self.assertIn("only the second one is enforcement", message)

    def test_a_verification_that_could_not_be_performed_refuses_the_boot(self) -> None:
        """Unknown is not a pass. This is the direction an evidence path must fail in."""

        limiter = self.server.resource_limiter
        limiter.bind_active = lambda pid, **kw: (
            limiter.set_active_runtime(pid) or {"bound": True, "pid": pid}
        )
        # in_job absent entirely: OpenProcess failed, IsProcessInJob was never called.
        limiter.verify = lambda pid: {"pid": pid, "available": False, "reason": "probe: unavailable"}
        self.serve()
        self.assert_boot_refused(because="kernel did not confirm")

    def test_bounding_a_different_process_refuses_the_boot(self) -> None:
        """Enforcement landing on the wrong process is the 0.1.7 defect."""

        limiter = self.server.resource_limiter
        limiter.bind_active = lambda pid, **kw: (
            # Bound something else entirely, and recorded that as the active runtime.
            limiter.set_active_runtime(pid + 10_000) or {"bound": True, "pid": pid}
        )
        limiter.verify = self.confirming_verify()
        self.serve()
        self.assert_boot_refused(because="is not the process that connected")

    def test_a_supervisor_inside_the_individuals_job_refuses_the_boot(self) -> None:
        """If the trusted side is in the job, the constraint is on the wrong party."""

        limiter = self.server.resource_limiter
        limiter.bind_active = lambda pid, **kw: (
            limiter.set_active_runtime(pid) or {"bound": True, "pid": pid}
        )
        limiter.verify = self.confirming_verify()
        limiter.supervisor_in_job = lambda: True
        self.serve()
        self.assert_boot_refused(because="inside the individual's own job")

    def test_an_unanswerable_fourth_question_refuses_the_boot(self) -> None:
        """RC8-P0-01. ``None`` is what this method returns when Win32 could not answer.

        The gate's own docstring has said "unknown counts as no" since RC3, and the other
        three checks implement it. The fourth was ``supervisor_in_job() is True``, which
        refuses only what is *positively known* to be inside. Reproduced with everything
        else satisfied: booted True, credential issued.

        This is the check about the **trusted** side being constrained by the individual's
        budget -- the 0.1.7 defect. Of the four, it is the worst one to fail open.
        """

        limiter = self.server.resource_limiter
        limiter.bind_active = lambda pid, **kw: (
            limiter.set_active_runtime(pid) or {"bound": True, "pid": pid}
        )
        limiter.verify = self.confirming_verify()
        limiter.supervisor_in_job = lambda: None
        self.serve()
        self.assert_boot_refused(because="unknown")

    def test_no_credential_exists_after_an_unknown_fourth_question(self) -> None:
        """Refusing is only worth anything if nothing was issued on the way to it."""

        limiter = self.server.resource_limiter
        limiter.bind_active = lambda pid, **kw: (
            limiter.set_active_runtime(pid) or {"bound": True, "pid": pid}
        )
        limiter.verify = self.confirming_verify()
        limiter.supervisor_in_job = lambda: None
        self.serve()
        with self.assertRaises(DIRuntimeError):
            self.boot()
        status = self.server.describe()
        self.assertIsNone(
            status.get("credential"),
            "A credential survived a refused production boot.",
        )

    def test_only_exact_false_is_accepted(self) -> None:
        """Every other answer, including the plausible-looking ones.

        ``{"available": False}`` and ``0`` are the shapes a future refactor is most
        likely to introduce -- a structured "could not determine" and a falsey integer.
        Neither is the boolean False, and neither may pass.
        """

        for answer in (True, None, 0, 1, "", "no", {"available": False}, {"in_job": False}):
            with self.subTest(answer=answer):
                self.setUp()
                limiter = self.server.resource_limiter
                limiter.bind_active = lambda pid, **kw: (
                    limiter.set_active_runtime(pid) or {"bound": True, "pid": pid}
                )
                limiter.verify = self.confirming_verify()
                limiter.supervisor_in_job = lambda answer=answer: answer
                self.serve()
                with self.assertRaises(DIRuntimeError, msg=f"{answer!r} was accepted"):
                    self.boot()
                self.tearDown()

    def test_a_question_that_raises_refuses_the_boot(self) -> None:
        """A Win32 probe that throws is not a probe that said no."""

        limiter = self.server.resource_limiter
        limiter.bind_active = lambda pid, **kw: (
            limiter.set_active_runtime(pid) or {"bound": True, "pid": pid}
        )
        limiter.verify = self.confirming_verify()

        def raises():
            raise RuntimeError("IsProcessInJob failed with ERROR_ACCESS_DENIED (5)")

        limiter.supervisor_in_job = raises
        self.serve()
        message = self.assert_boot_refused(because="could not determine")
        self.assertIn("RuntimeError", message)

    def test_the_gate_decides_on_one_read_of_the_fourth_question(self) -> None:
        """Asked directly, because more than one caller legitimately asks.

        Written first against a whole boot with an answer that changed between calls --
        which failed, because ``describe()`` asks too and consumed the first answer. The
        property is about ``_enforcement_refusal`` itself, so it is asked there: one call
        per decision, and the decision is made on what that call returned.
        """

        limiter = self.server.resource_limiter
        limiter.verify = self.confirming_verify()
        calls: list[bool] = []

        def counted():
            calls.append(True)
            return False

        limiter.supervisor_in_job = counted
        pid = os.getpid()
        limiter.set_active_runtime(pid)
        resources = {"bound": True, "pid": pid, "verified": limiter.verify(pid)}

        refusal = self.server._enforcement_refusal(resources, _StubJob(pid))
        self.assertIsNone(refusal, refusal)
        self.assertEqual(
            len(calls), 1,
            f"The gate asked its fourth question {len(calls)} times. Two reads can "
            "disagree, and then the decision depends on which one it kept.",
        )

    def test_all_four_satisfied_lets_the_boot_through(self) -> None:
        """A gate that refuses everything is not a gate either."""

        limiter = self.server.resource_limiter
        limiter.bind_active = lambda pid, **kw: (
            limiter.set_active_runtime(pid) or {"bound": True, "pid": pid}
        )
        limiter.verify = self.confirming_verify()
        limiter.supervisor_in_job = lambda: False
        self.serve()
        result = self.boot()
        self.assertTrue(result["booted"])
        self.assertIsNotNone(result["credential"])


class ARefusedBootLeavesNothingBehindTests(ProductionGateCase):
    """Refusing is only safe if it also undoes what it had already done."""

    def setUp(self) -> None:
        super().setUp()
        limiter = self.server.resource_limiter
        limiter.bind_active = lambda pid, **kw: (
            limiter.set_active_runtime(pid) or {"bound": True, "pid": pid}
        )
        limiter.verify = self.refusing_verify()
        self.serve()

    def test_no_credential_is_issued(self) -> None:
        client = SupervisorClient(self.state_dir).connect()
        try:
            with self.assertRaises(DIRuntimeError):
                client.boot()
            self.assertIsNone(client.credential)
        finally:
            client.close()

    def test_no_effect_can_be_performed_afterwards(self) -> None:
        """The refusal has to bite, not merely be recorded."""

        client = SupervisorClient(self.state_dir).connect()
        try:
            with self.assertRaises(DIRuntimeError):
                client.boot()
            with self.assertRaises(DIRuntimeError):
                client.execute_effect(
                    capability_id="capability.local_filesystem",
                    operation="file.write",
                    sandbox_root="workspace",
                    relative_path="after-refusal.txt",
                    idempotency_key="gate-1",
                    content_utf8="should not exist",
                )
            self.assertFalse((self.sandbox / "after-refusal.txt").exists())
        finally:
            client.close()

    def test_the_active_runtime_is_cleared(self) -> None:
        """Otherwise the evidence would name a process whose boot was refused."""

        client = SupervisorClient(self.state_dir).connect()
        try:
            with self.assertRaises(DIRuntimeError):
                client.boot()
        finally:
            client.close()
        self.assertIsNone(
            self.server.resource_limiter.active_runtime_pid(),
            "A refused boot left its process recorded as the enforced runtime.",
        )


class WithoutTheGateDevelopmentStillWorksTests(RuntimeTestCase):
    """The strictness must be the production supervisor's, not everyone's."""

    def test_an_unconfirmable_binding_does_not_stop_a_development_supervisor(self) -> None:
        self.genesis()
        server = SupervisorServer(self.state_dir)  # no require_enforced_habitat
        server.resource_limiter.verify = lambda pid: {"pid": pid, "in_job": False}
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.assertTrue(server.ready.wait(timeout=15))
        try:
            client = SupervisorClient(self.state_dir).connect()
            try:
                result = client.boot()
                self.assertTrue(result["booted"])
                client.self_stop()
            finally:
                client.close()
        finally:
            server.stop()
            thread.join(timeout=10)


class TheActiveRuntimeIsExplicitTests(RuntimeTestCase):
    """RC2-P0-05. A pid is an identifier, not a timestamp."""

    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        self.server = SupervisorServer(self.state_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(timeout=15))
        self.limiter = self.server.resource_limiter

    def tearDown(self) -> None:
        self.server.stop()
        self.thread.join(timeout=10)
        super().tearDown()

    def test_a_later_boot_with_a_lower_pid_is_still_the_active_one(self) -> None:
        """The max() bug, constructed.

        Process ids wrap and are reused, so the newest embodiment can easily have a lower
        pid than an older one. RC2 returned ``max(self._bound)``, which after a wrap picks
        the *oldest* surviving binding — permanently, because nothing is ever removed.
        """

        import os

        alive = os.getpid()
        self.limiter._bound[999_999] = {"bound": True, "pid": 999_999}
        self.limiter.set_active_runtime(alive)

        self.assertEqual(
            self.limiter.active_runtime_pid(),
            alive,
            "The active runtime was inferred from the largest bound pid rather than "
            "from the boot that made it active.",
        )

    def test_a_dead_process_is_not_reported_as_the_active_runtime(self) -> None:
        """Evidence must not certify a process that has exited."""

        import subprocess
        import sys as _sys

        child = subprocess.Popen([_sys.executable, "-c", "pass"])
        dead_pid = child.pid
        child.wait(timeout=60)
        self.limiter.set_active_runtime(dead_pid)
        self.assertIsNone(
            self.limiter.active_runtime_pid(),
            f"pid {dead_pid} has exited and is still reported as the enforced runtime.",
        )

    def run_child(self, body: str) -> dict:
        """A genuinely separate runtime process.

        In-process would defeat the point: the limiter refuses to bind the supervisor's
        own pid -- correctly, that is the 0.1.7 defect -- so a same-process client never
        becomes the active runtime and a test built on one would assert nothing.
        """

        import json
        import subprocess
        import sys as _sys

        source = str(Path(__file__).resolve().parents[2] / "src")
        code = (
            "import json, os, sys\n"
            f"sys.path.insert(0, {source!r})\n"
            "from di_runtime.supervisor.client import SupervisorClient\n"
            f"STATE = {str(self.state_dir)!r}\n" + body
        )
        completed = subprocess.run(
            [_sys.executable, "-c", code], capture_output=True, text=True, timeout=120
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        return json.loads(completed.stdout)

    def test_a_boot_makes_the_connecting_process_active(self) -> None:
        seen: list[int | None] = []
        answer = self.run_child(
            """
with SupervisorClient(STATE) as client:
    client.boot()
    print(json.dumps({"pid": os.getpid()}))
    import time
    time.sleep(2)
"""
        )
        # The child has exited by the time this runs, so what is asserted here is the
        # binding the supervisor recorded, read back from its own side.
        self.assertNotEqual(answer["pid"], __import__("os").getpid())
        self.assertEqual(
            self.limiter._active_runtime_pid,
            answer["pid"],
            "The supervisor did not record the process that booted as the active runtime.",
        )
        seen.append(self.limiter._active_runtime_pid)

    def test_a_self_stop_clears_it(self) -> None:
        """Between embodiments the answer is 'nothing', not 'the last one'."""

        answer = self.run_child(
            """
with SupervisorClient(STATE) as client:
    client.boot()
    booted = os.getpid()
    client.self_stop()
print(json.dumps({"pid": booted}))
"""
        )
        self.assertIsNone(
            self.limiter._active_runtime_pid,
            f"pid {answer['pid']} stopped its epoch and is still recorded as the live "
            "embodiment, so the evidence would name it as the enforced runtime.",
        )

    def test_a_stale_clear_does_not_erase_the_current_embodiment(self) -> None:
        """A late stop from a previous runtime must not blind the evidence."""

        self.limiter.set_active_runtime(4242)
        self.limiter.clear_active_runtime(1234)  # a different, older process
        self.assertEqual(self.limiter._active_runtime_pid, 4242)

    def test_the_pid_inference_cannot_come_back(self) -> None:
        """Structural, because the behavioural tests above pass either way at first.

        ``max(bound pid)`` gives the right answer whenever pids happen to be increasing,
        which on a quiet machine is nearly always. A test that only checks the answer
        would go green again the moment somebody reintroduced the inference. So the
        inference itself is what is banned.

        Docstrings are stripped before scanning: the correct implementation *explains*
        ``max(self._bound)`` in order to say why it was wrong, and a scanner that cannot
        tell an explanation from an occurrence forces the fix to be documented in
        euphemism. Same false positive as the Win32 discipline test and the collector
        parity scan.
        """

        import ast

        source = (
            Path(__file__).resolve().parents[2]
            / "src" / "di_runtime" / "security" / "resource_limits.py"
        ).read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                body = getattr(node, "body", [])
                if (
                    body
                    and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)
                ):
                    body.pop(0)
        executable = ast.unparse(tree)

        self.assertNotIn(
            "max(self._bound)",
            executable,
            "The active runtime is being inferred from the largest bound pid again. Pids "
            "are identifiers, not timestamps: they wrap and are reused, and nothing is "
            "removed from _bound, so this certifies exited processes.",
        )
        self.assertIn("_active_runtime_pid", executable)

    def test_the_description_carries_the_explicit_pid(self) -> None:
        client = SupervisorClient(self.state_dir).connect()
        try:
            client.boot()
            described = self.limiter.describe()
            self.assertEqual(described["active_runtime_pid"], self.limiter.active_runtime_pid())
            self.assertIn("runtime_in_di_job", described)
            self.assertIn("supervisor_in_same_di_job", described)
        finally:
            client.close()


if __name__ == "__main__":
    unittest.main()
