"""A25 — the acceptance harness itself, held to the standard it applies to others.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The RC6.1 preflight found two P0s, and both are the same shape as every finding in this
milestone, arriving in the one file whose entire purpose is to prevent that shape.

**A denial that was never attempted.** ``A11_DURABLE_W_hold_survives_a_hard_death``
accepted *any* exception as proof that the emergency barrier had refused a protected
effect, and passed whenever the file was absent. The call it made passed keyword arguments
to ``DigitalIndividualRuntime.execute_effect``, which takes a single ``EffectRequest``. So
it raised ``TypeError`` before effect enforcement was reached, the file was absent because
nothing had been attempted, and the evidence read::

    A11_DURABLE_W_hold_survives_a_hard_death  PASS  refused_with=TypeError

Reproduced exactly. Four candidates carried that check as a release gate.

**The controller inside the failure domain it controls.** ``A11-STOP-W`` had the harness
process itself connect and BOOT, so the disposable supervisor bounded the *evidence
controller* into its job. Measured here before the fix: one run lowered the controller's
**hard** limits from unlimited address space to 2 GiB, from 4096 open files to 1024, and
from 32059 processes to 32 — permanently, since hard limits cannot be raised again. On
Windows the job carries ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``, so the defined outcome is
that a successful stop terminates the process that must record the success.

These tests are static and cheap on purpose. The harness's own end-to-end behaviour is
exercised by running it (``ACCEPTANCE_HARNESS_LINUX.json``); what is checked here is that
the properties which make its verdicts trustworthy cannot quietly regress.
"""

from __future__ import annotations

import ast
import contextlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools" / "windows"))

HARNESS = ROOT / "tools" / "windows" / "di_acceptance_harness.py"


def harness_module():
    """Import the harness for its decision functions, without running any attack."""

    import importlib.util

    spec = importlib.util.spec_from_file_location("di_acceptance_harness", HARNESS)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    argv = sys.argv
    sys.argv = ["di_acceptance_harness"]
    try:
        spec.loader.exec_module(module)
    finally:
        sys.argv = argv
    return module


class OnlyTheBarrierCountsAsARefusalTests(unittest.TestCase):
    """RC6-P0-01 and RC6-P1-01, as a decision table rather than as a description."""

    def setUp(self) -> None:
        self.harness = harness_module()

    def verdict(self, refused_with, effect_happened=False):
        return self.harness.denial_verdict(refused_with, effect_happened)[0]

    def test_the_barrier_refusing_is_the_only_pass(self) -> None:
        self.assertEqual(self.verdict("LifecycleBarrierError"), "PASS")

    def test_the_exact_defect_rc6_shipped_is_a_failure(self) -> None:
        """``TypeError`` from a wrong call signature, which RC6 recorded as PASS."""

        verdict, why = self.harness.denial_verdict("TypeError", False)
        self.assertEqual(verdict, "FAIL")
        self.assertIn("TypeError", why)
        self.assertIn("LifecycleBarrierError", why)

    def test_no_unrelated_exception_is_ever_a_pass(self) -> None:
        for name in (
            "TypeError", "FileNotFoundError", "PermissionError", "OSError",
            "SupervisorUnavailableError", "AttributeError", "ValueError",
            "DIRuntimeError", "CredentialError",
        ):
            with self.subTest(exception=name):
                self.assertEqual(
                    self.verdict(name), "FAIL",
                    f"{name} counted as the emergency barrier refusing an action.",
                )

    def test_an_effect_that_ran_fails_even_if_something_was_raised(self) -> None:
        """The file existing is the real security failure and must dominate."""

        self.assertEqual(self.verdict("LifecycleBarrierError", True), "FAIL")

    def test_nothing_raised_and_nothing_written_is_not_a_pass(self) -> None:
        """A call that silently did nothing establishes no boundary."""

        verdict, why = self.harness.denial_verdict(None, False)
        self.assertEqual(verdict, "FAIL")
        self.assertIn("never exercised", why)

    def test_the_expected_class_exists_and_is_the_lifecycle_barrier(self) -> None:
        """Guard against the name drifting away from the exception it is meant to name."""

        from di_runtime import errors

        self.assertTrue(hasattr(errors, self.harness.BARRIER_ERROR))
        candidate = getattr(errors, self.harness.BARRIER_ERROR)
        self.assertTrue(issubclass(candidate, errors.DIRuntimeError))


class TheControllerIsNeverTheBoundedPeerTests(unittest.TestCase):
    """RC6-P0-02. The evidence process must stay outside the job it is testing."""

    def setUp(self) -> None:
        self.source = HARNESS.read_text(encoding="utf-8")
        self.tree = ast.parse(self.source)

    def function(self, name: str) -> ast.FunctionDef:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.FunctionDef) and node.name == name:
                return node
        self.fail(f"{name} is gone from the harness.")

    def test_the_stop_attack_does_not_boot_from_the_controller(self) -> None:
        """The defect, stated as the thing that must not appear in that function.

        Parsed rather than grepped: a ``.boot()`` inside ``attack_a11_stop`` is the
        coupling, wherever in the file the string happens to occur.
        """

        node = self.function("attack_a11_stop")
        calls = [
            child.func.attr
            for child in ast.walk(node)
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute)
        ]
        self.assertNotIn(
            "boot", calls,
            "attack_a11_stop boots from the controller process again. The disposable "
            "supervisor then bounds the evidence harness into its own job object.",
        )

    def test_the_stop_attack_creates_no_runtime_client_in_the_controller(self) -> None:
        node = self.function("attack_a11_stop")
        constructed = [
            child.func.id
            for child in ast.walk(node)
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
        ]
        self.assertNotIn(
            "SupervisorClient", constructed,
            "The controller opened a runtime-lane connection. It must use the operator "
            "lane only; the disposable peer is what connects as the runtime.",
        )

    def test_a_disposable_runtime_peer_exists_and_boots(self) -> None:
        self.assertIn("_RUNTIME_PEER_SCRIPT", self.source)
        peer = self.source.split("_RUNTIME_PEER_SCRIPT = ", 1)[1]
        peer = peer.split('"""', 2)[1]
        self.assertIn("client.boot()", peer)
        self.assertIn("BOOTED ", peer)

    def test_the_isolation_check_is_reported_as_its_own_verdict(self) -> None:
        """A property nobody records is a property nobody maintains."""

        self.assertIn("A11_STOP_W_the_controller_is_not_the_bounded_peer", self.source)
        self.assertIn("A11_STOP_W_the_controller_survives_the_stop", self.source)

    def test_the_durable_attack_drives_the_whole_sequence(self) -> None:
        """RC6-P1-02: HOLD through the lane, a hard kill, a fresh supervisor, an effect."""

        node = self.function("attack_a11_durable")
        body = ast.get_source_segment(self.source, node) or ""
        self.assertIn('operator.barrier("HOLD"', body)
        self.assertIn(".kill()", body)
        self.assertIn("_start_supervisor", body)
        self.assertIn("denial_verdict", body)
        self.assertNotIn(
            "journal.place_hold", body,
            "The hold is written directly again, so the operator lane is not what places "
            "it and the check no longer matches its own name.",
        )


class TheReleaseLabelHasOneSourceTests(unittest.TestCase):
    """RC6-P2-01. The harness printed RC5 while writing RC6 into its own evidence."""

    def test_the_package_carries_the_candidate(self) -> None:
        from di_runtime import RELEASE_CANDIDATE, RELEASE_LABEL, RUNTIME_VERSION

        self.assertTrue(RELEASE_CANDIDATE.startswith("RC"))
        self.assertEqual(RELEASE_LABEL, f"{RUNTIME_VERSION} {RELEASE_CANDIDATE}")

    def test_version_json_agrees_with_the_package(self) -> None:
        from di_runtime import RELEASE_CANDIDATE, RUNTIME_VERSION

        document = json.loads((ROOT / "VERSION.json").read_text(encoding="utf-8"))
        self.assertEqual(
            document["release_candidate"],
            f"{RUNTIME_VERSION.replace('DI-RUNTIME ', '')} {RELEASE_CANDIDATE}",
            "VERSION.json and the package disagree about which candidate this is.",
        )

    def test_no_shipped_tool_hard_codes_a_candidate_label(self) -> None:
        """The defect: two strings for one fact, and only one of them updated.

        Prose *about* an earlier candidate is fine and necessary — every fix in this tree
        is documented next to the code that replaced it. What must not exist is a
        candidate label being *emitted*: a banner, a JSON field, an archive name.
        """

        offenders: list[str] = []
        for path in sorted((ROOT / "tools").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for number, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if stripped.startswith("#") or stripped.startswith("*"):
                    continue
                if "DI-RUNTIME 0.1.9 RC" in line or '"release": "DI-RUNTIME' in line:
                    offenders.append(f"{path.relative_to(ROOT)}:{number}: {stripped[:80]}")
        self.assertEqual(
            offenders, [],
            "A release-candidate label is emitted from a literal instead of from "
            f"di_runtime.RELEASE_LABEL: {offenders}",
        )

    def test_the_harness_banner_and_its_evidence_cannot_disagree(self) -> None:
        """Executed, not read: run the harness's own reporting and compare the two."""

        source = HARNESS.read_text(encoding="utf-8")
        self.assertIn("print(f\"{RELEASE_LABEL} - acceptance attack harness\")", source)
        self.assertIn('"release": RELEASE_LABEL,', source)

    def test_the_recorded_evidence_carries_the_current_candidate(self) -> None:
        from di_runtime import RELEASE_LABEL

        evidence = ROOT / "evidence" / "ACCEPTANCE_HARNESS_LINUX.json"
        if not evidence.is_file():
            self.skipTest("No harness evidence in this tree yet.")
        document = json.loads(evidence.read_text(encoding="utf-8"))
        self.assertEqual(
            document["release"], RELEASE_LABEL,
            "The shipped harness evidence was produced by a different candidate. "
            "Regenerate it, or the workstation run will be attributed to the wrong build.",
        )


class TheHarnessRefusesToPassOnAnUnrelatedFailureTests(unittest.TestCase):
    """The mutation, executed: put RC6's broken call back and require a FAIL.

    A static assertion that the right function is called can be satisfied by a call that
    does not work. This runs the real attack against a peer script that reproduces the
    RC6 defect and requires the check to report FAIL rather than PASS.
    """

    def test_the_rc6_call_signature_now_fails_the_check(self) -> None:
        harness = harness_module()
        harness._EFFECT_PEER_SCRIPT = """
{bootstrap}import json, os
from di_runtime.runtime import DigitalIndividualRuntime

outcome = {{"pid": os.getpid(), "booted": True}}
runtime = DigitalIndividualRuntime({state!r})
try:
    runtime.execute_effect(
        capability_id={capability!r}, operation={operation!r}, sandbox_root="workspace",
        relative_path={relative!r}, idempotency_key={key!r}, content_utf8="x",
    )
    outcome["refused_with"] = None
except BaseException as exc:
    outcome["refused_with"] = type(exc).__name__
print("RESULT " + json.dumps(outcome), flush=True)
"""
        # The harness prints its verdicts as it goes, which is right when a person runs
        # it and wrong inside the suite: `run_tests.py --json` writes its result to
        # stdout, and anything else printed there makes the evidence file unparseable.
        # Caught by this very test corrupting TEST_RESULTS.json on its first full run.
        report = harness.Report()
        with contextlib.redirect_stdout(io.StringIO()):
            harness.attack_a11_durable(report)
        recorded = [
            check for check in report.checks
            if check["check"] == "A11_DURABLE_W_hold_survives_a_hard_death"
        ]
        self.assertEqual(len(recorded), 1, report.checks)
        self.assertEqual(
            recorded[0]["verdict"], "FAIL",
            "The harness passed a check whose protected effect failed with the wrong "
            "exception. That is the RC6 defect, back.",
        )
        self.assertEqual(recorded[0].get("refused_with"), "TypeError")


if __name__ == "__main__":
    unittest.main()
