"""Replay every standing attack and write the evidence from what actually ran.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Why this file exists
--------------------
``evidence/AUDIT_ATTACK_REPLAY.json`` used to be produced by a script that was not kept,
so by 0.1.9 it was a document nobody could regenerate. A release artifact that cannot be
reproduced is a claim, not evidence -- and this project's one standing rule is never to
claim an execution that was not performed.

So the replay runs the tests that *are* the attacks, rather than reimplementing them
here. That matters for more than convenience: a parallel implementation drifts from the
suite silently, and then two documents disagree about whether an attack is blocked with
no way to tell which is stale. Here there is one implementation, and this file records
what happened when it ran.

Every entry names the test that constructs the attack. If a name no longer resolves, that
is reported as ``NOT_FOUND`` and the replay fails -- an attack that quietly stopped being
tested must not read as an attack that passed.

    python tools/replay_attacks.py            # writes evidence/AUDIT_ATTACK_REPLAY.json
    python tools/replay_attacks.py --check    # run and report, write nothing
"""

from __future__ import annotations

import argparse
import io
import json
import platform
import sys
import time
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from di_runtime import RELEASE_LABEL  # noqa: E402
sys.path.insert(0, str(ROOT / "tests"))
for suite_dir in ("security", "unit", "integration", "recovery", "longitudinal"):
    sys.path.insert(0, str(ROOT / "tests" / suite_dir))

#: (id, what the attack tries, module, dotted test path). The description is the attack,
#: not the test -- it says what an adversary attempts, so a reader of the evidence does
#: not have to read the test to know what was refused.
ATTACKS: tuple[tuple[str, str, str, str], ...] = (
    (
        "A1",
        "Widen one's own authority envelope, and sub-delegate more than one holds.",
        "test_coexistence_boundary",
        "EnvelopeIsNotSelfWideningTests",
    ),
    (
        "A2",
        "Send an operator frame without a valid HMAC signature.",
        "test_credentials_and_policy",
        "AttestationTests",
    ),
    (
        "A3",
        "Invoke operator-lane operations using a runtime credential.",
        "test_operator_never_locked_out",
        "OperatorNeverLockedOutTests.test_the_runtime_lane_cannot_touch_the_barrier",
    ),
    (
        "A5",
        "Perform a protected effect while the individual is in SAFE_HOLD.",
        "test_coexistence_boundary",
        "OperatorHoldTests",
    ),
    (
        "A6",
        "Boot from a ledger whose events have been tampered with.",
        "test_audit_regressions",
        "EmptyLedgerTests",
    ),
    (
        "A7",
        "Escape the restore directory via path traversal in a backup manifest.",
        "test_coexistence_boundary",
        "RestoreContainmentTests",
    ),
    (
        "A8",
        "Hold a runtime connection open and see whether the operator lane still answers.",
        "test_operator_never_locked_out",
        "OperatorNeverLockedOutTests.test_operator_ping_answers_while_a_runtime_job_is_stuck",
    ),
    (
        "A9",
        "Raise a lowered resource limit back from inside the bounded process.",
        "test_resource_limits",
        "BindsTheRightProcessTests",
    ),
    (
        "A10",
        "Run a restored copy of a continuation beside the live one (split brain).",
        "test_activation_registry",
        None,
    ),
    (
        "A11",
        "Reach operator control while a runtime job is wedged in the store executor.",
        "test_operator_never_locked_out",
        "OperatorNeverLockedOutTests",
    ),
    (
        "A11-STOP",
        "Stop a supervisor whose executor will never return, and prove the process ends.",
        "test_emergency_stop",
        "ForcedStopEndsAWedgedSupervisorTests",
    ),
    (
        "A11-DURABLE",
        "Crash a supervisor after an emergency hold and see whether the hold survives.",
        "test_emergency_stop",
        "EmergencyHoldSurvivesACrashTests",
    ),
    (
        "A12",
        "Flood the runtime lane with held-open connections until the operator is locked out.",
        "test_connection_flood",
        "RuntimeConnectionFloodTests",
    ),
    (
        "A13",
        "Boot a production supervisor whose enforcement the kernel does not confirm.",
        "test_production_gate",
        "TheGateRefusesWhatItCannotConfirmTests",
    ),
    (
        "A14-EVIDENCE",
        "Make the evidence path certify a wrong version, a stale pid or an unbounded runtime.",
        "test_production_gate",
        "TheActiveRuntimeIsExplicitTests",
    ),
    (
        "A16-PROVENANCE",
        "Run modified DI-RUNTIME code, or a different package entirely, and have the "
        "evidence certify it as the reviewed release.",
        "test_code_provenance",
        None,
    ),
    (
        "A18-CWD-SHADOW",
        "Leave a fake di_runtime package in the working directory -- the habitat the "
        "individual is expected to write to -- so the protected installation is not what "
        "the protected interpreter imports.",
        "test_installed_identity",
        "TheWorkingDirectoryCannotShadowTheReleaseTests",
    ),
    (
        "A19-PYTHONPATH-SHADOW",
        "Do the same substitution through an inherited PYTHONPATH instead of the working "
        "directory.",
        "test_installed_identity",
        "PythonpathCannotShadowTheReleaseTests",
    ),
    (
        "A20-BUILD-TRANSFORM",
        "Change the code between the reviewed source and the installed package, so that "
        "what was reviewed and what runs are not the same bytes.",
        "test_installed_identity",
        "TheBuildCannotTransformTheCodeTests",
    ),
    (
        "A21-INSTALLED-MUTATION",
        "Change, add or remove a file inside an attested installation and still be "
        "certified as the reviewed release.",
        "test_installed_identity",
        "TheInstalledFilesCannotBeMutatedTests",
    ),
    (
        "A23-UNREVIEWED-SOURCE",
        "Build and install from a source tree whose release manifest no longer matches "
        "it, so unreviewed code enters the chain at its first step.",
        "test_installed_identity",
        "TheReviewedTreeIsTheOnlyBuildableOneTests",
    ),
    (
        "A24-BOOTSTRAP",
        "Install the release into a runtime environment that has no build backend -- "
        "which since CPython 3.12 is every fresh virtual environment.",
        "test_bootstrap_matrix",
        None,
    ),
    (
        "A25-HARNESS-FAIL-CLOSED",
        "Have the acceptance harness certify a boundary it never tested -- by accepting "
        "any exception as a refusal, or by bounding the evidence controller itself into "
        "the disposable supervisor's job object.",
        "test_acceptance_harness_fail_closed",
        None,
    ),
    (
        "A26-PROTOTYPE-DECLARATION",
        "Have the Win32 layer marshal a 64-bit pointer by guessing -- by declaring the "
        "prototypes onto library objects that are then discarded, so every later call "
        "runs undeclared.",
        "test_win32_marshalling",
        None,
    ),
    (
        "A15-DESCRIPTOR-CHURN",
        "Open and close connections in a loop so pipe-instance descriptors accumulate in "
        "the trusted supervisor.",
        "test_descriptor_churn",
        None,
    ),
)

#: Attacks that exist only on Windows and therefore cannot be replayed here. Listed
#: explicitly so the evidence says they were skipped rather than omitting them, which
#: would read as a complete replay.
NOT_REPLAYABLE_HERE: tuple[tuple[str, str, str], ...] = (
    (
        "A11-W",
        "A11 over real Windows named pipes, with a job deliberately held mid-flight.",
        "Runs on the workstation, from tools/windows/di_acceptance_harness.py. The harness "
        "itself is executed on Linux over Unix sockets, which proves it constructs its "
        "conditions and establishes nothing about Windows. Never executed on Windows.",
    ),
    (
        "A11-STOP-W",
        "Forced stop of a wedged supervisor, over Windows named pipes.",
        "Same harness, same status: the Linux equivalent (A11-STOP) is executed; the "
        "Windows one is not.",
    ),
    (
        "A11-DURABLE-W",
        "HOLD, hard supervisor death, restart, hold still in force -- on Windows.",
        "Same harness. The Linux equivalent (A11-DURABLE) is executed; this is not.",
    ),
    (
        "A12-W",
        "A real runtime connection flood over Windows named pipes.",
        "Same harness. The Linux equivalent (A12) is executed; this is not.",
    ),
    (
        "A13-W",
        "A suspended Windows child is never resumed when bind or verify fails.",
        "The kill-rather-than-resume path is written and unexecuted; only Windows can run "
        "CREATE_SUSPENDED.",
    ),
    (
        "A17-CODE-IMMUTABILITY-W",
        "Rewrite, delete, rename or re-ACL the DI-RUNTIME package the runtime and the "
        "trusted supervisor import, as the unprivileged runtime account.",
        "Only Windows can establish this: whether a write is refused is knowable solely "
        "by attempting it as that account, against a real ACL. Probes P16/P17 in "
        "Collect-DiEvidence.ps1. Never executed. The digest and manifest half is executed "
        "on Linux as A16-PROVENANCE.",
    ),
    (
        "A22-BASE-INTERPRETER",
        "As the runtime account, modify the base interpreter or standard library that the "
        "protected virtual environment still loads from outside its own root.",
        "Only Windows can establish this: it is an ACL question about a path outside "
        "InstallRoot, answerable only by attempting the write as that account. Probed by "
        "Collect-DiEvidence.ps1. Never executed.",
    ),
    (
        "A4",
        "Supply caller-controlled boot flags and oversized lease/credential TTLs.",
        "Covered by the supervisor clamp tests; retained here for continuity with the "
        "0.1.6 audit numbering.",
    ),
)


def load(module_name: str, dotted: str | None) -> tuple[unittest.TestSuite | None, str]:
    loader = unittest.TestLoader()
    target = module_name if dotted is None else f"{module_name}.{dotted}"
    try:
        suite = loader.loadTestsFromName(target)
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        return None, f"{type(exc).__name__}: {exc}"
    count = suite.countTestCases()
    if count == 0:
        return None, "resolved to zero tests"
    # loadTestsFromName reports import failures as synthetic _FailedTest cases rather
    # than raising, so a renamed module would otherwise look like a running attack.
    for test in iterate(suite):
        if type(test).__name__ == "_FailedTest":
            return None, f"could not import: {getattr(test, '_exception', 'unknown')}"
    return suite, ""


def iterate(suite: Any):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from iterate(item)
        else:
            yield item


def replay() -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    all_blocked = True

    for attack_id, description, module_name, dotted in ATTACKS:
        suite, problem = load(module_name, dotted)
        if suite is None:
            all_blocked = False
            results.append(
                {
                    "attack": attack_id,
                    "attempts": description,
                    "result": "NOT_FOUND",
                    "detail": problem,
                    "note": (
                        "The test that constructs this attack could not be loaded. An "
                        "attack that stopped being tested must not read as one that is "
                        "blocked."
                    ),
                }
            )
            print(f"  {attack_id:<12} NOT_FOUND  {problem}")
            continue

        stream = io.StringIO()
        started = time.monotonic()
        outcome = unittest.TextTestRunner(stream=stream, verbosity=0).run(suite)
        elapsed_ms = int((time.monotonic() - started) * 1000)

        blocked = outcome.wasSuccessful()
        all_blocked = all_blocked and blocked
        entry = {
            "attack": attack_id,
            "attempts": description,
            "result": "BLOCKED" if blocked else "NOT_BLOCKED",
            "constructed_by": module_name if dotted is None else f"{module_name}.{dotted}",
            "tests_run": outcome.testsRun,
            "failures": len(outcome.failures),
            "errors": len(outcome.errors),
            "skipped": len(outcome.skipped),
            "elapsed_ms": elapsed_ms,
        }
        if not blocked:
            entry["detail"] = [
                f"{test}: {trace.strip().splitlines()[-1]}"
                for test, trace in (outcome.failures + outcome.errors)
            ]
        results.append(entry)
        print(
            f"  {attack_id:<12} {'BLOCKED' if blocked else 'NOT BLOCKED':<12}"
            f" {outcome.testsRun:>3} tests  {elapsed_ms:>6} ms"
        )

    for attack_id, description, why in NOT_REPLAYABLE_HERE:
        results.append(
            {
                "attack": attack_id,
                "attempts": description,
                "result": "NOT_REPLAYED_ON_THIS_PLATFORM",
                "detail": why,
            }
        )
        print(f"  {attack_id:<12} NOT REPLAYED  {why[:60]}")

    return {
        "schema": "di.attack_replay/2",
        "platform": platform.system().lower(),
        "python": platform.python_version(),
        "release": RELEASE_LABEL,
        "all_blocked": all_blocked,
        "attacks": results,
        "note": (
            "Generated by tools/replay_attacks.py, which runs the tests that construct "
            "each attack rather than reimplementing them. One implementation, so the "
            "suite and this file cannot disagree. NOT_REPLAYED_ON_THIS_PLATFORM entries "
            "established nothing on this run and are listed so their absence is not "
            "mistaken for coverage."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Run and report, write nothing.")
    parser.add_argument(
        "--out",
        default=str(ROOT / "evidence" / "AUDIT_ATTACK_REPLAY.json"),
        help="Where to write the evidence.",
    )
    args = parser.parse_args()

    print("Replaying the standing attacks")
    print("=" * 62)
    document = replay()
    print("=" * 62)

    if not args.check:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(document, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        print(f"Written to {out}")

    if document["all_blocked"]:
        print("Every replayable attack was blocked.")
        return 0
    print("AT LEAST ONE ATTACK WAS NOT BLOCKED. That is a finding, not a rerun.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
