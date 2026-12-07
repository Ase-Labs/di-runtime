#!/usr/bin/env python3
"""Execute the DI-RUNTIME test suites and report per-suite results.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Suites are reported separately so that a build report can state which categories of
evidence actually ran, rather than a single aggregate number that hides a skipped
category.

Usage::

    python run_tests.py                # every suite
    python run_tests.py security unit  # named suites only
    python run_tests.py --json         # machine-readable summary
"""

from __future__ import annotations

import json
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SUITES = ("unit", "integration", "recovery", "security", "longitudinal")

SUITE_PURPOSE = {
    "unit": "canonical serialization, time primitives, event hashing, enum strictness",
    "integration": "genesis, reopen, ledger chain, state head, migration, effects, supervisor",
    "recovery": "crash classification, unknown effect state, checkpoints, backup and restore",
    "security": "writer fencing, credential binding, capability policy, tamper detection",
    "longitudinal": "many epochs in sequence with verification after each one",
}


def _prepare_path() -> None:
    for entry in (ROOT / "src", ROOT / "tests"):
        path = str(entry)
        if path not in sys.path:
            sys.path.insert(0, path)


def run_suite(name: str, *, verbosity: int = 2) -> dict[str, object]:
    directory = ROOT / "tests" / name
    if not directory.is_dir():
        # Counted as an error, not as a quiet zero. RC5 audit: MISSING left `no_failures`
        # true, and `no_failures` is what tools/build_package.py gates the release on -- so
        # an extraction containing no tests at all reported "the package verifies from its
        # own extraction". A suite that could not be found did not pass.
        return {
            "suite": name,
            "status": "MISSING",
            "tests": 0,
            "failures": 0,
            "errors": 1,
            "skipped": 0,
            "elapsed_ms": 0,
            "detail": f"No tests/{name} directory. Nothing was run for this suite.",
        }

    loader = unittest.TestLoader()
    suite = loader.discover(str(directory), pattern="test_*.py", top_level_dir=str(directory))
    started = time.monotonic()
    runner = unittest.TextTestRunner(verbosity=verbosity, stream=sys.stderr)
    result = runner.run(suite)
    elapsed_ms = int((time.monotonic() - started) * 1000)

    return {
        "suite": name,
        "purpose": SUITE_PURPOSE.get(name, ""),
        "tests": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "elapsed_ms": elapsed_ms,
        "status": "PASSED" if result.wasSuccessful() else "FAILED",
    }


def main(argv: list[str]) -> int:
    _prepare_path()
    as_json = "--json" in argv
    names = [entry for entry in argv if not entry.startswith("-")] or list(SUITES)

    results = [run_suite(name, verbosity=1 if as_json else 2) for name in names]
    total = sum(int(entry.get("tests", 0)) for entry in results)
    skipped = sum(int(entry.get("skipped", 0)) for entry in results)
    failures = sum(int(entry.get("failures", 0)) for entry in results)
    errors = sum(int(entry.get("errors", 0)) for entry in results)
    # A suite that is FAILED or MISSING both mean "this release cannot be shipped": one
    # ran and disagreed, the other could not run at all. `no_failures` is derived from the
    # counts as well as the statuses, so a suite that reports an error without setting its
    # status cannot slip through either.
    failed = [entry for entry in results if entry.get("status") in {"FAILED", "MISSING"}]

    # `all_passed` used to be `not failed`, which read as true while tests were skipped.
    # The human-readable documents said "412 collected, 409 passed, 3 skipped" correctly
    # and this file said `all_passed: true`, so an automated consumer got a stronger claim
    # than any person reading the same release. The 0.1.9 RC3 preflight asked for the
    # difference to be explicit, so the counts are separate fields now and `all_passed` is
    # true only when nothing was skipped -- which is what the name says.
    summary = {
        "schema": "di.test_results/2",
        "suites": results,
        "total_tests": total,
        "collected": total,
        "passed": total - skipped - failures - errors,
        "skipped": skipped,
        "failures": failures,
        "errors": errors,
        "no_failures": (not failed) and failures == 0 and errors == 0 and total > 0,
        "all_passed": (not failed) and failures == 0 and errors == 0 and total > 0 and skipped == 0,
        "field_semantics": {
            "collected": "tests discovered and considered",
            "passed": "collected minus skipped, failures and errors",
            "skipped": "not run; establishes nothing, and is not a pass",
            "no_failures": (
                "nothing that ran failed, no suite was missing, and something actually "
                "ran -- this is the field to gate on"
            ),
            "all_passed": "no failures AND nothing skipped",
        },
        "python": sys.version.split()[0],
        "platform": sys.platform,
    }

    if as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print("\n" + "=" * 72)
        for entry in results:
            print(
                f"{entry['suite']:<14} {entry.get('status'):<8} "
                f"tests={entry.get('tests')} failures={entry.get('failures')} "
                f"errors={entry.get('errors')} ({entry.get('elapsed_ms')} ms)"
            )
        print("=" * 72)
        print(
            f"total: {total} collected, {total - skipped - failures - errors} passed, "
            f"{skipped} skipped, {failures} failures, {errors} errors"
        )

    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
