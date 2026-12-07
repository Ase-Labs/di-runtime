"""Release strings and counts have exactly one source of truth.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The 0.1.8 workstation audit found three different answers to "how many tests are there"
across one release: the README said 274, the shipped README in the package said 282, and
the build report said 291. It also found `Setup-DiHabitat.ps1` still announcing itself as
0.1.7 in a 0.1.8 package, which makes the provenance of every piece of evidence it
produces ambiguous.

Neither is a security defect. Both are the kind of drift that makes an evidence package
untrustworthy, which before a freeze is nearly as bad. These tests make the drift fail.
"""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime import RUNTIME_VERSION, __version__

ROOT = Path(__file__).resolve().parents[2]

#: Files whose banners and metadata must name the current release.
VERSIONED_SCRIPTS = (
    "tools/windows/Setup-DiHabitat.ps1",
    "tools/windows/Collect-DiEvidence.ps1",
)


class VersionConsistencyTests(unittest.TestCase):
    def test_the_package_and_runtime_versions_agree(self) -> None:
        self.assertEqual(RUNTIME_VERSION, f"DI-RUNTIME {__version__}")

    def test_pyproject_declares_the_same_version(self) -> None:
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^version = "([^"]+)"', text, re.MULTILINE)
        self.assertIsNotNone(match, "pyproject.toml declares no version.")
        self.assertEqual(match.group(1), __version__)

    def test_version_json_declares_the_same_version(self) -> None:
        document = json.loads((ROOT / "VERSION.json").read_text(encoding="utf-8"))
        self.assertEqual(document["runtime"], RUNTIME_VERSION)

    def test_the_migration_runner_records_the_same_version(self) -> None:
        from di_runtime.persistence.migrations import RUNTIME_VERSION as MIGRATION_VERSION

        self.assertEqual(MIGRATION_VERSION, RUNTIME_VERSION)

    def test_no_shipped_script_announces_an_older_release(self) -> None:
        """A 0.1.7 banner in a 0.1.9 package makes its evidence ambiguous."""

        stale = []
        for relative in VERSIONED_SCRIPTS:
            path = ROOT / relative
            if not path.exists():
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                for found in re.findall(r"DI-RUNTIME (\d+\.\d+\.\d+)", line):
                    # A line describing what an older release did is legitimate history;
                    # a banner or metadata field claiming to *be* one is not.
                    if found != __version__ and (
                        "Write-Host" in line or "written_by" in line or ".SYNOPSIS" in line
                    ):
                        stale.append((relative, line.strip()[:100]))
        self.assertEqual(stale, [], f"Scripts announcing a stale release: {stale}")


class TestCountConsistencyTests(unittest.TestCase):
    """Whatever the README claims about the suite must match what the suite contains."""

    def collect_total(self) -> int:
        """Count the suite the same way ``run_tests.py`` runs it.

        Deliberately the same discovery, so this cannot agree with a number that the
        actual runner would never produce.
        """

        import unittest as ut

        loader = ut.TestLoader()
        total = 0
        for suite_name in ("unit", "integration", "recovery", "security", "longitudinal"):
            directory = ROOT / "tests" / suite_name
            suite = loader.discover(
                str(directory), pattern="test_*.py", top_level_dir=str(directory)
            )
            total += suite.countTestCases()
        return total

    def test_the_readme_test_count_matches_the_suite(self) -> None:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        match = re.search(r"(\d+) tests across five suites", text)
        self.assertIsNotNone(match, "The README no longer states a test count.")
        self.assertEqual(
            int(match.group(1)),
            self.collect_total(),
            "The README's test count and the collected suite disagree. One of them is "
            "wrong, and a reader cannot tell which.",
        )

    def test_the_build_report_test_count_matches_the_suite(self) -> None:
        text = (ROOT / "BUILD_REPORT.md").read_text(encoding="utf-8")
        match = re.search(r"total\s+(\d+) tests", text)
        self.assertIsNotNone(match, "The build report no longer states a total.")
        self.assertEqual(int(match.group(1)), self.collect_total())

    #: Documents that describe *this* release and must therefore agree about its size.
    #: The changelog is excluded on purpose: its older sections state what earlier
    #: releases contained, and those numbers are history rather than drift.
    CURRENT_RELEASE_DOCUMENTS = (
        "README.md", "BUILD_REPORT.md", "docs/development/NEXT_CHAT_HANDOFF.md",
    )

    def test_every_total_stated_anywhere_agrees(self) -> None:
        """The 0.1.9 RC1 finding, and the reason it survived the previous fix.

        0.1.8 shipped three different test counts, and the fix was a test that checked
        one phrase in the README and one in the build report. So the README kept a second
        count -- "274 tests" in its status paragraph -- through two releases, in a file
        that had a test asserting its test count. The check matched a sentence, not a
        claim.

        This scans every number followed by "tests" in every document that describes this
        release, and requires each to be either the collected total or a per-suite total
        that appears in the build report's own table. Nothing else is allowed to look
        like a size claim.

        A count that names an earlier build on the same line is exempt. "it passed all
        320 tests of RC1" is a true statement about a build that no longer exists, and it
        is exactly the sentence a reader needs in order to understand why a green suite
        is not a proof. Forcing those out would trade an accurate history for a tidier
        regex -- so instead the attribution has to be explicit and on the line, which is
        also where a reader would look for it.
        """

        total = self.collect_total()
        per_suite = self.collect_per_suite()
        allowed = {total, *per_suite.values()}

        wrong: list[str] = []
        for name in self.CURRENT_RELEASE_DOCUMENTS:
            path = ROOT / name
            for number, line in self._test_count_claims(path.read_text(encoding="utf-8")):
                if number not in allowed:
                    wrong.append(f"{name}: {number} in {line!r}")

        self.assertEqual(
            wrong,
            [],
            f"These documents state test counts the suite does not produce (total "
            f"{total}, per suite {per_suite}): {wrong}",
        )

    def test_the_version_file_states_the_executed_total(self) -> None:
        """VERSION.json is the machine-readable claim, and it drifted to 319."""

        import json

        document = json.loads((ROOT / "VERSION.json").read_text(encoding="utf-8"))
        executed = document["verification_status"]["EXECUTED_ON_LINUX"]
        stated = [entry for entry in executed if "test suite" in entry]
        self.assertEqual(len(stated), 1, f"Expected exactly one test-suite claim: {stated}")
        match = re.search(r"(\d+) tests", stated[0])
        self.assertIsNotNone(match, f"No count in {stated[0]!r}")
        self.assertEqual(int(match.group(1)), self.collect_total())

    def test_the_per_suite_table_adds_up(self) -> None:
        """A total that matches while its parts do not would be arithmetic, not truth."""

        text = (ROOT / "BUILD_REPORT.md").read_text(encoding="utf-8")
        table = {
            name: int(count)
            for name, count in re.findall(
                r"^(unit|integration|recovery|security|longitudinal)\s+(\d+) tests",
                text,
                re.MULTILINE,
            )
        }
        self.assertEqual(
            table,
            self.collect_per_suite(),
            "The build report's per-suite breakdown does not match the collected suites.",
        )
        self.assertEqual(sum(table.values()), self.collect_total())

    # -- helpers ---------------------------------------------------------------

    def collect_per_suite(self) -> dict[str, int]:
        import unittest as ut

        loader = ut.TestLoader()
        counts: dict[str, int] = {}
        for suite_name in ("unit", "integration", "recovery", "security", "longitudinal"):
            directory = ROOT / "tests" / suite_name
            suite = loader.discover(
                str(directory), pattern="test_*.py", top_level_dir=str(directory)
            )
            counts[suite_name] = suite.countTestCases()
        return counts

    @classmethod
    def prior_build_pattern(cls) -> "re.Pattern[str]":
        """Lines naming an earlier build state history, not this release's size.

        Derived from VERSION.json rather than hard-coded. The first version of this
        listed RC1, then RC1|RC2, and would have needed editing every candidate -- a
        drift-detector that itself drifts. Any release candidate number other than the
        current one is a prior build, as is any earlier 0.1.x.
        """

        document = json.loads((ROOT / "VERSION.json").read_text(encoding="utf-8"))
        current = re.search(r"RC(\d+)", str(document.get("release_candidate", "")))
        current_rc = current.group(1) if current else None
        # Every RC except the current one.
        if current_rc:
            rc_clause = rf"\bRC(?!{current_rc}\b)\d+\b"
        else:
            rc_clause = r"\bRC\d+\b"
        return re.compile(rf"{rc_clause}|\b0\.1\.[0-8]\b|\bpredecessor\b", re.IGNORECASE)

    @classmethod
    def _test_count_claims(cls, text: str) -> list[tuple[int, str]]:
        """Numbers presented as a count of *this release's* tests."""

        pattern = cls.prior_build_pattern()
        claims: list[tuple[int, str]] = []
        for line in text.splitlines():
            if pattern.search(line):
                continue
            for match in re.finditer(r"(\d[\d,]*)\s+tests\b", line):
                # "0 failures" and version numbers are not size claims; "N tests" is.
                claims.append((int(match.group(1).replace(",", "")), line.strip()[:110]))
        return claims


if __name__ == "__main__":
    unittest.main()
