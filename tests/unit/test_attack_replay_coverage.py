"""Every attack the build report claims is replayed must actually be replayed.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The evidence file for the 0.1.9 RC1 attack replay could not be regenerated: whatever
produced it had not been kept. A release artifact nobody can reproduce is a claim rather
than evidence, and the failure mode is quiet -- an attack drops out of the replay, the
file keeps saying "blocked" from the last time it was written, and nothing disagrees.

``tools/replay_attacks.py`` fixes the reproducibility half by running the tests that
construct each attack. This file fixes the other half: the table in `BUILD_REPORT.md` and
the replay's attack list have to name the same attacks, so neither can gain or lose one
without the other noticing.
"""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))


def replay_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "replay_attacks", ROOT / "tools" / "replay_attacks.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TheReplayAndTheReportAgreeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.replay = replay_module()

    def report_attacks(self) -> set[str]:
        """Attack ids from the build report's replay table."""

        text = (ROOT / "BUILD_REPORT.md").read_text(encoding="utf-8")
        section = text.split("## 5. Attacks replayed", 1)
        self.assertEqual(len(section), 2, "The build report has no attack replay section.")
        body = section[1].split("\n---", 1)[0]
        found: set[str] = set()
        for line in body.splitlines():
            if not line.startswith("|"):
                continue
            # Every id on the line, not just the first: one row can name several related
            # attacks ("A11-W / A12-W / ..."), and matching only the first would report
            # the rest as undocumented. Multi-segment ids like A15-DESCRIPTOR-CHURN need
            # the repeated group too -- without it the parser silently truncated to
            # A15-DESCRIPTOR and claimed the real attack was missing.
            found.update(re.findall(r"\b(A\d+(?:-[A-Z]+)*)\b", line))
        return found

    def replay_attacks(self) -> set[str]:
        return {entry[0] for entry in self.replay.ATTACKS} | {
            entry[0] for entry in self.replay.NOT_REPLAYABLE_HERE
        }

    def test_the_report_names_no_attack_the_replay_does_not_run(self) -> None:
        missing = self.report_attacks() - self.replay_attacks()
        self.assertEqual(
            missing,
            set(),
            f"The build report claims these attacks are replayed, but the replay does "
            f"not know about them: {sorted(missing)}. The table would keep saying "
            "'blocked' for an attack nobody runs.",
        )

    def test_the_replay_runs_no_attack_the_report_omits(self) -> None:
        """A standing attack that no document mentions is one nobody will maintain."""

        undocumented = self.replay_attacks() - self.report_attacks()
        self.assertEqual(
            undocumented,
            set(),
            f"These attacks are replayed but absent from the build report's table: "
            f"{sorted(undocumented)}.",
        )

    def test_every_replayed_attack_names_the_test_that_constructs_it(self) -> None:
        for attack_id, description, module_name, dotted in self.replay.ATTACKS:
            with self.subTest(attack=attack_id):
                self.assertTrue(description.strip(), f"{attack_id} has no description.")
                self.assertTrue(module_name.startswith("test_"), module_name)

    def test_the_windows_only_attack_is_marked_unexecuted(self) -> None:
        """A11-W is the one attack in the table that has never run. It must say so."""

        windows_only = dict(
            (entry[0], entry[2]) for entry in self.replay.NOT_REPLAYABLE_HERE
        )
        self.assertIn("A11-W", windows_only)
        self.assertIn("Never executed", windows_only["A11-W"])


class TheRecordedEvidenceMatchesTheReplayTests(unittest.TestCase):
    """The written file has to describe the attacks the replay actually knows about."""

    EVIDENCE = ROOT / "evidence" / "AUDIT_ATTACK_REPLAY.json"

    def test_the_evidence_exists_and_is_the_current_schema(self) -> None:
        self.assertTrue(self.EVIDENCE.exists(), "No attack replay evidence in the package.")
        document = json.loads(self.EVIDENCE.read_text(encoding="utf-8"))
        self.assertEqual(document["schema"], "di.attack_replay/2")

    def test_it_covers_every_attack_the_replay_defines(self) -> None:
        module = replay_module()
        document = json.loads(self.EVIDENCE.read_text(encoding="utf-8"))
        recorded = {entry["attack"] for entry in document["attacks"]}
        expected = {entry[0] for entry in module.ATTACKS} | {
            entry[0] for entry in module.NOT_REPLAYABLE_HERE
        }
        self.assertEqual(
            recorded,
            expected,
            "The recorded evidence and the replay disagree about which attacks exist. "
            "Regenerate with `python tools/replay_attacks.py`.",
        )

    def test_an_unreplayed_attack_is_not_recorded_as_blocked(self) -> None:
        """The distinction the whole evidence scheme rests on."""

        document = json.loads(self.EVIDENCE.read_text(encoding="utf-8"))
        for entry in document["attacks"]:
            with self.subTest(attack=entry["attack"]):
                self.assertIn(
                    entry["result"],
                    {"BLOCKED", "NOT_BLOCKED", "NOT_FOUND", "NOT_REPLAYED_ON_THIS_PLATFORM"},
                )
                if entry["result"] == "BLOCKED":
                    self.assertGreater(
                        entry["tests_run"],
                        0,
                        f"{entry['attack']} is recorded as blocked with no tests run.",
                    )


if __name__ == "__main__":
    unittest.main()
