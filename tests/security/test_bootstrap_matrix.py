"""A24 — the acceptance install, on every Python this machine has.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The RC5 preflight found a P0 that six audits and 487 green tests had not::

    fresh venv, Python 3.13
    pip install --no-build-isolation --no-index <SourceRoot>
    -> BackendUnavailable: Cannot import 'setuptools.build_meta'

Since CPython 3.12, ``ensurepip`` seeds a virtual environment with ``pip`` and nothing
else. ``setuptools`` is no longer there. ``--no-build-isolation`` requires the build
backend to be importable *by the interpreter pip is running under* — and that interpreter
is the freshly created runtime environment. So the acceptance install could not complete
on the very Python version the workstation uses.

**Why the suite said nothing.** Every test built its installation with the one interpreter
the suite happened to run under, 3.11, whose ``ensurepip`` still seeds setuptools into
every venv. The skip guard made it worse rather than better: it asked ``sys.executable``
whether setuptools was importable and then built with a *different* interpreter. It
answered, and the answer was about another Python.

That is the same defect as a check reporting PASS without measuring, one level up: the
condition was never varied, so the property was never tested. A single-version suite
cannot say anything about a version-dependent bootstrap.

So this file runs the real chain — plan, install, attest, verify — once per interpreter
installed on this machine, and it is written to **fail rather than skip** when a version
that should work does not. It is slow and it is meant to be: it is the only test here that
says anything about the workstation's Python.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "tools" / "install_release.py"

from wheel_builder import (  # noqa: E402
    available_interpreters,
    build_release_wheel,
    pick_builder,
    seeds_build_backend,
)


def release_with_wheel(destination: Path, builder: str) -> Path:
    """A copy of this tree with a wheel in it and a manifest that covers the wheel."""

    shutil.copytree(
        ROOT, destination,
        ignore=shutil.ignore_patterns(
            "__pycache__", "build", "dist", "wheelhouse", "*.egg-info", ".git"
        ),
    )
    build_release_wheel(destination, builder)
    subprocess.run(
        [builder, str(destination / "tools" / "build_package.py"), "--manifest-only"],
        check=True, capture_output=True, timeout=600,
    )
    return destination


class TheAcceptanceInstallWorksOnEveryPythonHereTests(unittest.TestCase):
    """A24. The chain, run once per interpreter, with the wheel that ships."""

    release: Path
    workspace: Path
    builder: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.workspace = Path(tempfile.mkdtemp(prefix="di-bootstrap-"))
        cls.builder, how = pick_builder(cls.workspace / "builders")
        if not cls.builder:
            shutil.rmtree(cls.workspace, ignore_errors=True)
            raise unittest.SkipTest(how)
        cls.release = release_with_wheel(cls.workspace / "release", cls.builder)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.workspace, ignore_errors=True)

    def install_with(self, label: str, python: str) -> dict:
        """plan -> install -> attest -> verify, into a fresh venv made by ``python``."""

        target = self.workspace / f"install-{label.replace('.', '_')}"
        shutil.rmtree(target, ignore_errors=True)
        made = subprocess.run(
            [python, "-m", "venv", str(target)], capture_output=True, text=True, timeout=600
        )
        self.assertEqual(made.returncode, 0, f"{label}: venv creation failed: {made.stderr[-800:]}")
        interpreter = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        plan = self.workspace / f"plan-{label}.json"

        def step(*args: str) -> subprocess.CompletedProcess:
            completed = subprocess.run(
                [self.builder, str(INSTALLER), *args],
                capture_output=True, text=True, timeout=1800,
            )
            self.assertEqual(
                completed.returncode, 0,
                f"{label}: `install_release.py {args[0]}` failed.\n"
                f"{completed.stdout[-2000:]}\n{completed.stderr[-2000:]}",
            )
            return completed

        step("plan", "--source", str(self.release), "--out", str(plan))
        step("install", "--plan", str(plan), "--python", str(interpreter))
        step("attest", "--plan", str(plan), "--install-root", str(target),
             "--python", str(interpreter), "--runtime-version", "DI-RUNTIME 0.1.9",
             "--package-version", "0.1.9")
        step("verify", "--python", str(interpreter), "--install-root", str(target),
             "--plan", str(plan))

        provenance = subprocess.run(
            [str(interpreter), "-I", "-m", "di_runtime.cli", "provenance"],
            capture_output=True, text=True, timeout=300,
        )
        self.assertEqual(provenance.returncode, 0, provenance.stderr[-800:])
        return json.loads(provenance.stdout)

    def test_every_interpreter_on_this_machine_can_install_the_release(self) -> None:
        interpreters = available_interpreters()
        self.assertTrue(interpreters, "No interpreters found, so nothing was established.")

        modern = [entry for entry in interpreters if entry[0].startswith("python3.1")]
        for label, python in interpreters:
            with self.subTest(interpreter=label):
                document = self.install_with(label, python)
                self.assertEqual(document["code_identity"]["status"], "VERIFIED")
                self.assertFalse(document["installation"]["editable"])

        # Named rather than merely counted: a machine with only one Python cannot
        # establish this property, and saying so is better than a green subtest.
        if len(modern) < 2:
            self.fail(
                "Only one CPython minor version is installed, so a version-dependent "
                f"bootstrap defect could not have been found: {[e[0] for e in interpreters]}. "
                "The RC5 blocker was invisible for exactly this reason."
            )

    def test_a_python_without_a_seeded_backend_is_actually_present_here(self) -> None:
        """The premise, executed. If it stops holding, this file can be relaxed.

        Since CPython 3.12 a fresh venv has no ``setuptools``. That is not a quirk of one
        machine — it is the documented behaviour, and it is what made RC5's install
        impossible on the workstation's Python.
        """

        seeded = {label: seeds_build_backend(python) for label, python in available_interpreters()}
        self.assertTrue(
            any(not value for value in seeded.values()),
            "Every interpreter here seeds setuptools into a fresh venv, so this machine "
            f"cannot reproduce the RC5 blocker at all: {seeded}. Install a CPython 3.12 or "
            "newer before treating a green run as evidence.",
        )

    def test_the_runtime_environment_contains_no_build_backend(self) -> None:
        """An acceptance artifact should hold the release and nothing else.

        Not merely 'the install worked'. If a build toolchain is present in the
        environment that runs the release, then a future change could start depending on
        it again and nothing would notice until a machine without one appeared.
        """

        newest = [
            (label, python)
            for label, python in available_interpreters()
            if not seeds_build_backend(python)
        ]
        if not newest:
            self.skipTest("No interpreter here produces a venv without setuptools.")

        label, python = newest[0]
        self.install_with(f"nobackend-{label}", python)
        target = self.workspace / f"install-nobackend-{label.replace('.', '_')}"
        interpreter = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        probe = subprocess.run(
            [str(interpreter), "-c", "import setuptools.build_meta"],
            capture_output=True, timeout=120,
        )
        self.assertNotEqual(
            probe.returncode, 0,
            "The runtime environment has a build backend in it. The release installs from "
            "a wheel and needs none; one being there means something put it there.",
        )


class TheReleaseCarriesItsOwnWheelTests(unittest.TestCase):
    """The property the workstation depends on, checked against the shipping tree."""

    def test_the_wheelhouse_holds_exactly_one_wheel(self) -> None:
        house = ROOT / "wheelhouse"
        if not house.is_dir():
            self.skipTest("This is a working tree; the wheel is built by build_package.py.")
        wheels = sorted(house.glob("*.whl"))
        self.assertEqual(
            len(wheels), 1,
            f"Expected exactly one wheel, found {[w.name for w in wheels]}. An ambiguous "
            "wheelhouse is a wheel nobody chose.",
        )

    def test_the_shipped_wheel_is_listed_in_the_release_manifest(self) -> None:
        """Its SHA-256 must be one of the lines the manifest carries, like every file."""

        house = ROOT / "wheelhouse"
        manifest = ROOT / "MANIFEST.sha256"
        if not house.is_dir() or not manifest.is_file():
            self.skipTest("No wheelhouse or manifest in this tree.")
        wheels = sorted(house.glob("*.whl"))
        if not wheels:
            self.skipTest("No wheel built in this tree yet.")

        from di_runtime.security import provenance

        listed = {
            line.partition("  ")[2]: line.partition("  ")[0]
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#")
        }
        relative = wheels[0].relative_to(ROOT).as_posix()
        self.assertIn(
            relative, listed,
            "The wheel the workstation installs is not in the release manifest, so its "
            "identity rests on nothing.",
        )
        self.assertEqual(listed[relative], provenance.file_digest(wheels[0]))

    def test_the_installer_does_not_build_on_the_target(self) -> None:
        """`--no-build-isolation` against a source directory is what RC5 did."""

        script = ROOT / "tools" / "windows" / "Install-DiRelease.ps1"
        text = script.read_text(encoding="utf-8")
        body = "\n".join(
            line for line in text[text.find("#>") + 2 :].splitlines()
            if not line.lstrip().startswith("#")
        )
        self.assertNotIn("--no-build-isolation", body)
        self.assertNotIn("pip wheel", body)
        self.assertIn("$helper install --plan", body)


if __name__ == "__main__":
    unittest.main()
