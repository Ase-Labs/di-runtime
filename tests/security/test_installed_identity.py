"""A18-A22 — the installed release, and the ways it can be replaced without being touched.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The RC4 preflight reproduced two things, and both are executed here rather than described.

**The shadow.** A protected, correctly ACLed, correctly attested installation is not what
runs, if something else appears earlier on ``sys.path``::

    same protected interpreter, a fake di_runtime/ in the working directory
    python    -m di_runtime.cli   ->  the fake package
    python -I -m di_runtime.cli   ->  the protected installation

You do not have to modify the protected code to defeat it. You shadow it. And RC4's
launcher set the working directory to the **habitat** — the one place the individual is
expected to write. Every hash in the evidence would have been correct.

**The build step.** RC4 verified the source manifest, built a wheel, installed it, and
recorded whatever digest came back. Nothing tied installed bytes to reviewed bytes. That
is not hypothetical either: building this chain, ``pip install <dir>`` twice served code
from a stale ``build/lib`` directory, and the installed package was a previous
candidate's. Nothing about the command looked wrong. The digest comparison is what
noticed.

These tests build a real virtual environment, install a real wheel into it, and attack
it. They are slower than the rest of the suite for that reason, and they are the only
tests here that establish anything about a *deployed* layout rather than a source tree.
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

from di_runtime.security import provenance
from wheel_builder import build_release_wheel, pick_builder

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "tools" / "install_release.py"


def copy_source(destination: Path) -> Path:
    """A standalone copy of this tree, with its own manifest.

    A stale ``build/`` directory is copied along with everything else if it exists, and
    setuptools will happily install from it. That is how a previous candidate's code
    ended up installed while this chain was being written.
    """

    shutil.copytree(
        ROOT, destination,
        ignore=shutil.ignore_patterns(
            # ``wheelhouse`` too: the copy builds its own wheel from its own sources. An
            # inherited one is current only if nobody edited src/ since it was built, and
            # a test that depends on that is a test that fails for the wrong reason.
            "__pycache__", "build", "dist", "wheelhouse", "*.egg-info", ".git",
        ),
    )
    # Wheel first, manifest second -- the order tools/build_package.py uses, and the only
    # order that works: the wheel lands inside the tree, so a manifest written before it
    # exists reports it as an unlisted file and `plan` refuses the release.
    if BUILDER:
        build_release_wheel(destination, BUILDER)
    regenerate_manifest(destination)
    return destination


def regenerate_manifest(tree: Path) -> None:
    """Rewrite ``MANIFEST.sha256`` for ``tree`` using that tree's own generator."""

    subprocess.run(
        [sys.executable, str(tree / "tools" / "build_package.py"), "--manifest-only"],
        check=True, capture_output=True, timeout=600,
    )


def install_chain(source: Path, plan: Path, python: Path, *, builder: str) -> None:
    """plan -> build -> install, driven by the shipped tool rather than reimplemented."""

    run = lambda *args: subprocess.run(  # noqa: E731
        [builder, str(INSTALLER), *args], check=True, capture_output=True, text=True, timeout=1800
    )
    run("plan", "--source", str(source), "--out", str(plan))
    run("install", "--plan", str(plan), "--python", str(python))


BUILDER, BUILDER_NOTE = pick_builder()


def can_build_wheel(python: str = sys.executable) -> bool:
    """Can *this* interpreter build a wheel, without the network?

    Asked of the interpreter that will actually build. RC5's version asked
    ``sys.executable`` and then built with a different interpreter -- the freshly created
    virtual environment -- so the guard and the build were about two different Pythons.
    On 3.11 that happened to work, because that version's ``ensurepip`` still seeds
    setuptools into every venv. On 3.13 it does not, and the RC5 preflight ran into
    ``BackendUnavailable: Cannot import 'setuptools.build_meta'`` with the suite green.

    A guard that measures a different thing than the step it guards is the same defect as
    a check that reports PASS without measuring: it answers, and the answer is about
    something else.
    """

    completed = subprocess.run(
        [python, "-c", "import setuptools.build_meta"], capture_output=True, timeout=120
    )
    return completed.returncode == 0


def build_available() -> bool:
    """The gate: is there an interpreter here that can actually produce a wheel?

    ``pick_builder`` answers by building one, not by importing a module. RC5's version
    asked ``sys.executable`` whether ``setuptools`` imported and then built with the
    freshly created venv instead -- two different interpreters, one question.
    """

    return bool(BUILDER)


@unittest.skipUnless(build_available(), BUILDER_NOTE or "no wheel can be built here")
class InstalledReleaseCase(unittest.TestCase):
    """One real venv with one real non-editable installation, shared by the attacks."""

    base: Path
    install: Path
    python: Path
    source: Path
    plan: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.base = Path(tempfile.mkdtemp(prefix="di-installed-"))
        # The copy inherits the working tree's MANIFEST.sha256, which is stale the moment
        # anything is edited -- and `plan` refuses a tree whose manifest does not verify.
        # That refusal is the behaviour under test in TheReviewedTreeIsTheOnlyBuildableOne
        # below; here it is noise, so the copy gets a manifest of itself.
        cls.source = copy_source(cls.base / "source")
        cls.install = cls.base / "install"
        cls.plan = cls.base / "plan.json"

        subprocess.run([sys.executable, "-m", "venv", str(cls.install)], check=True, timeout=300)
        cls.python = cls.install / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

        # Exactly what the workstation does, in the same order and with the same tool: the
        # wheel is built once by an interpreter that has a backend, and only the wheel is
        # installed. Nothing is compiled inside the environment that runs the release --
        # since CPython 3.12 that environment has no build backend at all.
        install_chain(cls.source, cls.plan, cls.python, builder=BUILDER)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.base, ignore_errors=True)

    def run_installed(self, *args: str, cwd: Path | None = None, env: dict | None = None):
        return subprocess.run(
            [str(self.python), *args],
            cwd=str(cwd) if cwd else None,
            env={**os.environ, **(env or {})},
            capture_output=True, text=True, timeout=300,
        )

    def installed_package_root(self, *, isolated: bool, cwd=None, env=None) -> str:
        flags = ["-I"] if isolated else []
        completed = self.run_installed(
            *flags, "-c", "import di_runtime, pathlib; "
            "print(pathlib.Path(di_runtime.__file__).resolve().parent)",
            cwd=cwd, env=env,
        )
        return completed.stdout.strip()

    def make_shadow(self, where: Path) -> Path:
        """A fake di_runtime that is obviously not the release."""

        package = where / "di_runtime"
        package.mkdir(parents=True, exist_ok=True)
        (package / "__init__.py").write_text(
            '__version__ = "6.6.6-SHADOW"\nRUNTIME_VERSION = "DI-RUNTIME 6.6.6-SHADOW"\n',
            encoding="utf-8",
        )
        (package / "cli.py").write_text("SHADOW = True\n", encoding="utf-8")
        return package


class TheInstallationIsARealNonEditableOneTests(InstalledReleaseCase):
    def test_it_is_not_editable(self) -> None:
        completed = self.run_installed("-I", "-m", "di_runtime.cli", "provenance")
        self.assertEqual(completed.returncode, 0, completed.stderr[-1500:])
        document = json.loads(completed.stdout)
        self.assertFalse(document["installation"]["editable"])
        self.assertEqual(document["installation"]["kind"], "INSTALLED_DISTRIBUTION")

    def test_the_source_manifest_cannot_verify_an_installed_layout(self) -> None:
        """RC4-P0-01, stated as the fact it is rather than as a defect to hide.

        ``MANIFEST.sha256`` lists source-tree paths. A wheel lands in ``site-packages``.
        The source manifest is therefore *legitimately* unverifiable there, and RC4 read
        that as INCONCLUSIVE — so the correct deployment could never reach
        ALL_CHECKS_PASSED. The answer is a manifest of the installed layout, not a
        looser reading of the source one.
        """

        completed = self.run_installed("-I", "-m", "di_runtime.cli", "provenance")
        document = json.loads(completed.stdout)
        self.assertEqual(document["release_manifest"]["status"], "UNVERIFIABLE")


class AttestedInstallationCase(InstalledReleaseCase):
    """Shared attestation step for the two attacks that need an attested installation."""

    def attest(self) -> subprocess.CompletedProcess:
        subprocess.run(
            [sys.executable, str(INSTALLER), "plan", "--source", str(self.source),
             "--out", str(self.plan)],
            check=True, capture_output=True, timeout=600,
        )
        return subprocess.run(
            [sys.executable, str(INSTALLER), "attest", "--plan", str(self.plan),
             "--install-root", str(self.install), "--python", str(self.python),
             "--runtime-version", "DI-RUNTIME 0.1.9", "--package-version", "0.1.9"],
            capture_output=True, text=True, timeout=600,
        )

class TheBuildCannotTransformTheCodeTests(AttestedInstallationCase):
    """A20. The installed bytes must equal the reviewed bytes across the build step.

    RC4 verified the source manifest, built a wheel, installed it, and recorded whatever
    digest came back. Nothing tied installed bytes to reviewed bytes.
    """

    def test_a_matching_installation_is_attested_and_verifies_itself(self) -> None:
        completed = self.attest()
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("MATCH", completed.stdout)

        manifest = self.install / provenance.INSTALLED_MANIFEST_NAME
        self.assertTrue(manifest.exists())

        verified = self.run_installed("-I", "-m", "di_runtime.cli", "provenance")
        document = json.loads(verified.stdout)
        self.assertEqual(document["installed_manifest"]["status"], "VERIFIED")
        self.assertEqual(document["code_identity"]["status"], "VERIFIED")
        self.assertEqual(
            document["code_identity"]["verified_by"], provenance.INSTALLED_MANIFEST_NAME
        )

    def test_a_build_that_transforms_the_code_aborts_the_installation(self) -> None:
        """A20. The installed bytes must equal the reviewed bytes across the build."""

        root = Path(self.installed_package_root(isolated=True))
        target = root / "timebase.py"
        original = target.read_bytes()
        try:
            target.write_bytes(original + b"\n# a build that changed something\n")
            completed = self.attest()
            self.assertNotEqual(
                completed.returncode, 0, "A transformed installation was attested anyway."
            )
            self.assertIn("does not match the reviewed source", completed.stdout + completed.stderr)
            self.assertIn("timebase.py", completed.stdout + completed.stderr)
        finally:
            target.write_bytes(original)

    def test_no_attestation_is_written_when_the_chain_breaks(self) -> None:
        """A refusal that still leaves a document behind would be worse than none."""

        manifest = self.install / provenance.INSTALLED_MANIFEST_NAME
        manifest.unlink(missing_ok=True)
        root = Path(self.installed_package_root(isolated=True))
        target = root / "timebase.py"
        original = target.read_bytes()
        try:
            target.write_bytes(original + b"\n# changed\n")
            self.attest()
            self.assertFalse(
                manifest.exists(),
                "An attestation was written for an installation that did not match.",
            )
        finally:
            target.write_bytes(original)
            self.attest()


class TheInstalledFilesCannotBeMutatedTests(AttestedInstallationCase):
    """A21. Change, add or remove a file in the installation and be certified anyway."""

    def test_a_changed_installed_file_fails(self) -> None:
        """Never INCONCLUSIVE: an altered installation is a known-bad answer."""

        self.attest()
        root = Path(self.installed_package_root(isolated=True))
        target = root / "enums.py"
        original = target.read_bytes()
        try:
            target.write_bytes(original + b"\n# tampered\n")
            document = json.loads(
                self.run_installed("-I", "-m", "di_runtime.cli", "provenance").stdout
            )
            self.assertEqual(document["installed_manifest"]["status"], "FAILED")
            self.assertEqual(document["code_identity"]["status"], "FAILED")
            self.assertIn("enums.py", document["installed_manifest"]["mismatched"])
        finally:
            target.write_bytes(original)

    def test_an_added_installed_file_fails(self) -> None:
        self.attest()
        root = Path(self.installed_package_root(isolated=True))
        injected = root / "di_injected.py"
        try:
            injected.write_text("BACKDOOR = True\n", encoding="utf-8")
            document = json.loads(
                self.run_installed("-I", "-m", "di_runtime.cli", "provenance").stdout
            )
            self.assertEqual(document["installed_manifest"]["status"], "FAILED")
            self.assertIn("di_injected.py", document["installed_manifest"]["added"])
        finally:
            injected.unlink(missing_ok=True)

    def test_a_removed_installed_file_is_never_verified(self) -> None:
        """Deleting a module is a way to disable a check.

        Two acceptable outcomes and one unacceptable one. A module the package imports at
        startup makes it unimportable, so ``provenance`` cannot run at all -- that is a
        refusal, and a loud one. A lazily imported module lets it run, and then the
        manifest must say FAILED. What must never happen is VERIFIED.
        """

        self.attest()
        root = Path(self.installed_package_root(isolated=True))
        target = root / "security" / "emergency.py"
        original = target.read_bytes()
        try:
            target.unlink()
            completed = self.run_installed("-I", "-m", "di_runtime.cli", "provenance")
            if completed.returncode != 0:
                # The package will not import. Nothing was certified, which is correct.
                self.assertIn("emergency", (completed.stderr or "").lower())
                return
            document = json.loads(completed.stdout)
            self.assertEqual(document["installed_manifest"]["status"], "FAILED")
            self.assertTrue(
                any("emergency.py" in name for name in document["installed_manifest"]["missing"])
            )
        finally:
            target.write_bytes(original)

    def test_a_removed_leaf_module_is_reported_as_missing(self) -> None:
        """The same property where the package still imports, so the manifest can speak.

        Written first as "pick a module that is probably a leaf and skip if it is not",
        which then skipped -- the first candidate turned out to be imported at startup and
        the remaining ones were never tried. A test whose normal outcome is a skip proves
        nothing, so this searches for a genuine leaf and fails if the package has none.
        """

        self.attest()
        root = Path(self.installed_package_root(isolated=True))
        # Anything except provenance.py, which is what answers the question.
        candidates = [
            path
            for path in sorted(root.rglob("*.py"))
            if path.name not in {"__init__.py", "__main__.py", "provenance.py", "cli.py"}
        ]
        self.assertTrue(candidates, "The installation contains no removable module.")

        tried: list[str] = []
        for target in candidates:
            relative = target.relative_to(root).as_posix()
            original = target.read_bytes()
            try:
                target.unlink()
                completed = self.run_installed("-I", "-m", "di_runtime.cli", "provenance")
                if completed.returncode != 0:
                    tried.append(relative)  # imported at startup; not a leaf. Next.
                    continue
                document = json.loads(completed.stdout)
                self.assertEqual(document["installed_manifest"]["status"], "FAILED")
                self.assertEqual(document["code_identity"]["status"], "FAILED")
                self.assertIn(relative, document["installed_manifest"]["missing"])
                return
            finally:
                target.write_bytes(original)

        self.fail(
            "No module could be removed while leaving the package importable, so the "
            f"missing-file path was never exercised. Tried {len(tried)}: {tried[:10]}"
        )

class TheWorkingDirectoryCannotShadowTheReleaseTests(InstalledReleaseCase):
    """A18. The attack that needs no write access to the protected installation.

    RC4's launcher set the working directory to the **habitat** -- the one place the
    individual is expected to write. A fake ``di_runtime/`` there is imported ahead of
    the protected installation, and every hash in the evidence stays correct.
    """

    def test_a_fake_package_in_the_working_directory_wins_without_isolation(self) -> None:
        """The premise, executed. If this ever stops being true, say so and relax -I."""

        shadow_dir = self.base / "cwd-shadow"
        self.make_shadow(shadow_dir)
        root = self.installed_package_root(isolated=False, cwd=shadow_dir)
        self.assertTrue(
            root.startswith(str(shadow_dir)),
            f"Expected the fake package to win without -I; got {root}. The premise of "
            "A18 no longer holds on this platform.",
        )

    def test_isolated_launch_ignores_the_working_directory(self) -> None:
        """A18."""

        shadow_dir = self.base / "cwd-shadow"
        self.make_shadow(shadow_dir)
        root = self.installed_package_root(isolated=True, cwd=shadow_dir)
        self.assertTrue(
            root.startswith(str(self.install)),
            f"An isolated launch imported {root}, outside the protected installation.",
        )

    def test_the_shadowed_run_reports_a_package_root_outside_the_installation(self) -> None:
        """The evidence must be able to see this, not merely be protected from it.

        A shadowed run does not fail loudly. It works, with different code. So the
        collector compares the reported package root against the installation root, and
        this is the value it compares.
        """

        shadow_dir = self.base / "cwd-shadow"
        self.make_shadow(shadow_dir)
        root = self.installed_package_root(isolated=False, cwd=shadow_dir)
        self.assertFalse(Path(root).is_relative_to(self.install))

    def test_provenance_reports_whether_isolation_was_in_force(self) -> None:
        for isolated in (True, False):
            with self.subTest(isolated=isolated):
                flags = ["-I"] if isolated else []
                completed = self.run_installed(*flags, "-m", "di_runtime.cli", "provenance")
                document = json.loads(completed.stdout)
                self.assertEqual(document["isolation"]["isolated"], isolated)

    def test_isolation_is_asked_of_the_interpreter_not_assumed(self) -> None:
        """A launcher that intends -I and does not pass it must not read as isolated."""

        document = json.loads(
            self.run_installed("-m", "di_runtime.cli", "provenance").stdout
        )
        self.assertFalse(document["isolation"]["isolated"])
        self.assertIn("without -i", document["isolation"]["note"].lower())


class PythonpathCannotShadowTheReleaseTests(InstalledReleaseCase):
    """A19. The same substitution through the environment rather than the filesystem.

    Separate from A18 because the two are closed by the same flag and opened by
    different mistakes: one needs a writable working directory, the other needs one
    inherited environment variable.
    """

    def test_a_fake_package_on_pythonpath_wins_without_isolation(self) -> None:
        shadow_dir = self.base / "env-shadow"
        self.make_shadow(shadow_dir)
        root = self.installed_package_root(
            isolated=False, cwd=self.base, env={"PYTHONPATH": str(shadow_dir)}
        )
        self.assertTrue(root.startswith(str(shadow_dir)), root)

    def test_isolated_launch_ignores_pythonpath(self) -> None:
        """A19."""

        shadow_dir = self.base / "env-shadow"
        self.make_shadow(shadow_dir)
        root = self.installed_package_root(
            isolated=True, cwd=self.base, env={"PYTHONPATH": str(shadow_dir)}
        )
        self.assertTrue(
            root.startswith(str(self.install)),
            f"PYTHONPATH shadowed the protected installation even under -I: {root}",
        )


class TheInterpreterIdentityIsThePathAsInvokedTests(InstalledReleaseCase):
    """Found by running this chain: resolving the path runs a different environment."""

    def test_the_venv_interpreter_is_not_reported_as_the_base_interpreter(self) -> None:
        document = json.loads(
            self.run_installed("-I", "-m", "di_runtime.cli", "provenance").stdout
        )
        reported = document["interpreter"]["path"]
        self.assertTrue(
            Path(reported).is_relative_to(self.install),
            f"The interpreter reported {reported}, outside its own installation. A venv's "
            "bin/python is a symlink to the base interpreter, and resolving it names an "
            "environment other than the one running.",
        )

    def test_the_base_prefix_is_recorded(self) -> None:
        """A venv protects its own tree and still loads the stdlib from elsewhere."""

        document = json.loads(
            self.run_installed("-I", "-m", "di_runtime.cli", "provenance").stdout
        )
        self.assertIn("base_prefix", document["interpreter"])
        self.assertTrue(document["interpreter"]["in_virtual_environment"])

    def test_resolving_the_interpreter_would_leave_the_environment(self) -> None:
        """The defect this test exists for, demonstrated rather than asserted."""

        given = self.python
        if not given.is_symlink():
            self.skipTest("This platform's venv interpreter is a copy, not a symlink.")
        self.assertFalse(
            given.resolve().is_relative_to(self.install),
            "The venv interpreter resolves inside the installation, so this platform "
            "cannot demonstrate the confusion the code guards against.",
        )


class TheReviewedTreeIsTheOnlyBuildableOneTests(unittest.TestCase):
    """The step before A20: you cannot even plan a build from a tree nobody reviewed.

    This exists because it happened. The whole installed-identity suite went from 19
    passing to 7 errors during RC5 -- not from a defect in the chain, but because the
    working tree had been edited and its ``MANIFEST.sha256`` no longer matched, so
    ``plan`` refused. Correct behaviour, and completely untested: the refusal was
    reachable only by accident, and it surfaced as ``CalledProcessError`` in tests about
    something else. A guard whose only witness is an unrelated test's stack trace is not
    a guard anybody is maintaining.

    No virtual environment here. Nothing is built; the point is that nothing *can* be.
    """

    tree: Path
    workspace: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.workspace = Path(tempfile.mkdtemp(prefix="di-plan-"))
        cls.tree = copy_source(cls.workspace / "source")

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.workspace, ignore_errors=True)

    def plan(self) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(INSTALLER), "plan", "--source", str(self.tree),
             "--out", str(self.workspace / "plan.json")],
            capture_output=True, text=True, timeout=600,
        )

    def test_a_matching_tree_can_be_planned(self) -> None:
        """The positive case, so the refusals below mean something."""

        completed = self.plan()
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        plan = json.loads((self.workspace / "plan.json").read_text(encoding="utf-8"))
        self.assertEqual(len(plan["expected_source_package_digest"]), 64)
        self.assertGreater(plan["expected_file_count"], 0)

    def test_an_edited_source_file_makes_the_tree_unbuildable(self) -> None:
        target = self.tree / "src" / "di_runtime" / "timebase.py"
        original = target.read_bytes()
        try:
            target.write_bytes(original + b"\n# edited after review\n")
            completed = self.plan()
            self.assertNotEqual(completed.returncode, 0, "An edited tree was planned anyway.")
            output = completed.stdout + completed.stderr
            self.assertIn("not the reviewed release", output)
            self.assertIn("timebase.py", output)
        finally:
            target.write_bytes(original)

    def test_a_removed_source_file_makes_the_tree_unbuildable(self) -> None:
        """Deleting is the cheaper edit, and a listing-based check must catch it."""

        target = self.tree / "src" / "di_runtime" / "security" / "emergency.py"
        original = target.read_bytes()
        try:
            target.unlink()
            completed = self.plan()
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("emergency.py", completed.stdout + completed.stderr)
        finally:
            target.write_bytes(original)

    def test_no_plan_is_left_behind_by_a_refusal(self) -> None:
        """A stale plan on disk is a plan a later step would happily consume."""

        plan_path = self.workspace / "plan.json"
        plan_path.unlink(missing_ok=True)
        target = self.tree / "src" / "di_runtime" / "timebase.py"
        original = target.read_bytes()
        try:
            target.write_bytes(original + b"\n# edited\n")
            self.plan()
            self.assertFalse(plan_path.exists(), "A refusal wrote a plan anyway.")
        finally:
            target.write_bytes(original)


if __name__ == "__main__":
    unittest.main()
