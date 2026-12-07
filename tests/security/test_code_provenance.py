"""A16 — the code that ran, and whether the individual could have changed it.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The finding this answers
------------------------
RC3 resolved the *executable* behind each live process from its pid — path, SHA-256, owner
SID. That was the right fix for hashing the collector's own PATH. It was not enough, and
the RC3 preflight said exactly why: **hashing the interpreter does not attest the code it
imported.**

Demonstrated on the build machine, not argued::

    $ python -c "import di_runtime; print(di_runtime.__file__, di_runtime.__version__)"
    /tmp/zipcheck/DI_RUNTIME_0.1.6_.../src/di_runtime/__init__.py 0.1.6

The same interpreter, byte-identical, importing a **0.1.6** package from a stale
directory. Every hash in the RC3 evidence would have been correct, and the release under
test would not have been the release that ran.

The second half is worse. The recommended workstation install was ``pip install -e .``,
which imports from the project tree on purpose, and nothing in the habitat setup put an
ACL on that tree. So whether the unprivileged individual could rewrite the code the
**trusted supervisor** executes on its next restart depended on an inherited directory
ACL. An individual that can edit its supervisor's source does not have a boundary; it has
a delay.

What is established here, and where it stops
---------------------------------------------
These tests establish the digest, the manifest verification and the refusal semantics —
including that a **modified file produces FAILED and never INCONCLUSIVE**, because an
altered release is a known-bad answer rather than an absent one.

They do **not** establish that the runtime account cannot write the installation. Only an
attempt as that account establishes that, which is why the collector runs P16 and P17 on
Windows. A POSIX approximation runs below and is labelled as an approximation.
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

ROOT = Path(__file__).resolve().parents[2]


class TheDigestNoticesEveryKindOfChangeTests(unittest.TestCase):
    """A digest that misses a deletion is not a digest of the package."""

    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="di-provenance-"))
        self.pkg = self.base / "di_runtime"
        self.pkg.mkdir()
        (self.pkg / "__init__.py").write_text("VERSION = 1\n", encoding="utf-8")
        (self.pkg / "runtime.py").write_text("def boot():\n    return True\n", encoding="utf-8")
        sub = self.pkg / "security"
        sub.mkdir()
        (sub / "__init__.py").write_text("", encoding="utf-8")
        (sub / "habitat.py").write_text("ENFORCED = True\n", encoding="utf-8")
        self.baseline = provenance.package_digest(self.pkg)["package_digest"]

    def tearDown(self) -> None:
        shutil.rmtree(self.base, ignore_errors=True)

    def digest(self) -> str:
        return provenance.package_digest(self.pkg)["package_digest"]

    def test_it_is_stable_when_nothing_changes(self) -> None:
        self.assertEqual(self.digest(), self.baseline)

    def test_a_changed_byte_changes_it(self) -> None:
        (self.pkg / "runtime.py").write_text("def boot():\n    return False\n", encoding="utf-8")
        self.assertNotEqual(self.digest(), self.baseline)

    def test_an_added_file_changes_it(self) -> None:
        (self.pkg / "backdoor.py").write_text("pass\n", encoding="utf-8")
        self.assertNotEqual(self.digest(), self.baseline)

    def test_a_removed_file_changes_it(self) -> None:
        """The case a hash over concatenated contents would miss.

        Deleting a module is a way to disable a check. If the digest only covered the
        bytes that remain, removing `habitat.py` outright would be invisible.
        """

        (self.pkg / "security" / "habitat.py").unlink()
        self.assertNotEqual(
            self.digest(),
            self.baseline,
            "Deleting a source file left the package digest unchanged, so removing a "
            "module would be an invisible modification.",
        )

    def test_a_renamed_file_changes_it(self) -> None:
        (self.pkg / "runtime.py").rename(self.pkg / "runtime_old.py")
        self.assertNotEqual(self.digest(), self.baseline)

    def test_compiled_caches_do_not_affect_it(self) -> None:
        """Otherwise the digest would depend on whether anything had been run yet."""

        cache = self.pkg / "__pycache__"
        cache.mkdir()
        (cache / "runtime.cpython-311.pyc").write_bytes(b"\x00\x01\x02")
        self.assertEqual(self.digest(), self.baseline)


class AModifiedReleaseCannotBeCertifiedTests(unittest.TestCase):
    """P18. A modified package must FAIL — never PASS, never INCONCLUSIVE."""

    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="di-release-"))
        self.install = self.base / "install"
        (self.install / "di_runtime").mkdir(parents=True)
        (self.install / "di_runtime" / "__init__.py").write_text("X = 1\n", encoding="utf-8")
        (self.install / "di_runtime" / "runtime.py").write_text("Y = 2\n", encoding="utf-8")

        lines = ["# manifest", ""]
        for path in sorted((self.install).rglob("*.py")):
            relative = path.relative_to(self.install).as_posix()
            lines.append(f"{provenance.file_digest(path)}  {relative}")
        self.manifest = self.install / "MANIFEST.sha256"
        self.manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.base, ignore_errors=True)

    def verify(self) -> dict:
        return provenance.verify_release_manifest(self.manifest)

    def test_an_untouched_installation_verifies(self) -> None:
        result = self.verify()
        self.assertEqual(result["status"], "VERIFIED", result)
        self.assertEqual(result["mismatched"], 0)

    def test_one_changed_byte_fails(self) -> None:
        (self.install / "di_runtime" / "runtime.py").write_text("Y = 3\n", encoding="utf-8")
        result = self.verify()
        self.assertEqual(
            result["status"],
            "FAILED",
            "A modified source file did not fail manifest verification.",
        )
        self.assertEqual(result["mismatched"], 1)
        self.assertNotEqual(result["status"], "INCONCLUSIVE")

    def test_a_deleted_file_fails(self) -> None:
        (self.install / "di_runtime" / "runtime.py").unlink()
        result = self.verify()
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["missing"], 1)

    def test_an_absent_manifest_is_unverifiable_not_verified(self) -> None:
        """'Nothing to check' and 'everything checked out' must not share a word."""

        result = provenance.verify_release_manifest(self.base / "nowhere" / "MANIFEST.sha256")
        self.assertEqual(result["status"], "UNVERIFIABLE")
        self.assertNotEqual(result["status"], "VERIFIED")

    def test_the_manifest_itself_is_hashed(self) -> None:
        """So a reader can tell which manifest was used to reach the verdict."""

        result = self.verify()
        self.assertEqual(result["manifest_sha256"], provenance.file_digest(self.manifest))


class TheInterpreterDoesNotDetermineTheCodeTests(unittest.TestCase):
    """The premise of the whole finding, executed rather than asserted."""

    def test_one_interpreter_imports_whichever_package_the_path_finds(self) -> None:
        base = Path(tempfile.mkdtemp(prefix="di-two-packages-"))
        try:
            for name, version in (("alpha", "9.9.9"), ("beta", "0.0.1")):
                package = base / name / "di_runtime"
                package.mkdir(parents=True)
                (package / "__init__.py").write_text(
                    f'__version__ = "{version}"\n', encoding="utf-8"
                )

            seen = {}
            for name in ("alpha", "beta"):
                completed = subprocess.run(
                    [sys.executable, "-c",
                     "import di_runtime, sys; "
                     "print(di_runtime.__version__)"],
                    cwd=str(base / name),
                    env={**os.environ, "PYTHONPATH": str(base / name)},
                    capture_output=True, text=True, timeout=60,
                )
                seen[name] = completed.stdout.strip()

            self.assertEqual(seen["alpha"], "9.9.9")
            self.assertEqual(seen["beta"], "0.0.1")
            self.assertNotEqual(
                seen["alpha"],
                seen["beta"],
                "The same interpreter produced the same version from two different "
                "packages, which would make this finding moot -- it does not.",
            )
        finally:
            shutil.rmtree(base, ignore_errors=True)


class AnEditableInstallCannotCarryReleaseProvenanceTests(unittest.TestCase):
    """It imports from a tree somebody is expected to edit. Said, not inferred."""

    def test_a_source_tree_is_reported_as_editable(self) -> None:
        described = provenance.installation_kind(provenance.package_root())
        self.assertTrue(
            described["editable"],
            "This checkout imports from src/, which is an editable layout, and the "
            "provenance must say so rather than presenting it as an installed release.",
        )
        self.assertEqual(described["kind"], "EDITABLE_OR_SOURCE_TREE")

    def test_an_installed_layout_is_reported_as_installed(self) -> None:
        base = Path(tempfile.mkdtemp(prefix="di-installed-"))
        try:
            package = base / "lib" / "site-packages" / "di_runtime"
            package.mkdir(parents=True)
            (package / "__init__.py").write_text("", encoding="utf-8")
            described = provenance.installation_kind(package)
            self.assertFalse(described["editable"])
            self.assertEqual(described["kind"], "INSTALLED_DISTRIBUTION")
        finally:
            shutil.rmtree(base, ignore_errors=True)


class TheProvenanceIsAvailableWithoutAStoreTests(unittest.TestCase):
    """Asked exactly when the individual is held, wedged or refused."""

    def test_the_cli_answers_with_no_state_directory_at_all(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "di_runtime.cli", "provenance"],
            cwd=str(ROOT),
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-1500:])
        document = json.loads(completed.stdout)
        self.assertEqual(document["schema"], "di.provenance/1")
        self.assertIn("package_digest", document["package"])
        self.assertIn("sha256", document["interpreter"])

    def test_it_states_its_own_limits(self) -> None:
        """A self-report that does not say it is a self-report invites over-reading."""

        document = provenance.describe()
        self.assertIn("modified runtime could report anything", document["limits"])
        self.assertFalse(document["writability"]["authoritative"])


class TheSupervisorAttestsItsOwnCodeTests(unittest.TestCase):
    def test_describe_carries_provenance(self) -> None:
        from di_runtime.enums import TerminationClass
        from di_runtime.runtime import DigitalIndividualRuntime
        from di_runtime.supervisor.server import SupervisorServer

        base = Path(tempfile.mkdtemp(prefix="di-sup-prov-"))
        try:
            state = base / "state"
            with DigitalIndividualRuntime(state) as runtime:
                runtime.initialize(habitat_id="prov", sandbox_root=base / "box")
                runtime.stop(TerminationClass.CLEAN)
            server = SupervisorServer(state)
            described = server.describe()
            self.assertIn("provenance", described)
            self.assertEqual(described["provenance"]["schema"], "di.provenance/1")
            self.assertIn("package_digest", described["provenance"]["package"])
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_two_documents_from_the_same_installation_compare_equal(self) -> None:
        first = provenance.describe()
        second = provenance.describe()
        comparison = provenance.compare(first, second)
        self.assertTrue(comparison["match"], comparison)

    def test_a_different_package_digest_does_not_match(self) -> None:
        first = provenance.describe()
        second = json.loads(json.dumps(first))
        second["package"]["package_digest"] = "0" * 64
        comparison = provenance.compare(first, second)
        self.assertFalse(comparison["match"])
        self.assertFalse(comparison["same_package_digest"])


if __name__ == "__main__":
    unittest.main()


class TheDigestCoversWhatPythonActuallyImportsTests(unittest.TestCase):
    """RC5 audit. Two things the digest could not see, and both were importable.

    The digest hashed ``.py`` and nothing else. CPython's loader order is extension
    module, then source, then bytecode -- so an ``.so`` beside an untouched ``.py`` of the
    same name changes which code runs and moves no hash. And ``Path.rglob`` does not
    descend into a symlinked directory, so an entire injected subpackage could sit inside
    the package root, import fine, and appear in no listing.

    Neither needed a forged hash. Both were invisible to the thing whose whole purpose is
    to notice.
    """

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="di-digest-")) / "pkg"
        self.root.mkdir(parents=True)
        (self.root / "__init__.py").write_text("VERSION = 1\n", encoding="utf-8")
        (self.root / "server.py").write_text("def serve(): return 'reviewed'\n", encoding="utf-8")
        self.addCleanup(shutil.rmtree, self.root.parent, ignore_errors=True)
        self.baseline = provenance.package_digest(self.root)["package_digest"]

    def test_a_native_extension_beside_a_source_file_changes_the_digest(self) -> None:
        (self.root / "server.cpython-311-x86_64-linux-gnu.so").write_bytes(b"\x7fELF injected")
        after = provenance.package_digest(self.root)
        self.assertNotEqual(after["package_digest"], self.baseline)
        self.assertIn("server.cpython-311-x86_64-linux-gnu.so", after["files"])

    def test_any_suffix_at_all_is_covered(self) -> None:
        """The rule is 'inside the package root', not a list of suffixes to remember."""

        for name in ("data.json", "table.dat", "helper.pyd", "notes"):
            with self.subTest(name=name):
                target = self.root / name
                target.write_bytes(b"x")
                try:
                    self.assertNotEqual(
                        provenance.package_digest(self.root)["package_digest"], self.baseline
                    )
                finally:
                    target.unlink()

    def test_a_symlinked_subpackage_is_reported_and_never_followed(self) -> None:
        outside = self.root.parent / "elsewhere"
        outside.mkdir()
        (outside / "__init__.py").write_text("BACKDOOR = True\n", encoding="utf-8")
        try:
            (self.root / "plugins").symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("This platform cannot create directory symlinks here.")

        after = provenance.package_digest(self.root)
        self.assertIn("plugins", after["symlinks"])
        self.assertNotEqual(
            after["package_digest"], self.baseline,
            "A planted symlink left the digest unchanged, so it is invisible again.",
        )
        self.assertNotIn(
            "plugins/__init__.py", after["files"],
            "The symlink was followed; its target is outside the tree being attested.",
        )

    def test_an_empty_package_root_is_marked_rather_than_digested(self) -> None:
        """sha256 of nothing is a well-formed 64-hex value. It must not read as an answer."""

        empty = self.root.parent / "empty"
        empty.mkdir()
        digest = provenance.package_digest(empty)
        self.assertTrue(digest["is_empty"])
        self.assertEqual(digest["package_digest"], provenance.EMPTY_DIGEST)
        self.assertEqual(digest["file_count"], 0)


class TheSourceGateCannotBeSatisfiedByNothingTests(unittest.TestCase):
    """RC5 audit. Three ways ``verify_release_manifest`` said VERIFIED without checking.

    This is the first step of the whole chain -- everything downstream trusts that the
    tree it is building from is the reviewed one. ``verify_installed_manifest`` and
    ``build_package.py`` both already refused these; the source gate did not.
    """

    def setUp(self) -> None:
        self.tree = Path(tempfile.mkdtemp(prefix="di-gate-"))
        self.addCleanup(shutil.rmtree, self.tree, ignore_errors=True)
        (self.tree / "a.py").write_text("x = 1\n", encoding="utf-8")
        self.manifest = self.tree / provenance.MANIFEST_NAME

    def write_manifest(self, *entries: str) -> None:
        body = ["# DI-RUNTIME - SHA-256 manifest", ""]
        body.extend(entries)
        self.manifest.write_text("\n".join(body) + "\n", encoding="utf-8")

    def listing_for(self, name: str) -> str:
        return f"{provenance.file_digest(self.tree / name)}  {name}"

    def test_a_correct_tree_verifies(self) -> None:
        """The positive case, so the refusals below mean something."""

        self.write_manifest(self.listing_for("a.py"))
        result = provenance.verify_release_manifest(self.manifest)
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["checked"], 1)

    def test_a_manifest_that_lists_nothing_is_never_verified(self) -> None:
        """Truncate it to its comment header and it verified a tree it described not at all."""

        (self.tree / "a.py").unlink()
        self.write_manifest()
        result = provenance.verify_release_manifest(self.manifest)
        self.assertEqual(result["status"], "UNVERIFIABLE")
        self.assertEqual(result["checked"], 0)

    def test_an_unlisted_file_fails(self) -> None:
        """Adding a module and touching nothing else passed the gate, and the plan then
        recorded the addition as part of the reviewed release."""

        self.write_manifest(self.listing_for("a.py"))
        (self.tree / "backdoor.py").write_text("OWNED = True\n", encoding="utf-8")
        result = provenance.verify_release_manifest(self.manifest)
        self.assertEqual(result["status"], "FAILED")
        self.assertIn("backdoor.py", result["unlisted"])

    def test_a_manifest_cannot_point_outside_its_own_tree(self) -> None:
        """Otherwise a manifest verifies a release by naming a correct copy elsewhere."""

        for escape in ("../outside.py", "/etc/hostname"):
            with self.subTest(path=escape):
                self.write_manifest(f"{'0' * 64}  {escape}")
                result = provenance.verify_release_manifest(self.manifest)
                self.assertNotEqual(result["status"], "VERIFIED")
                self.assertTrue(
                    any("UNSAFE PATH" in problem for problem in result["problems"]),
                    result["problems"],
                )

    def test_build_droppings_are_not_reported_as_unlisted(self) -> None:
        """The generator and the verifier must agree about what ships.

        Two copies of that rule disagree eventually, and the disagreement reads as a
        tampered release: the generator omits a file, the verifier calls it unaccounted
        for. Both now use ``provenance.is_unshipped``.
        """

        self.write_manifest(self.listing_for("a.py"))
        for relative in ("__pycache__/a.cpython-311.pyc", "build/lib/a.py",
                         "src/thing.egg-info/PKG-INFO", "dist/x.zip"):
            target = self.tree / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("dropping\n", encoding="utf-8")
        result = provenance.verify_release_manifest(self.manifest)
        self.assertEqual(result["status"], "VERIFIED", result.get("problems"))
