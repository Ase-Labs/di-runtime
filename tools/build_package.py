"""Build the shipping package: manifest, checksums, ZIP, and verification from the ZIP.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The manifest and the package listing were previously maintained by hand, which means the
package could disagree with the document describing it and nothing would say so. This
regenerates both from the tree and then does the part that matters: **extracts the ZIP to
a clean directory, verifies every checksum there, and runs the suite from the extraction.**

Verifying the working tree proves the working tree is fine. What ships is the ZIP, and the
only way to know the ZIP is complete is to use it. 0.1.8's package needed a hand patch on
the workstation before it would run at all -- a package must work as shipped.

    python tools/build_package.py                  # wheel, manifests, ZIP, verify
    python tools/build_package.py --skip-tests     # build only (does not verify)
    python tools/build_package.py --manifest-only  # rewrite the two manifests, nothing else

The wheel is built **here**, on the engineering machine, and ships inside the archive.

The RC5 preflight is why. RC5's Windows installer pointed pip at the source directory with
``--no-build-isolation``, which requires the build backend to be importable by the
interpreter pip runs under -- the freshly created runtime venv. Since CPython 3.12 a venv
seeds ``pip`` and nothing else, so on 3.12 and 3.13 the acceptance install ended at
``BackendUnavailable: Cannot import 'setuptools.build_meta'``. Reproduced on 3.13.

Building the wheel into the release means the workstation installs an artifact instead of
compiling one: no build backend on the target, nothing resolved from an index, and the
wheel's SHA-256 is one of the lines in ``MANIFEST.sha256``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from di_runtime import RELEASE_CANDIDATE  # noqa: E402
from di_runtime.security.provenance import is_unshipped  # noqa: E402

#: ``PACKAGE_MANIFEST.md`` is generated here and then hashed like everything else, so it is
#: skipped while collecting and added back before the checksums are written. Everything
#: else that does not ship is decided by ``provenance.is_unshipped`` -- one rule, used both
#: by this generator and by the verifier that decides what counts as an unlisted file.
GENERATED_NAMES = {"PACKAGE_MANIFEST.md"}


def release() -> str:
    return json.loads((ROOT / "VERSION.json").read_text(encoding="utf-8"))["runtime"]


def shipped_files() -> list[Path]:
    """Every file that ships, excluding caches and build droppings.

    The exclusion is matched against the path **relative to ROOT**, not the absolute
    path. Matching absolutely means any ancestor directory named ``build`` or ``dist``
    excludes the entire tree -- which is what happened the first time this ran, because
    the checkout lives under ``/home/claude/build/``. It produced an 845-byte archive
    containing nothing but its own manifest, and the extraction check below is what said
    so. A manifest generator that silently ships nothing is worse than none.
    """

    found: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(ROOT)
        if is_unshipped(relative) or path.name in GENERATED_NAMES:
            continue
        found.append(path)
    if not found:
        raise SystemExit(
            f"No files found to package under {ROOT}. Refusing to build an empty "
            "archive; check the exclusion rules."
        )
    return sorted(found, key=lambda p: str(p.relative_to(ROOT)))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_manifests(files: list[Path]) -> None:
    """Write the package listing first, then hash everything including it.

    Order matters. ``PACKAGE_MANIFEST.md`` ships, so it needs a checksum like every other
    file -- and a file that ships without one is exactly as unverified as one that is
    missing. Writing it after the hashes were computed left it unlisted, which the
    extraction check caught. ``MANIFEST.sha256`` is the one file that cannot contain its
    own hash, and it is the file a reader checks the others against.
    """

    name = release()

    areas: dict[str, list[Path]] = {}
    for path in files:
        relative = path.relative_to(ROOT)
        area = relative.parts[0] if len(relative.parts) > 1 else "(root)"
        areas.setdefault(area, []).append(path)

    body = [
        f"# {name} — Package manifest",
        "",
        "Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).",
        "",
        f"**{len(files)} files.** Every SHA-256 is in `MANIFEST.sha256`.",
        "",
        "Both this file and `MANIFEST.sha256` are generated by `tools/build_package.py`, "
        "which also extracts the finished ZIP to a clean directory and runs the suite from "
        "there. Verifying the working tree only proves the working tree is fine; what ships "
        "is the archive.",
        "",
        "| Area | Files | Bytes |",
        "|---|---:|---:|",
    ]
    for area in sorted(areas):
        members = areas[area]
        total = sum(member.stat().st_size for member in members)
        body.append(f"| `{area}` | {len(members)} | {total:,} |")

    body.append("")
    body.append("## Contents")
    for area in sorted(areas):
        body.append("")
        body.append(f"### `{area}`")
        body.append("")
        for member in areas[area]:
            relative = member.relative_to(ROOT)
            shown = relative.name if area == "(root)" else relative.relative_to(area).as_posix()
            body.append(f"- `{shown}` ({member.stat().st_size:,} bytes)")

    package_manifest = ROOT / "PACKAGE_MANIFEST.md"
    package_manifest.write_text("\n".join(body) + "\n", encoding="utf-8")

    # Now the checksums, over the listing as well as everything it lists.
    hashed = sorted(files + [package_manifest], key=lambda p: str(p.relative_to(ROOT)))
    lines = [
        f"# {name} - SHA-256 manifest",
        "# Copyright (c) 2026 Ahmet Ase.",
        "# Licensed under the MIT License (see LICENSE).",
        f"# {len(hashed)} files, plus this manifest, which cannot contain its own hash",
        "",
    ]
    for path in hashed:
        lines.append(f"{sha256(path)}  {path.relative_to(ROOT).as_posix()}")
    (ROOT / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_wheel(build_python: str) -> Path:
    """Build the release wheel into ``wheelhouse/`` before the manifest is written."""

    completed = subprocess.run(
        [build_python, str(ROOT / "tools" / "install_release.py"), "build",
         "--plan", str(ROOT / "wheelhouse" / ".build-plan.json"), "--python", build_python],
        capture_output=True, text=True, timeout=1800,
    )
    if completed.returncode != 0:
        raise SystemExit(
            "The release wheel could not be built:\n" + completed.stdout + completed.stderr
        )
    print(completed.stdout.strip())
    wheels = sorted((ROOT / "wheelhouse").glob("*.whl"))
    if len(wheels) != 1:
        raise SystemExit(f"Expected one wheel in wheelhouse/, found {len(wheels)}.")
    return wheels[0]


def prepare_wheel(build_python: str) -> Path:
    """Write the plan the wheel build needs, then build.

    A small chicken-and-egg, resolved in the only order that works: the wheel goes into
    the tree, so it must be built *before* the manifest that covers it is written. The
    plan used here is therefore a throwaway -- the workstation's plan is written by
    ``install_release.py plan`` against the finished, manifest-verified release.
    """

    house = ROOT / "wheelhouse"
    house.mkdir(exist_ok=True)
    sys.path.insert(0, str(ROOT / "tools"))
    from di_runtime.security.provenance import package_digest  # noqa: PLC0415

    digest = package_digest(ROOT / "src" / "di_runtime")
    (house / ".build-plan.json").write_text(
        json.dumps({
            "schema": "di.install_plan/1",
            "source_root": str(ROOT),
            "expected_source_package_digest": digest["package_digest"],
            "note": "Throwaway plan for the engineering-side wheel build. Not shipped.",
        }, indent=2) + "\n",
        encoding="utf-8",
    )
    try:
        return build_wheel(build_python)
    finally:
        (house / ".build-plan.json").unlink(missing_ok=True)


def build_zip(destination: Path) -> Path:
    files = shipped_files()
    write_manifests(files)
    # The two manifests were just written and both ship.
    files = sorted(
        set(files) | {ROOT / "MANIFEST.sha256", ROOT / "PACKAGE_MANIFEST.md"},
        key=lambda p: str(p.relative_to(ROOT)),
    )

    # The directory inside the archive matches the archive name, so an extraction cannot
    # be mistaken for a different candidate once it is sitting next to one.
    stem = release().replace(" ", "_").replace(".", "_") + f"_{RELEASE_CANDIDATE}"
    archive = destination / f"{stem}.zip"
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
        for path in files:
            bundle.write(path, Path(stem) / path.relative_to(ROOT))
    return archive


def verify_from_extraction(archive: Path, *, run_tests: bool) -> bool:
    """Extract to a clean directory, check every hash, run the suite there."""

    ok = True
    with tempfile.TemporaryDirectory(prefix="di-package-verify-") as workspace:
        target = Path(workspace)
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(target)
        roots = [entry for entry in target.iterdir() if entry.is_dir()]
        if len(roots) != 1:
            print(f"  FAIL  the archive has {len(roots)} top-level directories, expected 1")
            return False
        extracted = roots[0]

        manifest = extracted / "MANIFEST.sha256"
        if not manifest.exists():
            print("  FAIL  no MANIFEST.sha256 in the archive")
            return False

        checked = missing = mismatched = 0
        for line in manifest.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            expected, _, relative = line.partition("  ")
            path = extracted / relative
            if not path.exists():
                missing += 1
                print(f"  MISSING   {relative}")
                continue
            checked += 1
            if sha256(path) != expected:
                mismatched += 1
                print(f"  MISMATCH  {relative}")

        print(f"  {checked} files verified, {missing} missing, {mismatched} mismatched")
        ok = missing == 0 and mismatched == 0

        # Every file present in the extraction must be in the manifest too. A file that
        # ships without a checksum is exactly as unverified as one that is absent.
        listed = {
            line.partition("  ")[2]
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#")
        }
        for path in extracted.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(extracted).as_posix()
            if relative not in listed and path.name != "MANIFEST.sha256":
                print(f"  UNLISTED  {relative}")
                ok = False

        if run_tests:
            print("  running the suite from the extraction...")
            completed = subprocess.run(
                [sys.executable, "run_tests.py", "--json"],
                cwd=extracted,
                capture_output=True,
                text=True,
                timeout=2400,
            )
            try:
                results = json.loads(completed.stdout)
            except json.JSONDecodeError:
                print("  FAIL  the suite produced no readable result from the extraction")
                print(completed.stdout[-2000:])
                print(completed.stderr[-2000:])
                return False
            # Gated on `no_failures`, not `all_passed`. Since RC4 those differ: skips
            # make `all_passed` false by design, and a platform skip is not a reason to
            # refuse to ship. What must be zero is failures.
            status = "PASSED" if results.get("no_failures", results.get("all_passed")) else "FAILED"
            collected = results.get("collected", results["total_tests"])
            passed = results.get("passed", collected)
            skipped = results.get("skipped", 0)
            print(
                f"  suite from the extraction: {status} "
                f"({collected} collected, {passed} passed, {skipped} skipped)"
            )
            for suite in results["suites"]:
                print(
                    f"    {suite['suite']:<14} {suite['status']:<8} {suite['tests']:>4} tests"
                    f"  skipped={suite['skipped']}"
                )
            ok = ok and bool(results.get("no_failures", results.get("all_passed")))

    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(ROOT.parent / "dist"))
    parser.add_argument("--skip-tests", action="store_true", help="Build only; do not verify.")
    parser.add_argument(
        "--wheel-python",
        default=sys.executable,
        help=(
            "Interpreter that builds the wheel. It needs setuptools, and a "
            "distribution-patched one may not work -- a venv interpreter does."
        ),
    )
    parser.add_argument(
        "--manifest-only",
        action="store_true",
        help="Rewrite MANIFEST.sha256 and PACKAGE_MANIFEST.md for this tree and stop.",
    )
    args = parser.parse_args()

    if not args.manifest_only:
        print("Building the release wheel")
        wheel = prepare_wheel(args.wheel_python)
        print(f"  wheel       {wheel.name} ({wheel.stat().st_size:,} bytes)")
        print("")

    if args.manifest_only:
        # The installer refuses to build from a tree whose manifest does not verify, which
        # is correct and which makes an edited working tree unbuildable until the manifest
        # is rewritten. Exposing exactly that step keeps one generator for the manifest
        # instead of a second copy of the rules living in a test.
        files = shipped_files()
        write_manifests(files)
        print(f"MANIFEST.sha256 rewritten for {ROOT} ({len(files) + 1} files)")
        return 0

    print(f"Building {release()} {RELEASE_CANDIDATE}")
    print("=" * 62)
    archive = build_zip(Path(args.out))
    size = archive.stat().st_size
    print(f"  archive     {archive}")
    print(f"  size        {size:,} bytes")
    print(f"  sha256      {sha256(archive)}")
    print("")
    print("Verifying from a clean extraction")
    ok = verify_from_extraction(archive, run_tests=not args.skip_tests)
    print("=" * 62)
    if args.skip_tests:
        print("Built. NOT verified by a test run -- do not ship this without one.")
        return 0
    if ok:
        print("The package verifies from its own extraction.")
        return 0
    print("THE PACKAGE DOES NOT VERIFY. Do not ship it.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
