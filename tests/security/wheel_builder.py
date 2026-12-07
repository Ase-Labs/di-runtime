"""Finding an interpreter that can actually build a wheel.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

One implementation, used by every test that needs a build, because the alternative is two
that disagree — which is how the RC5 blocker survived: the guard asked one interpreter
whether setuptools was importable and the build then ran under another.

**Importable is not the same as usable.** Writing this, ``/usr/bin/python3.10`` imported
``setuptools.build_meta`` perfectly well and then failed the build with::

    AttributeError: install_layout

a distribution-patched setuptools whose ``install_lib`` command asks ``install`` for an
option that upstream distutils does not have. So the probe here **builds a real wheel**
from a throwaway package rather than importing a module and hoping. Same lesson as every
audit in this milestone, applied to the toolchain: construct the condition, do not infer
it.

A virtual environment's interpreter is tried as a fallback, because up to CPython 3.11
``ensurepip`` seeds a clean upstream setuptools into every venv — which is frequently the
only working backend on a machine whose system Python is distribution-patched. From 3.12
it seeds nothing, so that fallback simply does not help there and the function says so.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

#: Newest first: whatever this machine has, not a fixed list of versions.
CANDIDATE_NAMES = ("python3.14", "python3.13", "python3.12", "python3.11", "python3.10")

_MINIMAL_PYPROJECT = """\
[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "di-build-probe"
version = "0.0.1"
"""


def available_interpreters() -> list[tuple[str, str]]:
    """``(label, path)`` for each distinct CPython on this machine, plus the running one."""

    found: dict[str, str] = {}
    for name in CANDIDATE_NAMES:
        path = shutil.which(name)
        if path:
            found.setdefault(str(Path(path).resolve()), name)
    if sys.executable:
        found.setdefault(str(Path(sys.executable).resolve()), "sys.executable")
    return sorted(((label, path) for path, label in found.items()), key=lambda entry: entry[0])


def seeds_build_backend(python: str) -> bool:
    """Does a fresh venv created by this interpreter contain a build backend?

    Since CPython 3.12 the answer is no, and that is the whole of the RC5 blocker.
    """

    with tempfile.TemporaryDirectory(prefix="di-seed-") as workspace:
        venv = Path(workspace) / "v"
        made = subprocess.run([python, "-m", "venv", str(venv)], capture_output=True, timeout=300)
        if made.returncode != 0:
            return False
        return _has_backend(str(venv_python(venv)))


def venv_python(venv: Path) -> Path:
    return venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _has_backend(python: str) -> bool:
    completed = subprocess.run(
        [python, "-c", "import setuptools.build_meta"], capture_output=True, timeout=120
    )
    return completed.returncode == 0


def builds_a_wheel(python: str) -> bool:
    """Can this interpreter build a wheel, offline, right now?

    A real build of a two-line package. Importing the backend is not enough — a
    distribution-patched setuptools imports and then fails.
    """

    if not _has_backend(python):
        return False
    with tempfile.TemporaryDirectory(prefix="di-probe-") as workspace:
        project = Path(workspace) / "probe"
        project.mkdir()
        (project / "pyproject.toml").write_text(_MINIMAL_PYPROJECT, encoding="utf-8")
        (project / "di_build_probe.py").write_text("VALUE = 1\n", encoding="utf-8")
        completed = subprocess.run(
            [python, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation",
             "--no-cache-dir", "--wheel-dir", str(Path(workspace) / "out"), str(project)],
            capture_output=True, timeout=900,
        )
        return completed.returncode == 0 and any((Path(workspace) / "out").glob("*.whl"))


def pick_builder(scratch: Path | None = None) -> tuple[str, str]:
    """An interpreter that builds wheels, and how it was obtained.

    Returns ``("", reason)`` when this machine has none, so a caller can skip with a
    reason rather than fail on an environment fact.
    """

    tried: list[str] = []
    candidates = [path for _, path in available_interpreters()]
    if sys.executable and sys.executable not in candidates:
        candidates.insert(0, sys.executable)

    for python in candidates:
        if builds_a_wheel(python):
            return python, "direct"
        tried.append(Path(python).name)

    # Fallback: a venv's own seeded setuptools, which up to 3.11 is a clean upstream copy
    # even when the system one is patched into uselessness.
    base = scratch or Path(tempfile.mkdtemp(prefix="di-builder-"))
    base.mkdir(parents=True, exist_ok=True)
    for index, python in enumerate(candidates):
        venv = base / f"builder{index}"
        made = subprocess.run([python, "-m", "venv", str(venv)], capture_output=True, timeout=600)
        if made.returncode != 0:
            continue
        interpreter = str(venv_python(venv))
        if builds_a_wheel(interpreter):
            return interpreter, f"venv seeded by {Path(python).name}"

    return "", (
        "No interpreter on this machine can build a wheel offline. Tried "
        f"{tried} directly and as virtual environments. A distribution-patched setuptools "
        "imports and then fails the build, and from CPython 3.12 a venv seeds none at all."
    )


def build_release_wheel(tree: Path, builder: str) -> Path:
    """Build ``tree``'s wheel into ``tree/wheelhouse``, the way the release build does.

    Wheel first, manifest second. That order is not cosmetic: the wheel lands inside the
    tree, so a manifest written before it exists reports it as an unlisted file and
    ``plan`` refuses the release. Getting this wrong is how the first attempt at RC6's
    attack replay produced four attacks with zero tests run.
    """

    import json

    src = tree / "src"
    sys.path.insert(0, str(src))
    from di_runtime.security.provenance import package_digest

    house = tree / "wheelhouse"
    house.mkdir(exist_ok=True)
    plan = tree / ".build-plan.json"
    plan.write_text(
        json.dumps({
            "source_root": str(tree),
            "expected_source_package_digest":
                package_digest(src / "di_runtime")["package_digest"],
        }) + "\n",
        encoding="utf-8",
    )
    try:
        subprocess.run(
            [builder, str(tree / "tools" / "install_release.py"), "build",
             "--plan", str(plan), "--python", builder],
            check=True, capture_output=True, text=True, timeout=1800,
        )
    finally:
        plan.unlink(missing_ok=True)
    return sorted(house.glob("*.whl"))[0]
