"""Which DI-RUNTIME code is actually running, and can the individual change it.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The gap this closes
-------------------
0.1.9 RC3 recorded the *executable* behind each live process — path, SHA-256, owner SID —
resolved from the pid by the kernel. That was the fix for hashing the collector's own
PATH, and it was necessary. It was not sufficient, and the RC3 preflight said why:

**Hashing the interpreter does not attest the code it imported.**

Demonstrated on the build machine while writing this module::

    $ python -c "import di_runtime; print(di_runtime.__file__, di_runtime.__version__)"
    /tmp/zipcheck/DI_RUNTIME_0.1.6_.../src/di_runtime/__init__.py 0.1.6

Same interpreter, byte-identical, importing a **0.1.6** package from a stale directory.
Every hash in the evidence would have been correct and the release under test would not
have been the release that ran.

There is a second half, and it is the more serious one. The recommended workstation
install was ``pip install -e .``, which deliberately imports from the project tree. Nothing
in the habitat setup put an ACL on that tree. So whether the unprivileged individual could
rewrite the code the **trusted supervisor** executes on its next restart depended on
whatever ACL the parent directory happened to have inherited.

An individual that can edit its supervisor's source has no boundary at all — it has a
delay. Every other guarantee in this runtime is downstream of that one, and it was resting
on an accident.

What this module establishes, and what it does not
---------------------------------------------------
It reports, for the process asking:

* the package root actually imported, and a digest over every shipped ``.py`` in it;
* the interpreter executing it, and its hash;
* whether the installation is editable (a ``.pth`` redirect or a source checkout), because
  an editable install cannot carry release provenance;
* whether the release manifest that shipped with the package verifies against what is on
  disk.

It does **not** establish that a *different* process is running attested code. A modified
runtime could report anything it liked. That is why the chain runs the other way:

1. The elevated collector verifies the installation on disk against the release manifest.
2. It proves, by attempting them as ``DI_Runtime``, that write, delete, rename and
   ACL-change on that installation are refused.
3. Both supervisor and runtime are launched with the interpreter *inside* that
   installation, and the supervisor resolves each live pid back to that same interpreter.

What that chain gives is: the installation is the reviewed release, the individual cannot
alter it, and the live processes are running its interpreter. What it does not give is
proof that a hostile process could not have arranged its own ``sys.path`` — so the
evidence records ``package_root`` for both sides and a reader can see whether it lies
inside the attested installation. Stated here rather than left to be assumed.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path
from typing import Any, Final

#: Compiled caches are excluded from the *reviewed source* digest: they are derived, they
#: differ between interpreter versions, and including them would make the digest depend on
#: whether anything had been imported yet. They are NOT excluded from an installed layout
#: -- see ``installed_files()`` -- because a ``.pyc`` in a frozen installation is code that
#: runs and that nobody hashed.
EXCLUDED_DIRS: Final[frozenset[str]] = frozenset({"__pycache__"})

#: RC5 audit. The digest covered ``.py`` only, and CPython's loader prefers an extension
#: module to a source file of the same name: dropping ``server.cpython-311-*.so`` beside an
#: untouched ``server.py`` changed which code ran and changed no hash. Nothing here filters
#: by suffix any more. A file inside the package root is part of the package.
SOURCE_SUFFIXES: Final[tuple[str, ...]] = ()

MANIFEST_NAME: Final[str] = "MANIFEST.sha256"

#: What a release tree legitimately does not ship: caches and build droppings. This is the
#: single definition -- ``tools/build_package.py`` writes the manifest from it and
#: ``verify_release_manifest`` decides what counts as UNLISTED from it. Two copies of this
#: rule would eventually disagree, and the disagreement would read as a tampered release:
#: the generator would omit a file and the verifier would report it as unaccounted for.
UNSHIPPED_DIRS: Final[frozenset[str]] = frozenset(
    {"__pycache__", ".git", ".pytest_cache", ".mypy_cache", ".ruff_cache", "build", "dist"}
)
UNSHIPPED_SUFFIXES: Final[frozenset[str]] = frozenset({".pyc", ".pyo", ".zip"})
UNSHIPPED_NAMES: Final[frozenset[str]] = frozenset({".DS_Store", "MANIFEST.sha256"})


def is_unshipped(relative: Path | str) -> bool:
    """Does this path, relative to the release root, fall outside what ships?

    ``*.egg-info`` is matched by suffix rather than by name: setuptools writes it during a
    build, so it appears in a source tree *after* the manifest was written and would
    otherwise be reported as an unaccounted-for file by the very step that installs the
    package. Found by the installed-identity tests, which build from a copied tree twice.
    """

    relative = Path(relative)
    for part in relative.parts:
        if part in UNSHIPPED_DIRS or part.endswith(".egg-info"):
            return True
    return relative.suffix in UNSHIPPED_SUFFIXES or relative.name in UNSHIPPED_NAMES

#: Written into the protected installation root by ``Install-DiRelease.ps1``. The source
#: tree's ``MANIFEST.sha256`` lists paths relative to the *source* layout, so it cannot
#: verify a wheel installation into ``site-packages`` -- a real non-editable install of
#: RC4 reported ``UNVERIFIABLE``, meaning the correct deployment could never reach
#: ALL_CHECKS_PASSED. This manifest describes the installed layout instead.
INSTALLED_MANIFEST_NAME: Final[str] = "installed-package-manifest.json"


def package_root() -> Path:
    """The directory the ``di_runtime`` package was actually imported from."""

    import di_runtime

    return Path(di_runtime.__file__).resolve().parent


def _walk(root: Path, *, skip: frozenset[str]) -> tuple[list[Path], list[str]]:
    """Every regular file under ``root``, and every symlink refused on the way.

    ``Path.rglob`` does not descend into a symlinked directory, so an entire injected
    subpackage could sit inside the package root, be importable, and appear in no listing
    at all -- found by the RC5 audit. Walking explicitly and refusing to follow directory
    symlinks makes that visible instead of invisible: the link is reported, and any caller
    that treats a reported symlink as acceptable is making that choice in the open.

    Symlinked *files* are refused for the same reason: the bytes that run are at the far
    end of the link, outside the tree being attested.
    """

    found: list[Path] = []
    links: list[str] = []
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir())
        except OSError:
            continue
        for entry in entries:
            relative = entry.relative_to(root).as_posix()
            if entry.is_symlink():
                links.append(relative)
                continue
            if entry.is_dir():
                if entry.name in skip:
                    continue
                stack.append(entry)
            elif entry.is_file():
                found.append(entry)
    return sorted(found), sorted(links)


def _source_files(root: Path) -> list[Path]:
    """The files the *reviewed source* digest covers: everything but compiled caches."""

    return _walk(root, skip=EXCLUDED_DIRS)[0]


def installed_files(root: Path) -> list[Path]:
    """The files an *installed* layout must account for: everything, caches included.

    A ``.pyc`` whose header matches its source's mtime and size is used without the source
    being read, so forged bytecode in a read-only installation executes and no source hash
    moves. In a source tree the caches are derived and change constantly; in a frozen
    installation they are part of what runs.
    """

    return _walk(root, skip=frozenset())[0]


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


#: A digest of nothing. SHA-256 of the empty string is a perfectly well-formed 64-hex
#: value, and a function that returns it for an empty directory hands back something that
#: looks exactly like an answer. Named so a caller can refuse it.
EMPTY_DIGEST: Final[str] = hashlib.sha256(b"").hexdigest()


def _digest_over(root: Path, files: list[Path], links: list[str]) -> tuple[str, dict[str, str]]:
    """``sha256`` over sorted ``relative_path\\0sha256`` lines, symlinks included by name.

    A refused symlink still contributes a line, so planting one changes the digest even
    though its target was never read. Otherwise "we did not look at it" and "it is not
    there" would produce the same number.
    """

    lines: list[str] = []
    per_file: dict[str, str] = {}
    for path in files:
        relative = path.relative_to(root).as_posix()
        digest = file_digest(path)
        per_file[relative] = digest
        lines.append(f"{relative}\0{digest}\n")
    for relative in links:
        lines.append(f"{relative}\0SYMLINK\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest(), per_file


def package_digest(root: Path | None = None) -> dict[str, Any]:
    """A single digest over every file in the package, plus the per-file hashes.

    The digest is over ``relative_path\\0sha256\\n`` lines in sorted order, so it changes if
    a file's contents change, if a file is added, **and if a file is removed** — the last
    of which a digest over concatenated contents would miss.

    Compiled caches are excluded here: this is the digest compared against the reviewed
    *source*, and in a source tree the caches are derived. ``installed_tree_digest`` is the
    one that covers them, because in a frozen installation a ``.pyc`` is code that runs.
    """

    root = root or package_root()
    files, links = _walk(root, skip=EXCLUDED_DIRS)
    combined, per_file = _digest_over(root, files, links)
    return {
        "package_root": str(root),
        "file_count": len(files),
        "package_digest": combined,
        "files": per_file,
        "symlinks": links,
        "is_empty": not files,
        "algorithm": (
            "sha256 over sorted 'relative_path\\0sha256\\n' lines, every file in the package "
            "root except __pycache__, symlinks contributing a line and never followed; a "
            "removed file changes the digest, which a hash over concatenated contents "
            "would not"
        ),
    }


def installed_tree_digest(root: Path | None = None) -> dict[str, Any]:
    """The same, over everything in an installed layout — compiled caches included."""

    root = root or package_root()
    files, links = _walk(root, skip=frozenset())
    combined, per_file = _digest_over(root, files, links)
    return {
        "package_root": str(root),
        "file_count": len(files),
        "tree_digest": combined,
        "files": per_file,
        "symlinks": links,
        "is_empty": not files,
    }


def installation_kind(root: Path | None = None) -> dict[str, Any]:
    """Editable checkout, or an installed distribution?

    An editable install imports from a working tree that somebody is expected to edit. It
    is the right thing for development and it cannot carry release provenance, so the
    difference is reported rather than inferred from the path.
    """

    root = root or package_root()
    parent = root.parent
    markers = {
        "in_site_packages": parent.name in {"site-packages", "dist-packages"},
        "parent_is_src": parent.name == "src",
        "has_pyproject_beside": (parent.parent / "pyproject.toml").exists(),
        "has_egg_link": any(parent.glob("*.egg-link")),
        "has_editable_finder": any(parent.glob("__editable__*")),
    }
    editable = bool(
        markers["parent_is_src"]
        or markers["has_pyproject_beside"]
        or markers["has_egg_link"]
        or markers["has_editable_finder"]
    )
    return {
        **markers,
        "editable": editable,
        "kind": "EDITABLE_OR_SOURCE_TREE" if editable else "INSTALLED_DISTRIBUTION",
        "note": (
            "An editable install imports from a tree meant to be edited. It is correct "
            "for development and cannot be release evidence: the bytes can change "
            "between the review and the run without the interpreter hash moving."
        ),
    }


def find_release_manifest(root: Path | None = None) -> Path | None:
    """The shipped ``MANIFEST.sha256``, if this installation carries one.

    Searched from the package root upward, because the manifest sits beside the package
    in a source tree and beside the distribution in an installed one.
    """

    root = root or package_root()
    for candidate in (root, *root.parents):
        manifest = candidate / MANIFEST_NAME
        if manifest.is_file():
            return manifest
        if candidate.name in {"site-packages", "dist-packages"}:
            break
    return None


def verify_release_manifest(manifest: Path | None = None, root: Path | None = None) -> dict[str, Any]:
    """Check every file the release manifest lists against what is on disk.

    A missing manifest is reported as ``UNVERIFIABLE``, never as verified. That
    distinction is the whole point: "there was nothing to check" and "everything checked
    out" must not produce the same word.
    """

    manifest = manifest or find_release_manifest(root)
    if manifest is None or not manifest.is_file():
        # A path that was given but does not exist lands here too. This function is
        # called by the evidence collector with whatever path an operator supplied, and
        # raising there would abort the collection rather than record that the manifest
        # was absent -- which is itself the finding.
        return {
            "status": "UNVERIFIABLE",
            "manifest": str(manifest) if manifest else None,
            "reason": (
                "No readable MANIFEST.sha256 was found"
                + (f" at {manifest}." if manifest else " at or above the package root.")
                + " This installation carries no release identity, so nothing about it "
                "can be attributed to a reviewed release."
            ),
        }
    try:
        manifest_text = manifest.read_text(encoding="utf-8")
    except OSError as exc:
        return {
            "status": "UNVERIFIABLE",
            "manifest": str(manifest),
            "reason": f"The manifest could not be read: {type(exc).__name__}: {exc}",
        }

    base = manifest.parent
    checked = mismatched = missing = 0
    problems: list[str] = []
    listed: set[str] = set()
    for line in manifest_text.splitlines():
        if not line or line.startswith("#"):
            continue
        expected, _, relative = line.partition("  ")
        # A manifest is data, and this one names the paths it will be checked against. An
        # absolute path or one containing ``..`` verifies a file outside the tree -- so a
        # manifest could "verify" a release by pointing at a correct copy somewhere else.
        candidate = Path(relative)
        if candidate.is_absolute() or ".." in candidate.parts:
            mismatched += 1
            if len(problems) < 20:
                problems.append(f"UNSAFE PATH {relative}")
            continue
        listed.add(candidate.as_posix())
        path = base / candidate
        if not path.is_file():
            missing += 1
            if len(problems) < 20:
                problems.append(f"MISSING {relative}")
            continue
        checked += 1
        if file_digest(path) != expected:
            mismatched += 1
            if len(problems) < 20:
                problems.append(f"MISMATCH {relative}")

    # A file that ships without a checksum is exactly as unverified as one that is absent.
    # RC5 audit: this function checked only the lines it was given, so adding a module and
    # touching nothing else passed the source gate -- and the plan then baked the addition
    # into the expected digest as legitimate. ``build_package.py`` had this check on the
    # ZIP and ``verify_installed_manifest`` had it on the installation; the source gate,
    # the first step of the whole chain, did not.
    unlisted: list[str] = []
    for path in base.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(base).as_posix()
        if is_unshipped(relative):
            continue  # caches, build droppings, and the manifest's own file
        if relative not in listed:
            unlisted.append(relative)
            if len(problems) < 20:
                problems.append(f"UNLISTED {relative}")
    unlisted.sort()

    # "Nothing was checked" must not be spelled the same way as "everything checked out".
    # A manifest truncated to its comment header verified zero files and returned VERIFIED,
    # which is the exact failure this module's own docstring says it prevents.
    if checked == 0 and not problems:
        return {
            "status": "UNVERIFIABLE",
            "manifest": str(manifest),
            "manifest_sha256": file_digest(manifest),
            "manifest_root": str(base),
            "checked": 0,
            "mismatched": 0,
            "missing": 0,
            "unlisted": [],
            "problems": [],
            "reason": (
                "The manifest lists no verifiable files, so nothing was checked. That is "
                "not a pass: a manifest truncated to its header would otherwise verify a "
                "tree it says nothing about."
            ),
        }

    status = (
        "VERIFIED"
        if (checked > 0 and mismatched == 0 and missing == 0 and not unlisted)
        else "FAILED"
    )
    return {
        "status": status,
        "manifest": str(manifest),
        "manifest_sha256": file_digest(manifest),
        "manifest_root": str(base),
        "checked": checked,
        "mismatched": mismatched,
        "missing": missing,
        "unlisted": unlisted[:20],
        "problems": problems,
        "note": (
            "A modified source file makes this FAILED, and so does one the manifest does "
            "not list at all. It must never be reported as INCONCLUSIVE: an altered "
            "release is a known-bad answer, not an absent one."
        ),
    }


def import_isolation() -> dict[str, Any]:
    """Could something outside the installation have supplied the package?

    The RC4 preflight reproduced this and it defeats the whole provenance chain::

        same protected interpreter, a fake di_runtime/ in the working directory
        python    -m di_runtime.cli   ->  the fake package is imported
        python -I -m di_runtime.cli   ->  the protected installation is imported

    Python puts the script's directory (or the current directory, for ``-m``) at the
    front of ``sys.path``, and honours ``PYTHONPATH``. So an attested interpreter can
    execute a completely different release, the interpreter hash is still correct, and
    the check comparing them still passes. **You do not have to modify the protected code
    to defeat it; you shadow it.**

    ``-I`` (isolated) drops both. What is reported here is whether it was actually in
    force -- asked of the interpreter, not assumed from how somebody meant to launch it.
    """

    import os as _os

    return {
        "isolated": bool(sys.flags.isolated),
        "ignore_environment": bool(sys.flags.ignore_environment),
        "no_user_site": bool(sys.flags.no_user_site),
        "safe_path": bool(getattr(sys.flags, "safe_path", 0)),
        "pythonpath_set": bool(_os.environ.get("PYTHONPATH")),
        "pythonhome_set": bool(_os.environ.get("PYTHONHOME")),
        "sys_path_head": sys.path[:4],
        "cwd": str(Path.cwd()),
        "note": (
            "Without -I the working directory and PYTHONPATH can supply a different "
            "di_runtime package to a correctly attested interpreter. Acceptance requires "
            "isolated to be true; a development run may legitimately be false and says so."
        ),
    }


def find_installed_manifest(root: Path | None = None) -> Path | None:
    """The installation attestation, searched upward from the package root.

    Written by ``Install-DiRelease.ps1`` into the protected installation root -- above
    ``site-packages``, so the runtime account's read+execute grant covers it and its
    write grant does not.
    """

    root = root or package_root()
    for candidate in (root, *root.parents):
        manifest = candidate / INSTALLED_MANIFEST_NAME
        if manifest.is_file():
            return manifest
    return None


def verify_installed_manifest(
    manifest: Path | None = None, root: Path | None = None
) -> dict[str, Any]:
    """Check the installed package against the manifest written when it was installed.

    RC4 verified the *source* ``MANIFEST.sha256``, whose paths are relative to the source
    tree. A wheel installs into ``site-packages`` with a different layout, so a real
    non-editable installation -- the one ``Install-DiRelease.ps1`` creates -- reported
    ``UNVERIFIABLE`` and the correct deployment could never reach ALL_CHECKS_PASSED. The
    build report meanwhile said the manifest verified "from inside the running
    installation", which described the source-tree case and not the deployed one.

    This verifies the installed layout against a manifest of the installed layout, and it
    reports ``FAILED`` -- never ``UNVERIFIABLE`` -- when a file has changed, been added or
    been removed. An altered installation is a known-bad answer.
    """

    import json as _json

    root = root or package_root()
    manifest = manifest or find_installed_manifest(root)
    if manifest is None or not manifest.is_file():
        return {
            "status": "UNVERIFIABLE",
            "manifest": str(manifest) if manifest else None,
            "reason": (
                f"No readable {INSTALLED_MANIFEST_NAME} at or above {root}. This "
                "installation carries no installed-code identity. For an acceptance run "
                "install it with Install-DiRelease.ps1, which writes one."
            ),
        }
    try:
        document = _json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {
            "status": "UNVERIFIABLE",
            "manifest": str(manifest),
            "reason": f"The installed manifest could not be read: {type(exc).__name__}: {exc}",
        }

    listed: dict[str, str] = dict(document.get("files") or {})
    if not listed:
        return {
            "status": "UNVERIFIABLE",
            "manifest": str(manifest),
            "reason": "The installed manifest lists no files, so it attests nothing.",
        }

    observed = package_digest(root)
    tree = installed_tree_digest(root)
    mismatched: list[str] = []
    missing: list[str] = []
    for relative, expected in sorted(listed.items()):
        actual = observed["files"].get(relative)
        if actual is None:
            missing.append(relative)
        elif actual != expected:
            mismatched.append(relative)
    # Extra files matter as much as changed ones: an added module is a modification. Since
    # RC5 this covers every suffix, not only ``.py``: CPython's loader prefers an extension
    # module to a source file of the same name, so dropping ``server.cpython-311-*.so``
    # beside an untouched ``server.py`` changed which code ran and moved no hash.
    added = sorted(set(observed["files"]) - set(listed))

    # Compiled caches are reported and NOT hashed, and the reason is worth stating rather
    # than burying. A forged ``.pyc`` does execute: its header carries the source's mtime
    # and size, and a match means the source is never read. But writing one requires write
    # access to the installation -- which is exactly what the ACL refuses and what P16/P17
    # attempt -- and folding derived files into the attestation would break it on ordinary
    # use: the elevated collector's own `provenance` call regenerates them. So the
    # installer passes --no-compile, the ACL is what prevents forgery, and anything found
    # here is listed so a reader can see it rather than being told it was checked.
    bytecode = sorted(set(tree["files"]) - set(observed["files"]))

    # A symlink is never followed, so its target is not attested. Inside an installation
    # that is meant to be frozen and read-only, one is an anomaly and not a layout choice.
    symlinks = list(tree["symlinks"])

    digest_matches = observed["package_digest"] == document.get("installed_package_digest")
    ok = not mismatched and not missing and not added and not symlinks and digest_matches
    return {
        "status": "VERIFIED" if ok else "FAILED",
        "manifest": str(manifest),
        "manifest_sha256": file_digest(manifest),
        "package_root": str(root),
        "checked": len(listed),
        "mismatched": mismatched[:20],
        "missing": missing[:20],
        "added": added[:20],
        "symlinks": symlinks[:20],
        "expected_package_digest": document.get("installed_package_digest"),
        "observed_package_digest": observed["package_digest"],
        "package_digest_matches": digest_matches,
        "unattested_bytecode": bytecode[:20],
        "unattested_bytecode_count": len(bytecode),
        "expected_source_package_digest": document.get("expected_source_package_digest"),
        "install_root": document.get("install_root"),
        "note": (
            "A changed, added or removed installed file makes this FAILED, and so does a "
            "symlink -- its target is outside the tree and is never read. It is never "
            "reported as UNVERIFIABLE: an altered installation is a known-bad answer, not "
            "an absent one. Compiled caches are listed in unattested_bytecode and are NOT "
            "covered by any hash here; the installation is created with --no-compile and "
            "the ACL is what prevents them being written."
        ),
    }


def interpreter() -> dict[str, Any]:
    """The interpreter running this process, hashed."""

    # NOT resolved. sys.executable inside a virtual environment points at the venv's
    # own bin/python, which is usually a symlink to the base interpreter -- and it is the
    # unresolved path that selects the environment, because a venv is recognised from the
    # pyvenv.cfg beside the executable as invoked. Reporting the resolved path would name
    # the base interpreter and quietly describe a different environment than the one
    # running. Both are recorded; the hash belongs to the file, the identity to the path.
    given = Path(sys.executable) if sys.executable else None
    path = given.resolve() if given else None
    detail: dict[str, Any] = {
        "path": str(given) if given else None,
        "real_path": str(path) if path else None,
        "is_symlink": bool(given and given.is_symlink()),
        "has_pyvenv_cfg": bool(given and (given.parent.parent / "pyvenv.cfg").is_file()),
        "version": sys.version.split()[0],
        "implementation": sys.implementation.name,
        "prefix": sys.prefix,
        # Recorded because a venv protects its own tree while still loading the standard
        # library from the base installation. If the runtime account can write there, the
        # protected venv is a fence with a gap behind it.
        "base_prefix": sys.base_prefix,
        "base_prefix_differs": sys.prefix != sys.base_prefix,
        "stdlib_root": str(Path(sys.prefix) / "lib") if sys.prefix else None,
        "in_virtual_environment": sys.prefix != sys.base_prefix,
    }
    if path and path.is_file():
        try:
            detail["sha256"] = file_digest(path)
            detail["size_bytes"] = path.stat().st_size
        except OSError as exc:
            detail["sha256"] = None
            detail["hash_error"] = f"{type(exc).__name__}: {exc}"
    else:
        detail["sha256"] = None
        detail["hash_error"] = "sys.executable does not resolve to a readable file."
    return detail


def writability(root: Path | None = None) -> dict[str, Any]:
    """What this process can see about who may modify the installation.

    Deliberately weak, and labelled as such. The authoritative answer is the negative
    probe the collector runs **as the runtime account**, because the only reliable way to
    know whether a write is refused is to attempt it as the principal in question. What is
    reported here is the POSIX mode or the fact that Windows ACLs were not evaluated —
    context for a reader, never a verdict.
    """

    root = root or package_root()
    detail: dict[str, Any] = {
        "package_root": str(root),
        "evaluated_by": "the process asking, which is not the principal that matters",
        "authoritative": False,
        "note": (
            "Whether the runtime account can modify this tree is established by "
            "attempting write, delete, rename and ACL change AS that account. The "
            "evidence collector does that; this field is context only."
        ),
    }
    if os.name == "nt":
        detail["mechanism"] = "WINDOWS_ACL"
        detail["mode"] = None
        detail["reason"] = "Windows ACLs are not evaluated here; see the collector probes."
        return detail
    try:
        mode = root.stat().st_mode
        detail["mechanism"] = "POSIX_MODE"
        detail["mode"] = oct(mode & 0o7777)
        detail["world_writable"] = bool(mode & 0o002)
        detail["group_writable"] = bool(mode & 0o020)
    except OSError as exc:
        detail["mechanism"] = "POSIX_MODE"
        detail["error"] = f"{type(exc).__name__}: {exc}"
    return detail


def describe() -> dict[str, Any]:
    """Everything this process can say about the code it is running.

    Answered by ``di-runtime provenance`` and carried in the supervisor's status, so the
    evidence can compare the two sides rather than assume they match.
    """

    from .. import RUNTIME_VERSION, __version__

    root = package_root()
    digest = package_digest(root)
    return {
        "schema": "di.provenance/1",
        "runtime_version": RUNTIME_VERSION,
        "package_version": __version__,
        "pid": os.getpid(),
        "interpreter": interpreter(),
        "package": {
            "root": digest["package_root"],
            "file_count": digest["file_count"],
            "package_digest": digest["package_digest"],
            "algorithm": digest["algorithm"],
        },
        "installation": installation_kind(root),
        "isolation": import_isolation(),
        # Two manifests, because there are two layouts. A source tree carries
        # MANIFEST.sha256; a wheel installation carries installed-package-manifest.json.
        # Verifying the wrong one against the wrong layout is what made a correct RC4
        # deployment report UNVERIFIABLE.
        "release_manifest": verify_release_manifest(root=root),
        "installed_manifest": verify_installed_manifest(root=root),
        "code_identity": code_identity(root),
        "writability": writability(root),
        "limits": (
            "This is what one process reports about itself. A modified runtime could "
            "report anything. Evidence must establish that the installation on disk is "
            "the reviewed release and that the individual cannot alter it, and then that "
            "both processes run the interpreter inside that installation -- which is what "
            "the collector does. A reader should check that package.root lies inside the "
            "attested installation root."
        ),
    }


def code_identity(root: Path | None = None) -> dict[str, Any]:
    """One verdict over the two manifests, so a reader does not have to combine them.

    * ``VERIFIED`` -- a manifest appropriate to this layout checked out.
    * ``FAILED``   -- a manifest checked and disagreed. Known bad.
    * ``UNATTESTED`` -- neither manifest was present. Establishes nothing, and is the
      honest answer for a development checkout.

    ``FAILED`` from either manifest wins over ``VERIFIED`` from the other: a layout that
    satisfies one description and violates a second is not a release, it is a mixture.
    """

    root = root or package_root()
    release = verify_release_manifest(root=root)
    installed = verify_installed_manifest(root=root)
    statuses = {release["status"], installed["status"]}
    if "FAILED" in statuses:
        status = "FAILED"
    elif "VERIFIED" in statuses:
        status = "VERIFIED"
    else:
        status = "UNATTESTED"
    return {
        "status": status,
        "source_manifest": release["status"],
        "installed_manifest": installed["status"],
        "verified_by": (
            "installed-package-manifest.json"
            if installed["status"] == "VERIFIED"
            else ("MANIFEST.sha256" if release["status"] == "VERIFIED" else None)
        ),
        "note": (
            "UNATTESTED is not a pass. It means this installation carries no release "
            "identity at all, which is the expected answer for a development checkout "
            "and a refusal for an acceptance run."
        ),
    }


def compare(expected: dict[str, Any], observed: dict[str, Any]) -> dict[str, Any]:
    """Do two provenance documents describe the same running release?

    Used by the collector to compare the supervisor against the runtime, and either
    against the attested installation.
    """

    def get(document: dict[str, Any], *path: str) -> Any:
        current: Any = document
        for key in path:
            if not isinstance(current, dict):
                return None
            current = current.get(key)
        return current

    same_digest = get(expected, "package", "package_digest") == get(
        observed, "package", "package_digest"
    )
    same_interpreter = get(expected, "interpreter", "sha256") == get(
        observed, "interpreter", "sha256"
    )
    same_version = expected.get("package_version") == observed.get("package_version")
    return {
        "same_package_digest": same_digest,
        "same_interpreter_hash": same_interpreter,
        "same_package_version": same_version,
        "match": bool(same_digest and same_interpreter and same_version),
        "expected": {
            "package_digest": get(expected, "package", "package_digest"),
            "interpreter_sha256": get(expected, "interpreter", "sha256"),
            "package_version": expected.get("package_version"),
        },
        "observed": {
            "package_digest": get(observed, "package", "package_digest"),
            "interpreter_sha256": get(observed, "interpreter", "sha256"),
            "package_version": observed.get("package_version"),
        },
    }
