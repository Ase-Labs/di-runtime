"""Tie the reviewed source to the installed code, and refuse the install if they differ.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Why this is Python and not PowerShell
--------------------------------------
It computes the *same* package digest the running runtime reports, with the same function
from the same module. Reimplementing that algorithm in PowerShell would give two
implementations that can disagree — and the disagreement would look like a tampered
installation. There is one algorithm, in ``di_runtime.security.provenance``.

It also means the whole chain is executable on Linux, so it is tested rather than
described. ``Install-DiRelease.ps1`` supplies the Windows parts nothing else can do: the
account, the ACL and the elevation.

What the RC4 preflight found
-----------------------------
**RC4-P0-01.** A real non-editable wheel installation reported ``release_manifest:
UNVERIFIABLE``, because the source ``MANIFEST.sha256`` lists paths relative to the source
tree and a wheel installs into ``site-packages``. So the deployment the installer creates
could never reach ``ALL_CHECKS_PASSED`` — and the build report claimed the manifest
verified "from inside the running installation", which described the source case and not
the deployed one. Reproduced here before this file was written.

**RC4-P0-03.** RC4 verified the source manifest, ran ``pip wheel``, installed the result,
and then asked the installation what digest it had — recording whatever came back. Nothing
tied the installed bytes to the reviewed bytes across the build step. A build that
transformed, added or dropped a file would have produced an internally consistent
installation of something nobody reviewed.

So: the expected digest is computed from the verified source **before** the build, the
installed digest is computed **after**, and they must be equal or no attestation is
written and the installation is refused.

That check earned its keep immediately. Running this chain the first time, ``pip install
<dir>`` served a **cached wheel built from an earlier state of that directory** -- the
installed digest was the previous candidate's, from a source tree that had since changed.
Nothing about the command looked wrong. The digest comparison is what noticed, which is
precisely the "build transform" case RC4-P0-03 describes, arriving by accident rather than
by attack. ``Install-DiRelease.ps1`` passes ``--no-cache-dir`` and removes any stale ``build/`` and
``dist/`` tree before installing, for that reason, and this comparison remains the
backstop.

    python tools/install_release.py plan    --source <tree> --out <plan.json>
    python tools/install_release.py attest  --source <tree> --install-root <root> \
                                            --python <interpreter> --plan <plan.json> ...
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "src"))

from di_runtime.security import provenance  # noqa: E402


def verify_source_manifest(source: Path) -> dict[str, Any]:
    """The reviewed tree must be the reviewed tree before anything is built from it."""

    manifest = source / provenance.MANIFEST_NAME
    result = provenance.verify_release_manifest(manifest)
    if result["status"] != "VERIFIED":
        raise SystemExit(
            f"The source release manifest did not verify ({result['status']}): "
            f"{result.get('reason') or result.get('problems')}. Refusing to build from a "
            "tree that is not the reviewed release."
        )
    return result


def source_package_root(source: Path) -> Path:
    root = source / "src" / "di_runtime"
    if not (root / "__init__.py").is_file():
        raise SystemExit(f"No di_runtime package at {root}.")
    return root


#: Where a built wheel lives inside the release. It ships, so ``MANIFEST.sha256`` covers
#: it like every other file and the workstation never has to build anything.
WHEELHOUSE = "wheelhouse"


def shipped_wheel(source: Path) -> dict[str, Any] | None:
    """The wheel that ships with this release, if one does."""

    house = source / WHEELHOUSE
    wheels = sorted(house.glob("*.whl")) if house.is_dir() else []
    if not wheels:
        return None
    if len(wheels) > 1:
        raise SystemExit(
            f"{house} contains {len(wheels)} wheels: {[w.name for w in wheels]}. An "
            "ambiguous wheelhouse is a wheel nobody chose."
        )
    wheel = wheels[0]
    return {
        "name": wheel.name,
        "path": str(wheel),
        "sha256": provenance.file_digest(wheel),
        "source": (
            "shipped inside the release; its SHA-256 is one of the lines in "
            "MANIFEST.sha256 that were verified before this plan was written"
        ),
    }


def cmd_plan(args: argparse.Namespace) -> int:
    """Everything that must be known *before* the build, written down."""

    source = Path(args.source).resolve()
    manifest = verify_source_manifest(source)
    root = source_package_root(source)
    digest = provenance.package_digest(root)
    shipped = shipped_wheel(source)
    if digest["is_empty"]:
        raise SystemExit(f"No files under {root}; there is nothing to plan a build from.")
    if digest["symlinks"]:
        raise SystemExit(
            f"The source package contains symlinks, which are never followed and therefore "
            f"never reviewed: {digest['symlinks'][:10]}. Refusing to plan a build from a "
            "tree whose contents are partly somewhere else."
        )

    plan = {
        "schema": "di.install_plan/1",
        "source_root": str(source),
        "source_manifest": {
            "path": manifest["manifest"],
            "sha256": manifest["manifest_sha256"],
            "files_verified": manifest["checked"],
        },
        "source_package_root": str(root),
        "expected_source_package_digest": digest["package_digest"],
        "expected_file_count": digest["file_count"],
        "files": digest["files"],
        "symlinks": digest["symlinks"],
        # The wheel ships inside the release, so its SHA-256 is already covered by the
        # MANIFEST.sha256 verified above: recording it here is a restatement, not a new
        # trust assumption. This is what lets the workstation install with no build
        # backend anywhere -- see cmd_build for why that matters since CPython 3.12.
        "wheel": shipped,
        "algorithm": digest["algorithm"],
        "note": (
            "Computed from the verified source before any build. The installed package "
            "must produce exactly this digest, or the installation is refused: a wheel "
            "that came from a verified directory is not thereby verified itself."
        ),
    }
    Path(args.out).write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    print(f"source manifest verified: {manifest['checked']} files")
    print(f"expected package digest : {digest['package_digest']}")
    if shipped:
        print(f"wheel in the release    : {shipped['name']}")
        print(f"wheel sha256            : {shipped['sha256']}")
    else:
        print("wheel in the release    : NONE -- run `build` before installing")
    print(f"plan written to         : {args.out}")
    return 0


def has_build_backend(python: Path) -> bool:
    """Can this interpreter import the build backend ``pyproject.toml`` declares?"""

    completed = subprocess.run(
        [str(python), "-c", "import setuptools.build_meta"],
        capture_output=True, timeout=120,
    )
    return completed.returncode == 0


def cmd_build(args: argparse.Namespace) -> int:
    """Build the wheel **once**, outside the runtime environment, and hash it.

    The RC5 preflight found the defect this closes. RC5 installed by pointing pip at the
    source directory with ``--no-build-isolation``, which requires the build backend to be
    importable *by the interpreter pip is running under* -- and that interpreter is the
    freshly created runtime venv. Since CPython 3.12 a venv bootstraps ``pip`` and nothing
    else: ``setuptools`` is no longer part of it. So on 3.12 and 3.13 the acceptance
    install ends at::

        BackendUnavailable: Cannot import 'setuptools.build_meta'

    Reproduced here on 3.13 before this function was written. It was invisible on 3.11
    because that version's ``ensurepip`` still seeds setuptools into every venv, which is
    the whole reason a green suite said nothing about it.

    Building here, with an interpreter that *does* have the backend, and installing only
    the finished wheel means the runtime environment never needs a build backend at all.
    That is also the right answer independently: an acceptance artifact should not contain
    a build toolchain.
    """

    plan_path = Path(args.plan)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    source = Path(plan["source_root"])
    out_dir = Path(args.out_dir).resolve() if args.out_dir else (source / WHEELHOUSE)
    out_dir.mkdir(parents=True, exist_ok=True)
    # One wheel, or none. A wheelhouse holding a previous candidate's artifact next to
    # this one is exactly the ambiguity `plan` refuses, and leaving it to be discovered
    # there would be discovering it one step too late.
    for stale_wheel in out_dir.glob("*.whl"):
        stale_wheel.unlink()

    # The package the wheel is built from must still produce the digest the plan
    # recorded. Building from a tree that changed since `plan` would silently make the
    # later comparison a comparison against the wrong expectation.
    #
    # The *manifest* is deliberately not re-verified here: this step writes a wheel into
    # the tree, so it runs before `tools/build_package.py` writes the manifest that covers
    # it. That ordering is the point -- on the workstation there is no build step at all,
    # only `plan` (which verifies the manifest) and `install`.
    current = provenance.package_digest(source_package_root(source))["package_digest"]
    if current != plan["expected_source_package_digest"]:
        raise SystemExit(
            "The source tree changed between plan and build:\n"
            f"  planned : {plan['expected_source_package_digest']}\n"
            f"  current : {current}\n"
            "No wheel has been built."
        )

    if args.wheel:
        # An already-reviewed wheel, supplied rather than built. RC4-P1-03's other
        # acceptable answer: ship a wheel whose SHA-256 is part of the reviewed release.
        wheel = Path(args.wheel).resolve()
        if not wheel.is_file():
            raise SystemExit(f"No wheel at {wheel}.")
        built_by = "supplied"
    else:
        builder = interpreter_as_given(args.python) if args.python else Path(sys.executable)
        if not has_build_backend(builder):
            raise SystemExit(
                f"{builder} cannot import setuptools.build_meta, so it cannot build the "
                "wheel. Point --python at an interpreter that has the build backend "
                "installed, or supply an already-reviewed wheel with --wheel. Installing "
                "a build toolchain into the runtime environment is not the answer: that "
                "environment is meant to contain the release and nothing else."
            )
        # Stale build/ and dist/ trees are removed first for the same reason --no-cache-dir
        # is passed: pip will serve a wheel it built from an EARLIER state of this exact
        # directory, and nothing about the command looks wrong when it does.
        for stale in ("build", "dist"):
            path = source / stale
            if path.exists():
                shutil.rmtree(path, ignore_errors=True)
        completed = subprocess.run(
            [str(builder), "-m", "pip", "wheel", "--no-deps", "--no-build-isolation",
             "--no-cache-dir", "--wheel-dir", str(out_dir), str(source)],
            capture_output=True, text=True, timeout=1800,
        )
        if completed.returncode != 0:
            raise SystemExit(
                "The wheel build failed:\n"
                + completed.stdout[-2000:] + "\n" + completed.stderr[-2000:]
            )
        built_by = str(builder)
        wheels = sorted(out_dir.glob("*.whl"))
        if len(wheels) != 1:
            raise SystemExit(
                f"Expected exactly one wheel in {out_dir}, found {len(wheels)}: "
                f"{[w.name for w in wheels]}. An ambiguous wheelhouse is a wheel nobody "
                "chose."
            )
        wheel = wheels[0]

    digest = provenance.file_digest(wheel)
    plan["wheel"] = {
        "name": wheel.name,
        "path": str(wheel),
        "sha256": digest,
        "built_by": built_by,
        "note": (
            "Built from the verified source by an interpreter that has the build backend. "
            "The runtime environment installs this file and therefore needs no build "
            "backend of its own -- since CPython 3.12 a fresh venv has none."
        ),
    }
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")

    print(f"wheel                   : {wheel.name}")
    print(f"wheel sha256            : {digest}")
    print(f"built by                : {built_by}")
    print(f"plan updated            : {plan_path}")
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    """Install exactly the wheel the plan records, into an environment with no toolchain.

    ``--no-index`` and ``--no-deps`` because an acceptance artifact must not depend on
    what a package index happens to serve that afternoon. ``--no-cache-dir`` because pip
    will otherwise serve something it built earlier. ``--no-compile`` because a ``.pyc``
    is code that runs and that no attestation covers -- the ACL is what keeps one from
    being written, and there is no reason to ship one to begin with.
    """

    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    recorded = plan.get("wheel")
    if not recorded:
        raise SystemExit(
            "The plan records no wheel. Run `install_release.py build` first: installing "
            "from a source directory needs a build backend inside the target environment, "
            "and since CPython 3.12 a fresh venv does not have one."
        )

    wheel = Path(args.wheel or recorded["path"])
    if not wheel.is_file():
        # The plan may have been written on another machine, or the release moved since.
        # The name and hash are what identify the artifact; the path is a convenience.
        fallback = Path(plan["source_root"]) / WHEELHOUSE / recorded["name"]
        if fallback.is_file():
            wheel = fallback
        else:
            raise SystemExit(f"No wheel at {wheel} and none at {fallback}.")
    digest = provenance.file_digest(wheel)
    if digest != recorded["sha256"]:
        raise SystemExit(
            f"The wheel at {wheel} hashes to {digest}; the plan recorded "
            f"{recorded['sha256']}. This is not the artifact that was built from the "
            "reviewed source. Nothing has been installed."
        )

    python = interpreter_as_given(args.python)
    completed = subprocess.run(
        [str(python), "-m", "pip", "install", "--no-deps", "--no-index", "--no-cache-dir",
         "--no-compile", str(wheel)],
        capture_output=True, text=True, timeout=1800,
    )
    if completed.returncode != 0:
        raise SystemExit(
            "Installing the wheel failed:\n"
            + completed.stdout[-2000:] + "\n" + completed.stderr[-2000:]
        )

    # Stated as a property, because it is the whole point of the wheel step: the
    # environment that runs the release contains no build toolchain.
    toolchain = has_build_backend(python)
    print(f"installed               : {wheel.name}")
    print(f"into                    : {python}")
    print(f"build backend present   : {toolchain}"
          + ("" if not toolchain else "  (not required; the wheel needed none)"))
    return 0


def interpreter_as_given(raw: str) -> Path:
    """The interpreter path **as configured**, deliberately not resolved.

    ``Path(...).resolve()`` follows symlinks, and a virtual environment's ``bin/python``
    is a symlink to the base interpreter. Resolving it therefore hands back
    ``/usr/bin/python3.11`` -- and running *that* does not activate the environment,
    because a venv is recognised from the ``pyvenv.cfg`` beside the executable as
    invoked.

    Found by running this chain end to end: the attestation step resolved the path,
    launched the base interpreter, and imported a stale 0.1.6 package from an unrelated
    directory. The check refused, correctly, and the reason was in this function. Which
    is the same lesson as the rest of RC5 in miniature -- the identity of an interpreter
    is the path you invoke, not the inode you land on.
    """

    path = Path(raw).expanduser()
    if not path.is_file():
        raise SystemExit(f"No interpreter at {path}.")
    return path.absolute()


def installed_package_root(python: Path) -> Path:
    """Ask the installed interpreter where its di_runtime lives.

    Asked of the interpreter that will actually run, in **isolated** mode, so the answer
    cannot come from a working directory or PYTHONPATH. That is the same hole the
    acceptance launch closes, and it would be absurd to leave it open in the tool that
    attests the installation.
    """

    completed = subprocess.run(
        [str(python), "-I", "-c", "import di_runtime, pathlib, sys;"
         "print(pathlib.Path(di_runtime.__file__).resolve().parent)"],
        capture_output=True, text=True, timeout=180,
    )
    if completed.returncode != 0:
        raise SystemExit(
            f"The installed interpreter could not import di_runtime: {completed.stderr[-800:]}"
        )
    return Path(completed.stdout.strip())


def cmd_attest(args: argparse.Namespace) -> int:
    """Compare installed against expected, then write the installation attestation."""

    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    python = interpreter_as_given(args.python)
    install_root = Path(args.install_root).resolve()

    root = installed_package_root(python)
    if install_root not in root.parents and root != install_root:
        raise SystemExit(
            f"The installed package is at {root}, which is not inside the installation "
            f"root {install_root}. Refusing to attest an installation that is not where "
            "it was supposed to go."
        )

    observed = provenance.package_digest(root)
    tree = provenance.installed_tree_digest(root)
    expected = plan["expected_source_package_digest"]

    if observed["is_empty"]:
        raise SystemExit(
            f"The installed package at {root} contains no files. A digest of nothing is a "
            "well-formed 64-hex value and it attests nothing."
        )
    if observed["symlinks"] or tree["symlinks"]:
        raise SystemExit(
            "The installed package contains symlinks, which are never followed and "
            f"therefore never attested: {sorted(set(observed['symlinks']) | set(tree['symlinks']))[:10]}. "
            "No attestation has been written."
        )

    if observed["package_digest"] != expected:
        # The whole point of RC4-P0-03. An internally consistent installation of code
        # nobody reviewed is worse than no installation, because it looks correct.
        differing = sorted(
            name for name, digest in observed["files"].items()
            if plan["files"].get(name) != digest
        )
        vanished = sorted(set(plan["files"]) - set(observed["files"]))
        appeared = sorted(set(observed["files"]) - set(plan["files"]))
        raise SystemExit(
            "The installed package does not match the reviewed source.\n"
            f"  expected digest : {expected}\n"
            f"  installed digest: {observed['package_digest']}\n"
            f"  changed  : {differing[:10]}\n"
            f"  missing  : {vanished[:10]}\n"
            f"  added    : {appeared[:10]}\n"
            "No attestation has been written and this installation must not be used for "
            "acceptance."
        )

    # Only now, with the chain closed, is an attestation written.
    attestation = {
        "schema": "di.installed_package_manifest/1",
        "runtime_version": args.runtime_version,
        "package_version": args.package_version,
        "install_root": str(install_root),
        "package_root": str(root),
        "expected_source_package_digest": expected,
        "installed_package_digest": observed["package_digest"],
        "file_count": observed["file_count"],
        "files": observed["files"],
        # Recorded, not attested: compiled caches are derived and regenerating them is
        # ordinary. Installation uses --no-compile, so a non-empty list here means
        # something imported the package from a writable installation.
        "bytecode_present_at_install": sorted(
            set(tree["files"]) - set(observed["files"])
        )[:50],
        "algorithm": observed["algorithm"],
        "interpreter": {
            # The path as invoked, which is what selects the environment, and the file it
            # actually resolves to, which is what the hash describes. In a venv these
            # differ and conflating them runs the wrong Python.
            "path": str(python),
            "real_path": str(python.resolve()),
            "sha256": provenance.file_digest(python.resolve()),
            "is_symlink": python.is_symlink(),
            "has_pyvenv_cfg": (python.parent.parent / "pyvenv.cfg").is_file(),
        },
        "source_manifest": plan["source_manifest"],
        # Carried from the plan rather than passed in on the command line. RC5 declared
        # these fields and left them empty, because the installer had stopped building an
        # explicit wheel at all -- a recorded field nobody fills is a claim nobody checks.
        "wheel": plan.get("wheel") or {"name": args.wheel_name, "sha256": args.wheel_sha256},
        "build_backend": args.build_backend,
        "chain": [
            "the source MANIFEST.sha256 verified before anything was built",
            "the expected package digest was computed from that verified source",
            "the wheel was built ONCE, by an interpreter that has the build backend, and hashed",
            "the runtime environment was created fresh and that exact wheel installed into it",
            "the protective ACL was applied before anything was hashed",
            "the installed package digest was computed and required to equal the expected one",
            "only then was this attestation written",
        ],
        "note": (
            "The running supervisor and runtime verify THIS manifest against the "
            "installed layout. The source MANIFEST.sha256 lists source-tree paths and "
            "cannot verify a site-packages installation -- which is why a correct RC4 "
            "deployment reported UNVERIFIABLE."
        ),
    }
    out = install_root / provenance.INSTALLED_MANIFEST_NAME
    out.write_text(json.dumps(attestation, indent=2) + "\n", encoding="utf-8")

    print(f"installed package root  : {root}")
    print(f"expected digest         : {expected}")
    print(f"installed digest        : {observed['package_digest']}  MATCH")
    print(f"attestation written to  : {out}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """What the installation says about itself, through its own interpreter, isolated."""

    python = interpreter_as_given(args.python)
    completed = subprocess.run(
        [str(python), "-I", "-m", "di_runtime.cli", "provenance"],
        capture_output=True, text=True, timeout=180,
    )
    if completed.returncode != 0:
        raise SystemExit(f"provenance failed: {completed.stderr[-800:]}")
    document = json.loads(completed.stdout)

    identity = document["code_identity"]
    installed = document["installed_manifest"]
    print(f"  isolated          : {document['isolation']['isolated']}")
    print(f"  editable          : {document['installation']['editable']}")
    print(f"  package root      : {document['package']['root']}")
    print(f"  package digest    : {document['package']['package_digest']}")
    print(f"  code identity     : {identity['status']} (via {identity['verified_by']})")
    print(f"  installed manifest: {installed['status']}")

    # RC5 audit: this gated on code_identity alone, and code_identity is VERIFIED when
    # EITHER manifest verifies. So a development checkout with a good MANIFEST.sha256
    # passed `verify` -- for the editable layout this module says cannot carry release
    # provenance. An acceptance installation must satisfy the installed manifest
    # specifically, and must not be editable.
    if document["installation"]["editable"]:
        raise SystemExit(
            "This is an editable installation. It imports from a tree meant to be edited, "
            "so its bytes can change between a review and a run without any hash moving. "
            "It cannot be used for an acceptance run."
        )
    if installed["status"] != "VERIFIED":
        raise SystemExit(
            f"The installed-package manifest did not verify ({installed['status']}): "
            f"{installed.get('reason') or {k: installed.get(k) for k in ('mismatched', 'missing', 'added', 'symlinks')}}. "
            "It must not be used for an acceptance run."
        )
    if identity["status"] != "VERIFIED":
        raise SystemExit(
            f"The installation does not verify its own code identity ({identity['status']}). "
            "It must not be used for an acceptance run."
        )
    if not document["isolation"]["isolated"]:
        raise SystemExit("The verification run was not isolated, so it establishes nothing.")

    if args.install_root:
        expected_root = Path(args.install_root).resolve()
        actual_root = Path(document["package"]["root"]).resolve()
        if expected_root != actual_root and expected_root not in actual_root.parents:
            raise SystemExit(
                f"The installation imported di_runtime from {actual_root}, outside "
                f"{expected_root}. The interpreter can be correct and the code still be "
                "somebody else's."
            )
    if args.plan:
        plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
        if document["package"]["package_digest"] != plan["expected_source_package_digest"]:
            raise SystemExit(
                "The installation verifies itself against its own attestation, and that "
                "attestation does not describe the reviewed source: installed "
                f"{document['package']['package_digest']}, planned "
                f"{plan['expected_source_package_digest']}."
            )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    plan = sub.add_parser("plan", help="Verify the source and record the expected digest.")
    plan.add_argument("--source", required=True)
    plan.add_argument("--out", required=True)
    plan.set_defaults(handler=cmd_plan)

    build = sub.add_parser("build", help="Build the wheel from the verified source and hash it.")
    build.add_argument("--plan", required=True)
    build.add_argument("--out-dir", default="", help="Default: <source>/wheelhouse.")
    build.add_argument("--python", default="", help="The interpreter that builds. Needs the backend.")
    build.add_argument("--wheel", default="", help="Use this already-reviewed wheel instead of building.")
    build.set_defaults(handler=cmd_build)

    install = sub.add_parser("install", help="Install exactly the wheel the plan records.")
    install.add_argument("--plan", required=True)
    install.add_argument("--python", required=True, help="The runtime environment's interpreter.")
    install.add_argument("--wheel", default="", help="Override the path; the hash must still match.")
    install.set_defaults(handler=cmd_install)

    attest = sub.add_parser("attest", help="Compare installed against expected, then attest.")
    attest.add_argument("--plan", required=True)
    attest.add_argument("--install-root", required=True)
    attest.add_argument("--python", required=True)
    attest.add_argument("--runtime-version", default="")
    attest.add_argument("--package-version", default="")
    attest.add_argument("--wheel-name", default="")
    attest.add_argument("--wheel-sha256", default="")
    attest.add_argument("--build-backend", default="")
    attest.set_defaults(handler=cmd_attest)

    verify = sub.add_parser("verify", help="Ask the installation to verify itself.")
    verify.add_argument("--python", required=True)
    verify.add_argument("--install-root", default="", help="Require the package to be inside it.")
    verify.add_argument("--plan", default="", help="Require the digest to equal the plan's.")
    verify.set_defaults(handler=cmd_verify)

    args = parser.parse_args()
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
