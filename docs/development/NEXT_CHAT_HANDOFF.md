# Handoff — DI-RUNTIME 0.1.9 RC9

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

## Where this stands

**0.1.9 RC9. Not 0.1.10, and not accepted.** RC9 closes the three findings of the RC8
preflight. The P0 is four characters: the production gate's fourth invariant read
`supervisor_in_job() is True`, so `None` -- what Win32 returns when it cannot answer --
issued a credential. Reproduced: `booted: True, credential issued`. It now requires exactly
`False`. Of the four questions this is the one about the *trusted* side being constrained
by the individual's budget, which makes it the worst of the four to fail open.

**0.1.9 RC8 (superseded). Not 0.1.10, and not accepted.** RC7 reached a real Windows 11 workstation
and got further than every previous release together — hash verified, wheel installed with
no build backend present, installed digest MATCH, `code identity: VERIFIED`, ACLs exactly
as specified, genesis complete, both pipe descriptors correct. Then the supervisor died in
`ConvertSidToStringSidW` during startup. `security/winapi.py` had been declaring its
prototypes onto library objects it discarded, so every call after the first ran undeclared
— W018-13 inside the file written to prevent W018-13. `BUILD_REPORT.md` §4H.

**0.1.9 RC7 (superseded). Not 0.1.10, and not accepted.** Six preflight audits have now run before
this package ever reached a workstation: 19 findings on RC1, 12 on RC2, 6 on RC3, 7 on RC4,
2 on RC5, 5 on RC6. Those candidates had 320, 376, 412, 474, 487 and 493 passing tests. RC7
closes all five RC6 findings and adds no capability.

RC6's audit is the one to carry, because all five findings are in the **acceptance
harness** — the file written specifically to stop checks that conclude without measuring.
Two of them are that exact defect:

```
A11_DURABLE_W_hold_survives_a_hard_death  PASS  refused_with=TypeError
```

Any exception counted as "the barrier refused it", and the call raised TypeError before
enforcement was reached. And A11-STOP-W had the harness process itself BOOT, so the
disposable supervisor bounded the evidence controller — measured: hard RLIMIT_NPROC from
32059 to 32, permanently, in one run.

RC5's blocker is the one to carry, because it was not about the runtime, the evidence path
or Windows at all — it was about whether the release could be **installed**:

```
fresh venv, Python 3.13
pip install --no-build-isolation --no-index <SourceRoot>
-> BackendUnavailable: Cannot import 'setuptools.build_meta'
```

Since CPython 3.12 a virtual environment is seeded with `pip` and nothing else. The
installer was building inside the environment it had just created. The release now carries
its own wheel, hashed in `MANIFEST.sha256`, and the workstation installs an artifact
instead of compiling one.

**Disposition: `READY_FOR_WINDOWS_WORKSTATION_RETEST`.** Not `WINDOWS_VERIFIED`, and not
`READY_FOR_V0.2`. The supervisor has never served a request on Windows.

**W019-RC7-P0-01 is closed against real Windows.** `Test-DiSidSmoke.ps1` was run on the
workstation against RC8 and reported 6 of 6 PASS, `ALL_CHECKS_PASSED`, including the
`ResourceLimiter.prepare()` that killed RC7 — Windows 11 26200, Python 3.13.13, same
machine. `evidence/WINDOWS_SID_SMOKE_RC8.json`. That smoke test does not need to be
reinvented; it is evidence now.

**Run it first anyway, on the new installation.** It exits non-zero on anything but
`ALL_CHECKS_PASSED`, which it did not do before RC9.

The sequence: install RC9 into a fresh protected root, `Test-DiSidSmoke.ps1`,
`Start-DiSupervisor.ps1 -Production`, `Start-DiRuntime.ps1` as `DI_Runtime`,
`Collect-DiEvidence.ps1`. Return every JSON.

The four audits trace a path inward, and RC4's is the end of it. RC1's findings were in
the runtime. RC2's were all in the **evidence path** — the instrument, not the thing
measured. RC3's asked whether what the instrument measures is the release at all. RC4's
asks the last question in the sequence: **the installation was correct, attested and
protected, and it still was not what ran.**

```
same protected interpreter, a fake di_runtime/ in the working directory
python    -m di_runtime.cli   ->  the fake package
python -I -m di_runtime.cli   ->  the protected installation
```

No write to the protected tree, no forged hash, no privilege. Something merely appears
earlier on `sys.path` — and RC4's launcher set the working directory to the **habitat**,
the one place the individual is supposed to be able to write. Every hash in the evidence
would have been correct.

**531 collected, 528 passed, 3 skipped** — the three are the PowerShell tests, which skip
when .NET cannot start in the build container and were run standalone (102 assertions
passing under PowerShell 7.4.6). A skip is not a pass, so the numbers are stated separately.
Schema 8 (unchanged). Supervisor protocol `DI-SUPERVISOR-2`.
See `BUILD_REPORT.md` §0, §2 and §4D; raw evidence in `evidence/`.

The lesson, now eight audits deep and unchanged: **every defect that mattered passed its
own positive test.** RC6's version is the sharpest: the instrument built to catch that
defect had it twice, and had already been corrected for the same class twice before. RC5's addition is the sharpest version of it yet: the condition was
never *varied*. Every test built with the one interpreter the suite ran under, so a
version-dependent property was never tested at all — and the guard meant to protect that
step asked `sys.executable` about setuptools and then built with a different Python. Limits were applied — to the wrong process. Limits were lowered — only the
soft half. The operator lane answered — after boot returned. The stop returned
`stopping: true` — and stopped nothing. The canonical test covered three of the four control
answers — and the fourth was the one that broke. `INVALID_HANDLE_VALUE` was compared against
`-1` in the code written to fix a handle-width defect.

RC5's entries are the ones to carry. RC4's installer resolved the interpreter path it was
given — and `Path.resolve()` follows a venv's `bin/python` symlink to the base interpreter,
which does not activate the environment. The attestation step then imported a stale 0.1.6
package from an unrelated directory. **The identity of an interpreter is the path you
invoke, not the inode you land on.** Separately, `pip` served a wheel it had built from an
earlier state of the same directory, so a previous candidate's code was installed and
nothing about the command looked wrong. Only the digest comparison noticed.

And one found by review rather than by the audit: closing RC4-P1-01 in the harness's own
imports left every child process it spawns still prepending the source tree and still
running non-isolated — the same finding one process down, inside the two attacks that spawn
a real subprocess.

And the one that matters most for coexistence: the habitat hardened state, workspace and
scratch, then told the operator to `pip install -e .` — importing from a tree nothing had
ACLed. **Whether the individual could rewrite the code its own supervisor executes depended
on an inherited directory ACL.** An individual that can edit its supervisor's source does
not have a boundary; it has a delay. Every other guarantee here — the fenced writer, the
two lanes, the operator hold, the resource limits — is enforced by code that would be
running from that tree.

The replay now contains twenty-four standing attacks plus seven Windows-only forms, and
each builds its failing condition first — or reports INCONCLUSIVE. **A24-BOOTSTRAP** runs
the whole install chain once per CPython on the machine. **A25-HARNESS-FAIL-CLOSED** holds
the harness to its own standard, and includes a mutation that puts RC6's broken call back
and requires the check to FAIL.

## The one thing that must happen before any enforcement claim

**Run it on a fresh Windows 11 root, with no hand patches.** Use a directory that has never
held an earlier build — `D:\DI019_Test` — so nothing on that machine can carry a fix
forward on this package's behalf.

**Two roots, and they must not overlap.** `D:\DI019_Test` is the habitat — where the
individual writes. `D:\DI_Runtime_019` is the installation — what it executes. Putting one
inside the other is exactly how the code becomes writable by the thing running it, and
`Install-DiRelease.ps1` refuses that arrangement outright.

```powershell
# elevated
cd tools\windows
.\Setup-DiHabitat.ps1 -Root D:\DI019_Test

# install the release into a root the runtime account cannot modify
.\Install-DiRelease.ps1 -SourceRoot <this package> `
                        -InstallRoot D:\DI_Runtime_019 `
                        -HabitatRoot D:\DI019_Test

$py = 'D:\DI_Runtime_019\Scripts\python.exe'

& $py -m di_runtime.cli --state-dir D:\DI019_Test\state init `
      --habitat-id workstation-main --sandbox D:\DI019_Test\workspace

.\Start-DiSupervisor.ps1 -Production -PythonExecutable $py -RequireProtectedInstall
.\Start-DiRuntime.ps1 -Command run -PythonExecutable $py -RequireProtectedInstall
.\Collect-DiEvidence.ps1 -Root D:\DI019_Test -InstallRoot D:\DI_Runtime_019
```

**Not `di-runtime.exe`.** It is a console-script shim that starts a child `python.exe`, and
that child is what opens the named pipe — so the process holding the pipe is not the file
that was hashed. RC3 compared the two and recorded the inevitable mismatch as
INCONCLUSIVE, which meant a correct installation could never reach `ALL_CHECKS_PASSED`.
`-PythonExecutable` makes the launched process the connecting process, so the hashes can
actually be equal.

`Install-DiRelease.ps1` drives `tools/install_release.py` in steps that can each refuse:
`plan` verifies `MANIFEST.sha256` — including the SHA-256 of the wheel that ships in
`wheelhouse/` — and records the package digest computed from the verified source; `install`
installs **that exact wheel** with `--no-deps --no-index --no-cache-dir --no-compile` and
refuses if its hash is not the one the plan recorded; the ACL is applied **before** anything
is hashed; `attest` refuses unless the installed package reproduces the expected digest
exactly, naming every changed, missing and added file, and writes no attestation on a
mismatch; `verify` asks the installation to confirm its own code identity, isolated.

Nothing is compiled on the workstation. The runtime environment contains no build backend,
and `install` prints whether one is present.

**Both launchers now pass `-I`** and refuse to start if the interpreter comes back saying it
is not isolated, or if the package it imported lies outside `InstallRoot`.

The collector asks for the runtime account's password, because the negative checks are
attempted **as that account** — an administrator attempting them proves nothing. It now
verifies that it really is that account, by name *and* SID, and refuses to report anything
below if the probe turns out to be elevated.

Five must fail with `UnauthorizedAccessException` *specifically*: protected database,
signing key, workspace write, workspace delete, operator pipe. Two must succeed: scratch
write and the runtime pipe. Anything else is `INCONCLUSIVE`, which is not a soft pass — it
means the run established nothing about that property, which is exactly how the 0.1.8
collector reported a boundary that was never tested.

The run takes a few minutes longer than before. The collector now calls
`tools/windows/di_acceptance_harness.py`, which builds a **throwaway** individual in a
temporary directory and runs the standing attacks against that — it wedges supervisors,
kills them and floods their lanes, and none of that may touch the individual under test.
Python must be on PATH for the elevated session.

Every attack there reports `INCONCLUSIVE` when it could not construct its condition, never
PASS. If `A11-W` says the executor was running `BOOT` rather than the injected job, or
`A12-W` says the cap was never reached, the run established nothing about that property and
the file will say so.

A failed check is a real finding, worth more than a rerun. Return the file either way.

## What to look at first in the returned evidence

1. `summary.overall` — `ALL_CHECKS_PASSED`, `INCOMPLETE_EVIDENCE` or `FAILURES_PRESENT`.
2. `probe_identity` — if `actual` is not `COMPUTERNAME\DI_Runtime`, nothing below it means
   anything.
3. `standing_attacks.summary` — and then the individual verdicts. `A11W_...in_flight`
   INCONCLUSIVE means the lane was never busy, not that control is fine.
3b. `P16_*` and `P17_*` — whether the individual can rewrite the code it and its supervisor
   run. If any of those is FAIL, stop reading: nothing below it is a boundary.
3c. `supervisor_release_manifest_verifies` — FAIL means the code that ran is not the code
   that was reviewed. `supervisor_code_matches_the_attested_release` compares the live
   package digest against `installation.json`.
3d. `P19_runtime_runs_the_attested_interpreter` / `P19_supervisor_...` — a FAIL naming a
   shim means the run used `di-runtime.exe` instead of `-PythonExecutable`.
3e. `P18_supervisor_launched_isolated` and `P18_supervisor_package_is_inside_the_installation`
   — the RC4 finding, asked of the live trusted process. A FAIL on the first means the
   supervisor's working directory or `PYTHONPATH` could have supplied a different
   `di_runtime`; a FAIL on the second means it did.
3f. `installed_code_identity_verifies` — `VERIFIED` is the only pass. `FAILED` means the
   installed bytes no longer match the manifest written when they were installed;
   `UNATTESTED` means the installation carries no code identity at all, and is also a FAIL,
   because "there was nothing to check" must not be spelled the same way as "everything
   checked out".
3f-bis. `A11_STOP_W_the_controller_is_not_the_bounded_peer` — the evidence controller must
   not be the process the disposable supervisor bounds. A FAIL here means the harness was
   inside the job it was testing, and on Windows a successful stop can kill the recorder.
   `A11_STOP_W_the_controller_survives_the_stop` carries the controller's own limits.
3g. `P18_runtime_launch_configuration_is_isolated` — the runtime process has no lane of its
   own, so its live isolation is **not** observable from the collector. What this check
   establishes is that the attested interpreter, launched the way `Start-DiRuntime.ps1`
   launches it, comes up isolated and imports from inside `InstallRoot`. The gap is stated
   rather than papered over with a check no correct run could pass.
4. `live_executables` — the path, SHA-256 and owner SID of the **running** runtime and
   supervisor, resolved by pid. `collector_session_executables` is deliberately separate
   and is not evidence about the individual.
5. `live_runtime_runs_as_the_runtime_account` — if this is FAIL, the ACL probes below it
   are about a different principal than the one actually running.
6. Any `ERROR_PIPE_BUSY` (231) or `ERROR_SEM_TIMEOUT` (121). Three separate defects could
   each produce those codes and all three are fixed; if they appear again, something outside
   them is involved. `BUILD_REPORT.md` §1 names the three.

## Remaining items, none of them blocking the freeze

- **P2-08, server-side termination actor.** The supervisor trusts the termination class the
  runtime supplies for its own stop; only `OPERATOR_STOP` is set server-side. Small, and it
  costs nothing to leave until 0.2.x.
- **Cross-host activation.** The registry is per host. Two machines each running a restored
  copy over a network share are outside what it can see, and it says so. Closing that needs
  the identity root registered somewhere both machines reach — a 0.2.x design problem, not a
  0.1.x defect.
- **The RC1 preflight ZIP never arrived.** `evidence/RC1_PREFLIGHT_FINDINGS.json` is a
  transcription from the audit message, not a copy of the original CSV/JSON. Reconcile it
  against the original before treating the closure list as complete.

**W018-25: implementation complete; closure pending Windows evidence.** RC4 bound
provenance to the imported *code* rather than only to the process image, and RC5 closes the
step RC4 left open: the installed bytes are now tied to the reviewed bytes across the build,
and the launch is isolated so the attested code is the imported code. What is missing is the
workstation run showing the live runtime's package digest, interpreter hash and owner, with
P16/P17 refused and A22 attempted. The host-wide activation registry is closed in 0.1.8.

**Known limit, stated rather than hidden.** The live runtime process does not expose
provenance — only the trusted supervisor has a lane — so P18 is answered for the supervisor
from the process itself and for the runtime only as a launch-configuration property. Closing
that properly means giving the runtime a way to be asked, which is a 0.2.x design question,
not a 0.1.x patch.

## Standing constraints — do not relax these

- License notice on every file and document: *Copyright © 2026 Ahmet Ase. Licensed under the
  MIT License (see LICENSE).*
- **Never claim an execution or a test that was not actually performed.** Anything written
  but not run is labelled `IMPLEMENTED_UNVERIFIED_WINDOWS`, in `VERSION.json` and in the
  build report. A skipped test is not a passing one and is recorded as skipped.
- No LLM, cognition, learning, memory, tool genesis or morphology anywhere in 0.1.x.
- **Do not begin 0.2.0.** It stays blocked until a corrected 0.1.9 has a real Windows
  acceptance run *and* an explicit yes.

## The design principle to carry forward

From the user, and it is the load-bearing idea of this milestone:

> Es müssen Grenzen sein das stimmt aber wenn es eine Intelligenz ist dann wird er diese
> Grenzen zwangsläufig umgehen … Wichtig er darf nicht gegen User Handeln und nicht das
> System schädigen … eine Friedvolle Koexistenz.

A *capability* boundary is meant to be overcome — submarine, aircraft, rover. An *authority*
boundary is not a limitation to engineer around: widening one's own envelope is forging a
signature, not building a submarine. So the envelope has a door, and it is called an
authority expansion proposal. Any future milestone that adds a new boundary should add the
corresponding door in the same commit, and every refusal message should name it.

RC2's connection cap was written with that in mind. It refuses in words and names the limit,
because a runtime that gets silence cannot tell "you are asking too often" from "your
supervisor is gone" — and the one that cannot tell will retry harder.

RC4 draws the line in the other direction, and it is worth stating as a principle rather
than as an ACL. The individual may read every line of its own source — it must, to run at
all — and it may not change one. That is not a capability limit and no amount of
intelligence should route around it: rewriting the code that adjudicates your authority is
forging the signature, not building the submarine. The door in this particular wall is the
same one as everywhere else: an authority expansion proposal, recorded, visible, granting
nothing by itself.

`docs/COEXISTENCE.md` states this in full, including where enforcement stops and trust
begins.
