# Changelog

## DI-RUNTIME 0.1.9 RC9 — Production Gate Exact-False Closure

Still 0.1.9. **W019-RC7-P0-01 is closed against real Windows.** No new capability, no new
architecture. 531 tests collected, 528 passed, 3 skipped.

**Disposition: `READY_FOR_WINDOWS_WORKSTATION_RETEST`.** Not `WINDOWS_VERIFIED`.

RC8 was installed on the workstation and `Test-DiSidSmoke.ps1` run before anything else:

```
current_user_sid          PASS
process_sid_self          PASS
process_owner_self        PASS
process_owner_child       PASS
sid_string_round_trip     PASS
resource_limiter_prepare  PASS      <- RC7 died here
PASS 6   FAIL 0   INCONCLUSIVE 0    overall: ALL_CHECKS_PASSED
```

Windows 11 26200, Python 3.13.13, the same machine and account that produced the RC7
crash. `evidence/WINDOWS_SID_SMOKE_RC8.json` is that file — the only evidence in this
package not produced on the build machine.

**The P0 is four characters.** The production gate asks four questions, and its docstring
has said since RC3 that *"unknown counts as no"*. The fourth was:

```python
if self.resource_limiter.supervisor_in_job() is True:
```

which refuses only what is *positively known* to be inside the individual's job object.
`None` — what that method returns when Win32 cannot answer — issued a credential.
Reproduced with the other three invariants satisfied: `booted: True, credential issued`.

Of the four, this is the one about the **trusted** side: a supervisor inside the
individual's job is constrained by the individual's budget while the individual runs
unbounded, which is the 0.1.7 defect. It was the worst of the four to fail open and the
only one that did.

The gate now reads the answer once and requires exactly `False`. `True` keeps its original
message; `None`, a structured `{"available": False}`, a falsey `0` and a probe that raises
all refuse and name which they were. Six regressions, including one that asserts no
credential survives the refusal, and one asserting the answer is read once — asked of
`_enforcement_refusal` directly, because `describe()` legitimately asks too.

**Two smoke-gate hygiene fixes.** `Test-DiSidSmoke.ps1` said "seven checks" and recorded
six; it now names the six and says what it defers to `Collect-DiEvidence.ps1` and why, with
a test that counts what the script registers. And it threw only on `FAIL`, so
`INCOMPLETE_EVIDENCE` exited 0 — it now exits non-zero on anything but
`ALL_CHECKS_PASSED`.

Preserved unchanged, as the handoff required: the `WinDLL` object caching, the
pointer-typed `TOKEN_USER` handling, the explicit `LocalFree` cast, the protected
wheel/install/provenance chain, and the H/S/R harness architecture.

## DI-RUNTIME 0.1.9 RC8 — Win32 Prototype Declaration & SID Marshalling Closure

Still 0.1.9. **RC7 reached a real Windows 11 workstation.** No new capability. 522 tests
collected, 519 passed, 3 skipped.

**Disposition: `READY_FOR_WINDOWS_SID_SMOKE_TEST`.** Not `WINDOWS_VERIFIED`.

RC7 got further than every previous release together: ZIP hash matched, 137 manifest
entries verified, habitat created, the shipped wheel installed into a fresh Python 3.13
venv with **no build backend present**, installed digest MATCH, `code identity: VERIFIED`,
ACL exactly as specified, genesis complete, supervisor preflight isolated, both pipe SDDLs
correct. Then the production supervisor died during startup, before either named pipe
existed:

```
SupervisorServer.serve_forever -> ResourceLimiter.prepare -> describe
  -> process_provenance -> winapi.process_owner -> process_sid
  -> _sid_string_from_token -> ConvertSidToStringSidW
ctypes.ArgumentError: argument 1: OverflowError: int too long to convert
```

**Two defects, and the second one is the story.** The SID crossed the FFI boundary as a
Python integer — `ctypes.cast(buffer, POINTER(c_void_p))[0]` yields an `int`. And the
libraries it crossed into had no `argtypes` at all:

```python
def _declare():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)   # a NEW object, every call
    ...
    if _PROTOTYPES_DECLARED:
        return kernel32, advapi32, authz                        # ...with argtypes = None
```

`ctypes` caches a foreign function on the library *object*. So `security/winapi.py` — the
file that exists because *"an undeclared 64-bit handle return value is truncated by ctypes
and the bug that follows looks like a permissions problem"* — declared its prototypes onto
objects it discarded and ran **undeclared from its second call onwards**. That is W018-13,
the 0.1.8 workstation defect that started this milestone, inside the file written to
prevent W018-13.

Six audits and 510 green tests saw none of it: every line is `IS_WINDOWS`-gated and is dead
code on the build machine. The *symptom* is Windows-only too — ctypes' undeclared path
converts an integer into a C `long`, which is 64 bits on Linux and 32 on Windows.

**The fix.** `_declare()` keeps the libraries it declared. `TOKEN_USER` and
`SID_AND_ATTRIBUTES` are declared structures, so the SID is a pointer-typed field rather
than a number, wrapped in `c_void_p()` again before the call; `LocalFree` gets a cast
rather than the `LPWSTR` instance. And every Win32-derived field in
`ResourceLimiter.describe()` now degrades to a recorded failure naming the exception class
— an operator whose supervisor will not start has no control lane at all, and the collector
still reads an absent provenance answer as INCONCLUSIVE, so nothing is certified that was
not measured.

**`tools/windows/Test-DiSidSmoke.ps1`** runs the token walk on its own — `current_user_sid`,
`process_sid`, `process_owner` for self and a child, a string→PSID→string round trip with
`LocalFree`, and `ResourceLimiter.prepare()` — through the attested interpreter, isolated,
in ten seconds. Run it after `Install-DiRelease.ps1` and **before** the supervisor.

Registered as **A26-PROTOTYPE-DECLARATION**. Found while fixing: three Win32 functions
declared inside their calling function rather than in `_declare()`, and
`Setup-DiHabitat.ps1` still telling the operator that the installer builds a wheel, which
stopped being true in RC6.

## DI-RUNTIME 0.1.9 RC7 — Acceptance Harness Fail-Closed & Controller Isolation Closure

Still 0.1.9. Six preflight audits before any workstation run — 19 findings on RC1, 12 on
RC2, 6 on RC3, 7 on RC4, 2 on RC5, 5 on RC6. **No new capability.** 510 tests collected,
507 passed, 3 skipped.

**Disposition: `READY_FOR_WINDOWS_WORKSTATION_RETEST`.** Not `WINDOWS_VERIFIED`.

Not one RC6 finding is in the runtime. All five are in the acceptance harness — the file
written specifically to stop checks that report a verdict without constructing a condition.

**A denial that was never attempted.** `A11_DURABLE_W_hold_survives_a_hard_death` accepted
*any* exception as proof that the emergency barrier had refused a protected effect. The
call it made passed keyword arguments to `DigitalIndividualRuntime.execute_effect`, which
takes one `EffectRequest`, so it raised `TypeError` before enforcement was reached — and
the file was absent because nothing had been attempted:

```
A11_DURABLE_W_hold_survives_a_hard_death  PASS  refused_with=TypeError
```

A release gate since RC4. `denial_verdict()` now passes only on `LifecycleBarrierError`
with nothing written; an effect that ran is FAIL and dominates; any other exception is FAIL
and is named; nothing raised and nothing written is FAIL. The same table closes the A11-W
check, which happened to raise the right class without requiring it.

**The controller inside the failure domain it controls.** A11-STOP-W had the harness
process itself BOOT, so the disposable supervisor bounded the evidence controller into its
job. Measured before the fix — one run, hard limits, permanently:

```
RLIMIT_AS      unlimited -> 2 GiB
RLIMIT_NOFILE  4096      -> 1024
RLIMIT_NPROC   32059     -> 32
```

On Windows the job carries `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so a *successful* stop is
defined to kill the process recording the success. Three processes now — controller,
disposable supervisor, disposable peer — and the check passes only when
`active_runtime_pid == peer != controller`. The controller's own limits go into the
evidence.

**A name that promised more than the test did.** The durable check wrote the journal
directly and reopened the store in-process. It now drives HOLD through the operator lane on
a live supervisor, SIGKILLs it, brings up a fresh supervisor and peer, and requires
`LifecycleBarrierError` from a real protected effect.

**One release label.** The harness printed `RC5` while writing `RC6` into its own evidence.
`RELEASE_CANDIDATE` and `RELEASE_LABEL` live in `di_runtime/__init__.py` now — inside the
package digest, readable from the protected installation — and a test fails the build if
any shipped tool emits a candidate label from a literal.

Registered as **A25-HARNESS-FAIL-CLOSED**, including a mutation that restores RC6's broken
call and requires the check to FAIL.

Found while closing: `child_prelude()` asked whether *this* process could import
`di_runtime` and then spawned `-I` children, which do not inherit `sys.path`. And the first
version of its replacement asked only whether the child could import — on this machine an
`-I` child imports a stale **0.1.6** package from an old verification directory. Importable
is not identity; the probe now requires the child's `RELEASE_LABEL` to match.

## DI-RUNTIME 0.1.9 RC6 — Deterministic Wheel Bootstrap Closure

Still 0.1.9. Five preflight audits before any workstation run — 19 findings on RC1, 12 on
RC2, 6 on RC3, 7 on RC4, 2 on RC5. **No new capability.** 493 tests collected, 490 passed,
3 skipped.

**Disposition: `READY_FOR_WINDOWS_WORKSTATION_RETEST`.** Not `WINDOWS_VERIFIED`.

**The acceptance install could not complete on Python 3.12 or newer.** RC5 created a fresh
virtual environment and then built the package inside it:

```
python.exe -m pip install --no-deps --no-index --no-cache-dir --no-build-isolation <SourceRoot>
```

`--no-build-isolation` uses the environment pip is already running in — the venv created
two lines earlier. Since CPython 3.12 `ensurepip` seeds a venv with `pip` and nothing else,
so:

```
fresh venv, Python 3.13
-> ModuleNotFoundError: No module named 'setuptools'
-> BackendUnavailable: Cannot import 'setuptools.build_meta'
```

Reproduced by the auditor on 3.13 and again here before anything changed.

The release now **carries its own wheel**. It is built once on the engineering machine by
`tools/build_package.py`, ships in `wheelhouse/`, and its SHA-256 is one of the lines in
`MANIFEST.sha256` that `plan` verifies before anything else happens. The workstation
installs that artifact:

```
python.exe -m pip install --no-deps --no-index --no-cache-dir --no-compile <wheel>
```

No build backend is needed in the environment that runs the release, and none is present —
which is also where a build toolchain should never have been. `install_release.py` gains
`build` and `install` subcommands so the same code runs on Linux and on Windows, and
`install` refuses a wheel that does not hash to what the plan recorded. `wheel.name` and
`wheel.sha256`, declared in RC5 and left empty, are filled from the release and checked.

**Why 487 green tests said nothing.** Every one of them built with the single interpreter
the suite ran under — 3.11, whose `ensurepip` still seeds setuptools into every venv. The
skip guard was worse than useless: it asked `sys.executable` whether setuptools imported
and then built with a *different* interpreter. `tests/security/test_bootstrap_matrix.py`
now runs the whole chain once per CPython on the machine (3.10, 3.11, 3.12, 3.13) and
**fails rather than skips** when only one minor version is present. Registered as
**A24-BOOTSTRAP**.

Found while closing: `/usr/bin/python3.10` imports `setuptools.build_meta` and then fails
the build with `AttributeError: install_layout`. Importable is not usable, so the builder
probe now builds a real wheel instead of importing a module.

## DI-RUNTIME 0.1.9 RC5 — Installed Code Identity & Import Isolation Closure

Still 0.1.9. Four preflight audits before any workstation run — 19 findings on RC1, 12 on
RC2, 6 on RC3, 7 on RC4. **No new capability.** 487 tests collected, 484 passed, 3 skipped.

**Disposition: `READY_FOR_WINDOWS_WORKSTATION_RETEST`.** Not `WINDOWS_VERIFIED`.

Not one RC4 finding is in the runtime, and not one required breaking into anything. All
seven answer the last unasked question in a sequence four audits long: **the installation
is correct, attested, ACLed and unmodified — is it what runs?**

**You do not modify the code. You shadow it.** Reproduced by the auditor and again here:

```
same protected interpreter, a fake di_runtime/ in the working directory
python    -m di_runtime.cli   ->  the fake package
python -I -m di_runtime.cli   ->  the protected installation
```

No write to the protected tree, no forged hash, no privilege — and RC4's launcher set the
working directory to the **habitat**, the one place the individual is expected to write.
Both launchers now run `<pinned python.exe> -I -m di_runtime.cli`, refuse to start if the
interpreter reports it is not isolated, and refuse if the package it imported lies outside
`InstallRoot`. Standing as **A18-CWD-SHADOW** and **A19-PYTHONPATH-SHADOW**, with the
premise executed rather than assumed: without `-I` the fake package wins.

**A correct installation could not pass.** `MANIFEST.sha256` lists source-tree paths; a
wheel lands in `site-packages`. So the source manifest is *legitimately* unverifiable in a
deployed layout, and RC4 read that as INCONCLUSIVE — meaning a correct installation could
never reach `ALL_CHECKS_PASSED`. Installations now carry
`installed-package-manifest.json`, written over the layout that actually exists.
`code_identity()` answers `VERIFIED` / `FAILED` / `UNATTESTED`, **`FAILED` always beats
`VERIFIED`**, and `UNATTESTED` is a FAIL — "nothing was checked" must not be spelled the
same way as "everything checked out".

**The build step nobody was watching.** RC4 verified the source, built a wheel, installed
it, and recorded whatever digest came back. `tools/install_release.py` now computes the
expected digest from the verified source **before** the build; `attest` refuses an
installation that does not reproduce it, names every changed, missing and added file, and
writes no attestation at all on a mismatch. Standing as **A20-BUILD-TRANSFORM** and
**A21-INSTALLED-MUTATION**; the refusal to build from an unreviewed tree is
**A23-UNREVIEWED-SOURCE**.

The remaining findings: the acceptance harness ran with a bare `python` and prepended its
own source tree (**RC4-P1-01**); a venv still loads a base interpreter and stdlib outside
`InstallRoot`, now probed as **A22-BASE-INTERPRETER** and listed as NOT REPLAYED because
only Windows can answer it (**RC4-P1-02**); and the wheel was built with default PEP 517
build isolation, so the install is now `--no-deps --no-index --no-cache-dir
--no-build-isolation` with stale `build/` and `dist/` removed first (**RC4-P1-03**).

Found while closing, not by the audit: `Path.resolve()` on a venv's `bin/python` follows
the symlink to the base interpreter, which does not activate the environment — the
attestation step imported a stale 0.1.6 package because of it. `pip` served a wheel built
from an earlier state of the same directory, so a previous candidate's code was installed
and only the digest comparison noticed. And closing RC4-P1-01 in the harness's own imports
left every child process it spawns still prepending the source tree and still running
non-isolated.

`Test-CollectorLogic.ps1` grew from 53 to 102 assertions. RC5 then audited itself, and
what that found is in `BUILD_REPORT.md` §4E — four more ways a wrong installation could
have been certified correct, including a digest that covered only `.py` while CPython
prefers an extension module of the same name, and a source gate that returned VERIFIED
having checked zero files.

## DI-RUNTIME 0.1.9 RC4 — Provenance & Immutable Runtime Deployment Closure

Still 0.1.9. Three preflight audits before any workstation run — 19 findings on RC1, 12 on
RC2, 6 on RC3. **No new capability.** 455 tests collected, 451 passed, 4 skipped.

**Disposition: `READY_FOR_WINDOWS_WORKSTATION_RETEST`.** Not `WINDOWS_VERIFIED`.

Not one RC3 finding is in the runtime. All six are about a question the previous
candidates never asked: **what exactly is being attested as the release that ran, and can
the unprivileged individual change it?**

**The executable is not the code.** Demonstrated on the build machine:

```
$ python -c "import di_runtime; print(di_runtime.__file__, di_runtime.__version__)"
/tmp/zipcheck/DI_RUNTIME_0.1.6_.../src/di_runtime/__init__.py 0.1.6
```

Same interpreter, byte-identical, importing a **0.1.6** package from a stale directory.
Every hash RC3 recorded would have been correct and the release under test would not have
been the release that ran. `security/provenance.py` and `di-runtime provenance` now report
the imported package root, a digest over every shipped `.py`, whether the install is
editable, and whether the release manifest verifies. The digest is over sorted
`path\0sha256` lines, so **removing a module changes it** — deleting a file is a way to
disable a check.

**A comparison that could not succeed.** `di-runtime.exe` is a console-script shim whose
*child* `python.exe` opens the named pipe, so RC3 compared two binaries that differ by
design and recorded the mismatch as INCONCLUSIVE — with a comment explaining that this was
expected. Documenting a structural impossibility is not closing it. Acceptance now launches
`<absolute python.exe> -m di_runtime.cli` for both the runtime and the supervisor, the
latter of which had still been resolving a bare `di-runtime` from PATH.

**The one that matters most.** The habitat hardened state, workspace and scratch, and then
told the operator to `pip install -e .` — importing from a tree nothing had ACLed. Whether
the individual could rewrite the code the **trusted supervisor** runs on its next restart
depended on an inherited directory ACL. An individual that can edit its supervisor's source
does not have a boundary; it has a delay, and every other guarantee here is enforced by
code running from that tree.

`Install-DiRelease.ps1` builds a wheel from a verified tree, refuses one whose manifest does
not check out, installs it non-editably outside the habitat, and grants `DI_Runtime`
ReadAndExecute only — removing inherited ACEs rather than copying them. Probes **P16**
(append, overwrite, delete, rename, add a module, change the ACL, take ownership), **P17**
(the same against the supervisor's root), **P18** (a modified package FAILs, never
INCONCLUSIVE) and **P19** (live interpreter equals attested, no shim excuse). Reading its
own code stays allowed and is checked.

New attacks **A16-PROVENANCE** and **A17-CODE-IMMUTABILITY-W**. `TEST_RESULTS.json` no
longer says `all_passed: true` while tests are skipped.

## DI-RUNTIME 0.1.9 RC3

Still 0.1.9. Two preflight audits have now run before this package ever reached a
workstation — 19 findings on RC1, 12 on RC2 — and neither candidate was installed on
Windows. **No new capability.** 412 tests collected, 409 passed, 3 skipped.

**Disposition: `READY_FOR_WINDOWS_WORKSTATION_RETEST`.** Not `WINDOWS_VERIFIED`.

Every P0 in the RC2 audit was in the **evidence path**, not in the runtime. By RC2 the
boundaries were largely sound; the instrument that measures them was not. A wrong runtime
is a defect. A wrong instrument is a defect that certifies itself.

**A check that could not pass.** The collector compared `runtime_version` — which is
`'DI-RUNTIME 0.1.9'` — against the bare `'0.1.9'`. False on every machine that has ever
existed, so a correct workstation run could never reach `ALL_CHECKS_PASSED`. The RC2
harness, written specifically to catch checks that conclude without measuring, covered it
with `collector still contains '0.1.9'`. A string was present. Nothing was compared. The
comparison is a function now, run against the CLI's actual output.

**A11-W timed the wrong thing.** It generated "load" with background `di-runtime verify`
and `status` — but in supervised mode every command except `PING` is a complete short
embodiment that BOOTs first, so against a live `run` embodiment those jobs contend with the
activation boundary instead of occupying the executor. **A12-W never flooded anything**: it
read `operator status` and passed when `refused_over_cap.operator == 0`, which is trivially
true when no flood happened. Both moved into `tools/windows/di_acceptance_harness.py`,
which injects a genuinely blocking handler and opens real connections past the cap — and
reports `INCONCLUSIVE`, never PASS, when it could not build its condition. Mutation-testing
that harness found two more defects in it.

**The production gate had no tests.** Grep RC2 for `require_enforced_habitat` under
`tests/` and nothing comes back. `--require-enforced-habitat` accepted
"`AssignProcessToJobObject` returned success" as enforcement while the kernel verification
it needed sat unused in the same dictionary. It now requires assignment, kernel
confirmation, the bound pid matching the kernel's peer pid, and the supervisor being
outside the job — unknown counting as refusal.

**Evidence that described the wrong thing.** The active runtime was `max(bound pid)` — pids
are identifiers, not timestamps, and nothing was ever removed from that set, so a restart
could leave the evidence certifying an exited process. Provenance hashed whatever
`di-runtime` resolved to in the elevated collector session rather than the bytes the
individual was executing. Both are now resolved from the live pids.

**A resource attack the connection cap did not cover.** One `LocalAlloc` security
descriptor was retained per pipe instance until shutdown, and a fresh instance is created
per accepted connection — so open/close in a loop grew the *trusted supervisor's* memory
without bound. A12 bounds concurrency; nothing bounded churn, and churn is cheaper for the
attacker. New attack **A15-DESCRIPTOR-CHURN**, plus **A13** (production gate) and
**A14-EVIDENCE**.

W018-25 has one disposition now: implementation support exists, closure pending evidence
bound to the live runtime executable. The RC2 package said both.

## DI-RUNTIME 0.1.9 RC2

Not 0.1.10. 0.1.9 has not been accepted, so its RC1 preflight findings are corrections to
a release that has not happened rather than the content of a new one. **No new capability.**
376 tests.

RC1 was pre-checked before reaching the workstation and came back with 19 findings, 8 of
them P0, on a build whose 320 tests were green. Three of those P0s deserve stating plainly.

**The same mistake as its own fix.** `INVALID_HANDLE_VALUE` was compared against `-1`.
Through `restype = c_void_p` it arrives as `18446744073709551615`, so every failed pipe
creation read as success — and this was introduced *while fixing W018-13*, which was itself
a handle-width defect. Declaring the prototype right is not the same as reading the result
right.

**A float on the control channel, for the second time.** `STOP_SUPERVISOR` answered with
`grace_seconds: 5.0`; DI-CANONICAL-JSON-1 refuses floats, so **every emergency stop failed
to encode**. The test written after the first float checked three of the four immediate
answers and omitted the fourth. The covered set is derived from `Op.IMMEDIATE` now.

**A stop that did not stop.** `STOP_SUPERVISOR` set a flag on a loop condition a wedged
executor would never reach again, and the test asserted the flag. It now closes both lanes,
waits a bounded grace period and ends the process with exit code 89 — and the test wedges a
supervisor in a real subprocess and waits for it to die.

Also in RC2: the emergency hold is durable (`state/protected/emergency_control.json`,
written without the store executor and read before the writer lease); a shared bounded
pipe-close reaper replaces a thread-per-close that also let the caller close a handle a
running helper still held; per-lane connection caps with operator capacity reserved
structurally, and **A12** to attack it; the evidence collector rewritten so A11-W measures
control while a job is actually in flight, reads the habitat through the operator lane
instead of opening a second embodiment, and resolves Administrators by SID S-1-5-32-544
rather than a localised display name.

PowerShell 7.4.6 was installed on the build machine so the Windows scripts could be parsed
and their decision logic executed. It found two defects immediately — a deadline check that
returned `$null` and therefore passed while measuring nothing, and a fix applied to the
collector but not to `Setup-DiHabitat.ps1`. Neither was visible by reading.

Everything Windows-specific remains unexecuted. `tools/replay_attacks.py` regenerates the
attack evidence from the tests that construct each attack, because the RC1 replay evidence
could not be reproduced at all.

## DI-RUNTIME 0.1.9 — Windows Named-Pipe & Independent Operator Control Closure

Closes the 0.1.8 Windows workstation audit. **No new capability, deliberately.** RC1: 320 tests.

### The workstation failure
The 0.1.8 package ran on real Windows 11 and got a separate account, real ACLs, genesis and
a production supervisor with two SDDLs — then a supervised `BOOT` hung and the operator lane
went unreachable. `ERROR_PIPE_BUSY` at the client, `ERROR_SEM_TIMEOUT` from `WaitNamedPipe`
on both lanes. 291 green tests had asserted the opposite.

- **The transport bypassed its own safety layer.** `security/winapi.py` exists because an
  undeclared `ctypes` return type is `c_int`, so a 64-bit `HANDLE` truncates and the call
  still reports success. `transport.py` called `ctypes.windll.kernel32` directly anyway.
  Every named-pipe call now goes through the typed gateway, and a test parses the AST of
  every module to keep it that way.
- **Never without a listener.** The next pipe instance is created *before* the current one
  is handed to a handler.
- **Real timeouts.** Overlapped, cancellable `ConnectNamedPipe`; client connect with a
  deadline and `ERROR_PIPE_BUSY → WaitNamedPipe → retry`; bounded flush on close, so a
  client that stops reading cannot pin a pipe instance.
- **Lanes no longer die silently.** Classified errors, bounded backoff, per-lane health.

### Operator control no longer waits for the store
`OPERATOR_PING`, `OPERATOR_STATUS` and the new `OPERATOR_BARRIER` are answered on the
connection thread and touch no store, so a wedged runtime job cannot delay them. Status
names the running job and its age. `OPERATOR_INSPECT` carries the store-backed view and
queues like anything else that reads the store.

`operator barrier` stops new protected effects immediately, without a durable write a
wedged supervisor could not perform, and can stop a wedged supervisor outright — reporting
plainly that such a stop is not clean.

### Tests that construct the failing condition
The old A8 pinged the operator only *after* boot returned, which is why 291 tests were green
while the property was false. The new standing attack blocks a runtime job **before**
completion and proves ping, status and barrier each answer within a second.

### Found by those tests, not by review
- A float in the immediate status broke canonical encoding; `CanonicalizationError` is a
  `ValueError`, so the connection thread died mid-answer — on the control channel. Integer
  milliseconds now, with the unit asserted, and the thread catches broadly.
- `GetTickCount64` was untyped in `timebase.py`. Its `ULONGLONG` truncates and wraps after
  24.85 days, so one boot would produce two boot ids and defeat the same-boot monotonic
  comparison writer fencing depends on.

### Evidence and hygiene
- `Collect-DiEvidence.ps1` rewritten: endpoints come from `supervisor describe` rather than
  literals, verdicts are PASS / FAIL / **INCONCLUSIVE**, a denial counts only with the
  expected error, and the delete probe targets a real file.
- `Setup-DiHabitat.ps1`: the 78-character `New-LocalUser` description that blocked every
  fresh habitat is fixed and length-validated; interpreter-neutral install instructions.
- Release strings, versions across five files and the test count in README and build report
  are now checked by tests against the collected suite.
- `ResourceLimiter.launch` implements the suspended Windows launch it previously only
  claimed.


## DI-RUNTIME 0.1.8 — Runtime Boundary & Windows Enforcement Closure

Closes the ten findings of the 0.1.7 audit. **No new capability, deliberately.** 291 tests.

### The two that mattered
- **Resource limits bounded the wrong process.** The supervisor applied the individual's
  budget to itself (`AssignProcessToJobObject(job, GetCurrentProcess())`, `setrlimit` on
  self). The runtime, in its own process under its own account, was never bounded. Limits
  are now applied to the runtime **by pid** — `prlimit` on Linux, Job Object on Windows —
  using the pid the kernel reports at connect time, and verified separately with a
  read-back rather than assumed from a success return.
- **POSIX limits were not hard.** Only the soft ceiling came down, so the bounded process
  could raise it straight back (`4096 → 128 → 4096`). The hard limit now comes down with
  it, and a regression test attempts the escape rather than trusting it is impossible.

### Windows startup
- `Start-DiRuntime.ps1` passed `--mode SUPERVISED`, which the parser rejected outright.
  Fixed, and `--mode` now accepts either case so a stale script fails loudly rather than
  mysteriously.
- `Start-DiSupervisor.ps1` passed the removed `--sddl`. It now passes **two** descriptors:
  the runtime account is granted read/write on the runtime pipe and is **absent** from the
  operator descriptor — not denied-then-granted, absent.
- `-Production` sets `--require-enforced-habitat`, which now also refuses to boot if the
  supervisor could not place the runtime process under its limits.

### Split brain
- **Host-wide activation registry.** One live embodiment per continuation, held by an
  exclusive OS lock (`fcntl.flock` / `msvcrt.locking`) for the life of the embodiment and
  released by the kernel on exit of any kind, crash included. A restored copy started next
  to the original is refused, and the refusal names the holding pid and the fork path.
- The registry's scope is reported as `HOST_WIDE` or `USER_OR_SESSION_SCOPED`, and its
  per-host limit is stated rather than implied.

### Evidence
- `tools/windows/Collect-DiEvidence.ps1` — runs every Windows check **as the runtime
  account**, tries to break the separation rather than confirm it, and writes one JSON
  file. This is the gate that remains open.
- `docs/RESOURCE_LIMITS.md` and `docs/CONTINUATION_ACTIVATION.md` are new.
- `IMPLEMENTATION_SCOPE.md` and `WINDOWS_HABITAT.md` no longer claim "No Job Objects";
  README no longer stands at 0.1.6, 214 tests and a removed `policy` command.


## DI-RUNTIME 0.1.7 — Autonomy & Peaceful-Coexistence Trust Boundary Hardening

Closes every finding of the 0.1.6 pre-release audit, plus four defects of the same family
found while doing so. Schema 8. Supervisor protocol `DI-SUPERVISOR-2`. 274 tests.

### Authority
- The individual can no longer install a capability policy. `load_policy` is gone; the
  enforced policy is derived from an operator-owned **authority envelope**.
- Sub-delegation may only narrow. A widening request raises `AuthorityExpansionError` and
  the message names the alternative.
- **Authority expansion proposals**: the sanctioned way to ask for more, recorded in the
  individual's own biography and decided by the operator on the operator lane.
- Refusals name the dimension that fell outside — capability, operation, scope or size.

### Two lanes
- The supervisor serves two physically separate endpoints. Cross-lane operations are
  refused by `validate_request` before any handler runs.
- Every operator request is HMAC-signed over operation, request id and arguments.
- A busy runtime lane can no longer starve the operator lane.
- Every use of the operator lane is recorded, including when no epoch is open.

### Operator holds
- `SAFE_HOLD`, `OPERATOR_PAUSED` and `MAINTENANCE` placed by the operator now **survive
  every subsequent boot** and are lifted only by an explicit return to `ACTIVE`.
- Operator control works with no writer lease and no cooperation from the individual.
- A hold bars protected effects only. Reading, verifying, reconciling and recording a
  proposal continue to work.

### Integrity
- A read-only integrity preflight runs before anything is written at boot. A store whose
  history does not verify comes up with no lease, no epoch and no credential.
- Backup manifests can no longer express a path traversal; restore verifies every hash
  and stages into a temporary directory before renaming.
- Strict JSON loading by default; the permissive loader applies only to stores that
  actually contain imported 0.1.0 rows.

### Reversibility
- `REVERSIBLE_LOCAL` now means the bytes still exist. An overwrite retains the previous
  content; a delete moves the file to a broker-managed quarantine inside the protected
  state directory.
- An effect whose previous content cannot be retained is labelled `IRREVERSIBLE_LOCAL`.
- The individual can list and restore what it displaced. Purging the last copy is an
  operator operation.

### Habitat and limits
- One `winapi.py` with exact 64-bit `ctypes` signatures for every Win32 call.
- The habitat verifier measures the **runtime account** with `AuthzAccessCheck`, not
  whichever account happens to run it.
- `Setup-DiHabitat.ps1` splits a brokered `workspace\` (read-only to the runtime account)
  from an unprotected `scratch\` the individual owns outright, and refuses to proceed if
  the runtime account holds a privilege that would defeat the ACLs.
- Kernel-enforced resource limits, applied before any lane is listening.

### Command line
- Every command declares its route. `--mode supervised` is now the default and really goes
  through the supervisor; `--mode direct` is a marked development mode that refuses
  protected commands without `--unsafe-direct`.
- `di-runtime routes` prints the routing table.


Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

All entries describe DI-RUNTIME milestones from the WORKS-PLAN 1.0 roadmap, implemented
against DI-SPEC v0.6.1.

---

## DI-RUNTIME 0.1.6 — Recovery / Checkpoint / Backup / Fork / Migration Identity

Schema version 7.

### Fixed before release, from an adversarial audit against the master plan

- **Capability policy: sandbox roots are now validated.** A policy could previously
  declare the state directory itself as a sandbox root, which let a fully authorised
  `FILE_WRITE` overwrite the ledger database or the policy file, and a `FILE_DELETE`
  remove the signing key. The habitat verifier diagnosed the overlap correctly and the
  runtime proceeded anyway. `validate_sandbox_root` now refuses such a root at parse
  time, on load, and on every read-back, along with the filesystem root and a bare home
  directory.
- **Verification no longer passes an erased ledger.** Both `verify_chain` and
  `rebuild_projection` returned success for an empty ledger before reaching their own
  cross-checks, which made wholesale deletion the one tamper that passed while every
  partial tamper was caught. An empty ledger is now checked against
  `continuation_sequence`, the continuity head and any stored state head.
- **`ledger_event_provenance` is append-only.** It had no immutability trigger, so the
  record of which lease generation and credential authored each event could be rewritten
  silently. Triggers added; the residual limitation is documented in
  `docs/SCHEMA_MAPPING.md`.
- **The canonical encoder no longer trusts `str()` on an integer.** An `int` subclass
  with a custom `__str__` was emitted verbatim, producing invalid JSON with no error.
  Integers are now formatted from their base value.
- **`replay_executed_external_effects` removed.** It was a hardcoded `false` presented
  as an observation, and written into the permanent ledger. The rebuild now measures its
  own isolation with `PRAGMA database_list` and reports what it found.

Regression tests for all of these are in `tests/security/test_audit_regressions.py`.

- `CheckpointRecord`: names an exact position (through-sequence, ledger head, state
  head, manifest, checkpoint hash) and verifies against the ledger afterwards.
- Passive backups via SQLite's backup API with a hashed file manifest and a
  `RESTORE_NOTICE.txt`. The signing key is excluded by default.
- Restore that resumes the same continuation, creates no individual, grants no writer
  authority, and records `BACKUP_RESTORED` in the resumed biography.
- A restored copy is marked so its first boot does not probe process ids that describe
  a different machine.
- Explicit fork activation: a distinct `ContinuationID` with the same `IdentityRoot`,
  `shared_history_until_sequence`, its own ledger from sequence 1, an already-finalized
  origin epoch, and **no** inherited capability policy.
- Habitat migration that changes placement without touching continuation or lineage and
  creates no fork record.
- Startup recovery: chain verification, projection rebuild, effect journal
  classification, relocation detection, and `SAFE_HOLD` on any unknown or partial
  effect. Recovery refuses to append to a ledger it has just found broken.

## DI-RUNTIME 0.1.5 — Windows Enforced Habitat

Schema version 6.

- PowerShell setup creating the directory layout, an unprivileged runtime account and
  the ACLs that deny it the protected directory. Refuses to proceed if that account is a
  local administrator.
- `ctypes` Win32 helpers with no external dependency: account SID, SDDL security
  descriptors, named pipe creation, empirical file access probes.
- A habitat verifier that tries to break the "no equivalent direct privileged path"
  claim rather than confirm it, reporting `ENFORCED` only when the operating system
  actually refuses.
- Seven checked properties with honest labels: `ENFORCED`, `NOT_ENFORCED`,
  `DECLARED_ONLY`, `NOT_APPLICABLE`, `UNVERIFIED`.
- Every enforcement report is a ledger event, so the habitat history is part of the
  biography.

## DI-RUNTIME 0.1.4 — Effect Broker + Commit-Time Authorization

Schema version 5.

- `ActionEnvelope` with the full field set of the plan's §12.
- Capability policy broker: operator-owned, no implicit allow, network denied by
  default and structurally.
- The complete lifecycle with **commit-time authorization**: policy re-read, credential
  re-verified, lease re-checked and target re-observed immediately before the permanent
  effect.
- `EFFECT_STARTED` durable *before* the attempt.
- All nine journal states, append-only by trigger.
- Idempotency keys, precondition fingerprints, and recovery classification into
  `DEFINITELY_NO_EFFECT`, `CONFIRMED_EFFECT`, `PARTIAL_EFFECT` and
  `UNKNOWN_EFFECT_STATE`, the last never retried blindly.
- One real effect family: bounded local filesystem mutation inside a policy-declared
  sandbox, with path containment checked after resolution.

## DI-RUNTIME 0.1.3 — Runtime Attestation + Ephemeral Runtime Credential

Schema version 4.

- HMAC-SHA256 credentials over the canonical credential body, signed with a root secret
  that lives only in the protected directory.
- Bound to epoch, lease generation, boot and habitat incarnation, so all five
  invalidation paths of the plan's §15 hold without anything having to remember to
  revoke.
- Scoped authority checked per operation.
- The database stores a body hash, never the signing tag.
- `RuntimeAttestation` per epoch with `RECORD_ONLY` and `STRICT_CODE_MATCH` policies.

## DI-RUNTIME 0.1.2 — Trusted Supervisor + Protected Persistence

Schema version 3.

- A supervisor process that is the only one to open the protected database, read the
  signing key, evaluate the policy and perform brokered effects.
- A narrow, semantic IPC surface. No generic "append this event" and no SQL passthrough.
- Length-prefixed `DI-CANONICAL-JSON-1` frames; only exception type and message cross
  the boundary, never a traceback.
- Transports that restrict which local account connects: Unix domain socket at mode
  0600, or a Windows named pipe with an explicit security descriptor.
- Atomic file replacement with directory fsync on POSIX; WAL with `synchronous=FULL`.

## DI-RUNTIME 0.1.1 — Canonical Ledger + Fenced Writer

Schema version 2.

- `DI-CANONICAL-JSON-1`, hand-written, with explicit rejection of floats, `NaN`,
  non-string keys, out-of-range integers, unpaired surrogates and every other
  non-canonical value. Specified in `docs/CANONICAL_JSON.md`.
- All durations moved to integer nanoseconds so that no float can reach a hashed record.
- `LedgerEvent` with the plan's exact field set, append-only by trigger, hash-chained.
- Monotonic contiguous logical sequence per continuation.
- Derived, non-random `event_id` and `transaction_id`.
- `StateHeadManifest` whose `created_at` comes from the event at
  `through_logical_sequence`, so a rebuild reproduces it exactly.
- Full projection rebuild through the same handlers as the live append path, comparing
  rebuilt, recorded and live values.
- `WriterAuthority` with monotonic lease generation, takeover, expiry preferring
  monotonic time, and stale-write refusal enforced in the transaction, in SQLite and in
  the credential.
- Migration from schema version 1 that preserves identity and imports the existing rows
  verbatim without inventing history.

## DI-RUNTIME 0.1.0 — Immutable Identity + Continuation

The initial executable continuity milestone. Its state directories are migrated by this
release, not replaced.

- immutable `IdentityRoot` with database-enforced update and delete rejection;
- stable `ContinuationID` across runtime reopen;
- `LineageRecord`, `HabitatIncarnationRecord`, `RuntimeEpochRecord`, `ContinuityHead`;
- SQLite WAL persistence, one-time genesis, runtime epoch history, root integrity
  verification.
