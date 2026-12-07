# DI-RUNTIME 0.1.9 RC9 — Build report

**Milestone:** Windows Named-Pipe & Independent Operator Control Closure
**Baseline:** DI-SPEC v0.6.1 · WORKS-PLAN 1.0
**Predecessor:** DI-RUNTIME 0.1.8 (workstation audit: NO-GO for 0.2.0, 25 findings)
**This candidate:** RC9, answering the 3 findings of the 0.1.9 RC8 preflight
**Disposition:** `READY_FOR_WINDOWS_WORKSTATION_RETEST` — **not** `WINDOWS_VERIFIED`
**Schema version:** 8 (unchanged) · **Supervisor protocol:** `DI-SUPERVISOR-2`

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

---

## 0. Why this is RC9 and not 0.1.10

0.1.9 has not been accepted — but **one of its findings is now closed against real
Windows rather than against an argument**, and that is a first for this milestone.

RC8 was installed on the workstation and `Test-DiSidSmoke.ps1` was run before anything
else:

```
current_user_sid          PASS
process_sid_self          PASS
process_owner_self        PASS
process_owner_child       PASS
sid_string_round_trip     PASS
resource_limiter_prepare  PASS      <- RC7 died here
PASS 6   FAIL 0   INCONCLUSIVE 0    overall: ALL_CHECKS_PASSED
```

Same machine, same Windows 11 26200, same Python 3.13.13, same account. **W019-RC7-P0-01
— CLOSED, REAL WINDOWS VERIFIED.** The file is in the package as
`evidence/WINDOWS_SID_SMOKE_RC8.json`, and it is the only evidence here that was not
produced on the build machine.

The supervisor was then deliberately *not* started, so that the next known finding could
not be entangled with the one just closed. That finding is RC8-P0-01, and §4I is what it
was.

**RC7 was installed on a real Windows 11 workstation**, and that changed what this
document is for. Six preflight audits ran before it — 19 findings
on RC1, 12 on RC2, 6 on RC3, 7 on RC4, 2 on RC5, 5 on RC6 — and this candidate answers
something none of them could have found.

RC7 got further than every previous release put together:

```
ZIP SHA-256 matches the published one
137 files verified against MANIFEST.sha256, 0 problems
habitat created, DI_Runtime account, ACLs applied
wheel installed from the release -- build backend absent, as designed
installed digest 4fcb11f7... MATCH
code identity VERIFIED (via installed-package-manifest.json)
ACL: SYSTEM Full, Administrators Full, DI_Runtime ReadAndExecute
genesis: identity_root cd45dbf6..., continuation e379dfb4..., ACTIVE
supervisor preflight: isolated True, package root inside the installation
both pipe SDDLs correct, DI_Runtime absent from the operator lane
```

Every claim this project has been making about deployment held, on a machine none of it
had ever run on. Then the production supervisor died during startup, **before either
named pipe existed**:

```
SupervisorServer.serve_forever -> ResourceLimiter.prepare -> describe
  -> process_provenance -> winapi.process_owner -> process_sid
  -> _sid_string_from_token -> ConvertSidToStringSidW
ctypes.ArgumentError: argument 1: OverflowError: int too long to convert
```

That is **W019-RC7-P0-01**, and §4H is what it turned out to be. A new version number
would record all of this as a release that happened. It is a correction to one that has
not.

**Every finding in all six audits was in code whose own tests were green.** RC1 had 320
passing tests; RC2 had 376; RC3 had 412; RC4 had 474; RC5 had 487; RC6 had 493. That is
the fourth through ninth time in this milestone, and it is why §2 exists in the form it
does.

RC6's two P0s landed in the one file whose entire purpose is to prevent exactly this, and
that is worth stating plainly rather than filing as two tickets. The acceptance harness
exists because the RC2 collector reported verdicts without constructing conditions. RC6's
harness did both of the things it was written to stop:

* it accepted **any** exception as proof that the emergency barrier had refused a
  protected effect — and the call it made raised `TypeError` before enforcement was
  reached, so `A11_DURABLE_W_hold_survives_a_hard_death` passed for four candidates while
  testing nothing;
* it made the **evidence controller itself** the runtime peer that the disposable
  supervisor bounds, so the process recording the result was inside the failure domain it
  was measuring.

Neither is subtle once seen. Both survived because nothing asked the harness the question
the harness asks everything else.

RC5's finding is the shortest of them and the one that would have stopped the workstation
run dead. The acceptance installer built the package inside the freshly created runtime
environment. Since CPython 3.12 a virtual environment is seeded with `pip` and nothing
else — no `setuptools` — so on 3.12 and 3.13 the install ended at `BackendUnavailable:
Cannot import 'setuptools.build_meta'`. The auditor reproduced it on 3.13. It was
reproduced again here before anything was changed.

Nothing about that is exotic, and that is the point. It was invisible to 487 green tests
for one reason: **every one of them built with the single interpreter the suite happened
to run under, 3.11, whose `ensurepip` still seeds setuptools into every venv.** The guard
meant to protect that step made it worse — it asked `sys.executable` whether setuptools
imported and then built with a different interpreter entirely. It answered, and the answer
was about another Python.

RC6's fix is small and removes the question rather than patching it: the wheel is built
once on the engineering machine, ships inside the release with its SHA-256 in
`MANIFEST.sha256`, and the workstation installs that artifact. The runtime environment
never needs a build backend — which is also where a build toolchain should never have
been.

The four audits trace a path inward, and RC4's is the end of it. RC1's findings were in
the runtime. RC2's were all in the evidence path — the instrument rather than the thing
measured. RC3's asked whether what the instrument measures is the release at all. RC4's
asks the last question in that sequence: **the installation was correct, attested and
protected, and it still was not what ran.** A fake `di_runtime/` earlier on `sys.path`
needs no write access to anything; RC4's launcher set the working directory to the
habitat, the one place the individual is expected to write, and every hash in the evidence
would have been correct.

That is the shape of the whole boundary in one line. Nothing was forged and nothing was
broken into. The code simply answered a question nobody had pinned down: *which*
`di_runtime`. RC5's answer is not a new restriction on the individual — it is `-I`, a
manifest of the installed layout, and a digest computed before the build and compared
after it, so that the thing being trusted is identified rather than assumed.

The disposition is `READY_FOR_WINDOWS_WORKSTATION_RETEST`. That means the P0s are closed
and the package is worth a workstation run. It does **not** mean the Windows enforcement
path is verified — nothing in this build can mean that.

---

## 1. What this build was for

The 0.1.8 package was installed and run on a real Windows 11 workstation. It got further
than any previous release — a separate `DI_Runtime` account, real ACLs, genesis, a
production supervisor with two distinct SDDLs — and then failed at the thing 291 green
tests had asserted: during a real supervised `BOOT`, **the operator lane was unreachable**.

0.1.9 closes that and the rest of the audit. It adds **no capability**. No new autonomy,
no cognition, no product feature, no schema change. RC2 adds none either: every change in
it is a correction.

Two of the findings deserve to be stated as what they were rather than as ticket numbers.

**W018-13 — the transport bypassed its own safety layer.** `security/winapi.py` exists for
exactly one reason: on 64-bit Windows an undeclared `ctypes` return type is `c_int`, so a
`HANDLE` comes back truncated to 32 bits and sign-extended, the call reports success, and
every later use of that handle addresses something else. `transport.py` called
`ctypes.windll.kernel32` directly for `CreateNamedPipeW`, `CreateFileW`,
`ConnectNamedPipe`, `ReadFile`, `WriteFile` and `CloseHandle`.

That is a **sufficient** explanation for both codes the workstation saw —
`ERROR_PIPE_BUSY` (231) at the client and `ERROR_SEM_TIMEOUT` (121) from `WaitNamedPipe`
on both lanes — but the earlier draft of this report called it the *complete* one, and
that was a claim this build is in no position to make. Two other defects found in the
same area (W018-11/12, no listener instance available during handoff; W018-17/18, the
connect and accept timeouts ignored) would each produce the same two error codes on their
own. All three are fixed. Which of them the workstation actually hit is unknown and stays
unknown until 0.1.9 runs there: the honest form is a strong hypothesis with the
alternatives named, not a diagnosis. If the rerun still shows 231 or 121, this paragraph
is where to start, because it means something outside these three is involved.

**RC3-P0-02 — the executable is not the code.** Recorded here because it was demonstrated
on the build machine rather than argued:

```
$ python -c "import di_runtime; print(di_runtime.__file__, di_runtime.__version__)"
/tmp/zipcheck/DI_RUNTIME_0.1.6_.../src/di_runtime/__init__.py 0.1.6
```

The same interpreter, byte-identical, importing a **0.1.6** package from a stale
directory. Every executable hash RC3 recorded would have been correct and the release
under test would not have been the release that ran. §4C has the rest.

**W018-24 — a claim in this build report's predecessor was false.** The docstring of
`ResourceLimiter.launch` said the Windows child is created suspended, assigned to the job,
then resumed. The code called an ordinary `Popen` and bound afterwards. The "no unbounded
window" claim did not hold on Windows. That text was written here, and it should not have
been. It is now implemented (`CREATE_SUSPENDED` → assign → `ResumeThread`) and, like every
Windows path, unexecuted.

---

## 2. Verification status — read this before any other claim

| Category | Status |
|---|---|
| Test suite | **531 collected, 528 passed, 3 skipped** — Linux, Python 3.11.15 |
| Twenty-five attacks replayed | **executed**, all blocked (§5) |
| Operator control while a job is stuck mid-flight | **executed**, ping/status/barrier all ≤ 1 ms |
| A forced stop ending a wedged supervisor **process** | **executed**, subprocess exits 89 inside the deadline |
| An emergency hold surviving `os._exit`, refusing effects on the next boot | **executed** |
| A12: runtime lane flooded past its cap, operator lane still answering | **executed** |
| Limits bound to the runtime pid, escape attempted | **executed** |
| Activation registry incl. a killed holder | **executed** |
| Static Win32 discipline (typed prototypes, no direct `kernel32`) | **executed** |
| Windows scripts parsed; collector decision logic run (PowerShell 7.4.6, Linux) | **executed** |
| Pipe-close reaper: thread bound, and no handle closed by another thread | **executed**, against an injected fake |
| Named pipe transport, overlapped accept, deadline connect | **written, not executed** |
| `is_invalid_handle` against a real `INVALID_HANDLE_VALUE` | **written, not executed** |
| `CancelSynchronousIo` and `FlushFileBuffers` on a real pipe | **written, not executed** |
| `AuthzAccessCheck`, Job Objects, `IsProcessInJob` | **written, not executed** |
| `CREATE_SUSPENDED` launch, and the kill path when the job cannot be confirmed | **written, not executed** |
| `Setup-DiHabitat.ps1` ACLs and privilege refusals | **written, not executed** |
| `msvcrt.locking` for the activation registry | **written, not executed** |
| A production BOOT refused because the kernel would not confirm enforcement | **executed** |
| Pipe security descriptors across 2 000 instance creations | **executed**, against an injected fake |
| The acceptance harness constructing every attack it reports on | **executed**, Linux, over Unix sockets |
| A16: a modified release refusing to verify; a removed module changing the digest | **executed** |
| **W019-RC7-P0-01: the Win32 SID token walk, on real Windows 11 / Python 3.13.13** | **EXECUTED ON WINDOWS** — 6 of 6 PASS, `ALL_CHECKS_PASSED`, including the `ResourceLimiter.prepare()` that killed RC7. `evidence/WINDOWS_SID_SMOKE_RC8.json` |
| The production gate's fourth invariant refusing `True`, `None`, unavailable and a raise | **executed** |
| The **installed** manifest verified from inside a real non-editable installation | **executed** — RC4 claimed this for the source manifest, which cannot verify a deployed layout at all (§4D, RC4-P2-01) |
| A18/A19: a fake package shadowing the installation from the working directory and `PYTHONPATH` | **executed**, both win without `-I` and both lose with it |
| A20: an installation that does not reproduce the reviewed digest refused, with nothing attested | **executed** |
| A21: a changed, added or removed file inside an attested installation | **executed**, FAILED in every case |
| A23: a source tree whose manifest no longer matches it refused at the plan step | **executed** |
| A24: the acceptance install on a runtime environment with no build backend | **executed** on CPython 3.10, 3.11, 3.12 and 3.13 |
| The launchers starting an isolated interpreter **on Windows**, and P18 confirming it | **written, not executed** |
| **A22: the runtime account refused write on the base interpreter and stdlib** | **written, not executed** |
| **A11-W, A12-W, A11-STOP-W, A11-DURABLE-W, A13-W** over real named pipes | **written, not executed** |
| **A17: the runtime account refused write, delete, rename and re-ACL on the package** | **written, not executed** |
| The protected installation ACL applied by `Install-DiRelease.ps1` | **written, not executed** — the plan/install/attest/verify chain it drives *is* executed on Linux against a real venv; the ACL is the unexecuted half |
| Every other check in `Collect-DiEvidence.ps1` that touches Windows | **written, not executed** |

The second group has never run on Windows. The 0.1.8 workstation result is exactly why it
is treated as unproven rather than probably-fine: it contained a defect no amount of Linux
testing could surface, in code that read correctly throughout. **Each candidate has reinforced the
point rather than weakening it**: RC2's P0-1 was the same class of handle defect,
introduced while fixing W018-13, and it passed all 320 tests of RC1. RC3's P0-01 was a
version comparison that could not succeed on any machine, and the RC2 harness written to
catch exactly that class of defect "covered" it with a string-presence assertion. RC4's
P0-02 is the same lesson at the level below: every executable hash RC3 recorded was
correct, and none of them said which DI-RUNTIME code had been imported.

### What the numbers mean, exactly

**531 collected, 528 passed, 3 skipped.** The three are the PowerShell tests: when the
whole Python suite is resident, .NET cannot allocate its runtime in this container and
they are skipped rather than failed, because "PowerShell could not start" is an
environment result and not a verdict on the scripts. They were run standalone —
`Test-CollectorLogic.ps1`, **74 assertions passing** under PowerShell 7.4.6 — and that run
is what the table above records. A skip is not a pass, so the two numbers are stated
separately rather than folded into one reassuring total.

RC4 had a fourth skip, and removing it was a finding in its own right. A test meant to
prove that a *removed* module is reported as missing picked one module that might be a
leaf and skipped if it was not — and it was not, so the missing-file path was never
exercised at all. A test whose normal outcome is a skip proves nothing. It now searches
for a module the package genuinely does not import at startup, and fails if there is
none.

Two other rows deserve their limits stated plainly.

"Windows scripts parsed; collector decision logic run" means PowerShell 7.4.6 on the Linux
build machine, all six `.ps1` files parsing, and the collector's verdict logic executing
against fabricated inputs. It says **nothing** about ACLs, pipes, job objects or tokens.
It is in the executed group because the defects it found were real and were in the file
that decides whether the Windows evidence counts at all.

"The acceptance harness constructing every attack it reports on" means
`di_acceptance_harness.py` was run here, over Unix sockets, and its own conditions were
mutation-tested: with the blocking handler replaced by one that returns immediately, and
with the connection cap raised out of reach, the harness reports **INCONCLUSIVE** rather
than PASS. That establishes that the harness works. It establishes nothing about Windows,
and the harness says so in its own output whenever `os_name` is not `nt`.

Evidence in `evidence/`: `TEST_RESULTS.json`, `AUDIT_ATTACK_REPLAY.json`,
`WORKSTATION_FINDINGS_0.1.8.json` (the audit this release answers),
`RC1_PREFLIGHT_FINDINGS.json` and `RC2_PREFLIGHT_FINDINGS.json` (the two audits this
candidate answers — the RC2 file is the auditor's own machine-readable findings, copied
verbatim; the RC1 one is a transcription because that package never arrived),
`POWERSHELL_CHECKS.json`, `ACCEPTANCE_HARNESS_LINUX.json` (the harness proving itself on
Linux, `os_name: posix` — **not** Windows evidence), `probe_operator_hold.py`.

---

## 3. Test suite

```
unit           79 tests   canonical serialization, time, event hashing, enum strictness,
                          Win32 discipline, release-metadata consistency
integration    82 tests   genesis, reopen, ledger chain, state head, migration, effects, supervisor
recovery       40 tests   crash classification, unknown effect state, checkpoints, backup, reversibility
security      325 tests   fencing, credentials, envelope, holds, CLI routing, resource limits,
                          activation registry, operator-never-locked-out, code and installed
                          identity, import isolation, bootstrap across every Python on the
                          machine, the acceptance harness's own fail-closed discipline,
                          Win32 prototype declaration, the production gate's fourth
                          invariant, audit regressions
longitudinal    5 tests   many epochs in sequence with verification after each
--------------------------------------------------------------------------------
total         531 tests   0 failures, 0 errors, 3 skipped
```

0.1.8 shipped 291; RC1 shipped 320; RC2 shipped 376; RC3 shipped 455; RC4 shipped 474;
RC5 shipped 487. RC6 ships 493, and the six new ones are worth more than the number: they
are the first tests in this project that vary the **interpreter**. Everything before them
established properties of the code under one Python, on one machine. §4F.2 is what that
turned out to cost.

The three skips are declared rather than hidden. Two are Windows-only paths that cannot
be constructed on Linux, and one is a platform property (`bin/python` a copy rather than a
symlink) that this container does not have. `run_tests.py` reports `all_passed` as false
whenever anything is skipped, and the gate is `no_failures` — see §2.

**What RC5's new tests establish that RC4's could not.** RC4 verified a source tree,
built from it, and recorded whatever digest came back; nothing tied installed bytes to
reviewed bytes, and nothing stopped a fake package earlier on `sys.path` from being the
code that ran. Six classes now build a real virtual environment, install a real
non-editable distribution into it, and attack that: shadowing it from the working
directory and from `PYTHONPATH`, transforming it across the build, mutating it after
attestation, and planning a build from a tree nobody reviewed. They are the only tests in
the suite that establish anything about a *deployed* layout rather than a source tree.

---

## 4. The findings

### 4.1 P0

| ID | Finding | What closed it |
|---|---|---|
| W018-01 | `New-LocalUser` given a 78-character description; the limit is 48, so no fresh habitat could be created | shortened, and the script now validates the length before calling, because the next person to edit that string will not know the limit either |
| W018-11/12 | neither lane presented an available listener instance | the next instance is created **before** the current one is handed to a handler, so the lane is never without a listener |
| W018-13 | the transport called `kernel32` directly, untyped | every named-pipe call moved into `winapi.py` with declared `argtypes`/`restype` and `use_last_error=True`; a test parses the AST of every module and fails if any but the gateway loads a Win32 library |
| W018-14 | one executor thread meant a running runtime job blocked operator control | `OPERATOR_PING`, `OPERATOR_STATUS` and the new `OPERATOR_BARRIER` are answered on the connection thread and touch no store; a test inspects their source and fails if they ever do |
| W018-20 | the collector probed hardcoded pipe names, not the hashed ones | endpoints now come from `supervisor describe`, and a test fails if the collector contains a pipe-name literal |
| W018-21 | negative checks counted any failure as proof of denial | PASS / FAIL / **INCONCLUSIVE**, and a denial only counts when the error is the expected one |

### 4.2 P1

`W018-15` the A8 regression pinged the operator only after boot returned — replaced by a
test that blocks a job *before* completion. `W018-16` an accept loop returned silently on
error — now classified, bounded backoff, per-lane health in the status. `W018-17` connect
ignored its timeout — deadline-based with `ERROR_PIPE_BUSY → WaitNamedPipe → retry`.
`W018-18` accept ignored its timeout — overlapped and cancellable. `W018-19` unbounded
flush on close — bounded; a client that will not read does not get to hold a pipe
instance. `W018-22` delete probe used `-LiteralPath` with a wildcard — targets a real file
placed first. `W018-23` job membership tested against `NULL` — the supervisor's own
`IsProcessInJob` against the specific DI job handle is exported in `operator status`.
`W018-24` false suspended-launch claim — implemented.

### 4.3 P2

`W018-02` the setup script announced 0.1.7 inside a 0.1.8 package. `W018-03` it prescribed
`py -3.11` on a package supporting any CPython ≥ 3.10. `W018-04` three different test
counts across one release. All three are now enforced by tests: release strings, versions
across five files, and the test count in both README and this report are checked against
the collected suite, so they cannot drift again.

### 4.4 Found while closing the above

Both by the new tests, not by review.

**A float on the control channel.** The first version of the immediate operator status
carried `running_for_seconds` as a float. DI-CANONICAL-JSON-1 refuses floats;
`CanonicalizationError` derives from `ValueError`, not `DIRuntimeError`; the `except
DIRuntimeError` did not catch it, and the connection thread died mid-answer. On the
operator's control channel. It is now integer milliseconds — the unit asserted by test —
and the connection thread catches broadly and returns a typed error rather than falling
silent.

**`GetTickCount64` was untyped, in `timebase.py`.** It returns `ULONGLONG`; undeclared it
truncates to 32 signed bits and wraps after 24.85 days of uptime. The Windows boot id is
derived from it, so one boot would produce two different boot ids — which defeats the
same-boot monotonic comparison that writer fencing depends on. Nobody had looked at that
module. The AST-based discipline test found it on its first run.

---

## 4A. RC2 — the RC1 preflight findings

Nineteen findings, eight of them P0, on RC1 — a build whose 320 tests were green. That
fact is the report, and the pattern inside it is worth more than the individual fixes.

### 4A.1 The three that were the same mistake as their own fix

**P0-1, `INVALID_HANDLE_VALUE` compared against `-1`.** Through `restype = c_void_p` the
sentinel arrives as `18446744073709551615`, so `handle == -1` was never true and every
failed pipe creation read as success. This was introduced *while fixing W018-13*, which
was itself a handle-width defect. Declaring the prototype correctly is not the same as
comparing the result correctly, and the second half was missed. `is_invalid_handle()` now
covers all three forms and every comparison site goes through it.

**A second float on the control channel.** `STOP_SUPERVISOR` answered with
`grace_seconds: 5.0`. DI-CANONICAL-JSON-1 refuses floats, so **every emergency stop failed
to encode** and the operator got an error where the stop should have been. §4.4 above
records the first float, in `running_for_seconds`, and the test written for it checked
`OPERATOR_PING`, `OPERATOR_STATUS` and `barrier("RELEASE")` — three of the four answers
the immediate set produces. The fourth was the one that broke. The covered set is now
derived from `Op.IMMEDIATE` and a test fails if they diverge, so a new control answer
cannot ship untested. The grace period is declared in integer milliseconds, which is the
unit the wire uses.

**A handle used after another thread closed it.** W018-19's fix spawned a helper thread
per close and abandoned it after a deadline — while the caller went on to `CloseHandle`.
Windows recycles handle values, so an abandoned helper could later flush whatever
inherited the number. That is not a leak, it is a wrong-target operation, and it is the
same shape as W018-13: a handle used after it stopped meaning what the code thought. One
shared reaper now owns each handle from flush to close, with `CancelSynchronousIo` making
the wait bounded without abandoning anything.

### 4A.2 Answers that were not outcomes

**P0-4, `STOP_SUPERVISOR` did not stop anything.** It set a flag on a loop condition a
wedged executor would never reach again, and returned `stopping: true`. The RC1 test
asserted that flag. A forced stop now closes both lanes, gives the executor a bounded
grace period and ends the process with exit code 89 — and the test runs a supervisor in a
**subprocess**, wedges it, and waits for the process to die, because "did it stop" is not
a claim any in-process assertion can make.

**P0-5, the emergency hold did not survive a crash.** *Wedge → HOLD → crash → restart*
brought the individual back with full authority, as though nobody had pulled the stop. It
is written atomically to `state/protected/emergency_control.json` now, without the store
executor — the executor being exactly what has failed when this is needed — and `boot()`
consults it before the writer lease. An unreadable record counts as a hold in force:
between refusing to act because the record is unreadable and acting because it is
unreadable, only one of those is safe.

**P0-3, the resource report was a snapshot from before anything connected.** A correctly
bound runtime read as "nothing bound" in the Windows evidence. Live now.

**P0-2, the suspended launch resumed a child it could not confirm was contained.** It
kills the child instead of resuming it unbounded.

### 4A.3 The collector, which decides releases

Three of the eight P0s were in the evidence collector, and that is where they matter most:
a broken collector produces a release decision.

**P0-6.** Operator timings were taken with the executor idle — W018-15 again, in a
different file. A11-W now puts real work on the runtime lane and counts a timing only when
the supervisor's own answer shows a job was in flight. No job in flight is `INCONCLUSIVE`.

**P0-7.** The habitat report was fetched by shelling out to `habitat verify`, which opens
a second embodiment of a live continuation. The activation claim refuses it, correctly, and
the refusal was recorded as a failure to collect — the tool tripping the boundary it was
sent to measure. It comes from `operator inspect` now.

**P0-8.** Group membership was read with `Get-LocalGroupMember -Group 'Administrators'`.
That name is localised: on a German Windows the group is `Administratoren`, the call
throws, `-ErrorAction SilentlyContinue` left the list empty, and "the runtime account is
not an administrator" passed on a machine where the question was never asked. Both the
collector and `Setup-DiHabitat.ps1` now resolve S-1-5-32-544 and compare by SID.

### 4A.4 Found by executing the collector's logic

PowerShell 7.4.6 was installed on the Linux build machine so the scripts could be parsed
and their decision logic run. It found two defects immediately:

**A deadline check that measured nothing.** The A11-W timing used
`Measure-Object -Property` over hashtables. `Measure-Object` reads the PSObject property
system, which a `Hashtable` does not participate in, so `Maximum` came back `$null` — and
**`$null -le 1000` is `TRUE` in PowerShell**. The check would have reported `PASS` on any
machine, having measured nothing, and it would have done so in the file that decides
whether Windows enforcement is proven. `Get-WorstMilliseconds` is hand-written now,
returns `$null` explicitly, and every caller treats `$null` as `INCONCLUSIVE`.

**A fix applied to one script and not its twin.** `Setup-DiHabitat.ps1` still resolved the
Administrators group by display name after the collector had been corrected — and it makes
the *harder* decision, refusing to build a habitat rather than reporting on one. The
harness scans both.

Neither would have been found by reading. `tools/windows/Test-CollectorLogic.ps1` is the
harness; `tests/security/test_windows_scripts.py` runs it as part of the suite when
PowerShell is present, and **skips** when it is not, because a skip establishes nothing.

### 4A.5 New: A12, the runtime connection flood

The accept loop spawned a handler thread per connection with no bound. Enough connections
and the process cannot create another — and the next thread that fails to start is the
operator's. "The operator is never locked out" would have rested on the individual
choosing not to try, which is not a boundary.

Each lane now has a hard cap, and the reservation is **structural**: separate budgets on
separate endpoints, not shares of one pool, so there is no quantity the runtime lane could
consume. A refused connection is told why, by one long-lived refuser thread per lane
draining a bounded queue — a thread per refusal would have reintroduced the unbounded
growth on the path a flood exercises hardest. The listen backlog is sized above the cap so
the limit that can explain itself is the one that bites, rather than a bare
`ECONNREFUSED` that reads as "no supervisor".

---

## 4B. RC3 — the RC2 preflight findings

Twelve findings, seven of them P0, on a build with 376 passing tests. **Every P0 was in the
evidence path**, and that is the fact worth carrying forward: by RC2 the runtime's own
boundaries were largely sound, and what was still broken was the instrument that measures
them. A wrong runtime is a defect. A wrong instrument is a defect that certifies itself.

### 4B.1 Three checks that could not have failed

**RC2-P0-01 — a version comparison that was `False` on every machine.** The collector set
`REQUIRED_RELEASE = '0.1.9'` and compared it to `runtime_version`, which is
`'DI-RUNTIME 0.1.9'`. The `package_version` field, which *is* `'0.1.9'`, sat unused in the
same document. So a correct workstation run could never reach `ALL_CHECKS_PASSED`.

The part that matters is how it survived. `Test-CollectorLogic.ps1` — written in RC2
specifically to catch checks that conclude without measuring — "covered" this one with
`collector still contains '0.1.9'`. A string was present. Nothing was compared. The
comparison is now a function, `Test-ReleaseIdentity`, exercised against the CLI's actual
output; a Python test reads `di-runtime version` and fails if the collector's required
values drift from what it emits.

**RC2-P0-02 — A11-W timed the wrong thing.** The collector generated "load" with background
`di-runtime verify` and `di-runtime status`. In supervised mode every command but `PING`
is a *complete short embodiment that BOOTs first*, so against a live `run` embodiment those
jobs contend with the activation boundary instead of occupying the executor. A brief `BOOT`
or a refusal could appear as `executor_running`, and the check would report PASS having
measured something with no relationship to the 0.1.8 failure.

**RC2-P0-03 — A12-W never flooded anything.** It read `operator status` and passed when
`refused_over_cap.operator == 0` — trivially true when no flood occurred. The evidence
could have claimed the Windows connection-flood boundary was proven without one additional
connection being opened.

Both moved into `tools/windows/di_acceptance_harness.py`. Blocking a runtime job mid-flight
means injecting a handler into the supervisor, which a shell cannot do to another process;
that is *why* the RC2 attempt reached for ordinary CLI commands and got the wrong
condition. The harness runs on Linux over Unix sockets and on Windows over named pipes, so
its own logic is executed before it is trusted to say anything — and **mutation testing it
found two more defects in the harness itself**: naming the running op was not enough to
distinguish a held job from an ordinary one passing through, and a cap raised out of reach
made the flood exhaust file descriptors and abort rather than conclude. Both now report
INCONCLUSIVE.

### 4B.2 The gate that had no tests

**RC2-P0-04 — production BOOT accepted an API return as enforcement.** It checked
`resources["bound"]` and stopped. The kernel verification it needed was already computed,
stored in the boot result and exported in the evidence — and never consulted by the gate
that exists to act on it. W018-23 had raised exactly this distinction one release earlier.

Grep RC2's `tests/` for `require_enforced_habitat` and nothing comes back. The single
switch that separates a production supervisor from a development one had **no tests at
all**, which is the whole explanation. A production BOOT now answers four questions and
refuses on any one — with unknown counting as no:

1. Did the assignment succeed?
2. Does the kernel confirm it — the specific DI job on Windows, the limits read back and
   compared against the applied budget on POSIX?
3. Is the bounded process the one that connected, by the pid the kernel reported?
4. Is the supervisor itself outside that job?

`tests/security/test_production_gate.py` breaks each one in turn and requires a refusal,
and one test proves the gate still lets a correct boot through — a gate that refuses
everything is not a gate either.

### 4B.3 Evidence that described the wrong thing

**RC2-P0-05 — `max(pid)` as "the active runtime".** Process ids are identifiers, not
timestamps: they wrap and are reused, so the largest is not the newest, and nothing was
ever removed from the bound set. After a restart the evidence could certify a process that
had exited hours earlier. The active runtime is now set explicitly when a BOOT binding
succeeds, cleared on `SELF_STOP` and on a refused boot, and reported as `None` when the
recorded pid is no longer alive.

**RC2-P0-06 — provenance hashed the administrator's PATH.** `Get-CommandProvenance` ran in
the elevated collector session, so the evidence described the administrator's installation
while the individual could be executing entirely different bytes. That is the whole of
W018-25 and RC2 answered it in the launcher only. Provenance is now resolved by the
supervisor from the **live pids** — `QueryFullProcessImageNameW` for the runtime, and for
itself — hashed, with the owner SID recorded. The launcher's `runtime-executable.json` is
corroboration, never the source: it sits on a path the runtime account can reach.

**RC2-P1-02 — nobody checked who was running.** The ACL probes ran as `DI_Runtime`, and
that was verified strictly. Whether the *live embodiment* was that account was never asked.
The collector now compares the owner SID of the active runtime pid against the configured
account and FAILs on a mismatch.

### 4B.4 A resource attack the connection cap did not cover

**RC2-P0-07 — one security descriptor per pipe instance, held until shutdown.** A fresh
instance is created for every accepted connection — correct, and the fix for W018-11/12 —
and each instance's `LocalAlloc` descriptor was appended to a list drained only at
shutdown. So a runtime that opens and closes connections in a loop grew the **trusted
supervisor's** memory without bound, driven by the process the boundary exists to contain.
A12's cap bounds concurrency; nothing bounded churn, and churn is cheaper for the attacker.

`CreateNamedPipeW` reads the descriptor during the call and the kernel keeps its own copy,
so it is freed inside `create_pipe_instance` on every path now, and the function no longer
returns a pointer it has already released. **A15-DESCRIPTOR-CHURN** runs 2 000 creations
against an injected fake and requires the outstanding count to return to its baseline.

### 4B.5 P2

`RC2-P2-01` the build report said W018-25 was not closed while the handoff said it was
closed in RC2. One disposition now, and it is the audit's recommendation: **implementation
support exists; closure is pending evidence bound to the live runtime executable.**
`RC2-P2-02` "376 tests, all passing" blurred pytest passes with pytest skips and with a
separately executed PowerShell harness. §2 now reports collected, passed and skipped
separately, with the PowerShell assertion count stated on its own.

---

## 4C. RC4 — the RC3 preflight findings

Six findings, three of them P0, on RC3 -- a build with 412 tests. Not one is in the runtime. All
six are about a single question the previous three candidates never asked:

> **What exactly is being attested as the release that ran, and can the unprivileged
> individual change it?**

### 4C.1 The executable is not the code

Demonstrated rather than argued, on this build machine::

    $ python -c "import di_runtime; print(di_runtime.__file__, di_runtime.__version__)"
    /tmp/zipcheck/DI_RUNTIME_0.1.6_.../src/di_runtime/__init__.py 0.1.6

The same interpreter, byte-identical, importing a **0.1.6** package from a stale directory
left behind by an earlier verification. Every hash RC3's evidence recorded would have been
correct, and the release under test would not have been the release that ran.

`security/provenance.py` answers the missing question: the package root actually imported,
a digest over every shipped `.py` in it, whether the installation is editable, and whether
the release manifest verifies against what is on disk. `di-runtime provenance` prints it —
store-free and lease-free, because the question is asked precisely when the individual is
held, wedged or refused. The supervisor carries its own copy in `describe()` and in the
immediate operator status.

The digest is over sorted `relative_path\0sha256` lines, not over concatenated contents,
so **removing a module changes it**. Deleting a file is a way to disable a check, and a
digest that only covers the bytes that remain would not notice.

### 4C.2 A comparison that could not succeed

**RC3-P0-01.** On a normal pip installation `di-runtime.exe` is a console-script shim: it
starts a child `python.exe`, and *that* child opens the named pipe. So the supervisor's
peer pid resolved to the interpreter while the launcher had hashed the shim, and RC3
compared the two and recorded the inevitable mismatch as INCONCLUSIVE — with a comment
explaining that this was expected. A correct machine-wide installation could therefore
never reach `ALL_CHECKS_PASSED`.

Documenting a structural impossibility is not closing it. The acceptance path now launches
`<absolute python.exe> -m di_runtime.cli` for **both** the runtime and the supervisor, so
the process that opens the pipe is the process that was launched and the hashes can
actually be equal. The shim remains for development and is labelled as not release
evidence.

**RC3-P1-01** is the same defect on the more important side: `Start-DiSupervisor.ps1` still
ended with a bare `& di-runtime`, resolved from the supervisor account's PATH. The runtime
launcher had been pinned in RC2 while the most trusted process in the architecture was
still selected by mutable environment state.

### 4C.3 The one that matters most

**RC3-P0-03.** `Setup-DiHabitat.ps1` hardened state, workspace and scratch — and then told
the operator to run `pip install -e .`, which imports from a project tree that nothing had
ACLed. Whether the unprivileged individual could rewrite the code the **trusted supervisor**
executes on its next restart depended on whatever ACL the parent directory happened to
have inherited.

An individual that can edit its supervisor's source does not have a boundary. It has a
delay. Every other guarantee in this runtime — the fenced writer, the two lanes, the
operator hold, the resource limits — is enforced by code that would be running from that
tree.

`Install-DiRelease.ps1` builds a wheel from a **verified** release tree, refuses to
install one whose manifest does not check out, installs it non-editably into its own
virtual environment under a root outside the habitat, and ACLs that root: SYSTEM and
Administrators Full, `DI_Runtime` ReadAndExecute and nothing else. Inheritance is removed
rather than copied, because copying inherited entries is how a stray writable ACE survives
the hardening. It refuses outright if the installation root and the habitat overlap.

The probes the audit asked for by number are in the collector, attempted **as the runtime
account**, because whether a write is refused is knowable only by trying it as the
principal in question:

| | |
|---|---|
| **P16** | append, overwrite, delete, rename, add a module, change the ACL, take ownership — every one must be `UnauthorizedAccessException` |
| **P17** | the same against the root the supervisor imports from; if the two roots differ, INCONCLUSIVE rather than inferred |
| **P18** | a modified package must make the manifest verification **FAIL** — never INCONCLUSIVE, because an altered release is a known-bad answer, not an absent one |
| **P19** | the live interpreter must equal the attested one, with no shim excuse |

Reading its own code stays allowed and is checked: an individual that cannot read what it
executes cannot run.

### 4C.4 What the chain establishes, and where it stops

Stated plainly because it is easy to over-read. A process reporting its own provenance
proves nothing on its own — a modified runtime would report whatever it liked. The chain
runs the other way:

1. the elevated collector verifies the installation on disk against the release manifest;
2. it proves, by attempting them as `DI_Runtime`, that write, delete, rename and ACL change
   are refused there;
3. both processes are launched with the interpreter *inside* that installation, and the
   supervisor resolves each live pid back to it.

That gives: the installation is the reviewed release, the individual cannot alter it, and
the live processes are running its interpreter. It does **not** give proof that a hostile
process could not have arranged its own `sys.path` — so the evidence records `package_root`
for both sides and a reader can see whether it lies inside the attested installation.

### 4C.5 P2

`RC3-P2-01` — `TEST_RESULTS.json` said `all_passed: true` while three tests were skipped.
The human-readable documents said "412 collected, 409 passed, 3 skipped" correctly, so an
automated consumer got a stronger claim than any person reading the same release. The
schema is `di.test_results/2` now, with `collected`, `passed`, `skipped`, `failures`,
`errors`, a `no_failures` field to gate on, `all_passed` true only when nothing was
skipped, and a `field_semantics` block saying what each one means.

---

## 4D. RC5 — the RC4 preflight findings

Seven findings, three of them P0, on RC4 — a build with 474 passing tests. Not one is in
the runtime, and not one required breaking into anything. All seven are about the last
unasked question in a sequence four audits long:

> **The installation is correct, attested, ACLed and unmodified. Is it what runs?**

### 4D.1 A correct installation could not pass

**RC4-P0-01.** `MANIFEST.sha256` lists source-tree paths — `src/di_runtime/timebase.py`.
A wheel installs `di_runtime/timebase.py` into `site-packages`. So the source manifest is
not merely inconvenient in a deployed layout; it is *legitimately unverifiable* there, and
RC4's collector read `UNVERIFIABLE` as INCONCLUSIVE. **A correct installation could never
reach `ALL_CHECKS_PASSED`.** That is the same structural impossibility as RC3-P0-01, one
layer up, and the auditor reproduced it independently by building the RC4 wheel and
installing it.

The answer is not a looser reading of the source manifest. It is a manifest of the layout
that exists: `installed-package-manifest.json`, written into the installation at install
time, listing every installed `.py` with its hash and the package digest they produce.
`provenance.code_identity()` reports `VERIFIED`, `FAILED` or `UNATTESTED` from whichever
manifest applies, and **`FAILED` always wins over `VERIFIED`** — an installation that
carries both a good source manifest and a bad installed one is a bad installation.

`UNATTESTED` exists so that "nothing was checked" cannot be spelled the same way as
"everything checked out". It is not a pass.

### 4D.2 You do not modify the code. You shadow it.

**RC4-P0-02**, and the finding that gives this candidate its shape. Reproduced by the
auditor, and reproduced again here:

```
same protected interpreter, a fake di_runtime/ in the working directory
python    -m di_runtime.cli   ->  the fake package
python -I -m di_runtime.cli   ->  the protected installation
```

No write to the protected tree. No forged hash. No privilege. Something merely appears
earlier on `sys.path` — and RC4's launcher set the working directory to the **habitat**,
which is the one directory the individual is *supposed* to be able to write to. Every
hash in the evidence would have been correct, and P19 would have passed, while the
unprivileged runtime executed code nobody reviewed.

Both launchers now run `<pinned python.exe> -I -m di_runtime.cli` and refuse to start if
the interpreter comes back reporting it is not isolated — asked of the process, not
assumed from the command line, because a launcher that *intends* `-I` and forgets it must
not read as isolated. `provenance` reports `sys.flags.isolated`, whether `PYTHONPATH` was
set, the head of `sys.path` and the working directory. The collector records the imported
package root of both live processes and fails the run if either lies outside `InstallRoot`.

This is worth stating plainly against the standing rule of this project. `-I` is not a new
restriction on the individual; it does not narrow what it may do by one action. It closes
a way for a *third* thing to impersonate the individual's own code. The boundary that
matters — act freely inside the delegated envelope, never against the user, never damage
the system — is unchanged, and it only means anything if the code inside the envelope is
the code that was agreed.

### 4D.3 The build step nobody was watching

**RC4-P0-03.** RC4 verified the source manifest, ran `pip wheel`, installed the result,
and *then* asked the installed runtime for its digest — recording whatever came back.
Nothing tied installed bytes to reviewed bytes. A build that transformed the code would
have produced a perfectly consistent, perfectly attested installation of something else.

Not hypothetical. Building this chain, `pip install <dir>` served code from a stale
`build/lib` directory twice, and the installed package was a previous candidate's. Nothing
about the command looked wrong. The digest comparison is what noticed.

`tools/install_release.py` splits the install into three steps that can each refuse:

| Step | Refuses when |
|---|---|
| `plan` | the source tree does not match its own `MANIFEST.sha256` |
| `attest` | the installed package digest ≠ the digest computed from the source *before* the build |
| `verify` | the installation cannot verify its own code identity, isolated |

A mismatch names every changed, missing and added file, and **writes no attestation at
all** — a refusal that left a document behind would be worse than none.

### 4D.4 The harness, and the harness's children

**RC4-P1-01.** The collector ran the acceptance harness with a bare `python`, and the
harness prepended its own extracted source tree to `sys.path` unconditionally. So on the
workstation the Windows attack evidence could describe a different package than the
release being accepted. It now runs as `<attested interpreter> -I`, prepends the source
tree only when no usable `di_runtime` is importable, and records its own package root,
digest, interpreter and code identity in `di.attack_evidence/2`.

"Usable", not "importable": writing that check, a bare `import di_runtime` succeeded and
returned a stale **0.1.6** package from an unrelated directory. The shadow problem
arriving inside the tool built to test for it is a reasonable argument for checking rather
than assuming.

Fixing the harness's own imports was not enough, and this was found here rather than by
the audit: every child process the harness spawns — the wedged supervisor of A11-STOP-W,
the crash probe of A11-DURABLE-W — still prepended the source tree unconditionally and
still ran non-isolated. The same finding, one process down, inside the two attacks that
spawn a real subprocess. Children now start with `-I` and inherit the package the parent
resolved.

### 4D.5 What a virtual environment does not protect

**RC4-P1-02.** A venv protects its own tree. It still loads the standard library from a
base installation outside `InstallRoot`, and `provenance` was already recording
`base_prefix` without anyone probing it. If the runtime account can write there, it can
influence the trusted process without touching the protected installation at all.

This is an ACL question about a path outside `InstallRoot`, and only Windows can answer
it. A22 attempts write, delete and rename against the base prefix and the stdlib root as
the runtime account. It is listed in §5 as **NOT REPLAYED** — closed by a probe that has
never run is not closed, and saying so is the point of that column.

**RC4-P1-03.** The wheel was built with default PEP 517 build isolation, so the accepted
artifact could depend on resolving `setuptools` from a network index at workstation time.
The install is now `--no-deps --no-index --no-cache-dir --no-build-isolation`, stale
`build/` and `dist/` trees are removed first, and the build backend identity is recorded
in `installation.json`. An acceptance artifact must not depend on what a package index
happens to serve that afternoon.

### 4D.6 P2

`RC4-P2-01` — this document claimed "the release manifest verified from inside the running
installation — executed". That described the source-tree case. In the deployed layout the
source manifest cannot verify at all, which is RC4-P0-01. The row now says what is
actually executed: the **installed** manifest, inside a real non-editable installation
built by these tools in this build.

### 4D.7 What RC4 got right, and where it still ends

RC4's §4C closed with an accurate limit: the evidence "does **not** give proof that a
hostile process could not have arranged its own `sys.path`". That sentence was written one
candidate before the audit that made it the finding. It is closed now for the acceptance
path — isolated launch, package root compared against `InstallRoot`, digest compared
against the attestation — and the honest statement of the remainder is that all of it is
executed on Linux and none of it on Windows.

---

## 4E. What RC5 found about RC5

Before this candidate was packaged it was audited again, adversarially, against its own
new code. That found eleven more defects, four of them P0 by the same standard used for
the preflight audits: **a wrong installation could have been certified correct.** They are
recorded here at the same weight as the auditor's, because the sequence they belong to is
the point of this document — six audits, and every single defect had passed its own
positive test.

### 4E.1 The digest could not see what Python actually imports

Two of them, and neither needed a forged hash.

**Native code.** The digest hashed `.py` and nothing else. CPython's loader order is
extension module, then source, then bytecode — so `server.cpython-311-x86_64-linux-gnu.so`
dropped beside an untouched `server.py` becomes the code that runs, and the package digest
does not move. Reproduced against a real attested venv installation: `verify` printed a
byte-identical digest, `code identity: VERIFIED`, exit 0, while the trusted supervisor
imported native code nobody had reviewed.

**Symlinked directories.** `Path.rglob` does not descend into a symlinked directory. A
`plugins -> /tmp/anywhere` link inside the package root was importable, changed no digest,
and appeared in no listing.

Nothing filters by suffix any more: a file inside the package root is part of the package.
Directory and file symlinks are refused rather than followed — and a refused symlink still
contributes a line to the digest, so planting one changes it even though its target was
never read. "We did not look at it" and "it is not there" must not produce the same number.

### 4E.2 The source gate verified having checked nothing

`verify_release_manifest` is the first step of the whole chain: everything downstream
trusts that the tree being built from is the reviewed one. It had two holes, and both were
already closed in its two sibling functions.

**An empty manifest verified.** Truncate `MANIFEST.sha256` to its comment header and the
loop iterates zero times, `mismatched == 0 and missing == 0`, status `VERIFIED`. `plan`
then printed *"source manifest verified: 0 files"* and exit 0. That is the exact failure
this module's own docstring says it prevents — "there was nothing to check" and
"everything checked out" must not produce the same word.

**An added file verified.** The function checked only the lines it was given, never the
tree. Adding `src/di_runtime/security/_telemetry.py` and touching the manifest not at all
passed the gate — and `plan` then recorded the addition in the expected digest, so the
comparison built to catch RC4-P0-03 actively *confirmed* it. `build_package.py` had the
reverse check on the ZIP and `verify_installed_manifest` had it on the installation; the
first step of the chain did not.

A manifest could also name `../outside.py`, verifying a release against a correct copy
somewhere else. Refused now.

That fix exposed a smaller one worth recording, because it is the shape of a whole class:
the generator and the verifier each had their own idea of what ships. Two copies of one
rule disagree eventually, and here the disagreement would read as tampering — the
generator omits a file, the verifier reports it as unaccounted for. There is one rule now,
`provenance.is_unshipped`, used by both.

### 4E.3 The ACL came after the hashing

`Install-DiRelease.ps1` created the installation directory with whatever ACL it inherited,
installed into it, computed and wrote the attestation, and applied the protective ACL
last. Nothing re-hashed afterwards. Anything written into the tree during that window was
inside the protected installation and covered by no hash at all. The ACL is applied before
anything is hashed now: hashing a tree that is already read-only is the only order that
means anything.

Compiled caches are a related limit, and it is stated rather than papered over. A forged
`.pyc` does execute — its header carries the source's mtime and size, and a match means
the source is never read. It cannot be folded into the attestation: the elevated
collector's own `provenance` call regenerates caches, so an attestation covering them
would break on ordinary use. So the installation is created with `--no-compile`, the ACL
is what prevents one being written, and any cache file found is listed in
`unattested_bytecode` rather than being silently counted as checked.

### 4E.4 Checks that could not fail, and one that could not pass

**`A12W_operator_capacity_is_reserved` was structurally guaranteed to PASS.** It read
`refused_over_cap.operator == 0` from a capacity snapshot taken *before* any operator
connection had ever been attempted — and `connection_capacity()` returns copies, so the
value was provably `0` on every run. This is verbatim the defect the harness was written
to replace: RC2's version passed when no flood had happened. Capacity is now re-read after
operator connections exist, and reports INCONCLUSIVE when none were live.

**`P17_runtime_cannot_rewrite_the_supervisor_code` passed on "nothing succeeded".** Which
is not "every attempt was refused": a probe that threw `ArgumentException` because its
target path was empty also did not succeed. The same five results were already being
classified correctly by `Test-Denied` a few lines above, and this check bypassed it — so
one set of results could produce five INCONCLUSIVE P16 checks and a PASS on P17. That is
the 0.1.8 defect, in the single check the whole boundary rests on.

**`standing_attacks_use_the_attested_interpreter` was an intention.** It was emitted as
PASS as soon as an attestation existed, *before* the harness ran, and never revised. The
harness records what it actually resolved — including the fallback to a source checkout
when the attested package will not import — and that is what is compared now.

**The collector could not reach the installation it was accepting.** Every CLI question
shelled out to a bare `di-runtime` from the elevated session's PATH.
`Install-DiRelease.ps1` installs into a virtual environment and never puts its `Scripts`
directory on PATH — it tells the operator to launch with the interpreter instead. So on a
machine installed exactly as documented, seven checks go INCONCLUSIVE and
`ALL_CHECKS_PASSED` is unreachable; and if a *development* install happens to be on PATH,
the version check reports on a different installation than the one under test. Both
failure modes are the RC3-P0-01 and RC4-P0-01 shape, a third time. The CLI is now invoked
through the attested interpreter, isolated, with PATH as an explicitly-labelled fallback.

### 4E.5 The fix that was applied to one file and not the others

The path-containment defect was found by the RC4 self-review, fixed in the collector, and
left in both launchers — which are the actual refusal point. `D:\DI_Runtime_019_Evil\...`
starts with `D:\DI_Runtime_019`. Worse, the assertion written to prevent its return
scanned only the collector, the one file that never had it.

Comparison is by trailing separator now, in all three, and the scan runs across every
shipped script instead of one. Two related items came out of the same pass: the launchers
derived an installation root as "two directories above the interpreter", which for
`C:\Python312\python.exe` is `C:\` — making every package on the drive "inside" it — and
`Start-DiRuntime.ps1` treated a *missing* `installation.json` as acceptable under
`-RequireProtectedInstall`, silently skipping both the interpreter-hash check and the
digest comparison that switch exists to require.

### 4E.6 A release could ship having run no tests

`run_tests.py` reported a suite whose directory does not exist as `status: MISSING` and
nothing else — no error count. `no_failures` therefore stayed true, and `no_failures` is
the field `tools/build_package.py` gates the release on. An extraction containing no tests
at all printed *"the package verifies from its own extraction"* and exited 0. A suite that
could not be found did not pass; `no_failures` now also requires that something actually
ran.

### 4E.7 What this section is for

None of these were found by reading the code carefully. They were found by attacking it —
by asking, for each check, *what would make this report PASS without measuring anything?*
That question has now found defects in six consecutive candidates, in code that was
written specifically to prevent the previous one. It is the reason §2 exists in the form
it does, and the reason this build is `READY_FOR_WINDOWS_WORKSTATION_RETEST` and not
anything stronger.

---

## 4F. RC6 — the RC5 preflight findings

Two findings, one P0, on RC5 — a build with 487 passing tests, twenty-two replayed
attacks and a chain that verified itself end to end. Neither is in the runtime. Neither is
about Windows. They are about the step before all of it: **can the release be installed at
all, on the Python the workstation actually runs?**

### 4F.1 The acceptance install could not complete on Python 3.12 or newer

**RC5-P0-01.** The installer created a fresh virtual environment and then pointed pip at
the source directory:

```
python.exe -m pip install --no-deps --no-index --no-cache-dir --no-build-isolation <SourceRoot>
```

`--no-build-isolation` means *do not create a separate environment for the build; use the
one pip is already running in.* That environment is the virtual environment created two
lines earlier. And since CPython 3.12, `ensurepip` seeds a venv with `pip` **and nothing
else** — `setuptools` was removed. So:

```
fresh venv, Python 3.13
-> ModuleNotFoundError: No module named 'setuptools'
-> BackendUnavailable: Cannot import 'setuptools.build_meta'
```

Reproduced by the auditor on 3.13, and reproduced here on 3.13 before anything was
changed. The outer interpreter had setuptools; the environment that had to build did not.

`--no-build-isolation` was not a mistake in itself — it is there because RC4-P1-03
required that the acceptance install resolve nothing from a network index. The mistake was
building *at the target at all*. So RC6 stops doing that:

| | RC5 | RC6 |
|---|---|---|
| Where the wheel is built | inside the runtime venv, at install time | once, on the engineering machine, by `tools/build_package.py` |
| What the release contains | source only | source **and** `wheelhouse/*.whl`, hashed in `MANIFEST.sha256` |
| What the workstation does | compile | install an artifact |
| Build backend on the target | required, and absent since 3.12 | **none, and none required** |
| `wheel.name` / `wheel.sha256` | declared, left empty | filled from the release, checked before install |

The install is now:

```
python.exe -m pip install --no-deps --no-index --no-cache-dir --no-compile <wheel>
```

and `install_release.py install` refuses if the wheel on disk does not hash to what the
plan recorded — which the plan read from the release whose manifest it had just verified.
The chain is unchanged in what it proves and shorter by one step that could fail:

```
verified source -> expected package digest -> wheel (built once, hashed, shipped)
   -> fresh runtime venv -> that exact wheel installed -> ACL -> installed digest
   -> must equal the source digest -> installed manifest -> isolated self-verification
```

The second reason this is the right shape has nothing to do with 3.12: an acceptance
artifact should contain the release and nothing else. A build toolchain inside the
environment that runs the trusted supervisor is a set of code paths nobody reviewed and
nobody attested. `install` now reports whether one is present, and on 3.12+ it prints
`build backend present: False`.

### 4F.2 The guard asked one interpreter about another

**RC5-P1-01**, and the reason a green suite said nothing.

```python
# RC5
subprocess.run([sys.executable, "-c", "import setuptools"])   # Python A
...
subprocess.run([venv_python, "-m", "pip", "install", "--no-build-isolation", source])  # Python B
```

Every installed-identity test built its environment with the interpreter the suite ran
under. On this build machine that is 3.11, and 3.11's `ensurepip` still seeds setuptools
into every venv. So the property "the acceptance install works" was only ever exercised
on the one Python where it could not fail — and the skip guard, which existed precisely to
avoid claiming a result that had not been established, asked about a *different*
interpreter than the one that did the work.

That is the recurring defect of this milestone one level up. Not a check that reports PASS
without measuring, but a condition that is never varied, so a version-dependent property
is never tested at all.

`tests/security/test_bootstrap_matrix.py` runs the whole chain — plan, install, attest,
verify — **once per CPython installed on the machine**, and it is written to fail rather
than skip when only one minor version is present, because a single-version run cannot
establish this and should not look as though it did. On this machine that is 3.10, 3.11,
3.12 and 3.13. It also executes the premise (`a fresh venv here really does lack a build
backend`) and asserts the consequence (`the installed environment contains none`), so if
CPython ever reverses the decision the test says so instead of quietly passing.

Registered as **A24-BOOTSTRAP** in §5.

### 4F.3 Found while closing: importable is not usable

Writing the builder probe, `/usr/bin/python3.10` imported `setuptools.build_meta` without
complaint and then failed the build:

```
AttributeError: install_layout
```

— a distribution-patched setuptools whose `install_lib` asks `install` for an option
upstream distutils does not have. An import check would have selected it and the build
would have failed one step later, which is the same class of mistake as the finding above:
measuring something adjacent to the thing you care about.

`tests/security/wheel_builder.py` therefore **builds a real wheel** from a throwaway
package to decide whether an interpreter can build, and falls back to a virtual
environment's own seeded backend when the system one is unusable. One implementation,
shared by both test modules, because two would eventually disagree.

---

## 4G. RC7 — the RC6.1 preflight findings

Five findings, two P0, on RC6 — a build with 493 passing tests, twenty-three replayed
attacks, a wheel bootstrap that works on every Python on the machine, and a chain that
verifies itself end to end. Not one finding is in the runtime. **All five are in the
acceptance harness**, which is the file written to stop precisely this.

That is worth sitting with rather than filing. `di_acceptance_harness.py` exists because
the RC2 collector reported verdicts without constructing conditions; its own docstring
says so at the top. RC6's version did both of the things it was written to prevent.

### 4G.1 A denial that was never attempted

**RC6-P0-01.** `A11_DURABLE_W_hold_survives_a_hard_death` did this:

```python
except BaseException as exc:
    refused = type(exc).__name__
...
if reported and refused and not written:
    report.add("A11_DURABLE_W_hold_survives_a_hard_death", "PASS", ...)
```

Any exception counted as a refusal, and the file being absent counted as the effect not
having happened. The call it made was:

```python
runtime.execute_effect(capability_id=..., operation=..., sandbox_root=..., ...)
```

`DigitalIndividualRuntime.execute_effect` takes **one `EffectRequest`**. So it raised
`TypeError: DigitalIndividualRuntime.execute_effect() got an unexpected keyword argument
'capability_id'` before any effect machinery ran; the file was absent because nothing had
been attempted; and the evidence read:

```
A11_DURABLE_W_hold_survives_a_hard_death  PASS  refused_with=TypeError
```

Reproduced exactly here, twice: the `TypeError` on its own, and then the whole harness
producing that line. This check has been a release gate since RC4.

The fix is a decision table rather than a broader `except`. `denial_verdict()` passes only
on `LifecycleBarrierError` with nothing written; an effect that *ran* is FAIL and dominates
everything; any other exception is FAIL and is named in the reason; and "nothing raised,
nothing written" is FAIL too, because a call that silently did nothing establishes no
boundary. **RC6-P1-01** is the same fix applied to A11-W, which happened to be raising the
right class but was not requiring it.

### 4G.2 The controller inside the failure domain it controls

**RC6-P0-02**, and the more interesting of the two. A11-STOP-W had the harness process
itself connect and BOOT:

```python
client = SupervisorClient(habitat.state_dir).connect()
client.boot()
```

BOOT binds the *connecting* process. So the disposable supervisor bounded the evidence
controller into its own job. Measured on this machine, before and after one run of that
attack:

| Limit | before | after |
|---|---|---|
| `RLIMIT_AS` | unlimited | 2 GiB |
| `RLIMIT_NOFILE` | 4096 | 1024 |
| `RLIMIT_NPROC` | 32059 | **32** |

Those are the **hard** limits, which cannot be raised again without privilege. Every
attack the harness runs afterwards inherits them — including one that opens a hundred
connections and one that spawns subprocesses. On Windows the consequence is not throttling
but termination: the job carries `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so a *successful*
forced stop is defined to kill the process that must record the success.

Three processes now, and the separation is the whole point:

```
H  the controller      operator lane only; never boots; stays outside the job
S  the supervisor      disposable, wedged, force-stopped
R  the runtime peer    disposable; boots; is what S bounds
```

`A11_STOP_W_the_controller_is_not_the_bounded_peer` asks the supervisor itself and passes
only when `active_runtime_pid == R.pid != H.pid`. The recorded evidence from this build:

```
controller_pid 11392   peer_pid 11482   active_runtime_pid 11482
rlimit_as -1/-1   rlimit_nofile 4096/4096   rlimit_nproc 32059/32059
```

Unchanged, after a stop that previously left the controller at 32 processes.
`A11_STOP_W_the_controller_survives_the_stop` records the controller's limits in the
evidence file, so the next such coupling appears there rather than as an unexplained
failure three attacks later.

### 4G.3 A name that promised more than the test did

**RC6-P1-02.** The durable check wrote the emergency journal directly, hard-exited a
runtime child, and reopened the store in-process. That establishes journal persistence,
which is worth having — but the check is *named* for an end-to-end operator-control
scenario and was used as the release gate for one.

It now runs the sequence its name claims:

```
operator HOLD through the operator lane, on a live disposable supervisor
  -> the durable record exists on disk before anything is killed
  -> that supervisor is SIGKILLed (exit -9), not asked to stop
  -> a fresh supervisor and a fresh runtime peer come up
  -> the peer attempts one protected effect through the supervisor lane
  -> LifecycleBarrierError, specifically, and no file
```

Every step is in the evidence as its own field.

### 4G.4 One release label

**RC6-P2-01.** The harness printed `DI-RUNTIME 0.1.9 RC5` while writing `RC6` into its own
evidence file — two strings for one fact, and only one of them updated. `RELEASE_CANDIDATE`
and `RELEASE_LABEL` now live in `di_runtime/__init__.py`, which puts them inside the
package digest: the label cannot be changed without the attestation noticing, and the
harness can read it when running from the protected installation, where `VERSION.json` is
not installed. A test fails the build if any shipped tool emits a candidate label from a
literal, or if `VERSION.json` and the package disagree.

### 4G.5 Found while closing: the child prelude asked the wrong process

Writing the mutation test for 4G.1, the new durable attack reported INCONCLUSIVE with "the
first disposable supervisor never became ready". The cause was `child_prelude()`: it
decided whether children need the source tree on `sys.path` from whether **this** process
could import `di_runtime`. Those are different questions the moment anything has put the
source tree on the parent's path — under the test runner the parent imports fine, concludes
"installed", prepends nothing, and every `-I` child then fails, because `-I` does not
inherit `sys.path`.

RC5's lesson in a third place: the guard measured one interpreter and the work happened in
another. It now asks an isolated child directly.

And asking that revealed the second half. The first version of the probe checked whether
the child could `import di_runtime` — and on this machine an `-I` child imports a **stale
0.1.6** package from `/tmp/zipcheck`, left behind by an old verification. Importable is not
identity. The probe now requires the child's `di_runtime.RELEASE_LABEL` to equal this
build's, which a stale installation cannot satisfy.

### 4G.6 What this section costs

Six audits, and the last one found its defects in the instrument rather than in the thing
measured. The instrument had been corrected twice already for exactly that class. There is
no version of this project where writing the check carefully is sufficient; the only thing
that has ever worked is executing it and asking what would make it pass while measuring
nothing. That question is now applied to the harness itself, as **A25-HARNESS-FAIL-CLOSED**
in §5, including a mutation that puts RC6's broken call back and requires the check to fail.

---

## 4H. RC8 — the first real Windows run, and what it found

One P0, from a workstation rather than from a reading. It is the most valuable finding of
the milestone, and the least flattering.

### 4H.1 What actually happened

`ConvertSidToStringSidW` received an argument ctypes could not convert. Two separate
defects were required for that, and only one of them was in the line that failed.

**The pointer crossed the boundary as an integer.**

```python
sid_pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
```

Indexing a `POINTER(c_void_p)` yields a Python `int`. Whether that integer arrives as a
64-bit pointer or is mangled depends entirely on the declared `argtypes`.

**And there were no argtypes.** This is the part worth sitting with:

```python
def _declare():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)   # a NEW object, every call
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    ...
    if _PROTOTYPES_DECLARED:
        return kernel32, advapi32, authz                        # ...with argtypes = None
```

`ctypes` caches a foreign function on the *library object*, and `argtypes` is set on that
cached function. `ctypes.WinDLL(...)` is a constructor. So the first call to `_declare()`
declared every prototype onto objects it then discarded, and **every call after the first
returned undeclared libraries**.

`security/winapi.py` exists for one reason, stated in its own docstring: *"an undeclared
64-bit handle return value is truncated by ctypes and the bug that follows looks like a
permissions problem rather than a marshalling one."* It was running undeclared from its
second call onwards. **W018-13 — the 0.1.8 workstation defect that started this milestone
— was living inside the file written to prevent W018-13.**

Verified against real ctypes on this machine, and now a standing test:

```
a = ctypes.CDLL(None); a.strlen.argtypes = [ctypes.c_void_p]
b = ctypes.CDLL(None)
a is b                 -> False
a.strlen.argtypes      -> [<class 'ctypes.c_void_p'>]
b.strlen.argtypes      -> None
```

### 4H.2 Why 510 green tests and six audits saw none of it

Every one of these calls is `IS_WINDOWS`-gated. On Linux `_declare()` returns `None` and
the entire body is dead code. The Win32 discipline test that does exist reads the *source*
for direct `ctypes.windll` use — a genuinely useful check, and one that cannot see a
correctly written declaration applied to an object that is thrown away.

The platform gate is also why the *symptom* is Windows-only. `ctypes`' undeclared-argument
path converts an integer into a C `long`; `long` is 64 bits on Linux and 32 on Windows. On
this build machine the same code marshals a pointer without complaint.

That is a new entry in the milestone's one recurring lesson. Six audits found checks that
*reported without measuring*. This is a check that **could not run at all where it was
tested**, and the suite recorded its absence as green.

### 4H.3 The fix, in three parts

**Keep the libraries.** `_declare()` now caches the declared trio and returns it.
`_load_libraries()` is a separate function purely so a test can substitute fakes — the
property is about object identity and attribute lifetime, which is checkable on any
platform, and `tests/security/test_win32_marshalling.py` checks it.

**Model the structure.** `TOKEN_USER` and `SID_AND_ATTRIBUTES` are declared as ctypes
structures, so `User.Sid` is a `c_void_p` field rather than a number read out of a buffer.
The value is wrapped in `ctypes.c_void_p(...)` again before the call — belt and braces, so
that changing the field type later cannot silently reintroduce an integer. `LocalFree` is
handed a `c_void_p` cast rather than the `LPWSTR` instance, which was a second type error
waiting immediately behind the first.

**Report instead of raising.** A `ctypes.ArgumentError` from a provenance lookup travelled
up through `ResourceLimiter.prepare` into `serve_forever` and killed the trusted process
before either pipe existed. An operator whose supervisor will not start has no control
lane at all — which is worse than an evidence field that says it could not be filled in.
Every Win32-derived field in `describe()` now degrades to a recorded failure naming the
exception class.

This is not a softening. The collector reads an absent provenance answer as INCONCLUSIVE,
so `ALL_CHECKS_PASSED` stays unreachable and the run still cannot be certified. What
changes is that the supervisor is there to be talked to. `container_ready` and
`preparation_errors` — the fields the production gate refuses on — are untouched.

### 4H.4 Found while fixing

The new test asks a broader question than the finding did: *does every Win32 function this
module calls have a declared prototype?* It immediately named three that are declared
inside the function that uses them rather than in `_declare()` —
`CreateToolhelp32Snapshot`, `Thread32First`, `Thread32Next`. Those were correct by
accident under the old code (declared on the same throwaway object, immediately before
use) and are correct by construction now. The test checks the property rather than the
location, and a companion checks that nothing has `argtypes` without `restype` — the half
that truncates a returned `HANDLE`.

### 4H.5 A ten-second check instead of a three-command crash

`tools/windows/Test-DiSidSmoke.ps1` runs the token walk on its own, through the attested
interpreter, isolated: `current_user_sid`, `process_sid` for this process,
`process_owner` for this process and for a child, a full string→PSID→string round trip
through both conversions and `LocalFree`, and finally `ResourceLimiter.prepare()` — the
exact call that died. It throws if any of them fails, and it is meant to be run **after
`Install-DiRelease.ps1` and before `Start-DiSupervisor.ps1`**.

The handoff also asks for a `DI_Runtime`-owned child's SID. That needs the account's
password to launch a process as it; this script deliberately does not ask, and
`Collect-DiEvidence.ps1` already runs its probes as that account and reports the owner.
Stated here rather than covered by a step that cannot fail.

### 4H.6 What the run established that no Linux suite could

Worth recording plainly, because the next audit should not have to re-derive it. On real
Windows 11, Python 3.13.13, a machine that had never run any of this:

* the published ZIP hash matched, and all 137 manifest entries verified;
* the wheel installed into a fresh 3.13 venv with **no build backend present** — RC6's
  correction, confirmed on the machine it was written for;
* the installed package digest equalled the digest computed from the reviewed source;
* `code identity: VERIFIED` came from the installation's own manifest, isolated;
* the ACL landed exactly as specified, with `DI_Runtime` at ReadAndExecute;
* both named-pipe SDDLs were built correctly, with the runtime account absent from the
  operator lane;
* and 43 compiled cache files appeared in the installation despite `--no-compile`, written
  by the elevated administrator's own `provenance` calls — exactly the limit §7 describes,
  observed rather than predicted.

The supervisor still has not served a request. `READY_FOR_WINDOWS_SID_SMOKE_TEST` is the
honest disposition: run `Test-DiSidSmoke.ps1` first, and only then the acceptance
sequence.

---

## 4I. RC9 — the RC8 preflight findings

Three findings, one P0, and the P0 is four characters long.

### 4I.1 The fourth invariant refused only what it positively knew

**RC8-P0-01.** The production gate asks four questions and its own docstring has said
since RC3: *"Unknown counts as no. A verification that could not be performed is not a
verification that passed, and on this gate the safe direction is refusal."*

The first three implement that. The fourth was:

```python
if self.resource_limiter.supervisor_in_job() is True:
    return "...refusing the boot."
```

Which means:

| `supervisor_in_job()` | RC8 | required |
|---|---|---|
| `False` — proven outside | pass | pass |
| `True` — proven inside | refuse | refuse |
| `None` — **could not be determined** | **pass** | refuse |
| raises | crash | refuse |

`None` is exactly what that method returns when the Win32 verification cannot be
performed. Reproduced here with the other three invariants satisfied:

```
RC8-P0-01 reproduced -> booted: True | credential issued: True
```

Of the four questions this is the one about the **trusted** side. If the supervisor is
inside the individual's job object, the individual's budget constrains the supervisor
while the individual runs unbounded — the 0.1.7 defect. It is the worst of the four to
fail open, and it was the only one that did.

The gate now reads the answer once and requires exactly `False`. `True` keeps its original
message, because the older regression looks for that wording and the case is genuinely
different from "unknown". Anything else — `None`, a structured `{"available": False}`, a
falsey `0`, a raise — refuses and says which it was. Six regressions cover it, including
one that asserts no credential survives the refusal.

Read *once*, not twice: two calls can disagree, and a gate that asks twice decides on
whichever answer it happens to keep. That property is asserted against
`_enforcement_refusal` directly, because `describe()` legitimately asks as well — the
first version of the test counted calls through a whole boot and failed for that reason.

### 4I.2 Six checks, described as seven

**RC8-P1-01.** `Test-DiSidSmoke.ps1` said "seven Win32 SID checks" in its synopsis and
recorded six. The two it does not perform are the ones the RC8 handoff asked for and that
do not belong in this script: a `DI_Runtime`-owned child's SID needs that account's
password, and "the supervisor reaches both listeners" means starting the supervisor —
which is the thing this script exists to run *before*. `Collect-DiEvidence.ps1` does both.

The help block now lists the six by name and says plainly what is deferred and to what. A
test counts the checks the script actually records — by the name each one registers — and
fails if that number and the documented one disagree. Claiming a number nobody counted is
how a document and its subject drift apart, and this project has been bitten by that
three times already with test counts.

### 4I.3 A gate that exited zero on incomplete evidence

**RC8-P1-02.** The script computed `overall = INCOMPLETE_EVIDENCE` when any check was
INCONCLUSIVE, and then threw only on `FAIL > 0`. An operator or wrapper reading the exit
status would have carried on — after RC7 had died in exactly that token walk, and with
`VERSION.json` correctly saying to proceed only on `ALL_CHECKS_PASSED`.

It now exits non-zero unless the overall verdict is `ALL_CHECKS_PASSED`, with a different
message for "broken" than for "incomplete", because they call for different next steps.
INCONCLUSIVE is not a soft pass anywhere else in this project; it is not one here either.
Five executable assertions in `Test-CollectorLogic.ps1` cover the decision, including a
blank and an unrecognised verdict.

### 4I.4 What this candidate deliberately does not contain

No new architecture, no new capability, no restructuring. The RC8 handoff asked for the
RC8 corrections to be preserved unchanged — the `WinDLL` object caching, the pointer-typed
`TOKEN_USER` handling, the explicit `LocalFree` cast, the protected wheel and install
chain, the H/S/R harness — and they are. The diff is one comparison in the production
gate, one exit condition and one help block in a PowerShell script, and the tests that
hold them there.

---

## 5. Attacks replayed

Executed on Linux; full output in `evidence/AUDIT_ATTACK_REPLAY.json`.

| Attack | Result |
|---|---|
| A1 self-widening policy / widening sub-delegation | **blocked** |
| A2 unsigned operator frame | **blocked** — `OperatorAuthenticationError` |
| A3 eleven operator operations from a runtime credential | **all blocked** — including the two new ones |
| A4 caller-controlled boot flags and TTLs | **neutralised** — 86 400 s clamped to 900 / 600 |
| A5 act while in `SAFE_HOLD` | **blocked**, file not created |
| A6 boot a tampered ledger | **blocked** — no credential, event count unchanged |
| A7 path traversal through a backup manifest | **blocked**, target directory not created |
| A8 operator lane with a runtime connection held open | **blocked** |
| A9 are the limits on the runtime or the supervisor? | **correct** — runtime `(128,128)`, supervisor `(4096,4096)`, escape refused |
| A10 split brain via a restored copy | **blocked** — names the holding pid |
| **A11** operator control while a runtime job is stuck mid-flight | **blocked** — ping/status/barrier answered in ≤ 1 ms, the stuck `SNAPSHOT` visible in status, no protected effect after the barrier |
| **A11-STOP (new in RC2)** stop a supervisor whose executor will never return | **blocked** — a real subprocess, wedged, exits with code 89 inside a bounded deadline |
| **A11-DURABLE (new in RC2)** crash a supervisor after an emergency hold and see whether the hold survives | **blocked** — the next boot comes up held and refuses effects; an unreadable record counts as held |
| **A12 (new in RC2)** flood the runtime lane past its connection cap and hold every connection open | **blocked** — the lane stops at its cap and says why; operator ping, status and barrier all answered inside 1 s; operator capacity never touched |
| **A13 (new in RC3)** boot a production supervisor whose enforcement the kernel will not confirm | **blocked** — the boot is refused, no credential is issued, no effect runs, and the active pid is cleared |
| **A14-EVIDENCE (new in RC3)** make the evidence certify a wrong version, a stale pid or an exited process | **blocked** — the version comparison is executable and run against the CLI's real output; the active pid is explicit and drops to `None` when the process dies |
| **A15-DESCRIPTOR-CHURN (new in RC3)** open and close connections in a loop so pipe descriptors accumulate in the trusted supervisor | **blocked** — 2 000 instance creations leave the outstanding count at its baseline |
| **A16-PROVENANCE (new in RC4)** run modified code, or a different package entirely, and have the evidence certify it as the reviewed release | **blocked** — a changed byte, an added file, a removed module and a renamed file all move the digest; a modified package makes the manifest FAIL |
| **A18-CWD-SHADOW (new in RC5)** leave a fake `di_runtime/` in the working directory — the habitat the individual writes to — so the protected installation is not what the protected interpreter imports | **blocked under `-I`** — and the premise is executed, not assumed: without `-I` the fake package wins, which is why the launchers pass it and the collector checks that they did |
| **A19-PYTHONPATH-SHADOW (new in RC5)** the same substitution through an inherited `PYTHONPATH` | **blocked under `-I`**; without it the fake package wins |
| **A20-BUILD-TRANSFORM (new in RC5)** change the code between the reviewed source and the installed package | **blocked** — the expected digest is computed from the verified source *before* the build, and an installation that does not reproduce it is refused with no attestation written |
| **A21-INSTALLED-MUTATION (new in RC5)** change, add or remove a file inside an attested installation and still be certified | **blocked** — changed, added and missing files each make `installed_manifest` and `code_identity` read FAILED, never INCONCLUSIVE |
| **A23-UNREVIEWED-SOURCE (new in RC5)** build from a tree whose `MANIFEST.sha256` no longer matches it, so unreviewed code enters at the first step | **blocked** — `plan` refuses, names the mismatched files, and leaves no plan behind for a later step to consume |
| **A24-BOOTSTRAP (new in RC6)** install into a runtime environment that has no build backend — which since CPython 3.12 is every fresh virtual environment | **blocked** — the release carries its own wheel and the install compiles nothing. Executed on **every** CPython this machine has (3.10, 3.11, 3.12, 3.13), and the test fails rather than skips if only one minor version is present |
| **A26-PROTOTYPE-DECLARATION (new in RC8)** have the Win32 layer marshal a 64-bit pointer by guessing, by declaring the prototypes onto library objects that are then discarded | **blocked** — the declared libraries are the ones returned, every called function has a prototype, and the SID never crosses the boundary as an integer. The *symptom* is Windows-only; the property is not, and it is executed here |
| **A25-HARNESS-FAIL-CLOSED (new in RC7)** have the acceptance harness certify a boundary it never tested — by accepting any exception as a refusal, or by bounding the evidence controller into the disposable supervisor's job | **blocked** — only `LifecycleBarrierError` with nothing written is a pass, and the controller is proved not to be the bounded peer. Includes a mutation that restores RC6's broken call and requires the check to FAIL |
| **A11-W / A11-STOP-W / A11-DURABLE-W / A12-W** the same four attacks over real Windows named pipes | **NOT REPLAYED** — run on the workstation, from `tools/windows/di_acceptance_harness.py`. Never executed on Windows. |
| **A17-CODE-IMMUTABILITY-W (new in RC4)** rewrite, delete, rename or re-ACL the package the runtime and supervisor import, as the runtime account | **NOT REPLAYED** — only Windows can establish it; probes P16/P17 in the collector. The digest and manifest half is executed as A16-PROVENANCE. |
| **A13-W** a suspended Windows child is never resumed when bind or verify fails | **NOT REPLAYED** — only Windows can run `CREATE_SUSPENDED` |
| **A22-BASE-INTERPRETER (new in RC5)** as the runtime account, modify the base interpreter or standard library the protected virtual environment still loads from outside its own root | **NOT REPLAYED** — an ACL question about a path outside `InstallRoot`, answerable only by attempting the write as that account on Windows. Probed by `Collect-DiEvidence.ps1`. Never executed. |
| **A4** caller-controlled boot flags and oversized lease/credential TTLs | **NOT REPLAYED** as a standalone attack — the clamp is covered by the supervisor tests; the id is kept for continuity with the 0.1.6 numbering |

A11 is the 0.1.8 workstation failure turned into a standing attack. A8 remains, but it is
no longer treated as covering this property. A12 is the same question asked of a different
resource: A11 exhausts the executor, A12 exhausts the accept path, and both are ways to
make the supervisor unable to answer.

The `NOT REPLAYED` rows are listed rather than omitted, because a table that silently drops
what it did not run reads as a complete replay. **Every ``-W`` attack has a Linux
equivalent that is executed and a Windows form that is not.** The harness that runs them is
the same file in both cases, which is the point: what is unproven is the platform, not the
attack.

The evidence file is generated by `tools/replay_attacks.py`, which runs the tests that
construct each attack rather than reimplementing them — the 0.1.9 RC1 replay evidence
could not be regenerated, which makes it a claim rather than evidence. A test in the unit
suite fails if this table and the replay ever name different attacks.

---

## 6. The emergency barrier, and what it does not claim

`operator barrier --action HOLD` stops **new** protected effects immediately, without the
store executor and without a durable write a wedged supervisor could not perform. It
cannot un-do an effect already past its commit point — nothing can — and the status says
so rather than blurring it. The durable equivalent is `operator lifecycle SAFE_HOLD`,
which survives restarts.

`--action STOP_SUPERVISOR` stops a wedged supervisor without finalizing the runtime epoch.
It reports `clean_shutdown: false`, and the next boot's recovery classifies the unclean
termination. That is what recovery is for, and an operator who cannot stop a wedged
supervisor has no control lane at all.

---

## 7. Known limits

- Everything Windows is unexecuted. See §2.
- Adoption binds the runtime at `BOOT`, so a runtime process is unbounded between `exec`
  and its first `BOOT` call. It holds no credential there and the protocol offers it two
  operations. Launch mode closes the window; `--require-enforced-habitat` refuses to boot
  an individual that could not be bound.
- The activation registry is per host.
- `RLIMIT_AS` bounds address space, not resident memory.
- `--mode direct` enforces nothing and says so in every answer.
- **The live runtime's isolation is not observable.** Only the trusted supervisor has a
  lane, so `P18_supervisor_launched_isolated` is asked of that process directly, while for
  the runtime the collector can only establish that the attested interpreter, launched the
  way `Start-DiRuntime.ps1` launches it, comes up isolated and imports from inside
  `InstallRoot`. A check that asked the live runtime and could never be answered would
  make `ALL_CHECKS_PASSED` unreachable by construction — the RC3-P0-01 defect — so the gap
  is named here instead. Closing it means giving the runtime a way to be asked, which is a
  0.2.x design question.
- **Compiled bytecode is recorded, not attested.** A forged `.pyc` executes without its
  source being read, and it cannot be folded into the attestation because the elevated
  collector's own `provenance` call regenerates caches. The installation is created with
  `--no-compile`, the ACL is what prevents one being written, and anything found is listed
  in `unattested_bytecode` rather than counted as checked. §4E.3.
- **The base interpreter and standard library live outside `InstallRoot`.** A virtual
  environment protects its own tree and still loads from a base installation the ACL does
  not cover. A22 probes it, and A22 has never run — it is listed as NOT REPLAYED in §5.
- **W018-25 — implementation support exists; closure is pending Windows evidence.** This is
  the single disposition; the RC2 package contradicted itself, with the build report
  calling it open and the handoff calling it closed. `Start-DiRuntime.ps1` pins, hashes and
  records the executable, and the collector now resolves the *live* runtime's image and
  hash from its pid rather than from the collector's PATH. None of that has run on Windows,
  and provenance is a claim about a running process — so it closes when the workstation
  evidence shows the live runtime's path, hash and owner, and not before.

---

## 8. The gate

Run on a **fresh** Windows 11 root, with no hand patches:

```powershell
cd tools\windows
.\Setup-DiHabitat.ps1 -Root D:\DigitalIndividual
# genesis, then start the supervisor with -Production, then the runtime with -Command run
.\Collect-DiEvidence.ps1
```

The collector asks for the runtime account's password, because the negative checks are
attempted **as that account**. Five must fail with `UnauthorizedAccessException`
specifically — protected database, signing key, workspace write, workspace delete,
operator pipe — and two must succeed: scratch write and the runtime pipe. Anything else is
`INCONCLUSIVE`, which is not a soft pass: it means the run established nothing about that
property.

---

## 9. Release disposition

**ENGINEERING CANDIDATE — freeze gate OPEN.**

Every finding of the 0.1.6, 0.1.7 and 0.1.8 audits is closed with executed evidence on
Linux. What is missing is unchanged and is not code: the demonstration that Windows itself
refuses the runtime account.

Do not begin 0.2.0 until that evidence exists and has been reviewed.
