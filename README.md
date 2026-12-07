# DI-RUNTIME

## Überblick (Deutsch)

DI-RUNTIME ist die Laufzeitumgebung für ein „Digital Individual": ein kausal fortlaufendes Individuum mit hash-verkettetem, nur anhängbarem Ledger, genau einem berechtigten Schreiber (Writer-Fencing), vertrauenswürdigem Supervisor-Prozess, Laufzeit-Attestierung, einem Effect Broker mit erneuter Autorisierung unmittelbar vor dem Effekt sowie Recovery, Checkpoints, Backups und Forks. LLM, Kognition, Lernen und Gedächtnis sind bewusst nicht enthalten (vorgesehen ab 0.2.x).

**Status:** Release Candidate 0.1.9 RC9 – `READY_FOR_WINDOWS_WORKSTATION_RETEST`, nicht `WINDOWS_VERIFIED`. Die Linux-Seite ist laut `BUILD_REPORT.md` geprüft; der Windows-Erzwingungspfad ist implementiert, gilt aber noch nicht als verifiziert.

**Voraussetzungen:** Python ≥ 3.10, keine externen Laufzeitabhängigkeiten (SQLite aus der Standardbibliothek). Windows-spezifisch sind das erzwungene Habitat (Named Pipes, getrenntes Laufzeitkonto, ACLs) und die PowerShell-Skripte unter `tools/windows/` (teils mit Administratorrechten). Der Direktmodus läuft ohne diese Trennung und meldet sich selbst als `NOT_ENFORCED`.

**Schnellstart** (Direktmodus, Entwicklung):

```bash
python -m pip install -e .
di-runtime --mode direct --state-dir ./di_state init --sandbox ./sandbox
di-runtime --mode direct --state-dir ./di_state status
di-runtime --mode direct --state-dir ./di_state verify
python run_tests.py      # Suiten unit, integration, recovery, security, longitudinal
```

Abgesicherter Betrieb unter Windows: siehe „Windows 11 quick start" unten und `docs/WINDOWS_HABITAT.md`.

**Teststand unter Windows 11** (Python 3.10, `python run_tests.py`, 07.12.2026): Die Suiten unit (79), recovery (40) und longitudinal (5) bestehen vollständig. In integration und security scheitern Tests, die ein eingerichtetes Windows-Habitat voraussetzen (Named Pipes melden `ERROR_ACCESS_DENIED`) oder POSIX annehmen; insgesamt 439 von 531 bestanden, 13 übersprungen. Der Windows-Betrieb gilt deshalb weiter als nicht verifiziert. Mit `PYTHONUTF8=1` scheitern zusätzlich Tests an der deutschen Ausgabe von `icacls`.

**Lizenz:** MIT-Lizenz, siehe [`LICENSE`](LICENSE). Copyright © 2026 Ahmet Ase. Nutzung, Veränderung und Weitergabe sind frei, solange der Copyright-Hinweis erhalten bleibt.

---

# DI-RUNTIME 0.1.9 — Digital Individual runtime, 0.1.x family complete and hardened

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

**Implementation baseline:** DI-SPEC v0.6.1 · WORKS-PLAN 1.0
**Predecessor:** DI-RUNTIME 0.1.0 — Immutable Identity + Continuation

This package completes the entire **0.1.x — Continuity + Enforced Habitat** family:

| Milestone | What it added |
|---|---|
| 0.1.1 | Canonical ledger, hash chain, state head, fenced writer |
| 0.1.2 | Trusted supervisor process, protected persistence |
| 0.1.3 | Runtime attestation, ephemeral runtime credential |
| 0.1.4 | Effect broker, commit-time authorization, effect journal |
| 0.1.5 | Windows enforced habitat and its empirical verifier |
| 0.1.6 | Recovery, checkpoint, backup, fork and migration identity |
| 0.1.7 | Two-lane authority separation, operator holds, reversibility, resource limits |
| 0.1.8 | Limits bound to the runtime process, activation registry, Windows closure |
| 0.1.9 | Typed Win32 pipe layer, operator control independent of the store executor |

There is still **no LLM, no cognition, no decision engine, no learning and no memory**
in this runtime. Those are 0.2.x and later. What exists here is the substrate they will
stand on: a causally continuing individual whose history is verifiable, whose writer
authority is fenced, and whose consequential actions are brokered, journalled and
recoverable.

**Status: 0.1.9 RC9 — `READY_FOR_WINDOWS_WORKSTATION_RETEST`.** Not `WINDOWS_VERIFIED`.
The Linux surface is verified — 531 tests collected, 528 passed, 3 skipped — and
twenty-five standing attacks are replayed and blocked, with the evidence regenerated from
the tests that construct them. The Windows enforcement path is implemented and **not yet
executed**; every such path is labelled `IMPLEMENTED_UNVERIFIED_WINDOWS` in
`VERSION.json`, and `BUILD_REPORT.md` separates what ran from what did not.

RC5 answered a narrower question than the count suggests: **which code was that?** A
correct hash of the wrong package is still a correct hash. So the release is now planned
from a verified source tree, installed non-editably, compared byte for byte against what
was reviewed, and attested — and both launchers start the interpreter with `-I`, because
a protected installation is not what runs if something else appears earlier on
`sys.path`.

**RC7 was installed on a real Windows 11 workstation.** It got further than every
previous release together — hash verified, wheel installed with no build backend present,
installed digest MATCH, `code identity: VERIFIED`, ACLs exactly as specified, genesis
complete, both pipe descriptors correct — and then the supervisor died during startup,
before either named pipe existed, in the Win32 token walk.

Six preflight audits had run before that: 19 findings on RC1, 12 on RC2, 6 on RC3, 7 on
RC4, 2 on RC5, 5 on RC6, against candidates with 320, 376, 412, 474, 487 and 493 passing
tests. None of them could have found this one — every line of it is `IS_WINDOWS`-gated and
never executes on the build machine. `BUILD_REPORT.md` §4H is the whole story.

**RC8 closed that on the workstation.** `Test-DiSidSmoke.ps1` was run there before
anything else and reported 6 of 6 PASS, `ALL_CHECKS_PASSED`, including the
`ResourceLimiter.prepare()` call RC7 died inside — same Windows 11, same Python 3.13.13.
`evidence/WINDOWS_SID_SMOKE_RC8.json` is that file, and it is the only evidence in this
package not produced on the build machine.

RC9's correction is four characters. The production gate's fourth invariant — *is the
supervisor outside the individual's job object?* — refused only what it positively knew to
be inside, so `None`, the value returned when Win32 cannot answer, issued a credential. It
now requires exactly `False`; unknown counts as no, as the gate's own docstring has said
since RC3.

Before starting the supervisor, run `tools/windows/Test-DiSidSmoke.ps1`. It exits non-zero
on anything but `ALL_CHECKS_PASSED`.

For the workstation run the release is installed non-editably into a protected root the
runtime account cannot modify, and both processes are launched with that installation's
interpreter — see `Install-DiRelease.ps1`. An individual that can rewrite its supervisor's
source does not have a boundary; it has a delay.

## What 0.1.7 is about

The individual is expected to be capable, and to overcome limits — that is what
intelligence does, and nothing here tries to prevent it. What it cannot do is widen the
authority it was given, silently. When something it needs lies outside its envelope, the
sanctioned move is an **authority expansion proposal**: recorded, visible, granting
nothing by itself. A wall with no door teaches whatever is behind it to look for another
way round.

The two things that must never happen — acting against the user, damaging the system —
are held by mechanism rather than by good behaviour: a separate operator endpoint that
works without the individual's cooperation, holds that survive a restart, destructive
effects that retain what they displace, and resource limits the kernel enforces.

`docs/COEXISTENCE.md` explains the distinction the whole milestone rests on, including
where enforcement stops and trust begins.

---

## Requirements

- Python 3.10 or newer (developed and tested on 3.11)
- No external runtime dependencies
- SQLite as supplied by Python

## Install

**Development.** Convenient, and not release evidence: an editable install imports from a
tree meant to be edited, so the bytes can change between a review and a run without any
hash moving.

```powershell
cd D:\path\to\DI_RUNTIME_0.1.9
py -3.11 -m pip install -e .
```

**Acceptance / production.** The individual must not be able to modify the code it
executes, or the code the trusted supervisor executes. That needs a separate installation
root, outside the habitat, installed non-editably from a verified release and ACLed so the
runtime account has read+execute only:

```powershell
# elevated
cd tools\windows
.\Install-DiRelease.ps1 -SourceRoot D:\path\to\DI_RUNTIME_0.1.9 `
                        -InstallRoot D:\DI_Runtime_019 `
                        -HabitatRoot D:\DI019_Test
```

Both processes then start with that installation's interpreter — `<install>\Scripts\
python.exe -m di_runtime.cli` — not with `di-runtime.exe`. The console script is a shim
that starts a child interpreter, so the process holding the named pipe is not the file that
was hashed, and the evidence could never match what was requested against what ran.

## Windows 11 quick start

The recommended layout keeps protected state and the effect sandbox apart:

```text
D:\DigitalIndividual\
  state\      protected: database, signing key, capability policy
  sandbox\    where brokered file effects land; a policy may declare other roots,
              but never one that overlaps state\
  backups\    passive backups
  logs\
```

Create it, together with an unprivileged runtime account and the ACLs that make the
separation real, from an **elevated** PowerShell prompt:

```powershell
cd tools\windows
.\Setup-DiHabitat.ps1 -Root D:\DigitalIndividual
```

Then create the individual once, as the account that owns the protected directory:

```powershell
di-runtime --state-dir D:\DigitalIndividual\state init `
    --habitat-id workstation-main `
    --sandbox D:\DigitalIndividual\sandbox
```

The printed `identity_root_id` and `continuation_id` must stay stable for the whole
life of this individual. Every later reopen prints the same two values with a higher
`runtime_epoch`.

### Enforced (supervised) mode

```powershell
# terminal 1, as the supervisor account
cd tools\windows
.\Start-DiSupervisor.ps1

# terminal 2, as the unprivileged runtime account
.\Start-DiRuntime.ps1 -Command status

# check that the separation is real rather than merely configured
.\Verify-DiHabitat.ps1 -AsRuntimeAccount
```

### Direct mode

A single process that owns its own store. Correct for a development machine, and it
reports its own habitat honestly as `NOT_ENFORCED`:

```powershell
di-runtime --state-dir D:\DigitalIndividual\state boot
di-runtime --state-dir D:\DigitalIndividual\state status
di-runtime --state-dir D:\DigitalIndividual\state verify
```

---

## Upgrading a DI-RUNTIME 0.1.0 state directory

An existing 0.1.0 store is migrated, never replaced:

```powershell
di-runtime --state-dir D:\DigitalIndividual\state migrate --dry-run
di-runtime --state-dir D:\DigitalIndividual\state migrate
```

A backup is taken before anything changes. The migration keeps the same
`identity_root_id`, `continuation_id` and `lineage_id`, carries the existing rows into
the ledger verbatim, and resumes the logical sequence where the old counter stopped.

It does **not** reconstruct ledger events for past runtime epochs. Schema version 1
recorded none, so there is nothing truthful to reconstruct, and the import event says
so explicitly (`"invented_history": false`). See `docs/MIGRATION_0_1_0.md`.

---

## Command surface

Everything prints JSON.

```text
di-runtime [--state-dir DIR] [--mode DIRECT|SUPERVISED] <command>

  init                One-time genesis
  migrate             Apply pending schema migrations
  boot                Reopen the continuation, then close the epoch cleanly
  run                 Hold this process as a live embodiment until Ctrl+C
  stop                Finalize the open runtime epoch
  status              Canonical identity and continuity snapshot
  history             Runtime epoch history
  verify [--shallow]  Identity, ledger chain and full projection rebuild
  replay              Rebuild projections from the ledger and compare
  routes              Print the command routing table

  ledger list|show            Inspect the canonical ledger
  credential status           Runtime credentials
  authority status|subdelegate|propose
  effect request|pending|reconcile
  undo list|restore
  recover scan
  checkpoint create|list|verify
  backup create|list|verify|restore
  fork plan|activate
  migrate-habitat --to-habitat
  habitat verify
  supervisor serve|describe
  selftest
  provenance          Which DI-RUNTIME code this process runs, and from where
  version

  operator ping|status                 control lane, signed
  operator envelope init|install       define the authority envelope
  operator decide PROPOSAL             answer an expansion proposal
  operator lifecycle STATE             pause, hold, release
  operator revoke|takeover|stop
  operator reconcile|undo-purge
  operator backup-with-secrets
  operator shutdown
```

Every command declares which lane it goes over; `di-runtime routes` prints the table.
There is no `policy load`: the enforced policy is derived from the operator's authority
envelope and the individual has no path to supply one of its own.

---

## What the guarantees actually are

**Identity is not a process.** A restart adds a `RuntimeEpochRecord` and changes
nothing else. Only an explicitly activated fork creates a second `ContinuationID`.

**History is append-only and verifiable.** Every event is hash-chained to its
predecessor and carries the digest of its own canonically serialised payload.
`di-runtime verify` recomputes the whole chain and rebuilds every projection from
scratch, comparing three values: what the ledger says, what was recorded at the time,
and what the projection tables contain right now. A row edited directly in the database
is caught by the third comparison.

**Replay executes no effects.** Rebuilding reads stored events and stored outcomes. It
never re-observes the world and never re-applies an effect. A file deleted after the
fact stays deleted through any number of replays.

**Exactly one writer.** Writer authority is a monotonic generation. A takeover raises
it; an embodiment that slept through a takeover fails at its next append rather than
extending a history it no longer owns. A holder that slept past its own lease expiry
also fails, even when nobody took over.

**Authority is revalidated at the commit point.** An action authorised at request time
is re-authorised immediately before the permanent effect. A lease taken over, a
credential revoked or a policy narrowed in between all abort the effect before it
happens.

**Unknown outcomes stay unknown.** If a crash lands between "we started" and "we
observed evidence", the action is classified `UNKNOWN_EFFECT_STATE`. It is never
retried on the caller's behalf, and its idempotency key is refused until an explicit
reconciliation resolves it. Recovery puts the individual into `SAFE_HOLD` rather than
letting it proceed.

**Backups are passive.** Restoring one resumes the same continuation, creates no
individual and grants no writer authority. Making a copy into a separate individual
requires `fork activate`, which writes a new `ContinuationID` with a recorded shared
ancestry.

---

## Engineering evidence

```powershell
.\run_tests.bat
```

```bash
./run_tests.sh
```

531 tests across five suites: `unit`, `integration`, `recovery`, `security`,
`longitudinal`. The `security` suite includes regressions for every defect the
adversarial pre-release audits of 0.1.6 and 0.1.7 found — including the two that
mattered most in 0.1.7: the resource limits landing on the trusted supervisor instead of
the individual, and the POSIX soft limit that the bounded process could raise straight
back. They support the implementation claims of this release. They are not an
evaluator, not a benchmark and not the purpose of the runtime. `BUILD_REPORT.md`
separates what was executed from what was not.

---

## Scope boundary

DI-RUNTIME 0.1.9 deliberately contains **no** LLM, decision arbitration, prediction
record, experience, causal attribution, memory retrieval, resource economy, morphology
change, tool synthesis, persistent helper or multi-individual protocol.

The one implemented effect family is bounded local filesystem mutation inside a
policy-declared sandbox. Process execution, network access and device interaction are
not implemented, and a policy that tries to grant them is refused rather than accepted
and ignored.

See `docs/IMPLEMENTATION_SCOPE.md` for the per-milestone boundary and
`docs/development/NEXT_CHAT_HANDOFF.md` for what 0.2.0 begins.
