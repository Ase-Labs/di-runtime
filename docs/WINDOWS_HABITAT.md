# Windows enforced habitat

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

## The required property

> If an effect is protected, the DI runtime MUST NOT possess an equivalent direct
> privileged path.

That is a claim about the world, not about configuration. The verifier therefore tries
to **break** it rather than to confirm it: the decisive check opens the protected
database from the runtime process and reports `ENFORCED` only when the operating system
refuses. A check that read an ACL and pronounced it satisfactory would be worth very
little; a failed open is evidence.

## Layout

```text
D:\DigitalIndividual\
  state\      protected: database, root_secret.key, capability_policy.json
  sandbox\    the only place a brokered file effect may write
  backups\
  logs\
```

The sandbox is **outside** the state directory on purpose. An authorised file write must
not be able to reach protected state through its own capability, and the verifier fails
the report if the two overlap.

## Setup

From an elevated PowerShell prompt:

```powershell
cd tools\windows
.\Setup-DiHabitat.ps1 -Root D:\DigitalIndividual
```

The script creates the layout, creates an unprivileged `DI_Runtime` account, removes
ACL inheritance from the state directory, grants SYSTEM, Administrators and the
supervisor account full control, and **explicitly denies** the runtime account.

It refuses to proceed if the runtime account is a local administrator, because an
administrator can take ownership of any file and the ACLs would be decorative.

## The seven checked properties

| Property | What it means |
|---|---|
| `no_direct_protected_database_path` | The runtime cannot open the database directly. **The decisive one.** |
| `no_direct_root_secret_path` | The runtime cannot read the signing key. |
| `runtime_runs_under_separate_account` | The supervisor's recorded SID differs from this process's. |
| `root_secret_owner_only` | Key permissions. POSIX mode is checked directly; on Windows the open-attempt probe is the real evidence and `icacls` output is supporting. |
| `network_denied_by_default` | The policy denies network and registers no network capability. Structural in 0.1.x, since none is implemented. |
| `no_process_execution_capability` | No process-like capability is registered. |
| `effect_sandbox_outside_protected_area` | No sandbox root overlaps the state directory. |

## Honest status labels

| Status | Meaning |
|---|---|
| `ENFORCED` | Empirically demonstrated in this embodiment. |
| `NOT_ENFORCED` | Empirically demonstrated to be **absent**. |
| `DECLARED_ONLY` | Configured, but not demonstrated by an executed check. |
| `NOT_APPLICABLE` | The check cannot run in this habitat. |
| `UNVERIFIED` | The check ran but its result is not conclusive. |

In direct mode on a development machine most properties come back `NOT_ENFORCED`, and
the report says exactly that. That is the correct answer there, and reporting anything
else would make the report useless precisely where it matters.

## Checking

```powershell
.\Verify-DiHabitat.ps1                      # from the supervisor account
.\Verify-DiHabitat.ps1 -AsRuntimeAccount    # the answer that actually counts
```

Every report is also a ledger event, so the enforcement history of this individual is
part of its biography.

## Job Objects, since 0.1.8

A Job Object bounds the **runtime** process: memory, active process count and optionally a
hard CPU-rate cap, with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so the bounded processes die
with the supervisor rather than outliving the thing that was supposed to bound them.

The supervisor creates the job before either lane is listening and assigns the connecting
process at `BOOT`, using the pid the kernel reports through
`GetNamedPipeClientProcessId` — not anything the peer said about itself.

0.1.7 got this wrong in a way worth recording: it assigned `GetCurrentProcess()`, so the
job landed on the trusted supervisor and the individual was never in it. `IsProcessInJob`
is now queried separately, because "the assign call returned success" and "the kernel is
enforcing this job on that process" are different claims and only the second is evidence.

## What is not implemented

No AppContainer, no LPAC, no restricted tokens. Those constrain what a process may reach;
in 0.1.x the individual reaches nothing but its own sandbox, and they belong with 0.8.x
tool genesis and helper delegation. The Job Object here bounds resources, not reach — it
is not a security boundary and is not presented as one.

## Verification status of the Windows code paths

The `ctypes` Win32 layer — SID lookup, SDDL security descriptors, named pipe creation
and connection — was written against the documented API but **not executed during the
build of this release**, which ran on Linux. `di-runtime selftest` exercises the whole
supervisor path on a real Windows host and prints the result. See `BUILD_REPORT.md`.
