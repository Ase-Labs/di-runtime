# Resource limits: bounding the right process

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

## The claim, and what 0.1.7 actually did

0.1.7 said:

> resource limits are applied by the kernel before the individual is reachable

In that architecture it was not true. The supervisor called
`AssignProcessToJobObject(job, GetCurrentProcess())` and `setrlimit` on itself. Every
limit landed on the **trusted** process. The unprivileged runtime — a different process,
under a different account, started separately — was never in the job at all.

It also lowered only the POSIX *soft* limit and left the hard limit alone, so the bounded
process could raise it straight back. Reproduced, before the fix:

```
before  (4096, 4096)  →  after apply  (128, 4096)  →  raised back to (4096, 4096)
```

Both were exactly the sort of defect that passes a positive test — "limits were applied"
was true — and fails the world.

## What 0.1.8 does

Limits are applied **to the runtime process, by pid**, and the hard limit comes down with
the soft one.

| | POSIX | Windows |
|---|---|---|
| container | none needed | Job Object, created before either lane listens |
| bind | `resource.prlimit(pid, …)` | `OpenProcess` + `AssignProcessToJobObject` |
| verify | `resource.prlimit(pid)` read-back | `IsProcessInJob` |
| bounds | address space, open files, file size, CPU seconds, processes | process/job memory, active processes, CPU-rate hard cap |

The pid comes from the kernel — `SO_PEERCRED` on POSIX, `GetNamedPipeClientProcessId` on
Windows — never from anything the peer said about itself. A peer that could name its own
pid could name somebody else's.

`bind()` and `verify()` are separate calls on purpose. "The API returned success" and
"the kernel is enforcing this on that process" are different claims, and only the second
one is evidence. The boot answer carries both.

## Two ways in, and the window between them

**Adoption.** The runtime connects; the supervisor binds it at `BOOT`. This fits the
existing model where the runtime is started separately under its own account.

**Launch.** The supervisor starts the runtime itself, already bounded — on POSIX the
limits are set between `fork` and `exec`, on Windows the child is assigned to the job
before it resumes. There is no unbounded moment at all.

Adoption has an honest gap and this is where it is written down: a runtime process is
unbounded between `exec` and its first `BOOT` call. In that window it holds no credential
and the protocol offers it exactly two operations, `PING` and `BOOT`. A supervisor started
with `--require-enforced-habitat` refuses to boot an individual it could not bind, so in
production the window closes at the only moment it could matter.

## The supervisor is not bounded by the individual's budget

Deliberately, and it is reported rather than assumed:

```json
"supervisor_self_limits": {
  "status": "NOT_APPLIED",
  "reason": "The trusted supervisor is not bounded by the individual's budget. Bounding it is a separate, explicit operator decision."
}
```

A badly chosen limit on the trusted process kills the control lane at the moment it is
needed. A separate `supervisor_budget` exists for operators who want one; it is never the
same object as the runtime budget, and `bind()` refuses outright if asked to bind the
supervisor's own pid — the 0.1.7 bug in its purest form, refused loudly rather than
succeeding at the wrong thing.

## Defaults

| Limit | Default |
|---|---|
| process memory / address space | 2 GiB |
| job memory (Windows) | 4 GiB |
| active processes | 32 |
| open files | 1024 |
| file size | 1 GiB |
| CPU seconds | unbounded |
| CPU rate hard cap | none |

Generous on purpose. These are guard rails against a runaway process, not a budget. An
individual that spends its time working around its own limits is not being kept safe; it
is being taught that the limits are the adversary.

They are reported to the individual at boot for the same reason the authority envelope is
readable: an actor that has to discover its memory ceiling by being killed learns nothing
except that the ground is unreliable. A ceiling genuinely too low for the work is a case
for an authority expansion proposal, like any other shortfall.

## What is not claimed

- `RLIMIT_AS` bounds address space, not resident memory. A process that maps a large file
  without touching it is still counted. That is the honest trade for a limit the kernel
  enforces without a cgroup.
- On Linux, `prlimit` against a process owned by a *different* user needs
  `CAP_SYS_RESOURCE`. When the supervisor lacks it the call fails and the report says so;
  it does not report a limit it did not set.
- The Windows path has **not been executed on Windows**. `tools/windows/Collect-DiEvidence.ps1`
  is what closes that.
