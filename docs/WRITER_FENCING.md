# Writer fencing

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

Writer authority is separate from identity. An individual continues to exist while no
process holds the right to write on its behalf, and after a crash two processes may
legitimately compete for that right. What must never happen is both of them writing.

---

## The record

```yaml
WriterAuthority:
  continuation_id:
  runtime_epoch:
  lease_generation:        # monotonic; only ever increases
  boot_id:
  holder_fingerprint:      # pid, hostname, executable - never identity
  acquired_at:
  renewed_at:
  expires_at:              # carries a monotonic deadline AND a wall time
  status:                  # ACTIVE | RELEASED | SUPERSEDED | EXPIRED | REVOKED
```

It is a mutable projection. Like every projection it is rebuildable from the ledger, and
every transition is a ledger event: `WRITER_LEASE_ACQUIRED`, `_RENEWED`, `_RELEASED`,
`_SUPERSEDED`, `_REVOKED`.

---

## The guarantee

Every append carries the generation its holder believes is current. The store compares
that number with the stored one **inside the same transaction as the write**, twice:

1. when the transaction opens, and
2. immediately before commit.

The second check is not a formality. A takeover that happens while a slow transaction
is being assembled must win; without the second check the stale writer could commit
after the takeover had already been recorded.

Three enforcement layers back it up:

- **In the transaction.** `LedgerService._check_fencing` refuses on a generation
  mismatch, a non-`ACTIVE` status, or an expired lease.
- **In SQLite.** A `BEFORE UPDATE` trigger on `writer_authority` aborts any statement
  that would lower `lease_generation`. Another aborts any update or delete on
  `ledger_events`.
- **In the supervisor.** In supervised mode the runtime holds only a credential, and
  the credential's signed body binds the lease generation. A superseded runtime cannot
  produce a credential for the current generation, so it cannot even ask.

---

## Expiry, and why monotonic time is preferred

A lease that expires "in 300 seconds of wall time" can be defeated by a clock
adjustment. A lease that expires at a monotonic deadline within a known boot cannot.

Monotonic readings are only comparable inside one boot of one machine, so every deadline
carries three fields:

```yaml
expires_at:
  monotonic_ns:     # integer nanoseconds
  boot_id:          # the boot the reading was taken under
  wall_time_utc:    # fallback
```

`compare_monotonic_deadline` returns both the answer and the basis for it:

- `MONOTONIC_SAME_BOOT` — the strong path; boot ids match and the id is not a `weak-`
  fallback fingerprint.
- `WALL_CLOCK_FALLBACK_DIFFERENT_BOOT` — the weaker path, used across boots or when the
  boot fingerprint is not authoritative.

The basis is recorded in every refusal message, so an operator can always tell which
clock decided.

---

## Stale wake-up

Two distinct failures are covered, and they need different mechanisms.

**Someone took over.** Process A sleeps. Process B takes over and the generation
becomes N+1. A wakes with N in memory. Its next append fails on the generation
comparison, no matter how long it slept and even if B has since finished and released.

**Nobody took over.** Process A sleeps past its own lease expiry. The generation is
still N, so a generation comparison alone would let it write. The expiry check is what
stops it: an expired lease means A is no longer authoritative and must renew or
re-acquire.

Both are exercised in `tests/security/test_writer_fencing.py`.

---

## Takeover

`acquire()` runs inside one `BEGIN IMMEDIATE` transaction:

1. read the current authority row;
2. if it is `ACTIVE` and unexpired, refuse unless `--force`, with a message naming the
   holder's pid and host and the basis of the expiry decision;
3. record `WRITER_LEASE_SUPERSEDED` for the outgoing generation;
4. write the row at generation N+1 with status `ACTIVE`;
5. record `WRITER_LEASE_ACQUIRED` carrying the whole new row.

A holder on a different boot or a different machine cannot be probed for liveness, so
its lease is respected until it expires rather than guessed at.

`boot()` adds an outer guard before it even asks for the lease: if the previous runtime
epoch was never finalized and its recorded pid is alive on this host under this boot, it
refuses with `ActiveRuntimeError` naming the pid. That guard exists because it can give a
better message; the lease is the mechanism that actually matters, and it is the one that
applies when the holder is somewhere the pid cannot be checked.

---

## Why a takeover is not itself fenced

Acquiring a lease cannot require already holding one, or no first acquisition and no
recovery from a crashed holder would ever be possible. The lease transition events
therefore carry an explicit, recorded `bypass_fencing_reason` of
`writer-lease-transition`.

This is not a hole in the contract. Fencing protects **data writes**. The protection
against an unauthorised process attempting a takeover at all is elsewhere:

- the trusted supervisor, which is the only process that opens the store in supervised
  mode;
- the operating system ACLs, which decide who can reach the state directory and the
  supervisor endpoint at all;
- the credential, which binds authority to one epoch and generation.

Two other operations carry a recorded bypass for the same structural reason:

| Bypass reason | Why |
|---|---|
| `identity genesis` | There is no continuation to hold a lease for yet. |
| `schema migration vN to vM` | The lease semantics being created do not exist yet in the schema being migrated *from*. Migration runs under an exclusive transaction and is itself recorded as `SCHEMA_MIGRATED`. |
| `writer-lease-transition` | Acquiring, renewing, releasing or revoking the lease. |
| `fork child origin` | The child continuation is being created; it has no prior authority. |

Every one of them is visible in the code as a named constant and in the ledger as an
event. None is reachable from ordinary runtime operation.

---

## Operator control

`di-runtime writer revoke --reason "..."` withdraws authority from whoever holds it.
This is `OPERATOR_CONTROL`, not `OPERATOR_REQUEST`: it acts on runtime authority and
lifecycle, and never enters the individual's concern or decision flow. After revocation
the holder's next write fails with `StaleWriterError`.
