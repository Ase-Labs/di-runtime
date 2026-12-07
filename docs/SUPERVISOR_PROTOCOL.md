# Supervisor protocol

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

## Topology

```text
Windows host
  Trusted supervisor  (supervisor account)
      protected database, signing key, capability policy, effect broker
             ^
             |  named pipe with an explicit security descriptor
             |  (Unix domain socket at mode 0600 on POSIX)
             v
  Unprivileged runtime  (DI_Runtime account)
      holds a credential and a socket. Nothing else.
```

The runtime process has no database handle, no signing key, no policy document and no
way to append to the ledger except through an operation the supervisor agreed to
perform.

## Frames

Four bytes of big-endian length, then `DI-CANONICAL-JSON-1` bytes. The canonical encoder
is reused rather than plain JSON so that a frame has exactly one byte representation,
which keeps the protocol auditable and keeps floats off the wire. Frames above 16 MiB
are refused before allocation.

```json
{"protocol":"DI-SUPERVISOR-1","op":"...","request_id":"...","args":{},"credential":{}}
{"protocol":"DI-SUPERVISOR-1","request_id":"...","ok":true,"result":{}}
{"protocol":"DI-SUPERVISOR-1","request_id":"...","ok":false,"error":{"type":"...","message":"..."}}
```

Only the exception type name and message cross the boundary. Tracebacks stay on the
trusted side: a stack trace crossing a trust boundary tells an untrusted peer about the
internals of the trusted side. The client re-raises the runtime's own typed exception,
so a caller sees `StaleWriterError` or `AuthorizationDeniedError` regardless of which
side detected the problem.

## Operations

The surface is deliberately **semantic**. There is no "append this event" and no "run
this SQL"; a generic write endpoint would move the code without moving the trust
boundary.

| Operation | Credential | Notes |
|---|---|---|
| `PING` | no | liveness |
| `BOOT` | no | the only response that carries a credential |
| `STOP`, `SET_LIFECYCLE`, `RENEW_LEASE`, `REVOKE_AUTHORITY` | yes | lifecycle and authority |
| `SNAPSHOT`, `VERIFY`, `HISTORY`, `LEDGER_READ`, `RECOVERY_SCAN`, `CREDENTIAL_STATUS` | yes, `STATE_READ` | read-only |
| `LOAD_POLICY`, `EXECUTE_EFFECT`, `RECONCILE_EFFECT`, `CLASSIFY_PENDING` | yes, `EFFECT_REQUEST` | consequential |
| `CHECKPOINT_*`, `BACKUP_*`, `HABITAT_VERIFY` | yes | continuity operations |
| `SHUTDOWN` | yes | `OPERATOR_CONTROL: SAFE_SHUTDOWN` |

`SHUTDOWN` is not merely closing a socket. It finalizes the open runtime epoch and
releases the writer lease first, so the next embodiment finds a clean ending rather than
having to record `UNKNOWN`.

## Why the credential can cross the boundary but the key cannot

`BOOT` returns a credential: a signed statement that this embodiment currently speaks
for this continuation. The supervisor later re-verifies it against a key the caller does
not have. Because the credential's signed body binds epoch, lease generation, boot and
habitat incarnation, it stops being valid the moment any of them changes, with nothing
having to remember to revoke it.

## Concurrency

Requests are handled one at a time. The supervisor is in the Trusted Computing Base and
the plan asks for boring, auditable infrastructure there; a sequential loop has no lock
ordering to get wrong, and SQLite serialises writes in any case.

The runtime object is created inside the serving thread, because SQLite connections
belong to the thread that opened them.

## Transports

| Platform | Transport | Access control | Verified in this build |
|---|---|---|---|
| POSIX | Unix domain socket | file mode 0600 | yes |
| Windows | named pipe + SDDL | pipe security descriptor | **no — see BUILD_REPORT.md** |

The default pipe descriptor grants full control to SYSTEM, Administrators and the
creator owner, and nothing to anyone else. `Start-DiSupervisor.ps1` extends it with
generic read/write for the runtime account's SID. Remote clients are rejected by
`PIPE_REJECT_REMOTE_CLIENTS`.

A loopback TCP fallback is deliberately **not** offered by default: it cannot restrict
which local account connects, which is the one property the enforced habitat exists to
provide.

Run `di-runtime selftest` on Windows to exercise the named pipe path end to end and
produce evidence for it.

## Immediate operations (0.1.9)

Three operator-lane operations are answered **on the connection thread**, without entering
the executor queue and without touching the protected store:

| Operation | Why it is immediate |
|---|---|
| `OPERATOR_PING` | liveness; an operator who cannot get a pong cannot tell a slow supervisor from a dead one |
| `OPERATOR_STATUS` | supervisor health, the running job and its age, lane health, the barrier state |
| `OPERATOR_BARRIER` | emergency control: stop new protected effects, or stop a wedged supervisor |

This exists because of a real failure. In 0.1.8, every operation — including operator
liveness — went through one executor thread. On a Windows workstation a supervised `BOOT`
hung, and for as long as it ran the operator lane was unreachable. "A busy runtime lane
cannot starve the operator lane" was true of the queue and false of the system.

`OPERATOR_STATUS` is therefore deliberately **store-free**, and says so in its own answer
(`store_consulted: false`). What an operator needs when things are wedged is precisely what
a store read cannot provide. The store-backed view moved to `OPERATOR_INSPECT`, which
queues like everything else that reads the store.

A test inspects the source of the immediate handlers and fails if any of them ever reaches
the runtime, because adding a store read there would put SQLite on the wrong thread *and*
silently reintroduce the blocking the set exists to prevent.

### The barrier, and what it does not claim

`OPERATOR_BARRIER` with `action: HOLD` sets an in-memory flag the effect broker consults
before every protected effect. It takes effect on the executor's very next barrier check —
no durable write, because the case it exists for is the one where the executor cannot
perform a durable write.

It stops effects that have not started. It cannot un-do an effect already past its commit
point; nothing can, and the answer says so rather than blurring it. The durable equivalent
is `SET_LIFECYCLE` into `SAFE_HOLD`, which survives restarts.

`action: STOP_SUPERVISOR` stops a wedged supervisor without finalizing the runtime epoch,
and reports `clean_shutdown: false`. The next boot sees an unclean termination and recovery
classifies it. That is what recovery is for.
