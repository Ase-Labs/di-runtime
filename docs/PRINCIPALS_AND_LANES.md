# Principals, lanes and the authority envelope

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

## Three principals

| Principal | Who it is | May |
|---|---|---|
| `RUNTIME_AUTONOMY` | the individual acting for itself | everything inside its envelope, continuously, without asking; narrowing sub-delegation; proposals |
| `OPERATOR_CONTROL` | the person | define the envelope, decide proposals, stop, pause, hold, revoke, force a takeover, purge undo artifacts, shut down |
| `SUPERVISOR_INTERNAL` | the trusted process itself | mandatory gates, recovery, lease bookkeeping, re-entering a held state at boot. Not reachable over any wire. |

## Two lanes, not one endpoint with a flag

The runtime lane and the operator lane are physically separate endpoints:

| | POSIX | Windows |
|---|---|---|
| runtime | `state/protected/supervisor-runtime.sock`, mode `0600` | named pipe with an explicit SDDL |
| operator | `state/protected/supervisor-operator.sock`, mode `0600` | named pipe with an explicit SDDL |

A permission check inside one endpoint can be defeated by a bug in that endpoint. An
endpoint the runtime account cannot open cannot be reached by one. The contract table in
`di_runtime.authority.principals` is the second line of defence, not the first, and the
test suite asserts that the two never drift apart.

On a single-account development machine, endpoint ACLs prove nothing — both lanes are
reachable by the same user. That is why every operator request also carries an **HMAC
signature** over `{operation, request_id, args_hash}`, keyed by a token in
`state/protected/operator.token` created `0600` on first supervisor start. The signature
is what makes the separation demonstrable where the file permissions cannot be.

The signature covers the operation and the arguments, so a signature obtained for
`OPERATOR_STATUS` cannot be replayed onto `REVOKE_AUTHORITY`; there is a test for
exactly that.

## The operation contract table

Every operation has exactly one row, naming its lane, its principal, the credential scope
it requires and why it lives where it does. Two operations are reachable before any
credential exists — `PING` and `BOOT` — and neither can force anything.

```
runtime lane   24 operations
operator lane  12 operations
```

`di-runtime routes` prints the CLI's view of the same table, and
`di-runtime supervisor describe` prints the server's.

## The authority envelope

The envelope is a document the **operator** writes. It declares sandbox roots and grants:

```json
{
  "schema_version": 1,
  "continuation_id": "...",
  "sandbox_roots": {"workspace": "D:\\DigitalIndividual\\workspace"},
  "network": {"default": "DENY"},
  "accepts_expansion_proposals": true,
  "grants": [
    {
      "grant_id": "workspace-full",
      "capability_id": "capability.filesystem.local",
      "operations": ["FILE_WRITE", "FILE_DELETE", "DIRECTORY_CREATE"],
      "sandbox_root": "workspace",
      "relative_prefix": "",
      "max_bytes": 1048576
    }
  ]
}
```

Three rules govern it, and all three are enforced rather than documented:

1. **It is installed only with operator authority.** `SET_ROOT_POLICY` is on the operator
   lane; `DigitalIndividualRuntime.load_policy` no longer exists at all. The enforced
   capability policy is *derived* from the envelope on every boot and on every change, so
   there is no path by which the individual supplies a policy document of its own.
2. **Sub-delegation may only narrow.** `EnvelopeGrant.contains` compares capability,
   operations, sandbox root, path prefix and byte ceiling. A widening request raises
   `AuthorityExpansionError`, and the message names the proposal path.
3. **It is re-read from disk on every authorization**, so an operator narrowing it takes
   effect at the next check rather than at the next restart — and, because the file is
   worth attacking for exactly that reason, the document is validated on the way in every
   time. A sandbox root overlapping the state directory is refused, `strict_decode`
   refuses a non-canonical document, and `boot()` reports `envelope_error` rather than
   silently running under whatever was there before.

## Refusals that teach

A refusal names the dimension that fell outside:

```
FILE_WRITE on workspace:big.txt (12 bytes) is outside the delegated authority
envelope -- nearest grant 'workspace-full': 12 bytes exceeds the granted limit of
4 bytes. Record an authority expansion proposal to ask for it; the operator
decides, and everything already inside the envelope stays available in the meantime.
```

This is not politeness. An actor told only "no" learns to probe the boundary; an actor
told "no, here is which dimension, and here is how to ask" has a cheaper option than
probing.

## Authority expansion proposals

```
PROPOSED -> GRANTED | REFUSED | WITHDRAWN | SUPERSEDED
```

The individual records one on the runtime lane (`PROPOSE_EXPANSION`) with the requested
grant, the reason, the blocked intent and the consequence if refused. It grants nothing.
The operator answers on the operator lane (`DECIDE_PROPOSAL`), and both the request and
the decision are ledger events in the individual's own biography.

Open proposals are visible to both sides: in `authority status` for the individual, in
`operator status` for the person.

## Operator holds

`SET_LIFECYCLE` into `SAFE_HOLD`, `OPERATOR_PAUSED` or `MAINTENANCE` places a hold. The
hold is a row in `operator_holds`, derived deterministically from the ledger event, so a
rebuild reproduces it exactly.

- It is consulted **before** `continuity_heads.lifecycle_state`, because the head is a
  projection that a boot or a bug could move and the hold is the operator's standing
  decision.
- `boot()` re-enters the held state instead of setting `ACTIVE`.
- The individual may still move to `TERMINATING` — ending is not escaping, and the hold
  is still in force at the next boot.
- Only an explicit operator transition to `ACTIVE` releases it. An operator stop, or a
  move to any other state, leaves it in force, so a hold cannot be cleared as a side
  effect of something else.

## Every use of the operator lane is recorded

`OPERATOR_CONTROL_EXERCISED` is appended for every operator operation other than the two
read-only ones, with the operation, a digest of its arguments, the outcome and the peer
description. Since 0.1.7 this works with no epoch open, which is when it matters most:
in 0.1.6 exactly the operator actions taken against a stopped individual left no trace.

Control is as auditable as action. The history reads as one story rather than two.
