# Effect broker

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

## The lifecycle

```text
EffectRequest
  -> pre-authorization           capability policy answers: permitted?
  -> ActionEnvelope durable      what we intend, and what we expect to result
  -> preparation                 expected effect, undo hint, content digest
  -> COMMIT-TIME AUTHORIZATION   authority and precondition re-checked
  -> EFFECT_STARTED durable      recorded BEFORE the attempt
  -> effect                      the world changes
  -> evidence observed           the target is re-read, not assumed
  -> outcome persisted           expectation compared with observation
  -> reconciliation              what actually happened, on the record
```

Two properties do the real work.

**`EFFECT_STARTED` is durable before the effect.** Without that record, a crash between
"we decided to write the file" and "the file exists" would be indistinguishable from "we
never started", and the runtime would be free to retry something that already happened.

**Authority is revalidated at the commit point.** Between a request and its effect a
lease can be taken over, a credential revoked and a policy narrowed. An action
authorised a minute ago is not authorised now, so the policy is re-read, the credential
re-verified, the lease re-checked and the target re-observed immediately before the
permanent change.

## The journal

All nine states of the plan's §13, append-only by SQLite trigger:

```text
REQUEST_RECEIVED -> POLICY_AUTHORIZED -> PREPARED -> EFFECT_STARTED
  -> EFFECT_EVIDENCE_OBSERVED -> RESULT_PERSISTED -> RECONCILED
                                                  \-> FAILED
                                                  \-> UNKNOWN_EFFECT_STATE
```

Every transition is also a ledger event, so the journal is rebuildable like everything
else.

## Recovery classification

| Journal state on restart | Class | Meaning |
|---|---|---|
| `REQUEST_RECEIVED`, `POLICY_AUTHORIZED`, `PREPARED` | `DEFINITELY_NO_EFFECT` | The journal stops before `EFFECT_STARTED`, so no effect can have been attempted. |
| `EFFECT_STARTED` | `UNKNOWN_EFFECT_STATE` | Started, but no evidence was ever observed. |
| `EFFECT_EVIDENCE_OBSERVED`, `RESULT_PERSISTED` | `CONFIRMED_EFFECT` | The effect happened; only its bookkeeping is incomplete. |
| reconciliation finds neither the expectation nor the precondition | `PARTIAL_EFFECT` | The target changed, but not as intended. |

One function, `_classify_journal_state`, produces this for both the recovery scan and
the idempotency-key refusal, so an action recovery calls unknown is necessarily an
action the broker refuses to repeat.

**An unknown outcome is never retried.** Its idempotency key is refused with an
`UnknownEffectStateError` naming the action and the required next step, and startup
recovery puts the individual into `SAFE_HOLD` rather than letting it proceed.

## Reconciliation

`VERIFY_TARGET_STATE` re-observes the target and compares it against the expectation the
envelope committed to *before* anything happened, rather than against whatever happens
to be there now:

- matches the expected effect → `CONFIRMED_EFFECT`
- still matches the recorded precondition → `DEFINITELY_NO_EFFECT`
- matches neither → `PARTIAL_EFFECT`

`MANUAL_RECONCILIATION_REQUIRED` refuses to resolve at all without an operator
statement. The runtime will not guess.

## The one implemented effect family

Bounded local filesystem mutation inside a policy-declared sandbox:
`FILE_WRITE`, `FILE_DELETE`, `DIRECTORY_CREATE`.

It is a real effect with real consequences, which is what the broker needs in order to
be more than a diagram, and it is small enough that its evidence and its reconciliation
are unambiguous.

Path containment is checked **after** resolution, so `..` segments, absolute paths and
symbolic links pointing outside the root are all caught by one test rather than by three
string checks that could each be bypassed. An absolute path is refused outright rather
than quietly reinterpreted as relative.

Process execution, network mutation, GUI mutation, external API mutation and device
interaction are not implemented. A policy that names them is refused at parse time.

## What is deliberately empty

`decision_id`, `prediction_refs`, `commitment_refs` and `resource_reservation_refs`
exist in the envelope because the record contract defines them. They are normally empty,
because 0.1.x has no decision engine, no prediction record, no commitment and no
resource reservation. The request event carries a note saying exactly that. Populating
them with plausible-looking values would be the one thing worse than leaving them empty.
