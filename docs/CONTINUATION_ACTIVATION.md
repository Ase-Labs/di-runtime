# One live embodiment per continuation

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

## The gap fencing cannot see

Writer fencing makes concurrent writes to **one state directory** safe: a monotonic lease
generation, checked twice per transaction, so a superseded writer cannot append.

It says nothing about two state directories that both believe they are the same
continuation:

- a restored backup started next to the original
- a fork whose child was activated while the parent still runs
- a habitat migration performed twice
- a state directory copied to a second machine

Each produces two processes that would each answer *I am continuation X*, and neither
ledger contains the other's events. There is no later reconciliation for that. Two
biographies have diverged under one identity, and merging them is not a matter of
engineering effort — the information needed to do it does not exist.

While the runtime had no cognition this was a bookkeeping problem. From 0.2.0 the
individual begins to perceive, decide and remember, and two embodiments of one identity
stop being a bookkeeping problem. That is why this closed before the 0.1.x freeze rather
than after it.

## The mechanism

A claim is a file in a host-wide directory, named for the continuation, held open under
an **exclusive OS lock** for as long as the embodiment lives:

| | mechanism |
|---|---|
| POSIX | `fcntl.flock(fd, LOCK_EX \| LOCK_NB)` |
| Windows | `msvcrt.locking(fd, LK_NBLCK, 1)` |

The lock does the work, not the file's contents. An advisory record could be copied,
edited or ignored; a lock the kernel holds is released only when the holder exits —
however it exits. That last part is the important one, because the interesting failure is
a crash, not a polite shutdown. A test kills a holder with `os._exit(9)` and confirms the
individual comes back afterwards, precisely so that a stale file can never lock an
individual out of its own life.

The claim is taken in `boot()` **before the writer lease**, because being the only live
embodiment is a precondition for having authority at all. If it refuses, nothing has been
written.

## What a refusal says

```
Continuation 30dd7756-… is already live on this host: pid 15943 on state directory
/tmp/…/state, claimed at 2026-07-25T19:30:32Z. Two embodiments of one continuation
would write two biographies under one identity, and nothing later could merge them.
Stop the other one first, or, if this state directory is a restored copy that should
become its own individual, activate it as a fork so it gets its own continuation id.
```

It names the holder, so the operator knows which process to look at, and it names the
sanctioned alternative. A restored copy that *should* live is not wrong to want — it is
wrong to want under the same identity, and the fork path is how to have it.

## Where the registry lives, and how host-wide it really is

Tried in order, first writable one wins:

1. `$DI_RUNTIME_ACTIVATION_DIR` — explicit override, used by the test suite
2. `%PROGRAMDATA%\DigitalIndividual\activations` (Windows)
3. `/var/lib/di-runtime/activations`
4. `/run/di-runtime/activations`
5. `$XDG_RUNTIME_DIR/di-runtime/activations`
6. the temp directory

The choice is **reported**, with a `scope` of `HOST_WIDE` or `USER_OR_SESSION_SCOPED`,
because "the registry is somewhere only this user can see" is a materially weaker claim
than "the registry is host-wide" and the difference must be visible rather than implied.

## What it does not do

It is per host. Two machines each running a restored copy over a network share are
outside anything it can see, and it says so in its own description rather than implying a
guarantee it cannot make. Detecting that needs the identity root registered somewhere both
machines can reach, which is a 0.2.x design problem.

**Fencing is still the second line and still matters.** It catches exactly the case the
registry cannot: two writers the registry never saw. The writer-fencing tests therefore
construct their scenario with `claim_activation=False` and say why in the file header —
they are testing the layer underneath, and it has to keep working on its own.

## Interaction with fork and habitat migration

`fork activate` gives the child its own continuation id, so parent and child can both run
— that is what a fork is. `migrate-habitat` keeps the id and the state directory, so the
claim simply follows.

Both remain `DIRECT_ONLY` in the CLI routing table, now for a different and smaller
reason than in 0.1.7: they need exclusive access to the store, so no supervisor may be
holding it. The split-brain hazard that previously justified that marking is closed.
