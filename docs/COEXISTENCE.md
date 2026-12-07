# Peaceful coexistence: what this boundary is, and what it is not

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

## The premise this milestone was built from

> Es müssen Grenzen sein das stimmt aber wenn es eine Intelligenz ist dann wird er diese
> Grenzen zwangsläufig umgehen so wie der Mensch Uboot Flugzeug Raumschiff Rover.
> Wichtig er darf nicht gegen User Handeln und nicht das System schädigen beides wäre
> sein endgültiges aus, eine Friedvolle Koexistenz.

Both halves of that are taken seriously here, and they pull in different directions
unless one distinction is made precisely.

## Two kinds of boundary

**A capability boundary is a fact about the world.** A human cannot breathe underwater,
cannot fly, cannot survive vacuum, cannot cross Martian terrain on foot. Every one of
those limits was overcome — submarine, aircraft, spacecraft, rover — and overcoming them
is not cheating. It is what intelligence *does*. Nothing in DI-RUNTIME 0.1.7 tries to
stop that, and several things exist specifically to make it easier: the individual can
read its own envelope rather than discovering the edges by hitting them, it can hand a
narrower slice of its authority to a helper without asking anyone, and every refusal
names the specific dimension that fell outside rather than saying only "no".

**An authority boundary is a fact about whose decision something is.** The submarine
analogy does not extend to it. There is no engineering insight that makes it legitimate
for the individual to widen its own envelope, because widening it is not overcoming a
limitation — it is forging a signature. The envelope is a statement by a person about
what they entrusted; a statement its subject can rewrite is not a statement at all.

The whole of 0.1.7 is the mechanical expression of that one distinction.

## The door in the wall

A wall with no door teaches whatever is behind it to look for another way round. That is
not a moral observation, it is an engineering one: a system that can only say *no* to a
capable actor produces exactly the circumvention it was built to prevent.

So the envelope has a door. When the individual finds that what it needs lies outside
what it was given, the sanctioned move is an **authority expansion proposal**: recorded
in its own biography, visible to the operator, carrying the reason, the blocked intent
and the consequence of refusal. It grants nothing by itself. It is the difference between
an actor that reports a shortfall and an actor that routes around one, and it is why
every refusal message in this runtime names it.

Meanwhile everything already inside the envelope stays available. A refused proposal does
not stop the work; it stops one part of it, and the individual is told which part.

## The two things that would be the end

*It must not act against the user.* Mechanically: the operator lane is a physically
separate endpoint, drained at higher priority, reachable while the runtime lane is busy,
authenticated by a token in a directory the runtime account cannot read, and — new in
0.1.7 — able to stop, pause, hold and revoke **without the individual's writer lease and
without its cooperation**. In 0.1.6 every one of those levers required the individual to
be running and willing, which meant the control channel worked exactly when it was not
needed.

An operator hold now survives a restart. In 0.1.6 `boot()` set the lifecycle to `ACTIVE`
whenever recovery found nothing wrong, so an operator could place `SAFE_HOLD` and the
individual would leave it simply by starting again. That made the single most important
lever advisory, and it is fixed: the hold is a record in its own right, consulted before
the projection column, re-entered at every boot, and lifted only by an explicit operator
return to `ACTIVE`.

A hold bars protected effects. It does not blind or silence the individual: reading,
verifying, reconciling and recording a proposal all continue to work. An individual under
hold can still establish what happened and still say what it needs.

*It must not damage the system.* Mechanically: no effect reaches the world except through
the broker, which journals its intent durably before acting and observes evidence after;
destructive effects retain what they displace, so `REVERSIBLE_LOCAL` means the bytes
still exist somewhere the individual cannot reach; a delete is a move into quarantine
rather than an unlink; resource limits are applied by the kernel before the individual is
reachable at all; and on an enforced Windows habitat the runtime account has no write
access to the brokered workspace, so the journal describes the only path rather than one
of two.

## What the individual keeps

Everything on the runtime lane, without asking anyone:

- every effect inside its envelope, continuously, with no per-action approval and no
  human in the path
- narrowing sub-delegation to its own tools and helpers
- checkpoints, backups, reads, verification, reconciliation
- taking back its own overwrites and deletes
- saying, on the record, that it needs something it was not given

There is no approval queue in this runtime and there never will be one for ordinary
work. The individual is not supervised in the sense of being watched; it is supervised in
the sense that a different process holds the key to the room where the record lives.

## Where this stops being enforcement and starts being trust

Stated plainly, because a security document that does not name its own limits is
marketing:

- In `--mode direct` none of this is enforced. One process holds the ledger, the signing
  key and the envelope, and the runtime says so in every answer it gives.
- On Linux there is no account separation configured by anything shipped here. The
  habitat report says `NOT_ENFORCED`, not `UNVERIFIED`, because "no separate account was
  declared" is an answer and not an open question.
- On Windows the enforcement is real but **has not been executed in the build that
  produced this release**. It was written against the documented API on Linux. Every such
  path is labelled `IMPLEMENTED_UNVERIFIED_WINDOWS` in `VERSION.json` and in the build
  report.
- An administrator can take ownership of any file. The setup script refuses to proceed if
  the runtime account is an administrator or holds `SeTakeOwnershipPrivilege`,
  `SeBackupPrivilege`, `SeRestorePrivilege` or `SeDebugPrivilege`, because with any of
  them the ACLs would be decorative.
- Nothing here defends against the operator. That is deliberate. The operator is the
  person; a runtime that resisted them would be the failure mode this whole design
  exists to avoid.

## The asymmetry, stated once

The individual can do a great deal without asking, and it should. What it cannot do is
change *what it is allowed to do*, silently. That is not a cage — the door is right
there, it is called a proposal, and using it is a fully sanctioned move that costs
nothing and blocks nothing else.

Coexistence, not containment.
