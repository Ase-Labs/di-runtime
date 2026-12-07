# Architecture Baseline

Copyright © 2026 Ahmet Ase. Licensed under the MIT License (see LICENSE).

This runtime is implemented against:

- **Architecture:** DI-SPEC v0.6.1 — Causal Development Specification Integrity
- **Plan:** DI Master Project Plan for Works, WORKS-PLAN 1.0
- **Predecessor runtime:** DI-RUNTIME 0.1.0 — Immutable Identity + Continuation
- **This release:** DI-RUNTIME 0.1.6, completing the 0.1.x family

The package does not silently advance the architecture version. A later runtime
milestone must preserve the identity produced here or provide an explicit migration,
exactly as this release does for 0.1.0.

## Trust partition

**Trusted Computing Base**

- `canonical.py` — DI-CANONICAL-JSON-1, the basis of every hash
- `ledger/` — the canonical ledger and its verification
- `persistence/` — the protected store and its schema
- `authority/` — writer leases, credentials, attestation
- `effects/policy.py` — the capability policy broker
- `effects/broker.py` — the effect broker and its journal
- `supervisor/` — the trusted supervisor process
- the root secret in `protected/root_secret.key`

**Untrusted or semi-trusted**

Everything else, including anything a later milestone adds: LLMs, prompts, generated
code, downloaded tools, external documents, helpers and arbitrary Python executed by the
individual. None of them exists in 0.1.x.

The required property is that a hallucination or a bug must not be sufficient to alter
`IdentityRoot`, forge ledger history, grant a permission, expose a root secret or
overwrite protected kernel policy. In 0.1.x that is enforced by SQLite triggers, by
writer fencing, by HMAC credentials, by the capability policy and, once the setup script
has run, by Windows ACLs.

## Microkernel discipline

The kernel stays small and non-intelligent. It enforces identity, persistence,
authority, effect boundaries and recovery. It does not choose life goals, and it holds
no reward, no utility scalar, no hunger, no survival score and no personality value.
Nothing in this release introduces one.
