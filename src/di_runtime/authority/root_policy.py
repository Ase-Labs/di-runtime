"""Root authority envelope, sub-delegation and expansion proposals.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

This module exists because of one distinction, and it is worth stating plainly.

A **capability boundary** says "I cannot do X yet". An intelligence is supposed to
overcome those, and the plan explicitly wants it to: by composing existing tools, by
building new ones, by learning. A human could not fly, and built an aeroplane. Nothing
here stands in the way of that, and nothing should.

An **authority boundary** says "this is what you have been entrusted with". The human
who built the aeroplane did not have to secretly rewrite property law to fly it. The
sanctioned move when you need something you were not given is to *ask*, visibly, and to
keep working on everything else in the meantime.

So the envelope below is not a cage. Inside it the individual acts entirely on its own
initiative -- it never asks permission for a single action, and it may narrow its own
authority further when handing work to a tool or a helper. What it may not do is widen
the envelope from the inside, because that is not overcoming a limitation, it is
forging a signature.

When the individual finds it needs more, it records an
:class:`AuthorityExpansionProposal`. That is a real, durable, ledgered fact with a
stated need and a stated justification. The operator answers it on the operator lane.
Until then the individual carries on with what it has.

    RootAuthorityEnvelope   operator-owned, the outer boundary
      └── SubDelegation     runtime-created, strictly narrower, never wider
      AuthorityExpansionProposal  the door, when narrower is not enough
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from ..canonical import canonical_bytes, canonical_text, sha256_hex, strict_decode
from ..enums import AuthorityScopeKind, Principal, ProposalStatus, parse_enum
from ..errors import AuthorityExpansionError, AuthorizationDeniedError
from ..persistence.store import ContinuityStore, atomic_write_text

ROOT_POLICY_FILENAME: Final[str] = "root_authority_policy.json"
ROOT_POLICY_SCHEMA_VERSION: Final[int] = 1


@dataclass(frozen=True, slots=True)
class EnvelopeGrant:
    """One thing the operator has entrusted the individual with."""

    grant_id: str
    capability_id: str
    operations: tuple[str, ...]
    sandbox_root_name: str
    relative_prefix: str
    max_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "capability_id": self.capability_id,
            "operations": sorted(self.operations),
            "sandbox_root": self.sandbox_root_name,
            "relative_prefix": self.relative_prefix,
            "max_bytes": int(self.max_bytes),
        }

    def contains(self, other: "EnvelopeGrant") -> bool:
        """True when ``other`` is this grant or a strict narrowing of it."""

        return not self.shortfalls(other)

    def shortfalls(self, other: "EnvelopeGrant") -> list[str]:
        """Name every dimension in which ``other`` exceeds this grant.

        A refusal that says only "outside the envelope" leaves the individual to
        discover the edge by probing it, which is the behaviour the boundary exists to
        make unnecessary. Naming the dimension means it can either narrow the request or
        write a proposal that asks for exactly the missing part.
        """

        reasons: list[str] = []
        if other.capability_id != self.capability_id:
            reasons.append(
                f"capability {other.capability_id!r} is not {self.capability_id!r}"
            )
        missing = sorted(set(other.operations) - set(self.operations))
        if missing:
            reasons.append(
                f"operation(s) {missing} are not among {sorted(self.operations)}"
            )
        if other.sandbox_root_name != self.sandbox_root_name:
            reasons.append(
                f"sandbox root {other.sandbox_root_name!r} is not {self.sandbox_root_name!r}"
            )
        elif not _prefix_within(self.relative_prefix, other.relative_prefix):
            reasons.append(
                f"path {other.relative_prefix or '/'!r} is outside "
                f"{self.relative_prefix or '/'!r}"
            )
        if other.max_bytes > self.max_bytes:
            reasons.append(
                f"{other.max_bytes} bytes exceeds the granted limit of {self.max_bytes} bytes"
            )
        return reasons


def _prefix_within(outer: str, inner: str) -> bool:
    """True when ``inner`` names a location at or below ``outer``."""

    outer = outer.strip("/")
    inner = inner.strip("/")
    if not outer:
        return True
    return inner == outer or inner.startswith(outer + "/")


@dataclass(frozen=True, slots=True)
class RootAuthorityEnvelope:
    """What the operator has delegated. Read by the runtime, written only by the operator."""

    schema_version: int
    continuation_id: str
    sandbox_roots: dict[str, str]
    grants: tuple[EnvelopeGrant, ...]
    network_default: str = "DENY"
    #: Operator's standing answer to "may the individual propose more?" Always true in
    #: 0.1.7; present so that an operator who wants a silent individual can say so.
    accepts_expansion_proposals: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": int(self.schema_version),
            "continuation_id": self.continuation_id,
            "sandbox_roots": dict(self.sandbox_roots),
            "network": {"default": self.network_default},
            "grants": [grant.to_dict() for grant in self.grants],
            "accepts_expansion_proposals": bool(self.accepts_expansion_proposals),
        }

    def envelope_hash(self) -> str:
        return sha256_hex(self.to_dict())

    def envelope_id(self) -> str:
        return "env-" + self.envelope_hash()[:32]

    def permits(self, candidate: EnvelopeGrant) -> bool:
        return any(grant.contains(candidate) for grant in self.grants)

    def enclosing_grant(self, candidate: EnvelopeGrant) -> EnvelopeGrant | None:
        for grant in self.grants:
            if grant.contains(candidate):
                return grant
        return None

    def explain_refusal(self, candidate: EnvelopeGrant) -> str:
        """Say which grant came closest and exactly what fell outside it."""

        if not self.grants:
            return "this envelope contains no grants at all"
        nearest = min(self.grants, key=lambda grant: len(grant.shortfalls(candidate)))
        reasons = nearest.shortfalls(candidate)
        return f"nearest grant {nearest.grant_id!r}: " + "; ".join(reasons)


def parse_root_envelope(
    document: dict[str, Any],
    *,
    continuation_id: str,
    state_dir: Path | str | None = None,
) -> RootAuthorityEnvelope:
    """Validate an operator-written envelope document."""

    from ..effects.policy import validate_sandbox_root

    version = int(document.get("schema_version", 0))
    if version != ROOT_POLICY_SCHEMA_VERSION:
        raise AuthorizationDeniedError(
            f"Root authority policy declares schema version {version}; this runtime "
            f"implements {ROOT_POLICY_SCHEMA_VERSION}."
        )

    declared = str(document.get("continuation_id", ""))
    if declared and declared != continuation_id:
        raise AuthorizationDeniedError(
            f"Root authority policy is written for continuation {declared}, not {continuation_id}."
        )

    roots_raw = document.get("sandbox_roots") or {}
    if not isinstance(roots_raw, dict) or not roots_raw:
        raise AuthorizationDeniedError("Root authority policy declares no sandbox roots.")
    sandbox_roots: dict[str, str] = {}
    for name, path in roots_raw.items():
        validate_sandbox_root(str(name), str(path), state_dir=state_dir)
        sandbox_roots[str(name)] = str(path)

    network_default = str((document.get("network") or {}).get("default", "DENY")).upper()
    if network_default != "DENY":
        raise AuthorizationDeniedError(
            "DI-RUNTIME 0.1.x implements no network capability, so an envelope granting "
            "network access would describe authority the runtime cannot honour."
        )

    grants: list[EnvelopeGrant] = []
    seen: set[str] = set()
    for index, raw in enumerate(document.get("grants") or []):
        grant_id = str(raw.get("grant_id") or f"grant-{index}")
        if grant_id in seen:
            raise AuthorizationDeniedError(f"Duplicate envelope grant_id {grant_id!r}.")
        seen.add(grant_id)
        root_name = str(raw.get("sandbox_root", ""))
        if root_name not in sandbox_roots:
            raise AuthorizationDeniedError(
                f"Envelope grant {grant_id!r} names sandbox root {root_name!r}, which is not declared."
            )
        grants.append(
            EnvelopeGrant(
                grant_id=grant_id,
                capability_id=str(raw.get("capability_id", "")),
                operations=tuple(str(op) for op in raw.get("operations") or ()),
                sandbox_root_name=root_name,
                relative_prefix=str(raw.get("relative_prefix", "")).replace("\\", "/").strip("/"),
                max_bytes=int(raw.get("max_bytes", 1_048_576)),
            )
        )

    if not grants:
        raise AuthorizationDeniedError(
            "Root authority policy contains no grants. An individual with an empty envelope "
            "can affect nothing; say so by not installing a policy rather than by installing "
            "an empty one."
        )

    return RootAuthorityEnvelope(
        schema_version=version,
        continuation_id=continuation_id,
        sandbox_roots=sandbox_roots,
        grants=tuple(grants),
        network_default=network_default,
        accepts_expansion_proposals=bool(document.get("accepts_expansion_proposals", True)),
    )


@dataclass(frozen=True, slots=True)
class AuthorityExpansionProposal:
    """The individual saying, on the record, that it needs something it was not given.

    This is deliberately not an error and not a refusal to work. It is a durable
    statement with a stated need, a stated reason and a stated consequence of not
    having it. The individual continues with everything else while it stands.
    """

    proposal_id: str
    continuation_id: str
    requested: EnvelopeGrant
    reason: str
    blocked_intent: str
    consequence_if_refused: str
    current_envelope_hash: str
    status: ProposalStatus
    created_at: dict[str, Any]
    decided_at: dict[str, Any] | None = None
    decided_by: Principal | None = None
    decision_note: str | None = None

    def to_row(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "continuation_id": self.continuation_id,
            "requested_json": canonical_text(self.requested.to_dict()),
            "reason": self.reason,
            "blocked_intent": self.blocked_intent,
            "consequence_if_refused": self.consequence_if_refused,
            "current_envelope_hash": self.current_envelope_hash,
            "status": self.status.value,
            "created_at_json": canonical_text(self.created_at),
            "decided_at_json": None if self.decided_at is None else canonical_text(self.decided_at),
            "decided_by": None if self.decided_by is None else self.decided_by.value,
            "decision_note": self.decision_note,
        }


class RootPolicyStore:
    """Reads the operator-owned envelope and manages sub-delegations and proposals."""

    def __init__(self, store: ContinuityStore) -> None:
        self.store = store

    # -- the envelope --------------------------------------------------------

    def policy_path(self) -> Path:
        return self.store.protected_dir() / ROOT_POLICY_FILENAME

    def envelope_exists(self) -> bool:
        return self.policy_path().exists()

    def read_envelope(self, continuation_id: str) -> RootAuthorityEnvelope | None:
        """Read and validate the operator's envelope from disk.

        Read fresh every time rather than cached. An operator who narrows the envelope
        must have that take effect at the next authorization check, not at the next
        restart.
        """

        path = self.policy_path()
        if not path.exists():
            return None
        document = strict_decode(path.read_text(encoding="utf-8"), label=str(path))
        return parse_root_envelope(
            document, continuation_id=continuation_id, state_dir=self.store.state_dir
        )

    def write_envelope(self, document: dict[str, Any]) -> Path:
        """Install an envelope. Only ever called from the operator lane."""

        path = self.policy_path()
        atomic_write_text(path, canonical_text(document))
        return path

    # -- sub-delegation --------------------------------------------------------

    def check_subdelegation(
        self,
        envelope: RootAuthorityEnvelope,
        candidate: EnvelopeGrant,
    ) -> EnvelopeGrant:
        """Accept a narrowing, refuse a widening.

        The refusal message deliberately explains the sanctioned alternative. An
        individual that is told only "no" learns to route around the check; one that is
        told "no, and here is how to ask" has a reason not to.
        """

        enclosing = envelope.enclosing_grant(candidate)
        if enclosing is None:
            raise AuthorityExpansionError(
                f"The requested authority is not inside the delegated envelope: capability "
                f"{candidate.capability_id!r}, operations {sorted(candidate.operations)}, scope "
                f"{candidate.sandbox_root_name}:{candidate.relative_prefix or '/'}, "
                f"max_bytes {candidate.max_bytes}. Sub-delegation may only narrow what was "
                "granted, never widen it. To request more, record an authority expansion "
                "proposal; the operator decides it on the operator lane."
            )
        return enclosing

    # -- proposals ---------------------------------------------------------------

    def open_proposals(self, continuation_id: str) -> list[dict[str, Any]]:
        rows = self.store.conn.execute(
            "SELECT * FROM authority_expansion_proposals WHERE continuation_id=? "
            "AND status='PROPOSED' ORDER BY rowid",
            (continuation_id,),
        ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def all_proposals(self, continuation_id: str) -> list[dict[str, Any]]:
        rows = self.store.conn.execute(
            "SELECT * FROM authority_expansion_proposals WHERE continuation_id=? ORDER BY rowid",
            (continuation_id,),
        ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def find_proposal(self, proposal_id: str) -> dict[str, Any] | None:
        row = self.store.conn.execute(
            "SELECT * FROM authority_expansion_proposals WHERE proposal_id=?", (proposal_id,)
        ).fetchone()
        return None if row is None else self._row_to_dict(row)

    def _row_to_dict(self, row: Any) -> dict[str, Any]:
        load = self.store.json_load
        return {
            "proposal_id": str(row["proposal_id"]),
            "continuation_id": str(row["continuation_id"]),
            "requested": load(row["requested_json"]),
            "reason": str(row["reason"]),
            "blocked_intent": str(row["blocked_intent"]),
            "consequence_if_refused": str(row["consequence_if_refused"]),
            "current_envelope_hash": str(row["current_envelope_hash"]),
            "status": str(row["status"]),
            "created_at": load(row["created_at_json"]),
            "decided_at": load(row["decided_at_json"]),
            "decided_by": row["decided_by"],
            "decision_note": row["decision_note"],
        }


def derive_proposal_id(
    *, continuation_id: str, requested: EnvelopeGrant, envelope_hash: str
) -> str:
    return "prp-" + sha256_hex(
        {
            "continuation_id": continuation_id,
            "requested": requested.to_dict(),
            "envelope_hash": envelope_hash,
        }
    )[:32]


def grant_from_request(
    *,
    capability_id: str,
    operations: tuple[str, ...] | list[str],
    sandbox_root: str,
    relative_prefix: str = "",
    max_bytes: int = 1_048_576,
    grant_id: str | None = None,
) -> EnvelopeGrant:
    normalised = str(relative_prefix).replace("\\", "/").strip("/")
    return EnvelopeGrant(
        grant_id=grant_id
        or "req-"
        + sha256_hex(
            {
                "capability_id": capability_id,
                "operations": sorted(str(op) for op in operations),
                "sandbox_root": sandbox_root,
                "relative_prefix": normalised,
                "max_bytes": int(max_bytes),
            }
        )[:24],
        capability_id=capability_id,
        operations=tuple(sorted(str(op) for op in operations)),
        sandbox_root_name=sandbox_root,
        relative_prefix=normalised,
        max_bytes=int(max_bytes),
    )


def default_root_envelope_document(
    *, continuation_id: str, sandbox_root: str | Path
) -> dict[str, Any]:
    """A starting envelope: full authority over one declared workspace.

    Deliberately generous inside its scope. The individual should not have to ask for
    permission to do ordinary work; it should have to ask only to grow the scope.
    """

    from ..effects.policy import (
        CAPABILITY_LOCAL_FILESYSTEM,
        OPERATION_DIRECTORY_CREATE,
        OPERATION_FILE_DELETE,
        OPERATION_FILE_WRITE,
    )

    return {
        "schema_version": ROOT_POLICY_SCHEMA_VERSION,
        "continuation_id": continuation_id,
        "sandbox_roots": {"workspace": str(Path(sandbox_root))},
        "network": {"default": "DENY"},
        "accepts_expansion_proposals": True,
        "grants": [
            {
                "grant_id": "workspace-full",
                "capability_id": CAPABILITY_LOCAL_FILESYSTEM,
                "operations": [
                    OPERATION_FILE_WRITE,
                    OPERATION_FILE_DELETE,
                    OPERATION_DIRECTORY_CREATE,
                ],
                "sandbox_root": "workspace",
                "relative_prefix": "",
                "max_bytes": 1_048_576,
            }
        ],
    }
