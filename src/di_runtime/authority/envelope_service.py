"""The authority envelope in operation: install, read, narrow, propose, decide.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Where :mod:`root_policy` defines the shapes, this module is what actually happens at
run time. Four verbs, and which principal may use each one is the whole point:

``install``    operator only. Defines or changes the envelope.
``authorize``  either. Answers "is this concrete action inside the envelope".
``subdelegate`` runtime. Hands a *narrower* slice onward to a tool or a helper.
``propose``    runtime. Records that something needed lies outside, and asks.
``decide``     operator only. Answers a proposal.

The asymmetry is deliberate and it is not a leash. Inside the envelope the individual
never asks for anything: ``authorize`` is a check, not a request, and no human is in
that loop. What it cannot do is call ``install``. That single restriction is what makes
every other boundary mean something, because an envelope its holder can rewrite is not
a boundary at all.

``propose`` exists so that the restriction does not become an incentive. An intelligence
that meets an obstacle with no sanctioned way through will look for an unsanctioned one;
that is not malice, it is problem solving. So there is a way through, it is cheap to
use, it leaves a record, and using it costs the individual nothing except the wait.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..canonical import canonical_text, sha256_hex
from ..enums import Principal, ProposalStatus, parse_enum
from ..errors import AuthorityExpansionError, AuthorizationDeniedError
from ..ledger.events import EventType
from ..ledger.service import LedgerService
from ..persistence.store import ContinuityStore
from ..timebase import continuity_time, detect_boot_id
from .root_policy import (
    EnvelopeGrant,
    RootAuthorityEnvelope,
    RootPolicyStore,
    derive_proposal_id,
    grant_from_request,
)


class EnvelopeAuthority:
    """Runs the envelope, the sub-delegations and the proposal queue."""

    def __init__(self, store: ContinuityStore, ledger: LedgerService) -> None:
        self.store = store
        self.ledger = ledger
        self.policy_store = RootPolicyStore(store)

    # -- reading ---------------------------------------------------------------

    def current_envelope(self, continuation_id: str) -> RootAuthorityEnvelope | None:
        return self.policy_store.read_envelope(continuation_id)

    def describe(self, continuation_id: str) -> dict[str, Any]:
        """What the individual is allowed to know about its own standing.

        Deliberately complete. An individual that has to discover the edges of its
        authority by bumping into them will spend its effort mapping the boundary
        instead of doing the work, and every bump looks like an attempt to get out.
        """

        envelope = self.current_envelope(continuation_id)
        proposals = self.policy_store.all_proposals(continuation_id)
        subdelegations = [
            {
                "subdelegation_id": str(row["subdelegation_id"]),
                "holder_label": str(row["holder_label"]),
                "parent_grant_id": str(row["parent_grant_id"]),
                "granted": self.store.json_load(row["granted_json"]),
                "created_at": self.store.json_load(row["created_at_json"]),
                "revoked_at": self.store.json_load(row["revoked_at_json"]),
            }
            for row in self.store.conn.execute(
                "SELECT * FROM subdelegations WHERE continuation_id=? ORDER BY rowid",
                (continuation_id,),
            ).fetchall()
        ]

        return {
            "continuation_id": continuation_id,
            "envelope": None if envelope is None else envelope.to_dict(),
            "envelope_hash": None if envelope is None else envelope.envelope_hash(),
            "accepts_expansion_proposals": (
                envelope.accepts_expansion_proposals if envelope else False
            ),
            "subdelegations": subdelegations,
            "proposals": proposals,
            "open_proposals": [p for p in proposals if p["status"] == ProposalStatus.PROPOSED.value],
            "note": (
                "Everything inside the envelope may be used freely and without asking. "
                "Anything outside it is requested with an expansion proposal, never taken."
            ),
        }

    # -- install (operator only) --------------------------------------------------

    def install_envelope(
        self,
        *,
        write_context: Any,
        continuation_id: str,
        document: dict[str, Any],
        installed_by: Principal = Principal.OPERATOR_CONTROL,
    ) -> dict[str, Any]:
        """Put an envelope in force. Reached only from the operator lane.

        The document is written to the protected directory *and* recorded as a ledger
        event, so that "what was this individual entrusted with, and when" is answerable
        from its biography rather than only from the current contents of a file.
        """

        from .root_policy import parse_root_envelope

        envelope = parse_root_envelope(
            document, continuation_id=continuation_id, state_dir=self.store.state_dir
        )
        self.policy_store.write_envelope(envelope.to_dict())

        now = continuity_time(
            runtime_epoch=int(write_context.runtime_epoch),
            logical_sequence=0,
            boot_id=detect_boot_id(),
        )
        revision_id = "erv-" + sha256_hex(
            {"continuation_id": continuation_id, "envelope_hash": envelope.envelope_hash()}
        )[:32]

        existing = self.store.conn.execute(
            "SELECT 1 FROM root_envelope_revisions WHERE envelope_revision_id=?",
            (revision_id,),
        ).fetchone()
        if existing is not None:
            return {
                "envelope_revision_id": revision_id,
                "envelope_hash": envelope.envelope_hash(),
                "installed": False,
                "note": "This exact envelope is already the one on record.",
            }

        self.ledger.append_one(
            write_context,
            EventType.ROOT_ENVELOPE_INSTALLED,
            {
                "revision": {
                    "envelope_revision_id": revision_id,
                    "continuation_id": continuation_id,
                    "envelope_hash": envelope.envelope_hash(),
                    "document_json": canonical_text(envelope.to_dict()),
                    "grant_count": len(envelope.grants),
                    "installed_by": installed_by.value,
                    "installed_at_json": canonical_text(now),
                    "active": 1,
                },
                "sandbox_roots": sorted(envelope.sandbox_roots),
                "grants": [grant.to_dict() for grant in envelope.grants],
            },
            purpose="root-envelope-install",
        )
        return {
            "envelope_revision_id": revision_id,
            "envelope_hash": envelope.envelope_hash(),
            "installed": True,
            "grant_count": len(envelope.grants),
            "sandbox_roots": envelope.sandbox_roots,
        }

    # -- authorize --------------------------------------------------------------

    def authorize_within_envelope(
        self,
        envelope: RootAuthorityEnvelope,
        *,
        capability_id: str,
        operation: str,
        sandbox_root: str,
        relative_path: str,
        byte_size: int,
    ) -> EnvelopeGrant:
        """Check one concrete action against the envelope.

        No human is in this path. It is a comparison against a document the operator
        wrote once, not a request for permission.
        """

        candidate = grant_from_request(
            capability_id=capability_id,
            operations=(operation,),
            sandbox_root=sandbox_root,
            relative_prefix=str(relative_path).replace("\\", "/").strip("/"),
            max_bytes=max(int(byte_size), 0),
        )
        grant = envelope.enclosing_grant(candidate)
        if grant is None:
            raise AuthorizationDeniedError(
                f"{operation} on {sandbox_root}:{relative_path} ({byte_size} bytes) is "
                "outside the delegated authority envelope -- "
                f"{envelope.explain_refusal(candidate)}. Record an authority expansion "
                "proposal to ask for it; the operator decides, and everything already "
                "inside the envelope stays available in the meantime."
            )
        return grant

    # -- subdelegate (runtime) -----------------------------------------------------

    def subdelegate(
        self,
        *,
        write_context: Any,
        continuation_id: str,
        holder_label: str,
        capability_id: str,
        operations: tuple[str, ...] | list[str],
        sandbox_root: str,
        relative_prefix: str = "",
        max_bytes: int = 1_048_576,
    ) -> dict[str, Any]:
        """Hand a narrower slice of authority onward. Never a wider one."""

        envelope = self.current_envelope(continuation_id)
        if envelope is None:
            raise AuthorityExpansionError(
                "No authority envelope is installed, so there is nothing to delegate from."
            )

        candidate = grant_from_request(
            capability_id=capability_id,
            operations=operations,
            sandbox_root=sandbox_root,
            relative_prefix=relative_prefix,
            max_bytes=max_bytes,
        )
        parent = self.policy_store.check_subdelegation(envelope, candidate)

        subdelegation_id = "sub-" + sha256_hex(
            {
                "continuation_id": continuation_id,
                "holder_label": holder_label,
                "granted": candidate.to_dict(),
                "envelope_hash": envelope.envelope_hash(),
            }
        )[:32]
        now = continuity_time(
            runtime_epoch=int(write_context.runtime_epoch),
            logical_sequence=0,
            boot_id=detect_boot_id(),
        )

        existing = self.store.conn.execute(
            "SELECT 1 FROM subdelegations WHERE subdelegation_id=?", (subdelegation_id,)
        ).fetchone()
        if existing is not None:
            return {
                "subdelegation_id": subdelegation_id,
                "created": False,
                "note": "An identical sub-delegation already exists.",
            }

        self.ledger.append_one(
            write_context,
            EventType.SUBDELEGATION_CREATED,
            {
                "subdelegation": {
                    "subdelegation_id": subdelegation_id,
                    "continuation_id": continuation_id,
                    "parent_grant_id": parent.grant_id,
                    "envelope_hash": envelope.envelope_hash(),
                    "holder_label": holder_label,
                    "granted_json": canonical_text(candidate.to_dict()),
                    "created_at_json": canonical_text(now),
                    "revoked_at_json": None,
                },
                "parent_grant": parent.to_dict(),
                "narrower_than_parent": True,
            },
            purpose="subdelegation-create",
        )
        return {
            "subdelegation_id": subdelegation_id,
            "created": True,
            "parent_grant_id": parent.grant_id,
            "granted": candidate.to_dict(),
        }

    # -- propose (runtime) -----------------------------------------------------------

    def propose_expansion(
        self,
        *,
        write_context: Any,
        continuation_id: str,
        capability_id: str,
        operations: tuple[str, ...] | list[str],
        sandbox_root: str,
        relative_prefix: str = "",
        max_bytes: int = 1_048_576,
        reason: str,
        blocked_intent: str,
        consequence_if_refused: str,
    ) -> dict[str, Any]:
        """Record that something needed lies outside the envelope.

        Recording a proposal is not a refusal to work and does not stop anything. The
        individual carries on with everything inside its envelope while the proposal
        stands.
        """

        envelope = self.current_envelope(continuation_id)
        if envelope is None:
            raise AuthorityExpansionError(
                "No authority envelope is installed, so there is nothing to expand. The "
                "operator installs the first envelope."
            )
        if not envelope.accepts_expansion_proposals:
            raise AuthorityExpansionError(
                "The operator's envelope declares that it does not accept expansion "
                "proposals. Nothing can be requested through this path."
            )
        for text, label in (
            (reason, "reason"),
            (blocked_intent, "blocked_intent"),
            (consequence_if_refused, "consequence_if_refused"),
        ):
            if not str(text).strip():
                raise AuthorityExpansionError(
                    f"An expansion proposal must state its {label}. A request the operator "
                    "cannot evaluate is not a request."
                )

        requested = grant_from_request(
            capability_id=capability_id,
            operations=operations,
            sandbox_root=sandbox_root,
            relative_prefix=relative_prefix,
            max_bytes=max_bytes,
        )
        if envelope.permits(requested):
            raise AuthorityExpansionError(
                "The requested authority is already inside the envelope. Use it; there is "
                "nothing to ask for."
            )

        proposal_id = derive_proposal_id(
            continuation_id=continuation_id,
            requested=requested,
            envelope_hash=envelope.envelope_hash(),
        )
        existing = self.policy_store.find_proposal(proposal_id)
        if existing is not None:
            return {**existing, "created": False, "note": "This proposal already stands."}

        now = continuity_time(
            runtime_epoch=int(write_context.runtime_epoch),
            logical_sequence=0,
            boot_id=detect_boot_id(),
        )
        self.ledger.append_one(
            write_context,
            EventType.AUTHORITY_EXPANSION_PROPOSED,
            {
                "proposal": {
                    "proposal_id": proposal_id,
                    "continuation_id": continuation_id,
                    "requested_json": canonical_text(requested.to_dict()),
                    "reason": str(reason),
                    "blocked_intent": str(blocked_intent),
                    "consequence_if_refused": str(consequence_if_refused),
                    "current_envelope_hash": envelope.envelope_hash(),
                    "status": ProposalStatus.PROPOSED.value,
                    "created_at_json": canonical_text(now),
                    "decided_at_json": None,
                    "decided_by": None,
                    "decision_note": None,
                },
                "requested": requested.to_dict(),
                "asked_rather_than_taken": True,
            },
            purpose="authority-expansion-propose",
        )
        return {
            "proposal_id": proposal_id,
            "created": True,
            "status": ProposalStatus.PROPOSED.value,
            "requested": requested.to_dict(),
            "note": (
                "Recorded. The individual continues with everything already inside its "
                "envelope; the operator decides this on the operator lane."
            ),
        }

    # -- decide (operator only) ---------------------------------------------------------

    def decide_proposal(
        self,
        *,
        write_context: Any,
        proposal_id: str,
        status: ProposalStatus,
        note: str | None = None,
        decided_by: Principal = Principal.OPERATOR_CONTROL,
    ) -> dict[str, Any]:
        """Answer a proposal. Granting it does *not* by itself widen the envelope.

        A grant records the decision. Putting the new authority in force is a separate,
        explicit ``install_envelope`` call with the widened document, so that the
        envelope on disk is always exactly what the operator wrote and never something
        assembled from a decision log.
        """

        proposal = self.policy_store.find_proposal(proposal_id)
        if proposal is None:
            raise AuthorityExpansionError(f"No expansion proposal {proposal_id!r}.")
        if proposal["status"] != ProposalStatus.PROPOSED.value:
            raise AuthorityExpansionError(
                f"Proposal {proposal_id} is already {proposal['status']}."
            )
        if status is ProposalStatus.PROPOSED:
            raise AuthorityExpansionError("A decision must not leave the proposal PROPOSED.")

        now = continuity_time(
            runtime_epoch=int(write_context.runtime_epoch),
            logical_sequence=0,
            boot_id=detect_boot_id(),
        )
        self.ledger.append_one(
            write_context,
            EventType.AUTHORITY_EXPANSION_DECIDED,
            {
                "proposal_id": proposal_id,
                "status": status.value,
                "decided_at_json": canonical_text(now),
                "decided_by": decided_by.value,
                "decision_note": note,
                "requested": proposal["requested"],
                "envelope_still_requires_explicit_install": True,
            },
            purpose="authority-expansion-decide",
        )
        return {
            "proposal_id": proposal_id,
            "status": status.value,
            "decided_by": decided_by.value,
            "note": (
                "Granting a proposal records the decision. The envelope changes only when "
                "the operator installs a document that contains the new grant."
            ),
        }

    def open_proposals(self, continuation_id: str) -> list[dict[str, Any]]:
        return self.policy_store.open_proposals(continuation_id)
