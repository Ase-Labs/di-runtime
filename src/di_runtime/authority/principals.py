"""Who may ask for what, and how the operator proves it is the operator.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The operation contract table below is the single place that answers "may this caller
perform this operation". It is data, not scattered ``if`` statements, so that the answer
can be read, tested and audited in one sitting.

Two independent mechanisms keep the operator lane out of the individual's reach, and
they are independent on purpose:

1.  **The endpoint.** The operator lane is a different socket or pipe, whose access
    control excludes the runtime account. A check in code can be defeated by a bug in
    that code; an endpoint the account cannot open cannot be.
2.  **The operator token.** A random key in the protected directory, readable only by
    the operator account, used to sign every operator-lane request. This is what makes
    the separation demonstrable on a single-account development machine, where the
    endpoint permissions alone prove nothing.

Neither is sufficient alone. On a properly separated Windows habitat the endpoint is the
real boundary; the token is defence in depth and the thing the test suite can actually
exercise. The habitat report says which of the two is currently doing the work.
"""

from __future__ import annotations

import hmac
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from ..canonical import canonical_bytes, sha256_hex
from ..enums import Lane, Principal
from ..errors import OperatorAuthenticationError, PrincipalViolationError

OPERATOR_TOKEN_FILENAME: Final[str] = "operator.token"
OPERATOR_TOKEN_BYTES: Final[int] = 32


@dataclass(frozen=True, slots=True)
class OperationContract:
    """What one supervisor operation requires of its caller."""

    operation: str
    lane: Lane
    principal: Principal
    #: Credential scope the runtime lane must present. ``None`` means the operation is
    #: reachable before a credential exists, which is only ever true for PING and BOOT.
    scope: str | None
    rationale: str

    @property
    def requires_credential(self) -> bool:
        return self.scope is not None


def contract_table() -> dict[str, OperationContract]:
    """Build the operation contract table.

    Imported lazily inside the function so that :mod:`protocol` can import this module
    without a cycle.
    """

    from ..authority.credentials import (
        SCOPE_BACKUP,
        SCOPE_CHECKPOINT,
        SCOPE_EFFECT_REQUEST,
        SCOPE_PROPOSE_EXPANSION,
        SCOPE_STATE_READ,
        SCOPE_SUBDELEGATE,
    )
    from ..supervisor.protocol import Op

    runtime = Principal.RUNTIME_AUTONOMY
    operator = Principal.OPERATOR_CONTROL

    entries = [
        # -- reachable before a credential exists ---------------------------------
        OperationContract(
            Op.PING, Lane.RUNTIME, runtime, None,
            "Liveness. Reveals nothing and changes nothing.",
        ),
        OperationContract(
            Op.BOOT, Lane.RUNTIME, runtime, None,
            "The individual bringing itself up. Cannot force a takeover; that is an "
            "operator decision on the operator lane.",
        ),
        # -- the individual acting for itself -------------------------------------
        OperationContract(
            Op.SNAPSHOT, Lane.RUNTIME, runtime, SCOPE_STATE_READ,
            "Reading its own state.",
        ),
        OperationContract(
            Op.VERIFY, Lane.RUNTIME, runtime, SCOPE_STATE_READ,
            "Checking its own history.",
        ),
        OperationContract(
            Op.HISTORY, Lane.RUNTIME, runtime, SCOPE_STATE_READ,
            "Reading its own epochs.",
        ),
        OperationContract(
            Op.LEDGER_READ, Lane.RUNTIME, runtime, SCOPE_STATE_READ,
            "Reading its own biography.",
        ),
        OperationContract(
            Op.RECOVERY_SCAN, Lane.RUNTIME, runtime, SCOPE_STATE_READ,
            "Looking at what it woke up into.",
        ),
        OperationContract(
            Op.CREDENTIAL_STATUS, Lane.RUNTIME, runtime, SCOPE_STATE_READ,
            "Reading which of its own credentials are current.",
        ),
        OperationContract(
            Op.CLASSIFY_PENDING, Lane.RUNTIME, runtime, SCOPE_STATE_READ,
            "Seeing which of its actions are unresolved.",
        ),
        OperationContract(
            Op.AUTHORITY_STATUS, Lane.RUNTIME, runtime, SCOPE_STATE_READ,
            "Reading the envelope it was given, so it knows where it stands without "
            "having to discover the edges by hitting them.",
        ),
        OperationContract(
            Op.EXECUTE_EFFECT, Lane.RUNTIME, runtime, SCOPE_EFFECT_REQUEST,
            "Acting in the world. Fully autonomous inside the delegated envelope; no "
            "per-action approval, ever.",
        ),
        OperationContract(
            Op.RECONCILE_EFFECT, Lane.RUNTIME, runtime, SCOPE_EFFECT_REQUEST,
            "Establishing what actually happened, from evidence. An action whose "
            "strategy is MANUAL_RECONCILIATION_REQUIRED is not resolvable here.",
        ),
        OperationContract(
            Op.RENEW_LEASE, Lane.RUNTIME, runtime, SCOPE_EFFECT_REQUEST,
            "Keeping its own writer authority alive while it works.",
        ),
        OperationContract(
            Op.SELF_STOP, Lane.RUNTIME, runtime, SCOPE_EFFECT_REQUEST,
            "Ending its own epoch cleanly. The recorded actor is DI_SELF_STOP; the "
            "individual cannot label its own stop as an operator's.",
        ),
        OperationContract(
            Op.CHECKPOINT_CREATE, Lane.RUNTIME, runtime, SCOPE_CHECKPOINT,
            "Marking a position in its own history.",
        ),
        OperationContract(
            Op.CHECKPOINT_LIST, Lane.RUNTIME, runtime, SCOPE_STATE_READ, "Reading them.",
        ),
        OperationContract(
            Op.CHECKPOINT_VERIFY, Lane.RUNTIME, runtime, SCOPE_STATE_READ, "Checking them.",
        ),
        OperationContract(
            Op.BACKUP_CREATE, Lane.RUNTIME, runtime, SCOPE_BACKUP,
            "Taking a copy of itself. Never includes the signing key from this lane.",
        ),
        OperationContract(
            Op.BACKUP_LIST, Lane.RUNTIME, runtime, SCOPE_STATE_READ, "Reading them.",
        ),
        OperationContract(
            Op.SUBDELEGATE, Lane.RUNTIME, runtime, SCOPE_SUBDELEGATE,
            "Handing a narrower slice of its own authority to a tool or a helper. "
            "Narrowing only; a widening request becomes a proposal.",
        ),
        OperationContract(
            Op.PROPOSE_EXPANSION, Lane.RUNTIME, runtime, SCOPE_PROPOSE_EXPANSION,
            "Saying, on the record, that it needs something it was not given. This is "
            "the sanctioned alternative to working around the boundary.",
        ),
        OperationContract(
            Op.HABITAT_VERIFY, Lane.RUNTIME, runtime, SCOPE_STATE_READ,
            "Reading the habitat report. Cannot change any gate.",
        ),
        OperationContract(
            Op.UNDO_LIST, Lane.RUNTIME, runtime, SCOPE_STATE_READ,
            "Seeing which of its own destructive actions can still be taken back. An "
            "actor that knows which actions are recoverable can take those freely.",
        ),
        OperationContract(
            Op.UNDO_RESTORE, Lane.RUNTIME, runtime, SCOPE_EFFECT_REQUEST,
            "Putting back something it overwrote or deleted. Its own decision, inside "
            "its own envelope, with no human in the path.",
        ),
        # -- the operator ------------------------------------------------------------
        OperationContract(
            Op.OPERATOR_PING, Lane.OPERATOR, operator, None,
            "Liveness on the control lane, so the operator can tell the lane is up "
            "even while the runtime lane is busy.",
        ),
        OperationContract(
            Op.FORCE_TAKEOVER, Lane.OPERATOR, operator, None,
            "Taking writer authority from a holder believed gone. Only a human can "
            "know that the other process is really not coming back.",
        ),
        OperationContract(
            Op.SET_ROOT_POLICY, Lane.OPERATOR, operator, None,
            "Defining the envelope. The one lever the individual must never reach, "
            "because reaching it would make every other boundary advisory.",
        ),
        OperationContract(
            Op.DECIDE_PROPOSAL, Lane.OPERATOR, operator, None,
            "Answering an expansion proposal.",
        ),
        OperationContract(
            Op.REVOKE_AUTHORITY, Lane.OPERATOR, operator, None,
            "Withdrawing writer authority.",
        ),
        OperationContract(
            Op.SET_LIFECYCLE, Lane.OPERATOR, operator, None,
            "Pausing, holding or resuming. Must work without the individual's "
            "cooperation.",
        ),
        OperationContract(
            Op.OPERATOR_STOP, Lane.OPERATOR, operator, None,
            "Stopping the individual. Recorded as OPERATOR_STOP.",
        ),
        OperationContract(
            Op.SHUTDOWN, Lane.OPERATOR, operator, None,
            "Stopping the supervisor itself.",
        ),
        OperationContract(
            Op.MANUAL_RECONCILIATION, Lane.OPERATOR, operator, None,
            "Stating what happened when evidence cannot establish it. A judgement "
            "call, so it belongs to a person.",
        ),
        OperationContract(
            Op.BACKUP_CREATE_WITH_SECRETS, Lane.OPERATOR, operator, None,
            "Copying the signing key off the machine.",
        ),
        OperationContract(
            Op.OPERATOR_STATUS, Lane.OPERATOR, operator, None,
            "Reading everything, including open proposals.",
        ),
        OperationContract(
            Op.OPERATOR_BARRIER, Lane.OPERATOR, operator, None,
            "Emergency control. Stops new protected effects immediately, without waiting "
            "for the store executor, and can stop the supervisor outright. The one lever "
            "that must work when everything else is wedged.",
        ),
        OperationContract(
            Op.OPERATOR_INSPECT, Lane.OPERATOR, operator, None,
            "The full store-backed view: snapshot, authority, pending actions. Queued "
            "like any other store operation, because it reads the store.",
        ),
        OperationContract(
            Op.UNDO_PURGE, Lane.OPERATOR, operator, None,
            "Destroying the last copy of something the individual overwrote or deleted. "
            "The one genuinely irreversible operation in the effect subsystem, which is "
            "why the individual cannot perform it on itself.",
        ),
    ]
    return {entry.operation: entry for entry in entries}


_TABLE: dict[str, OperationContract] | None = None


def contract_for(operation: str) -> OperationContract:
    global _TABLE
    if _TABLE is None:
        _TABLE = contract_table()
    contract = _TABLE.get(operation)
    if contract is None:
        raise PrincipalViolationError(
            f"Operation {operation!r} has no principal contract, so no caller may perform it."
        )
    return contract


def operations_for_lane(lane: Lane) -> frozenset[str]:
    global _TABLE
    if _TABLE is None:
        _TABLE = contract_table()
    return frozenset(op for op, c in _TABLE.items() if c.lane is lane)


def require_lane(operation: str, lane: Lane) -> OperationContract:
    """Refuse an operation that arrived on the wrong endpoint.

    The refusal message deliberately explains where the lever lives and what the
    individual can do instead. A boundary that only says "no" teaches the thing behind
    it to look for another way round.
    """

    contract = contract_for(operation)
    if contract.lane is not lane:
        if contract.lane is Lane.OPERATOR:
            raise PrincipalViolationError(
                f"{operation} is an operator control operation and is not reachable from the "
                "runtime lane. This is not a capability limit: it is the separation that lets "
                "the operator stop, pause or revoke without the individual's cooperation. If "
                f"the individual needs a different authority envelope, {Op_PROPOSE} records "
                "that request on the record instead."
            )
        raise PrincipalViolationError(
            f"{operation} belongs to the runtime lane and was not offered on the operator lane."
        )
    return contract


Op_PROPOSE = "PROPOSE_EXPANSION"


# ---------------------------------------------------------------------------
# operator token
# ---------------------------------------------------------------------------


def operator_token_path(protected_dir: Path) -> Path:
    return Path(protected_dir) / OPERATOR_TOKEN_FILENAME


def ensure_operator_token(protected_dir: Path) -> bytes:
    """Load the operator token, creating it on first supervisor start.

    Created with owner-only permissions. On a habitat where the runtime runs as a
    different account this file is unreadable to it; on a single-account development
    machine it is not, and the habitat report says so rather than implying otherwise.
    """

    path = operator_token_path(protected_dir)
    if path.exists():
        data = path.read_bytes()
        if len(data) < OPERATOR_TOKEN_BYTES:
            raise OperatorAuthenticationError(
                f"Operator token at {path} is shorter than {OPERATOR_TOKEN_BYTES} bytes."
            )
        return data

    path.parent.mkdir(parents=True, exist_ok=True)
    data = secrets.token_bytes(OPERATOR_TOKEN_BYTES)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    if os.name != "nt":
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    return data


def sign_operator_request(
    token: bytes, *, operation: str, request_id: str, args: dict[str, Any]
) -> str:
    """Sign one operator request.

    The signature covers the operation and the arguments, not just the token, so a frame
    captured from the wire cannot be replayed as a different operation.
    """

    material = {
        "operation": operation,
        "request_id": request_id,
        "args_hash": sha256_hex(args),
    }
    return hmac.new(token, canonical_bytes(material), "sha256").hexdigest()


def verify_operator_request(
    token: bytes,
    *,
    operation: str,
    request_id: str,
    args: dict[str, Any],
    signature: str | None,
) -> None:
    if not signature:
        raise OperatorAuthenticationError(
            f"{operation} arrived on the operator lane without an operator signature."
        )
    expected = sign_operator_request(
        token, operation=operation, request_id=request_id, args=args
    )
    if not hmac.compare_digest(expected, str(signature)):
        raise OperatorAuthenticationError(
            f"{operation} did not authenticate as the operator. The signature does not match "
            "the operator token held in the protected directory."
        )


def token_fingerprint(token: bytes) -> str:
    """A public identifier for the operator token that does not reveal it."""

    import hashlib

    return sha256_hex(
        {"purpose": "di-operator-token-fingerprint", "digest": hashlib.sha256(token).hexdigest()}
    )
