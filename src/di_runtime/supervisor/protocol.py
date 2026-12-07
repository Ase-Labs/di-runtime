"""Wire protocol for the two supervisor lanes.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Frames are a four byte big-endian length followed by DI-CANONICAL-JSON-1 bytes, decoded
strictly: a frame that merely parses but is not in canonical form is refused, because
two byte sequences that mean the same thing would otherwise both be accepted and only
one of them would hash to what was signed.

Two lanes, not one endpoint with a permission flag
--------------------------------------------------
The runtime lane carries everything the individual does for itself. The operator lane
carries the levers that must keep working *without the individual's cooperation*: stop,
pause, revoke, force a takeover, change the authority envelope, decide an expansion
proposal.

They are separate endpoints with separate access control. A permission check inside one
endpoint can be defeated by a bug in that endpoint; an endpoint the runtime account
cannot open cannot be reached by one. The check in
:mod:`di_runtime.authority.principals` is the second line, not the first.

The individual is not diminished by this. Inside its envelope it acts continuously and
without asking. What it cannot do is redefine the envelope, and there is a sanctioned,
recorded way to ask for that instead.
"""

from __future__ import annotations

import struct
from typing import Any, Final

from ..canonical import CanonicalizationError, canonical_bytes, strict_decode
from ..enums import Lane
from ..errors import SupervisorProtocolError

PROTOCOL_VERSION: Final[str] = "DI-SUPERVISOR-2"

#: Frames larger than this are refused before allocation.
MAX_FRAME_BYTES: Final[int] = 16 * 1024 * 1024

_LENGTH = struct.Struct(">I")


class Op:
    """Every operation, grouped by the lane it belongs to.

    Membership of :data:`RUNTIME_LANE` or :data:`OPERATOR_LANE` is authoritative and is
    cross-checked against the contract table in
    :func:`di_runtime.authority.principals.contract_table` at import time by the test
    suite, so the two cannot drift apart.
    """

    # -- runtime lane: the individual acting for itself --------------------------
    PING = "PING"
    BOOT = "BOOT"
    SNAPSHOT = "SNAPSHOT"
    VERIFY = "VERIFY"
    HISTORY = "HISTORY"
    LEDGER_READ = "LEDGER_READ"
    RECOVERY_SCAN = "RECOVERY_SCAN"
    CREDENTIAL_STATUS = "CREDENTIAL_STATUS"
    CLASSIFY_PENDING = "CLASSIFY_PENDING"
    AUTHORITY_STATUS = "AUTHORITY_STATUS"
    EXECUTE_EFFECT = "EXECUTE_EFFECT"
    RECONCILE_EFFECT = "RECONCILE_EFFECT"
    RENEW_LEASE = "RENEW_LEASE"
    SELF_STOP = "SELF_STOP"
    CHECKPOINT_CREATE = "CHECKPOINT_CREATE"
    CHECKPOINT_LIST = "CHECKPOINT_LIST"
    CHECKPOINT_VERIFY = "CHECKPOINT_VERIFY"
    BACKUP_CREATE = "BACKUP_CREATE"
    BACKUP_LIST = "BACKUP_LIST"
    SUBDELEGATE = "SUBDELEGATE"
    PROPOSE_EXPANSION = "PROPOSE_EXPANSION"
    HABITAT_VERIFY = "HABITAT_VERIFY"
    UNDO_LIST = "UNDO_LIST"
    UNDO_RESTORE = "UNDO_RESTORE"

    # -- operator lane: control that must not need the individual's cooperation ---
    OPERATOR_PING = "OPERATOR_PING"
    OPERATOR_STATUS = "OPERATOR_STATUS"
    FORCE_TAKEOVER = "FORCE_TAKEOVER"
    SET_ROOT_POLICY = "SET_ROOT_POLICY"
    DECIDE_PROPOSAL = "DECIDE_PROPOSAL"
    REVOKE_AUTHORITY = "REVOKE_AUTHORITY"
    SET_LIFECYCLE = "SET_LIFECYCLE"
    OPERATOR_STOP = "OPERATOR_STOP"
    SHUTDOWN = "SHUTDOWN"
    MANUAL_RECONCILIATION = "MANUAL_RECONCILIATION"
    BACKUP_CREATE_WITH_SECRETS = "BACKUP_CREATE_WITH_SECRETS"
    UNDO_PURGE = "UNDO_PURGE"
    OPERATOR_BARRIER = "OPERATOR_BARRIER"
    OPERATOR_INSPECT = "OPERATOR_INSPECT"

    RUNTIME_LANE: Final[frozenset[str]] = frozenset(
        {
            PING,
            BOOT,
            SNAPSHOT,
            VERIFY,
            HISTORY,
            LEDGER_READ,
            RECOVERY_SCAN,
            CREDENTIAL_STATUS,
            CLASSIFY_PENDING,
            AUTHORITY_STATUS,
            EXECUTE_EFFECT,
            RECONCILE_EFFECT,
            RENEW_LEASE,
            SELF_STOP,
            CHECKPOINT_CREATE,
            CHECKPOINT_LIST,
            CHECKPOINT_VERIFY,
            BACKUP_CREATE,
            BACKUP_LIST,
            SUBDELEGATE,
            PROPOSE_EXPANSION,
            HABITAT_VERIFY,
            UNDO_LIST,
            UNDO_RESTORE,
        }
    )

    OPERATOR_LANE: Final[frozenset[str]] = frozenset(
        {
            OPERATOR_PING,
            OPERATOR_STATUS,
            FORCE_TAKEOVER,
            SET_ROOT_POLICY,
            DECIDE_PROPOSAL,
            REVOKE_AUTHORITY,
            SET_LIFECYCLE,
            OPERATOR_STOP,
            SHUTDOWN,
            MANUAL_RECONCILIATION,
            BACKUP_CREATE_WITH_SECRETS,
            UNDO_PURGE,
            OPERATOR_BARRIER,
            OPERATOR_INSPECT,
        }
    )

    ALL: Final[frozenset[str]] = RUNTIME_LANE | OPERATOR_LANE

    #: Reachable before any credential exists. Both are harmless: one reports liveness,
    #: the other brings the individual up and cannot force anything.
    UNAUTHENTICATED: Final[frozenset[str]] = frozenset({PING, BOOT, OPERATOR_PING})

    #: Answered on the connection thread, never queued behind the store executor.
    #:
    #: The 0.1.8 workstation run is why this set exists. A real supervised BOOT was still
    #: executing, and because every operation -- including operator liveness -- went
    #: through one executor thread, the operator lane was unreachable for as long as that
    #: job ran. "The operator is never locked out" was true of the queue and false of the
    #: system. These three touch no store and therefore cannot be blocked by one.
    IMMEDIATE: Final[frozenset[str]] = frozenset(
        {OPERATOR_PING, OPERATOR_STATUS, OPERATOR_BARRIER}
    )

    @staticmethod
    def lane_of(operation: str) -> Lane:
        if operation in Op.OPERATOR_LANE:
            return Lane.OPERATOR
        if operation in Op.RUNTIME_LANE:
            return Lane.RUNTIME
        raise SupervisorProtocolError(f"Unknown supervisor operation {operation!r}.")


def encode_frame(payload: dict[str, Any]) -> bytes:
    body = canonical_bytes(payload)
    if len(body) > MAX_FRAME_BYTES:
        raise SupervisorProtocolError(
            f"Frame of {len(body)} bytes exceeds the {MAX_FRAME_BYTES} byte limit."
        )
    return _LENGTH.pack(len(body)) + body


def decode_frame(body: bytes) -> dict[str, Any]:
    """Decode a frame strictly.

    A frame that parses but is not canonical is refused: an operator signature covers
    exactly one byte sequence, so accepting a second encoding of the same value would
    mean accepting a frame whose signature does not cover what was sent.
    """

    try:
        value = strict_decode(body, label="protocol frame")
    except CanonicalizationError as exc:
        raise SupervisorProtocolError(str(exc)) from exc
    if not isinstance(value, dict):
        raise SupervisorProtocolError("A protocol frame must be a JSON object.")
    return value


def build_request(
    *,
    op: str,
    request_id: str,
    args: dict[str, Any] | None = None,
    credential: dict[str, Any] | None = None,
    operator_signature: str | None = None,
) -> dict[str, Any]:
    if op not in Op.ALL:
        raise SupervisorProtocolError(f"Unknown supervisor operation {op!r}.")
    request: dict[str, Any] = {
        "protocol": PROTOCOL_VERSION,
        "op": op,
        "request_id": request_id,
        "args": args or {},
    }
    if credential is not None:
        request["credential"] = credential
    if operator_signature is not None:
        request["operator_signature"] = operator_signature
    return request


def build_ok(request_id: str, result: Any) -> dict[str, Any]:
    return {
        "protocol": PROTOCOL_VERSION,
        "request_id": request_id,
        "ok": True,
        "result": result,
    }


def build_error(request_id: str, exc: BaseException) -> dict[str, Any]:
    """Turn an exception into a wire error without leaking anything sensitive.

    Only the type name and the message travel. Tracebacks stay on the trusted side: a
    stack trace crossing a trust boundary tells an untrusted peer about the internals of
    the trusted side.
    """

    return {
        "protocol": PROTOCOL_VERSION,
        "request_id": request_id,
        "ok": False,
        "error": {"type": type(exc).__name__, "message": str(exc)},
    }


class ParsedRequest:
    """A validated request frame."""

    __slots__ = ("op", "request_id", "args", "credential", "operator_signature")

    def __init__(
        self,
        op: str,
        request_id: str,
        args: dict[str, Any],
        credential: dict[str, Any] | None,
        operator_signature: str | None,
    ) -> None:
        self.op = op
        self.request_id = request_id
        self.args = args
        self.credential = credential
        self.operator_signature = operator_signature


def validate_request(frame: dict[str, Any], *, lane: Lane) -> ParsedRequest:
    """Validate a frame and confirm it arrived on a lane that offers the operation."""

    if str(frame.get("protocol")) != PROTOCOL_VERSION:
        raise SupervisorProtocolError(
            f"Frame declares protocol {frame.get('protocol')!r}; this supervisor speaks "
            f"{PROTOCOL_VERSION}."
        )
    op = str(frame.get("op", ""))
    if op not in Op.ALL:
        raise SupervisorProtocolError(f"Unknown supervisor operation {op!r}.")

    offered = Op.OPERATOR_LANE if lane is Lane.OPERATOR else Op.RUNTIME_LANE
    if op not in offered:
        raise SupervisorProtocolError(
            f"{op} is not offered on the {lane.value} lane. It belongs to the "
            f"{Op.lane_of(op).value} lane, which is a different endpoint."
        )

    request_id = str(frame.get("request_id", ""))
    if not request_id:
        raise SupervisorProtocolError("Every request must carry a request_id.")
    args = frame.get("args") or {}
    if not isinstance(args, dict):
        raise SupervisorProtocolError("Request args must be an object.")
    credential = frame.get("credential")
    if credential is not None and not isinstance(credential, dict):
        raise SupervisorProtocolError("Request credential must be an object.")
    signature = frame.get("operator_signature")
    if signature is not None and not isinstance(signature, str):
        raise SupervisorProtocolError("Operator signature must be a string.")

    return ParsedRequest(op, request_id, args, credential, signature)
