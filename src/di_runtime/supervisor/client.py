"""Clients for the two supervisor lanes.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

:class:`SupervisorClient` is what the individual holds: a connection to the runtime
lane, a credential, and the operations it performs for itself. It has no database
handle, no signing key, no policy document, and no way to reach the operator lane -- not
because it declines to try, but because that lane is a different endpoint whose access
control excludes the account it runs as.

:class:`OperatorClient` is what a person holds. It reads the operator token from the
protected directory, which is what proves it is the operator rather than merely
something that reached the socket.

Errors that arrive over the wire are re-raised as the runtime's own typed exceptions, so
a caller sees ``LifecycleBarrierError`` or ``AuthorityExpansionError`` regardless of
which side of the boundary detected the problem.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from .. import errors as di_errors
from ..authority.credentials import RuntimeCredential
from ..authority.principals import operator_token_path, sign_operator_request
from ..enums import Lane
from ..errors import (
    OperatorAuthenticationError,
    SupervisorProtocolError,
    SupervisorUnavailableError,
)
from .protocol import Op, build_request
from .transport import lane_transport


def wire_args(value: Any) -> Any:
    """Rewrite a Python tuple as a JSON array, recursively, and change nothing else.

    DI-CANONICAL-JSON-1 refuses any type it has no defined representation for, which is
    what stops an ambiguous encoding reaching the wire. A tuple is not ambiguous -- it is
    the same sequence a list would be -- but the encoder is deliberately not in the
    business of guessing, so the translation happens here, at the boundary, where it is
    visible. Nothing else is coerced: a value the encoder would refuse still gets
    refused, loudly, rather than being quietly turned into something else.
    """

    if isinstance(value, tuple):
        return [wire_args(item) for item in value]
    if isinstance(value, list):
        return [wire_args(item) for item in value]
    if isinstance(value, dict):
        return {str(key): wire_args(item) for key, item in value.items()}
    return value


def _exception_for(error: dict[str, Any]) -> BaseException:
    """Rebuild the original exception type from its name, defaulting conservatively."""

    name = str(error.get("type", ""))
    message = str(error.get("message", ""))
    candidate = getattr(di_errors, name, None)
    if isinstance(candidate, type) and issubclass(candidate, BaseException):
        return candidate(message)
    return di_errors.DIRuntimeError(f"{name}: {message}" if name else message)


class _LaneClient:
    """Shared framing for both lanes."""

    lane: Lane = Lane.RUNTIME

    def __init__(
        self,
        state_dir: Path | str,
        *,
        transport: Any | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.transport = transport or lane_transport(self.state_dir, self.lane)
        self.timeout = timeout
        self._connection: Any | None = None

    def connect(self) -> "_LaneClient":
        if self._connection is None:
            self._connection = self.transport.connect(timeout=self.timeout)
        return self

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def __enter__(self) -> "_LaneClient":
        return self.connect()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def _send(self, request: dict[str, Any]) -> Any:
        if self._connection is None:
            self.connect()
        assert self._connection is not None
        self._connection.send(request)
        response = self._connection.receive()
        if response is None:
            raise SupervisorUnavailableError(
                "The supervisor closed the connection without answering."
            )
        if str(response.get("request_id")) != str(request["request_id"]):
            raise SupervisorProtocolError(
                "Supervisor answered a different request id than the one that was sent."
            )
        if not response.get("ok"):
            raise _exception_for(response.get("error") or {})
        return response.get("result")


class SupervisorClient(_LaneClient):
    """The individual's own view of its protected state."""

    lane = Lane.RUNTIME

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.credential: RuntimeCredential | None = None

    def call(self, op: str, **args: Any) -> Any:
        request = build_request(
            op=op,
            request_id=uuid.uuid4().hex,
            args=wire_args(args),
            credential=None if self.credential is None else self.credential.to_dict(),
        )
        return self._send(request)

    # -- lifecycle -------------------------------------------------------------

    def ping(self) -> dict[str, Any]:
        return self.call(Op.PING)

    def boot(self, **args: Any) -> dict[str, Any]:
        """Bring the individual up.

        There is deliberately no ``force`` argument. Taking authority from a holder
        believed gone is an operator decision, because only a person can know that the
        other process is really not coming back.
        """

        result = self.call(Op.BOOT, **args)
        credential = result.get("credential")
        if credential is None:
            # A refused integrity preflight answers without a credential, on purpose.
            self.credential = None
            return result
        self.credential = RuntimeCredential.from_dict(credential)
        return result

    def self_stop(self) -> dict[str, Any]:
        result = self.call(Op.SELF_STOP)
        self.credential = None
        return result

    def renew_lease(self, *, lease_seconds: int = 300) -> dict[str, Any]:
        return self.call(Op.RENEW_LEASE, lease_seconds=lease_seconds)

    # -- reading ----------------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        return self.call(Op.SNAPSHOT)

    def verify(self, *, deep: bool = True) -> dict[str, Any]:
        return self.call(Op.VERIFY, deep=deep)

    def history(self) -> list[dict[str, Any]]:
        return self.call(Op.HISTORY)

    def read_ledger(self, *, from_sequence: int = 0, limit: int | None = 50) -> Any:
        return self.call(Op.LEDGER_READ, from_sequence=from_sequence, limit=limit)

    def recovery_scan(self) -> dict[str, Any]:
        return self.call(Op.RECOVERY_SCAN)

    def credential_status(self) -> list[dict[str, Any]]:
        return self.call(Op.CREDENTIAL_STATUS)

    def classify_pending(self) -> list[dict[str, Any]]:
        return self.call(Op.CLASSIFY_PENDING)

    def habitat_verify(self) -> dict[str, Any]:
        return self.call(Op.HABITAT_VERIFY)

    def undo_list(self) -> dict[str, Any]:
        """What this individual can still take back."""

        return self.call(Op.UNDO_LIST)

    def undo_restore(self, action_id: str) -> dict[str, Any]:
        """Take back an overwrite or a delete. Its own decision."""

        return self.call(Op.UNDO_RESTORE, action_id=action_id)

    # -- authority ----------------------------------------------------------------

    def authority_status(self) -> dict[str, Any]:
        """What this individual has been entrusted with, and what it has asked for."""

        return self.call(Op.AUTHORITY_STATUS)

    def subdelegate(self, **args: Any) -> dict[str, Any]:
        """Hand a narrower slice of authority to a tool or a helper."""

        return self.call(Op.SUBDELEGATE, **args)

    def propose_expansion(self, **args: Any) -> dict[str, Any]:
        """Record that something needed lies outside the envelope."""

        return self.call(Op.PROPOSE_EXPANSION, **args)

    # -- acting --------------------------------------------------------------------

    def execute_effect(
        self,
        *,
        capability_id: str,
        operation: str,
        sandbox_root: str,
        relative_path: str,
        idempotency_key: str,
        content_utf8: str | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        return self.call(
            Op.EXECUTE_EFFECT,
            capability_id=capability_id,
            operation=operation,
            sandbox_root=sandbox_root,
            relative_path=relative_path,
            idempotency_key=idempotency_key,
            content_utf8=content_utf8,
            **extra,
        )

    def reconcile_effect(self, action_id: str) -> dict[str, Any]:
        """Establish what happened from evidence.

        No ``operator_resolution`` parameter: an action that evidence cannot settle
        needs a person, and that path is on the operator lane.
        """

        return self.call(Op.RECONCILE_EFFECT, action_id=action_id)

    def create_checkpoint(self) -> dict[str, Any]:
        return self.call(Op.CHECKPOINT_CREATE)

    def list_checkpoints(self) -> list[dict[str, Any]]:
        return self.call(Op.CHECKPOINT_LIST)

    def verify_checkpoint(self, checkpoint_id: str) -> dict[str, Any]:
        return self.call(Op.CHECKPOINT_VERIFY, checkpoint_id=checkpoint_id)

    def create_backup(self, **args: Any) -> dict[str, Any]:
        """Take a passive backup. Never includes the signing key from this lane."""

        return self.call(Op.BACKUP_CREATE, **args)

    def list_backups(self) -> list[dict[str, Any]]:
        return self.call(Op.BACKUP_LIST)


class OperatorClient(_LaneClient):
    """A person's control channel. Reaches levers the individual cannot."""

    lane = Lane.OPERATOR

    def __init__(
        self,
        state_dir: Path | str,
        *,
        transport: Any | None = None,
        timeout: float = 30.0,
        token: bytes | None = None,
    ) -> None:
        super().__init__(state_dir, transport=transport, timeout=timeout)
        self._token = token if token is not None else self._read_token()

    def _read_token(self) -> bytes:
        path = operator_token_path(self.state_dir / "protected")
        if not path.exists():
            raise OperatorAuthenticationError(
                f"No operator token at {path}. The supervisor creates it on first start, "
                "readable only by the account the supervisor runs as. If this account cannot "
                "read it, that is the separation working as intended."
            )
        try:
            return path.read_bytes()
        except PermissionError as exc:
            raise OperatorAuthenticationError(
                f"The operator token at {path} is not readable by this account. Operator "
                "control belongs to the account that owns the protected directory."
            ) from exc

    def call(self, op: str, **args: Any) -> Any:
        request_id = uuid.uuid4().hex
        # Normalised before signing, so the signature covers exactly the bytes that
        # travel. Signing one representation and sending another is how a signature
        # ends up not meaning what it appears to mean.
        payload = wire_args(args)
        request = build_request(
            op=op,
            request_id=request_id,
            args=payload,
            operator_signature=sign_operator_request(
                self._token, operation=op, request_id=request_id, args=payload
            ),
        )
        return self._send(request)

    # -- control -----------------------------------------------------------------

    def ping(self) -> dict[str, Any]:
        return self.call(Op.OPERATOR_PING)

    def status(self) -> dict[str, Any]:
        """Supervisor health. Answered without the store, so it works when it is wedged."""

        return self.call(Op.OPERATOR_STATUS)

    def inspect(self) -> dict[str, Any]:
        """The full store-backed view. Queues like anything else that reads the store."""

        return self.call(Op.OPERATOR_INSPECT)

    def barrier(self, action: str = "HOLD", *, reason: str = "operator emergency control") -> dict[str, Any]:
        """Stop new protected effects now, release the stop, or stop the supervisor.

        Immediate: it does not wait for the store executor, which is the whole point.
        """

        return self.call(Op.OPERATOR_BARRIER, action=action, reason=reason)

    def set_root_policy(self, document: dict[str, Any]) -> dict[str, Any]:
        """Define what the individual is entrusted with."""

        return self.call(Op.SET_ROOT_POLICY, document=document)

    def decide_proposal(
        self, proposal_id: str, *, status: str, note: str | None = None
    ) -> dict[str, Any]:
        """Answer an expansion proposal."""

        return self.call(Op.DECIDE_PROPOSAL, proposal_id=proposal_id, status=status, note=note)

    def force_takeover(self, **args: Any) -> dict[str, Any]:
        return self.call(Op.FORCE_TAKEOVER, **args)

    def revoke_authority(self, *, reason: str) -> dict[str, Any]:
        return self.call(Op.REVOKE_AUTHORITY, reason=reason)

    def set_lifecycle(self, state: str, *, reason: str) -> dict[str, Any]:
        """Pause, hold or release. Works without the individual's cooperation."""

        return self.call(Op.SET_LIFECYCLE, state=state, reason=reason)

    def stop_individual(self) -> dict[str, Any]:
        return self.call(Op.OPERATOR_STOP)

    def manual_reconciliation(self, action_id: str, *, resolution: str) -> dict[str, Any]:
        return self.call(
            Op.MANUAL_RECONCILIATION, action_id=action_id, operator_resolution=resolution
        )

    def backup_with_secrets(self, **args: Any) -> dict[str, Any]:
        return self.call(Op.BACKUP_CREATE_WITH_SECRETS, **args)

    def undo_purge(self, *, action_id: str | None = None) -> dict[str, Any]:
        """Destroy retained copies. The last irreversible step, so it lives here."""

        return self.call(Op.UNDO_PURGE, action_id=action_id)

    def shutdown(self, *, reason: str = "operator control") -> dict[str, Any]:
        return self.call(Op.SHUTDOWN, reason=reason)
