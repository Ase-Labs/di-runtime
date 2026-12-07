"""Runtime attestation and ephemeral runtime credentials.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The authority chain is::

    IdentityRoot -> ContinuationID -> RuntimeEpoch -> RuntimeCredential -> ExecutionAuthority

A credential is the short-lived, verifiable statement that a particular running
embodiment currently speaks for a particular continuation. It is bound to the epoch,
the lease generation, the boot and the habitat incarnation, so it stops being valid the
moment any of those change, without anything having to remember to revoke it.

Key handling
------------
The signing key never leaves the protected directory, and no process that holds only a
credential can mint another one. The database stores the credential's body hash but
never its tag: someone who can read every row of ``runtime_credentials`` still cannot
produce a valid credential. The master plan's requirement that long-lived root secrets
must not live in cognitive or tool processes is met structurally in supervised mode,
where only the supervisor ever opens the key file.
"""

from __future__ import annotations

import hmac
import os
import secrets
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from ..canonical import SERIALIZATION_FORMAT, canonical_bytes, canonical_text, sha256_hex
from ..enums import AttestationPolicy, AttestationVerdict, CredentialStatus, parse_enum
from ..errors import (
    AttestationError,
    CredentialExpiredError,
    CredentialInvalidError,
    CredentialRevokedError,
)
from ..ledger.events import EventType
from ..ledger.service import LedgerService
from ..persistence.store import ContinuityStore
from ..timebase import (
    compare_monotonic_deadline,
    continuity_time,
    deadline_from_now,
    detect_boot_id,
    utc_now_iso,
)

ROOT_SECRET_FILENAME: Final[str] = "root_secret.key"
ROOT_SECRET_BYTES: Final[int] = 32

#: A credential outlives a single operation but not a single lease period.
DEFAULT_CREDENTIAL_SECONDS: Final[int] = 240

#: Operations a credential may be scoped to. Availability of a capability and the
#: authority to use it are separate concerns; this is the authority half.
SCOPE_LEDGER_APPEND: Final[str] = "LEDGER_APPEND"
SCOPE_EFFECT_REQUEST: Final[str] = "EFFECT_REQUEST"
SCOPE_STATE_READ: Final[str] = "STATE_READ"
SCOPE_CHECKPOINT: Final[str] = "CHECKPOINT"
SCOPE_BACKUP: Final[str] = "BACKUP"

#: Narrowing its own authority for a tool or a helper. Never widening.
SCOPE_SUBDELEGATE: Final[str] = "SUBDELEGATE"

#: Recording, on the record, that it needs something it was not given.
SCOPE_PROPOSE_EXPANSION: Final[str] = "PROPOSE_EXPANSION"

#: Everything the individual gets for ordinary autonomous life. Deliberately
#: generous: it should never need to ask permission for a single action inside the
#: envelope. None of these scopes reaches operator control, which lives on a
#: different endpoint entirely.
DEFAULT_SCOPE: Final[tuple[str, ...]] = (
    SCOPE_LEDGER_APPEND,
    SCOPE_EFFECT_REQUEST,
    SCOPE_STATE_READ,
    SCOPE_CHECKPOINT,
    SCOPE_BACKUP,
    SCOPE_SUBDELEGATE,
    SCOPE_PROPOSE_EXPANSION,
)

#: What an embodiment gets when the integrity preflight failed. It may look at its
#: own damage and nothing else: no effects, no checkpoints, no backups.
RECOVERY_ONLY_SCOPE: Final[tuple[str, ...]] = (SCOPE_STATE_READ,)

ALL_SCOPES: Final[frozenset[str]] = frozenset(DEFAULT_SCOPE) | {SCOPE_LEDGER_APPEND}


@dataclass(frozen=True, slots=True)
class RuntimeCredential:
    """A signed, expiring statement of execution authority."""

    body: dict[str, Any]
    tag: str

    @property
    def credential_id(self) -> str:
        return str(self.body["credential_id"])

    def to_dict(self) -> dict[str, Any]:
        return {"body": self.body, "tag": self.tag}

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "RuntimeCredential":
        if "body" not in value or "tag" not in value:
            raise CredentialInvalidError("Credential must carry both a body and a tag.")
        return cls(body=dict(value["body"]), tag=str(value["tag"]))


# ---------------------------------------------------------------------------
# protected key material
# ---------------------------------------------------------------------------


def root_secret_path(store: ContinuityStore) -> Path:
    return store.protected_dir() / ROOT_SECRET_FILENAME


def ensure_root_secret(store: ContinuityStore) -> bytes:
    """Load the signing key, creating it on first use.

    The file is created with owner-only permissions on POSIX. Windows has no
    equivalent umask semantics, so the enforced habitat setup applies an ACL there and
    the habitat verifier reports whether it actually took effect rather than assuming
    it did.
    """

    path = root_secret_path(store)
    if path.exists():
        data = path.read_bytes()
        if len(data) < ROOT_SECRET_BYTES:
            raise CredentialInvalidError(
                f"Root secret at {path} is shorter than {ROOT_SECRET_BYTES} bytes; refusing to "
                "sign with a weakened key."
            )
        return data

    data = secrets.token_bytes(ROOT_SECRET_BYTES)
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


def root_secret_fingerprint(secret: bytes) -> str:
    """A public identifier for the key that does not reveal it."""

    return sha256_hex({"purpose": "di-root-secret-fingerprint", "digest": sha256_hex_bytes(secret)})


def sha256_hex_bytes(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# attestation
# ---------------------------------------------------------------------------


def code_fingerprint(package_root: Path | None = None) -> dict[str, Any]:
    """Hash the runtime's own source tree.

    Used to notice that the code embodying this continuation changed between epochs.
    It is a change detector, not a security boundary: a process that can rewrite the
    source can also rewrite this function.
    """

    root = package_root or Path(__file__).resolve().parent.parent
    entries: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        entries.append(
            {
                "relpath": path.relative_to(root).as_posix(),
                "sha256": sha256_hex_bytes(path.read_bytes()),
            }
        )
    return {"module_count": len(entries), "digest": sha256_hex(entries), "modules": entries}


def environment_fingerprint() -> dict[str, Any]:
    import platform
    import sys

    return {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "executable": os.path.abspath(sys.executable),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "observed_at_utc": utc_now_iso(),
    }


class AttestationService:
    """Records what is running and, under a strict policy, refuses a changed build."""

    def __init__(self, store: ContinuityStore, ledger: LedgerService) -> None:
        self.store = store
        self.ledger = ledger

    def policy(self) -> AttestationPolicy:
        raw = self.store.get_meta("attestation_policy") or AttestationPolicy.RECORD_ONLY.value
        return parse_enum(AttestationPolicy, raw, field="attestation_policy")

    def set_policy(self, policy: AttestationPolicy) -> None:
        self.store.set_meta("attestation_policy", policy.value)

    def last_accepted_fingerprint(self, continuation_id: str) -> str | None:
        row = self.store.conn.execute(
            "SELECT code_fingerprint FROM runtime_attestations WHERE continuation_id=? "
            "AND verdict != 'REFUSED_CODE_CHANGED' ORDER BY rowid DESC LIMIT 1",
            (continuation_id,),
        ).fetchone()
        return None if row is None else str(row["code_fingerprint"])

    def attest(
        self,
        *,
        write_context: Any,
        continuation_id: str,
        runtime_epoch: int,
        lease_generation: int,
        habitat_incarnation_id: str,
    ) -> dict[str, Any]:
        fingerprint = code_fingerprint()
        digest = str(fingerprint["digest"])
        previous = self.last_accepted_fingerprint(continuation_id)
        policy = self.policy()

        if previous is None:
            verdict = AttestationVerdict.ACCEPTED_FIRST_OBSERVATION
        elif previous == digest:
            verdict = AttestationVerdict.ACCEPTED_UNCHANGED
        elif policy is AttestationPolicy.STRICT_CODE_MATCH:
            verdict = AttestationVerdict.REFUSED_CODE_CHANGED
        else:
            verdict = AttestationVerdict.ACCEPTED_CHANGE_RECORDED

        attestation_id = "att-" + sha256_hex(
            {
                "continuation_id": continuation_id,
                "runtime_epoch": int(runtime_epoch),
                "lease_generation": int(lease_generation),
                "code_fingerprint": digest,
            }
        )[:32]
        observed_at = continuity_time(
            runtime_epoch=runtime_epoch, logical_sequence=0, boot_id=detect_boot_id()
        )
        environment = environment_fingerprint()

        row = {
            "attestation_id": attestation_id,
            "continuation_id": continuation_id,
            "runtime_epoch": int(runtime_epoch),
            "lease_generation": int(lease_generation),
            "code_fingerprint": digest,
            # The full module list is deliberately not stored: only the digest is
            # needed to detect a change, and the list would grow every row.
            "environment_json": canonical_text(environment),
            "habitat_incarnation_id": habitat_incarnation_id,
            "verdict": verdict.value,
            "observed_at_json": canonical_text(observed_at),
        }

        self.ledger.append_one(
            write_context,
            EventType.RUNTIME_ATTESTATION_RECORDED,
            {
                "attestation": row,
                "policy": policy.value,
                "previous_code_fingerprint": previous,
                "module_count": fingerprint["module_count"],
            },
            purpose="runtime-attestation",
        )

        if verdict is AttestationVerdict.REFUSED_CODE_CHANGED:
            raise AttestationError(
                "Attestation policy STRICT_CODE_MATCH refused this embodiment: the runtime code "
                f"fingerprint changed from {previous} to {digest}. The refusal is recorded in the "
                "ledger. Set the policy to RECORD_ONLY to accept the new build deliberately."
            )

        return {
            "attestation_id": attestation_id,
            "verdict": verdict.value,
            "policy": policy.value,
            "code_fingerprint": digest,
            "previous_code_fingerprint": previous,
        }


# ---------------------------------------------------------------------------
# credentials
# ---------------------------------------------------------------------------


class CredentialService:
    """Issues, verifies and revokes ephemeral runtime credentials."""

    def __init__(self, store: ContinuityStore, ledger: LedgerService) -> None:
        self.store = store
        self.ledger = ledger

    # -- issuing ------------------------------------------------------------

    def issue(
        self,
        *,
        write_context: Any,
        continuation_id: str,
        identity_root_id: str,
        runtime_epoch: int,
        lease_generation: int,
        habitat_incarnation_id: str,
        attestation_id: str | None = None,
        scope: tuple[str, ...] = DEFAULT_SCOPE,
        seconds: int = DEFAULT_CREDENTIAL_SECONDS,
    ) -> RuntimeCredential:
        unknown = sorted(set(scope) - ALL_SCOPES)
        if unknown:
            raise CredentialInvalidError(
                f"Unknown credential scope entries {unknown}; permitted: {sorted(ALL_SCOPES)}"
            )

        boot_id = detect_boot_id()
        issued_at = continuity_time(
            runtime_epoch=runtime_epoch, logical_sequence=0, boot_id=boot_id
        )
        expires_at = deadline_from_now(seconds)
        credential_id = "cred-" + sha256_hex(
            {
                "continuation_id": continuation_id,
                "runtime_epoch": int(runtime_epoch),
                "lease_generation": int(lease_generation),
                "issued_at": issued_at,
            }
        )[:32]

        body = {
            "credential_id": credential_id,
            "identity_root_id": identity_root_id,
            "continuation_id": continuation_id,
            "runtime_epoch": int(runtime_epoch),
            "lease_generation": int(lease_generation),
            "boot_id": boot_id,
            "habitat_incarnation_id": habitat_incarnation_id,
            "scope": sorted(scope),
            "issued_at": issued_at,
            "expires_at": expires_at,
            "serialization_format": SERIALIZATION_FORMAT,
        }
        tag = self._sign(body)

        row = {
            "credential_id": credential_id,
            "continuation_id": continuation_id,
            "runtime_epoch": int(runtime_epoch),
            "lease_generation": int(lease_generation),
            "boot_id": boot_id,
            "habitat_incarnation_id": habitat_incarnation_id,
            "attestation_id": attestation_id,
            "scope_json": canonical_text(sorted(scope)),
            "body_hash": sha256_hex(body),
            "issued_at_json": canonical_text(issued_at),
            "expires_at_json": canonical_text(expires_at),
            "status": CredentialStatus.ACTIVE.value,
        }

        # Any credential from an older generation is superseded, not merely stale: it
        # was bound to authority that no longer exists.
        stale = [
            str(existing["credential_id"])
            for existing in self.store.conn.execute(
                "SELECT credential_id FROM runtime_credentials WHERE continuation_id=? "
                "AND status='ACTIVE' AND lease_generation<?",
                (continuation_id, int(lease_generation)),
            ).fetchall()
        ]

        with self.ledger.transaction(write_context, "credential-issue") as txn:
            if stale:
                txn.append(
                    EventType.RUNTIME_CREDENTIAL_REVOKED,
                    {
                        "credential_ids": stale,
                        "status": CredentialStatus.SUPERSEDED.value,
                        "reason": (
                            "A newer lease generation became authoritative, so credentials "
                            "bound to the previous generation no longer describe reality."
                        ),
                    },
                )
            txn.append(
                EventType.RUNTIME_CREDENTIAL_ISSUED,
                {"credential": row, "credential_seconds": int(seconds)},
            )

        return RuntimeCredential(body=body, tag=tag)

    def _sign(self, body: dict[str, Any]) -> str:
        secret = ensure_root_secret(self.store)
        return hmac.new(secret, canonical_bytes(body), "sha256").hexdigest()

    # -- verification --------------------------------------------------------

    def verify(
        self,
        credential: RuntimeCredential,
        *,
        required_scope: str | None = None,
        expect_continuation_id: str | None = None,
    ) -> dict[str, Any]:
        """Check a presented credential against the key, the clock and the store.

        Every failure mode named in the master plan is checked here: epoch
        replacement, lease generation replacement, revocation, expiry, and an
        incompatible habitat change.
        """

        body = credential.body
        expected_tag = self._sign(body)
        if not hmac.compare_digest(expected_tag, credential.tag):
            raise CredentialInvalidError(
                "Credential signature does not verify against the protected root secret."
            )

        continuation_id = str(body["continuation_id"])
        if expect_continuation_id is not None and continuation_id != expect_continuation_id:
            raise CredentialInvalidError(
                f"Credential is bound to continuation {continuation_id}, not {expect_continuation_id}."
            )

        row = self.store.conn.execute(
            "SELECT * FROM runtime_credentials WHERE credential_id=?",
            (body["credential_id"],),
        ).fetchone()
        if row is None:
            raise CredentialInvalidError(
                "Credential is correctly signed but unknown to this store. It was issued for a "
                "different state store."
            )
        if str(row["body_hash"]) != sha256_hex(body):
            raise CredentialInvalidError(
                "Credential body does not match the body hash recorded when it was issued."
            )

        status = parse_enum(CredentialStatus, row["status"], field="credential.status")
        if status is CredentialStatus.REVOKED:
            raise CredentialRevokedError("This credential was explicitly revoked.")
        if status is CredentialStatus.SUPERSEDED:
            raise CredentialRevokedError(
                "This credential was superseded when a newer lease generation took authority."
            )

        expires = body["expires_at"]
        expired, basis = compare_monotonic_deadline(
            deadline_monotonic_ns=expires.get("monotonic_ns"),
            deadline_boot_id=expires.get("boot_id"),
            deadline_wall_utc=expires["wall_time_utc"],
            current_boot_id=detect_boot_id(),
        )
        if expired:
            raise CredentialExpiredError(
                f"Credential expired (decided by {basis}). Re-issue it from the current lease."
            )

        authority = self.store.conn.execute(
            "SELECT lease_generation, runtime_epoch, status FROM writer_authority "
            "WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        if authority is None:
            raise CredentialInvalidError("No writer authority exists for this continuation.")
        if int(authority["lease_generation"]) != int(body["lease_generation"]):
            raise CredentialInvalidError(
                f"Credential is bound to lease generation {body['lease_generation']} but the store "
                f"is at generation {authority['lease_generation']}."
            )
        if int(authority["runtime_epoch"]) != int(body["runtime_epoch"]):
            raise CredentialInvalidError(
                f"Credential is bound to runtime epoch {body['runtime_epoch']} but the current "
                f"epoch is {authority['runtime_epoch']}."
            )

        head = self.store.conn.execute(
            "SELECT habitat_incarnation_id FROM continuity_heads WHERE continuation_id=?",
            (continuation_id,),
        ).fetchone()
        if head is not None and str(head["habitat_incarnation_id"]) != str(
            body["habitat_incarnation_id"]
        ):
            raise CredentialInvalidError(
                "Credential is bound to a habitat incarnation that is no longer current. A "
                "habitat change invalidates execution authority."
            )

        if required_scope is not None and required_scope not in body["scope"]:
            raise CredentialInvalidError(
                f"Credential scope {body['scope']} does not include {required_scope!r}."
            )

        return {
            "credential_id": body["credential_id"],
            "continuation_id": continuation_id,
            "lease_generation": int(body["lease_generation"]),
            "runtime_epoch": int(body["runtime_epoch"]),
            "scope": list(body["scope"]),
            "verified": True,
            "expiry_basis": basis,
        }

    # -- revocation -----------------------------------------------------------

    def revoke(
        self,
        *,
        write_context: Any,
        credential_ids: list[str],
        reason: str,
    ) -> dict[str, Any]:
        if not credential_ids:
            raise CredentialInvalidError("No credential ids given to revoke.")
        self.ledger.append_one(
            write_context,
            EventType.RUNTIME_CREDENTIAL_REVOKED,
            {
                "credential_ids": sorted(credential_ids),
                "status": CredentialStatus.REVOKED.value,
                "reason": reason,
            },
            purpose="credential-revoke",
        )
        return {"revoked": sorted(credential_ids), "reason": reason}

    def describe(self, continuation_id: str) -> list[dict[str, Any]]:
        rows = self.store.conn.execute(
            "SELECT * FROM runtime_credentials WHERE continuation_id=? ORDER BY rowid",
            (continuation_id,),
        ).fetchall()
        return [
            {
                "credential_id": str(row["credential_id"]),
                "runtime_epoch": int(row["runtime_epoch"]),
                "lease_generation": int(row["lease_generation"]),
                "scope": self.store.json_load(row["scope_json"]),
                "status": str(row["status"]),
                "issued_at": self.store.json_load(row["issued_at_json"]),
                "expires_at": self.store.json_load(row["expires_at_json"]),
            }
            for row in rows
        ]
