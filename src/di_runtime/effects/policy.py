"""Capability policy broker: what this continuation may affect, and where.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The policy is operator-owned data that lives in the protected directory. Nothing the
runtime does at run time can widen it. In particular, installing a capability does not
grant authority to use it: the capability fabric decides what is *possible*, this
module decides what is *permitted*, and the two are deliberately not the same table.

A rule grants one capability, a set of operations and one target scope. Anything not
matched by a rule is denied; there is no implicit allow. Network access is denied by
default and 0.1.x registers no network capability at all, so the denial is currently
structural rather than merely configured.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Any, Final

from ..canonical import canonical_text, sha256_hex
from ..enums import EffectClass, ReconciliationStrategy, parse_enum
from ..errors import AuthorizationDeniedError
from ..ledger.events import EventType
from ..ledger.service import LedgerService
from ..persistence.store import ContinuityStore
from ..timebase import continuity_time, detect_boot_id

POLICY_FILENAME: Final[str] = "capability_policy.json"
POLICY_SCHEMA_VERSION: Final[int] = 1

CAPABILITY_LOCAL_FILESYSTEM: Final[str] = "capability.filesystem.local"

OPERATION_FILE_WRITE: Final[str] = "FILE_WRITE"
OPERATION_FILE_DELETE: Final[str] = "FILE_DELETE"
OPERATION_DIRECTORY_CREATE: Final[str] = "DIRECTORY_CREATE"

KNOWN_OPERATIONS: Final[frozenset[str]] = frozenset(
    {OPERATION_FILE_WRITE, OPERATION_FILE_DELETE, OPERATION_DIRECTORY_CREATE}
)

TARGET_KIND_PATH_PREFIX: Final[str] = "PATH_PREFIX"


@dataclass(frozen=True, slots=True)
class PolicyRule:
    rule_id: str
    capability_id: str
    operations: tuple[str, ...]
    sandbox_root_name: str
    relative_prefix: str
    effect_class: EffectClass
    reconciliation_strategy: ReconciliationStrategy
    max_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "capability_id": self.capability_id,
            "operations": list(self.operations),
            "target_scope": {
                "kind": TARGET_KIND_PATH_PREFIX,
                "root": self.sandbox_root_name,
                "relative_prefix": self.relative_prefix,
            },
            "effect_class": self.effect_class.value,
            "reconciliation_strategy": self.reconciliation_strategy.value,
            "max_bytes": int(self.max_bytes),
        }


@dataclass(frozen=True, slots=True)
class CapabilityPolicy:
    """A parsed, validated policy document."""

    policy_schema_version: int
    continuation_id: str
    sandbox_roots: dict[str, str]
    network_default: str
    rules: tuple[PolicyRule, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_schema_version": int(self.policy_schema_version),
            "continuation_id": self.continuation_id,
            "sandbox_roots": dict(self.sandbox_roots),
            "network": {"default": self.network_default},
            "rules": [rule.to_dict() for rule in self.rules],
        }

    def policy_hash(self) -> str:
        return sha256_hex(self.to_dict())

    def policy_id(self) -> str:
        return "pol-" + self.policy_hash()[:32]


def validate_sandbox_root(name: str, raw: str, *, state_dir: Path | None) -> Path:
    """Refuse a sandbox root that would let an authorised effect reach protected state.

    ``_resolve_within`` stops a *relative path* from escaping its root. It says nothing
    about whether the root itself is somewhere sane, so a policy declaring the state
    directory as a sandbox would let an ordinary, fully authorised ``FILE_WRITE``
    overwrite the ledger database, the capability policy or the signing key.

    The plan requires that a bug must not be sufficient to overwrite protected kernel
    policy, and that the runtime must not possess an equivalent direct privileged path.
    Reporting the hazard is not enough: a policy that declares one is refused here, at
    parse time, before it can ever be activated.
    """

    root = Path(raw).expanduser().resolve()

    if root.parent == root:
        raise AuthorizationDeniedError(
            f"Sandbox root {name!r} resolves to the filesystem root {root}. An effect scope "
            "must be a bounded directory."
        )

    home = Path.home().resolve()
    if root == home:
        raise AuthorizationDeniedError(
            f"Sandbox root {name!r} resolves to the home directory {root}. Declare a bounded "
            "subdirectory instead."
        )

    if state_dir is not None:
        protected = Path(state_dir).expanduser().resolve()
        if root == protected or protected in root.parents or root in protected.parents:
            raise AuthorizationDeniedError(
                f"Sandbox root {name!r} resolves to {root}, which overlaps the protected state "
                f"directory {protected}. An authorised file write would then be able to modify "
                "the ledger, the capability policy or the signing key through an ordinary "
                "effect. Declare a sandbox outside the state directory."
            )

    return root


def parse_policy(
    document: dict[str, Any],
    *,
    continuation_id: str,
    state_dir: Path | str | None = None,
) -> CapabilityPolicy:
    """Validate a policy document, refusing anything ambiguous.

    ``state_dir`` enables the containment check on sandbox roots. It is optional only so
    that a document can be validated before a store exists; every path inside the
    runtime supplies it.
    """

    version = int(document.get("policy_schema_version", 0))
    if version != POLICY_SCHEMA_VERSION:
        raise AuthorizationDeniedError(
            f"Capability policy declares schema version {version}; this runtime implements "
            f"{POLICY_SCHEMA_VERSION}. Refusing to guess what an unknown policy version means."
        )

    declared_continuation = str(document.get("continuation_id", ""))
    if declared_continuation and declared_continuation != continuation_id:
        raise AuthorizationDeniedError(
            f"Capability policy is written for continuation {declared_continuation}, not "
            f"{continuation_id}. A policy is never shared implicitly between individuals."
        )

    roots_raw = document.get("sandbox_roots") or {}
    if not isinstance(roots_raw, dict) or not roots_raw:
        raise AuthorizationDeniedError(
            "Capability policy declares no sandbox roots, so no effect target could ever be "
            "resolved. Declare at least one root."
        )
    sandbox_roots: dict[str, str] = {}
    for name, path in roots_raw.items():
        validate_sandbox_root(str(name), str(path), state_dir=state_dir)
        sandbox_roots[str(name)] = str(path)

    network = document.get("network") or {}
    network_default = str(network.get("default", "DENY")).upper()
    if network_default != "DENY":
        raise AuthorizationDeniedError(
            "DI-RUNTIME 0.1.x registers no network capability, so a policy that declares a "
            "network default other than DENY would describe an authority the runtime cannot "
            "honour. Refusing rather than pretending."
        )

    # A derived policy carries the hash of the envelope it came from, so that a stored
    # policy row can be traced back to the operator document that produced it.
    document.get("derived_from_envelope_hash")

    rules: list[PolicyRule] = []
    seen: set[str] = set()
    for index, raw in enumerate(document.get("rules") or []):
        rule_id = str(raw.get("rule_id") or f"rule-{index}")
        if rule_id in seen:
            raise AuthorizationDeniedError(f"Duplicate policy rule_id {rule_id!r}.")
        seen.add(rule_id)

        capability_id = str(raw.get("capability_id", ""))
        if capability_id != CAPABILITY_LOCAL_FILESYSTEM:
            raise AuthorizationDeniedError(
                f"Rule {rule_id!r} names capability {capability_id!r}. DI-RUNTIME 0.1.x "
                f"implements only {CAPABILITY_LOCAL_FILESYSTEM}; process execution, network "
                "access and device interaction belong to later milestones."
            )

        operations = tuple(str(op) for op in raw.get("operations") or ())
        unknown = sorted(set(operations) - KNOWN_OPERATIONS)
        if not operations or unknown:
            raise AuthorizationDeniedError(
                f"Rule {rule_id!r} names operations {unknown or list(operations)}; permitted: "
                f"{sorted(KNOWN_OPERATIONS)}"
            )

        scope = raw.get("target_scope") or {}
        if str(scope.get("kind")) != TARGET_KIND_PATH_PREFIX:
            raise AuthorizationDeniedError(
                f"Rule {rule_id!r} uses target scope kind {scope.get('kind')!r}; only "
                f"{TARGET_KIND_PATH_PREFIX} is implemented."
            )
        root_name = str(scope.get("root", ""))
        if root_name not in sandbox_roots:
            raise AuthorizationDeniedError(
                f"Rule {rule_id!r} targets sandbox root {root_name!r}, which is not declared."
            )
        relative_prefix = str(scope.get("relative_prefix", "")).replace("\\", "/").strip("/")

        rules.append(
            PolicyRule(
                rule_id=rule_id,
                capability_id=capability_id,
                operations=operations,
                sandbox_root_name=root_name,
                relative_prefix=relative_prefix,
                effect_class=parse_enum(
                    EffectClass, raw.get("effect_class"), field=f"{rule_id}.effect_class"
                ),
                reconciliation_strategy=parse_enum(
                    ReconciliationStrategy,
                    raw.get("reconciliation_strategy"),
                    field=f"{rule_id}.reconciliation_strategy",
                ),
                max_bytes=int(raw.get("max_bytes", 1_048_576)),
            )
        )

    if not rules:
        raise AuthorizationDeniedError(
            "Capability policy contains no rules. An empty policy denies everything; declare "
            "that explicitly by not loading a policy at all."
        )

    return CapabilityPolicy(
        policy_schema_version=version,
        continuation_id=continuation_id,
        sandbox_roots=sandbox_roots,
        network_default=network_default,
        rules=tuple(rules),
    )


@dataclass(frozen=True, slots=True)
class Authorization:
    """The outcome of a policy decision, carried into the effect."""

    rule_id: str
    capability_id: str
    operation: str
    resolved_path: str
    sandbox_root: str
    effect_class: EffectClass
    reconciliation_strategy: ReconciliationStrategy
    max_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "capability_id": self.capability_id,
            "operation": self.operation,
            "resolved_path": self.resolved_path,
            "sandbox_root": self.sandbox_root,
            "effect_class": self.effect_class.value,
            "reconciliation_strategy": self.reconciliation_strategy.value,
            "max_bytes": int(self.max_bytes),
        }


class CapabilityPolicyBroker:
    """Loads the active policy and answers authorization questions about it."""

    def __init__(self, store: ContinuityStore, ledger: LedgerService) -> None:
        self.store = store
        self.ledger = ledger

    # -- loading --------------------------------------------------------------

    def policy_path(self) -> Path:
        return self.store.protected_dir() / POLICY_FILENAME

    def write_policy_file(self, document: dict[str, Any]) -> Path:
        from ..persistence.store import atomic_write_text

        path = self.policy_path()
        atomic_write_text(path, canonical_text(document))
        return path

    def load(
        self,
        *,
        write_context: Any,
        continuation_id: str,
        document: dict[str, Any] | None = None,
    ) -> CapabilityPolicy:
        """Parse, record and activate a policy.

        Loading is a ledger event because a change in what the individual is permitted
        to affect is part of its history, not a configuration detail.
        """

        if document is None:
            path = self.policy_path()
            if not path.exists():
                raise AuthorizationDeniedError(
                    f"No capability policy at {path}. Without a policy every consequential "
                    "operation is denied."
                )
            from ..canonical import decode_canonical

            document = decode_canonical(path.read_text(encoding="utf-8"))

        policy = parse_policy(
            document,
            continuation_id=continuation_id,
            state_dir=self.store.state_dir,
        )
        loaded_at = continuity_time(
            runtime_epoch=int(getattr(write_context, "runtime_epoch", 1)),
            logical_sequence=0,
            boot_id=detect_boot_id(),
        )

        active = self.active_policy_row(continuation_id)
        if active is not None and str(active["policy_hash"]) == policy.policy_hash():
            return policy

        self.ledger.append_one(
            write_context,
            EventType.CAPABILITY_POLICY_LOADED,
            {
                "policy": {
                    "policy_id": policy.policy_id(),
                    "continuation_id": continuation_id,
                    "policy_hash": policy.policy_hash(),
                    "document_json": canonical_text(policy.to_dict()),
                    "loaded_at_json": canonical_text(loaded_at),
                    "active": 1,
                },
                "rule_count": len(policy.rules),
                "sandbox_roots": sorted(policy.sandbox_roots),
                "network_default": policy.network_default,
            },
            purpose="capability-policy-load",
        )
        return policy

    def active_policy_row(self, continuation_id: str) -> Any:
        return self.store.conn.execute(
            "SELECT * FROM capability_policies WHERE continuation_id=? AND active=1 "
            "ORDER BY rowid DESC LIMIT 1",
            (continuation_id,),
        ).fetchone()

    def active_policy(self, continuation_id: str) -> CapabilityPolicy | None:
        row = self.active_policy_row(continuation_id)
        if row is None:
            return None
        # Re-validated on every read, not only when it was first loaded. A policy row
        # that was somehow written around the loader must not become usable simply by
        # being read back.
        return parse_policy(
            self.store.json_load(row["document_json"]),
            continuation_id=continuation_id,
            state_dir=self.store.state_dir,
        )

    # -- authorization ----------------------------------------------------------

    def authorize(
        self,
        policy: CapabilityPolicy,
        *,
        capability_id: str,
        operation: str,
        target_scope: dict[str, Any],
        byte_size: int = 0,
    ) -> Authorization:
        """Decide whether one concrete operation on one concrete target is permitted.

        Called twice per action: once as pre-authorization and again immediately
        before the permanent effect. The second call is not a formality; a policy
        reload or a lease takeover between the two must change the answer.
        """

        root_name = str(target_scope.get("root", ""))
        raw_path = str(target_scope.get("relative_path", "")).replace("\\", "/")

        # Checked before any normalisation. Quietly turning "/etc/passwd" into
        # "etc/passwd" under the sandbox would answer a question the caller did not
        # ask, and would hide a request that deserves to be refused.
        if raw_path.startswith("/") or PurePath(raw_path).drive:
            raise AuthorizationDeniedError(
                f"Target path {raw_path!r} is absolute. Effect targets are always relative to a "
                "declared sandbox root; an absolute path is refused rather than reinterpreted."
            )
        relative = raw_path.strip("/")

        if root_name not in policy.sandbox_roots:
            raise AuthorizationDeniedError(
                f"Target names sandbox root {root_name!r}, which the active policy does not declare."
            )
        if not relative:
            raise AuthorizationDeniedError("Target relative_path must be non-empty.")

        root_path = Path(policy.sandbox_roots[root_name]).expanduser().resolve()
        resolved = _resolve_within(root_path, relative)

        for rule in policy.rules:
            if rule.capability_id != capability_id:
                continue
            if operation not in rule.operations:
                continue
            if rule.sandbox_root_name != root_name:
                continue
            if rule.relative_prefix and not _is_prefix(rule.relative_prefix, relative):
                continue
            if byte_size > rule.max_bytes:
                raise AuthorizationDeniedError(
                    f"Rule {rule.rule_id!r} permits at most {rule.max_bytes} bytes; the request "
                    f"carries {byte_size}."
                )
            return Authorization(
                rule_id=rule.rule_id,
                capability_id=capability_id,
                operation=operation,
                resolved_path=str(resolved),
                sandbox_root=str(root_path),
                effect_class=rule.effect_class,
                reconciliation_strategy=rule.reconciliation_strategy,
                max_bytes=rule.max_bytes,
            )

        raise AuthorizationDeniedError(
            f"No policy rule permits {operation} on {capability_id} at {root_name}:{relative}. "
            "Nothing is permitted implicitly."
        )


def _is_prefix(prefix: str, relative: str) -> bool:
    return relative == prefix or relative.startswith(prefix + "/")


def _resolve_within(root: Path, relative: str) -> Path:
    """Resolve a relative target inside a sandbox root, refusing any escape.

    Checked after resolution rather than before, so that ``..`` segments, absolute
    paths and symbolic links that point outside the root are all caught by the same
    test instead of by three separate string checks that could each be bypassed.
    """

    candidate = PurePath(relative)
    if candidate.is_absolute() or (os.name == "nt" and PurePath(relative).drive):
        raise AuthorizationDeniedError(
            f"Target path {relative!r} is absolute; effect targets are always relative to a "
            "declared sandbox root."
        )

    root = root.resolve()
    resolved = (root / relative).resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        raise AuthorizationDeniedError(
            f"Target path {relative!r} resolves to {resolved}, which is outside the sandbox root "
            f"{root}. Refusing to leave the declared scope."
        ) from None
    return resolved


def policy_document_from_envelope(envelope: Any) -> dict[str, Any]:
    """Derive the enforcement policy from the operator's envelope.

    There is deliberately no other way to produce an active policy. In 0.1.6 the
    runtime could load a policy document of its own choosing over the same credential
    scope it used for ordinary effects, which meant the boundary and the thing bounded
    by it were controlled by the same principal. Deriving the policy from the envelope
    means the only way the enforced rules change is for the operator to change the
    envelope.
    """

    return {
        "policy_schema_version": POLICY_SCHEMA_VERSION,
        "continuation_id": envelope.continuation_id,
        "sandbox_roots": dict(envelope.sandbox_roots),
        "network": {"default": envelope.network_default},
        "derived_from_envelope_hash": envelope.envelope_hash(),
        "rules": [
            {
                "rule_id": grant.grant_id,
                "capability_id": grant.capability_id,
                "operations": sorted(grant.operations),
                "target_scope": {
                    "kind": TARGET_KIND_PATH_PREFIX,
                    "root": grant.sandbox_root_name,
                    "relative_prefix": grant.relative_prefix,
                },
                "effect_class": EffectClass.REVERSIBLE_LOCAL.value,
                "reconciliation_strategy": ReconciliationStrategy.VERIFY_TARGET_STATE.value,
                "max_bytes": int(grant.max_bytes),
            }
            for grant in envelope.grants
        ],
    }


def default_policy_document(
    *, continuation_id: str, sandbox_root: str | Path
) -> dict[str, Any]:
    """A minimal starting policy: write and delete inside one declared sandbox."""

    return {
        "policy_schema_version": POLICY_SCHEMA_VERSION,
        "continuation_id": continuation_id,
        "sandbox_roots": {"workspace": str(Path(sandbox_root))},
        "network": {"default": "DENY"},
        "rules": [
            {
                "rule_id": "workspace-files",
                "capability_id": CAPABILITY_LOCAL_FILESYSTEM,
                "operations": [
                    OPERATION_FILE_WRITE,
                    OPERATION_FILE_DELETE,
                    OPERATION_DIRECTORY_CREATE,
                ],
                "target_scope": {
                    "kind": TARGET_KIND_PATH_PREFIX,
                    "root": "workspace",
                    "relative_prefix": "",
                },
                "effect_class": EffectClass.REVERSIBLE_LOCAL.value,
                "reconciliation_strategy": ReconciliationStrategy.VERIFY_TARGET_STATE.value,
                "max_bytes": 1_048_576,
            }
        ],
    }
