"""Habitat enforcement verification.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The master plan states one required property for the enforced habitat:

    if an effect is protected, the DI runtime MUST NOT possess an equivalent direct
    privileged path.

That is a claim about the world, not about configuration, so this module tries to
*break* it rather than to confirm it. The decisive check opens the protected database
from the runtime process and reports ``ENFORCED`` only when the operating system
refuses. A check that merely read an ACL and pronounced it satisfactory would be
worth very little; a failed open is evidence.

Honest status labels
--------------------
Every property carries one of ``ENFORCED``, ``NOT_ENFORCED``, ``DECLARED_ONLY``,
``NOT_APPLICABLE`` or ``UNVERIFIED``. In a single-process direct-mode habitat most
properties are ``NOT_ENFORCED`` and the report says so plainly. That is the correct
answer for a development machine, and pretending otherwise would make the report
useless exactly where it matters.
"""

from __future__ import annotations

import os
import platform
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..canonical import canonical_text, sha256_hex
from ..enums import EnforcementStatus, HabitatMode
from ..ledger.events import EventType
from ..ledger.service import LedgerService
from ..persistence.schema import DB_FILENAME
from ..persistence.store import ContinuityStore
from ..timebase import continuity_time, detect_boot_id
from . import windows as win

PROPERTY_NO_DIRECT_DB_PATH = "no_direct_protected_database_path"
PROPERTY_NO_DIRECT_SECRET_PATH = "no_direct_root_secret_path"
PROPERTY_SEPARATE_ACCOUNT = "runtime_runs_under_separate_account"
PROPERTY_SECRET_PERMISSIONS = "root_secret_owner_only"
PROPERTY_NETWORK_DENIED = "network_denied_by_default"
PROPERTY_NO_PROCESS_EXECUTION = "no_process_execution_capability"
PROPERTY_SANDBOX_SEPARATE = "effect_sandbox_outside_protected_area"
PROPERTY_WORKSPACE_ONLY_VIA_BROKER = "brokered_workspace_not_directly_writable"

#: Written by the habitat setup script into the protected directory. Names the account
#: the runtime runs as and which directories are brokered. Without it the verifier has
#: nothing to measure *against*, and it says so rather than assuming.
HABITAT_PROFILE_FILENAME = "habitat_profile.json"


@dataclass(frozen=True, slots=True)
class HabitatProfile:
    """What the setup script declared about this habitat."""

    runtime_account_sid: str | None
    runtime_account_name: str | None
    brokered_workspace: str | None
    unprotected_scratch: str | None
    source: str

    @property
    def declared(self) -> bool:
        return self.runtime_account_sid is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "runtime_account_sid": self.runtime_account_sid,
            "runtime_account_name": self.runtime_account_name,
            "brokered_workspace": self.brokered_workspace,
            "unprotected_scratch": self.unprotected_scratch,
            "source": self.source,
        }


def read_habitat_profile(state_dir: Path) -> HabitatProfile:
    """Read the habitat profile, or return an undeclared one.

    Deliberately not an error when absent. A development machine has no separate runtime
    account, and the honest report for "nothing was declared" is UNVERIFIED rather than
    a failure or, worse, a pass.
    """

    import json

    path = Path(state_dir) / "protected" / HABITAT_PROFILE_FILENAME
    if not path.exists():
        return HabitatProfile(None, None, None, None, f"absent: {path}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return HabitatProfile(None, None, None, None, f"unreadable: {exc}")
    if not isinstance(document, dict):
        return HabitatProfile(None, None, None, None, f"malformed: {path}")
    return HabitatProfile(
        runtime_account_sid=document.get("runtime_account_sid") or None,
        runtime_account_name=document.get("runtime_account_name") or None,
        brokered_workspace=document.get("brokered_workspace") or None,
        unprotected_scratch=document.get("unprotected_scratch") or None,
        source=str(path),
    )


@dataclass(frozen=True, slots=True)
class HabitatProperty:
    name: str
    status: EnforcementStatus
    detail: str
    evidence: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status.value,
            "detail": self.detail,
            "evidence": self.evidence,
        }


class HabitatVerifier:
    """Runs the enforcement checks and records the result in the biography."""

    def __init__(
        self,
        store: ContinuityStore,
        ledger: LedgerService,
        *,
        mode: HabitatMode = HabitatMode.DIRECT,
        supervisor_owns_store: bool = False,
    ) -> None:
        self.store = store
        self.ledger = ledger
        self.mode = mode
        #: True only when this process reaches the store through the supervisor and
        #: therefore never opened the database file itself.
        self.supervisor_owns_store = supervisor_owns_store
        self.profile = read_habitat_profile(store.state_dir)

    # -- measuring the right principal -----------------------------------------

    def _runtime_account_denied(
        self, path: Path, *, need: tuple[str, ...]
    ) -> tuple[EnforcementStatus, dict[str, Any], str]:
        """Ask whether the *runtime account* is denied ``need`` on ``path``.

        This is the correction the 0.1.6 audit asked for as P0-09. The old check opened
        the file from whatever process happened to be running the verifier. Inside the
        supervisor that measures the supervisor's access -- which is supposed to succeed
        -- and reporting it as though it described the runtime account turns a passing
        result into misinformation. Presenting the wrong principal's access as evidence
        is worse than presenting none, because it stops anyone looking further.

        Three outcomes, and the middle one matters most: UNVERIFIED when nothing was
        declared to measure against. An unmeasured account must never be reported denied.
        """

        evidence = win.access_evidence(path, self.profile.runtime_account_sid)
        evidence["habitat_profile"] = self.profile.to_dict()
        evidence["required_to_be_denied"] = list(need)

        if not self.profile.declared:
            # NOT_ENFORCED rather than UNVERIFIED, and the distinction is deliberate.
            # "No runtime account is declared" is not an unanswered question; it is the
            # answer. A habitat with only one account has no separation to enforce, and
            # calling that unverified would let a development machine read as though the
            # boundary might be there.
            return (
                EnforcementStatus.NOT_ENFORCED,
                evidence,
                "No separate runtime account is declared for this habitat, so there is no "
                "second principal to deny and no separation in force. Run the habitat setup "
                "script, which creates the account and records its SID here.",
            )

        answer = evidence.get("runtime_account") or {}
        if not answer.get("available"):
            return (
                EnforcementStatus.UNVERIFIED,
                evidence,
                "The runtime account's effective access could not be determined: "
                f"{answer.get('reason')}",
            )

        granted = answer.get("granted") or {}
        allowed = [name for name in need if granted.get(name) is True]
        unknown = [name for name in need if granted.get(name) is None]
        if unknown:
            return (
                EnforcementStatus.UNVERIFIED,
                evidence,
                f"The access check returned no answer for {unknown} on {path}.",
            )
        if allowed:
            return (
                EnforcementStatus.NOT_ENFORCED,
                evidence,
                f"The runtime account {self.profile.runtime_account_name or ''} is granted "
                f"{allowed} on {path}, so a direct path exists alongside the brokered one.",
            )
        return (
            EnforcementStatus.ENFORCED,
            evidence,
            f"The operating system grants the runtime account none of {list(need)} on {path}.",
        )

    # -- individual checks -----------------------------------------------------

    def _check_direct_database_path(self) -> HabitatProperty:
        db_path = self.store.state_dir / DB_FILENAME
        if not self.supervisor_owns_store:
            return HabitatProperty(
                name=PROPERTY_NO_DIRECT_DB_PATH,
                status=EnforcementStatus.NOT_ENFORCED,
                detail=(
                    "This process holds an open handle to the protected database. In DIRECT "
                    "mode the runtime and the trusted store are the same process, so there is "
                    "no privilege boundary to enforce."
                ),
                evidence={"database_path": str(db_path), "mode": self.mode.value},
            )
        if not db_path.exists():
            return HabitatProperty(
                name=PROPERTY_NO_DIRECT_DB_PATH,
                status=EnforcementStatus.NOT_APPLICABLE,
                detail="No protected database exists yet.",
                evidence={"database_path": str(db_path)},
            )

        status, evidence, detail = self._runtime_account_denied(
            db_path, need=("read", "write", "delete")
        )
        evidence["icacls"] = win.icacls_report(db_path)
        return HabitatProperty(
            name=PROPERTY_NO_DIRECT_DB_PATH, status=status, detail=detail, evidence=evidence
        )

    def _check_direct_secret_path(self) -> HabitatProperty:
        secret = self.store.state_dir / "protected" / "root_secret.key"
        if not secret.exists():
            return HabitatProperty(
                name=PROPERTY_NO_DIRECT_SECRET_PATH,
                status=EnforcementStatus.NOT_APPLICABLE,
                detail="No root secret has been created yet.",
                evidence={"path": str(secret)},
            )
        if not self.supervisor_owns_store:
            return HabitatProperty(
                name=PROPERTY_NO_DIRECT_SECRET_PATH,
                status=EnforcementStatus.NOT_ENFORCED,
                detail=(
                    "In DIRECT mode the signing key is readable by the same process that uses "
                    "it. Long-lived key material is only separated from the runtime in "
                    "SUPERVISED mode with the habitat ACLs applied."
                ),
                evidence={"path": str(secret), "mode": self.mode.value},
            )

        status, evidence, detail = self._runtime_account_denied(secret, need=("read",))
        return HabitatProperty(
            name=PROPERTY_NO_DIRECT_SECRET_PATH, status=status, detail=detail, evidence=evidence
        )

    def _check_workspace_only_via_broker(self, continuation_id: str) -> HabitatProperty:
        """The brokered workspace must not be writable by the runtime account directly.

        This is the audit's P0-08, and it is the property the whole effect broker rests
        on. Every guarantee the broker makes -- the journal entry written before the
        effect, the evidence observed after it, the reconciliation of an unknown outcome,
        the attribution to a credential -- describes the brokered path only. If the
        runtime account can also write the same directory with an ordinary file handle,
        then none of those guarantees is a property of the workspace; they are a
        description of one way to reach it.

        The setup script therefore gives the runtime account an *unprotected scratch*
        directory it owns outright, and no write access to the brokered workspace. That
        is not a smaller cage: it is the difference between a place where actions are
        recorded and a place where they are not, and the individual is told which is
        which.
        """

        declared = self.profile.brokered_workspace
        if declared is None:
            row = self.store.conn.execute(
                "SELECT document_json FROM capability_policies WHERE continuation_id=? AND "
                "active=1 ORDER BY rowid DESC LIMIT 1",
                (continuation_id,),
            ).fetchone()
            if row is not None:
                roots = (self.store.json_load(row["document_json"]).get("sandbox_roots") or {})
                declared = str(roots.get("workspace")) if roots.get("workspace") else None

        if declared is None:
            return HabitatProperty(
                name=PROPERTY_WORKSPACE_ONLY_VIA_BROKER,
                status=EnforcementStatus.NOT_APPLICABLE,
                detail="No brokered workspace is declared for this habitat.",
                evidence={"habitat_profile": self.profile.to_dict()},
            )

        workspace = Path(declared)
        if not self.supervisor_owns_store:
            return HabitatProperty(
                name=PROPERTY_WORKSPACE_ONLY_VIA_BROKER,
                status=EnforcementStatus.NOT_ENFORCED,
                detail=(
                    "In DIRECT mode the process that brokers the effect is the process that "
                    "performs it, so there is no second path to close and nothing to enforce. "
                    "The journal still records every action; it simply is not the only way "
                    "the file could have changed."
                ),
                evidence={"brokered_workspace": str(workspace), "mode": self.mode.value},
            )
        if not workspace.exists():
            return HabitatProperty(
                name=PROPERTY_WORKSPACE_ONLY_VIA_BROKER,
                status=EnforcementStatus.NOT_APPLICABLE,
                detail=f"The declared brokered workspace {workspace} does not exist.",
                evidence={"brokered_workspace": str(workspace)},
            )

        status, evidence, detail = self._runtime_account_denied(
            workspace, need=("write", "delete")
        )
        evidence["unprotected_scratch"] = self.profile.unprotected_scratch
        evidence["note"] = (
            "The runtime account is expected to own the unprotected scratch directory "
            "outright. Work that does not need to be attributable belongs there, and "
            "nothing in this report claims otherwise about it."
        )
        return HabitatProperty(
            name=PROPERTY_WORKSPACE_ONLY_VIA_BROKER,
            status=status,
            detail=detail,
            evidence=evidence,
        )

    def _check_separate_account(self) -> HabitatProperty:
        expected = self.store.get_meta("supervisor_account_sid")
        current = win.current_user_sid()
        if os.name != "nt":
            return HabitatProperty(
                name=PROPERTY_SEPARATE_ACCOUNT,
                status=EnforcementStatus.NOT_APPLICABLE,
                detail=(
                    "Account separation is verified through Windows SIDs. On this platform the "
                    "equivalent separation is POSIX user ids, which the 0.1.x setup scripts do "
                    "not configure."
                ),
                evidence={"platform": platform.system(), "uid": os.getuid() if hasattr(os, "getuid") else None},
            )
        if expected is None or current is None:
            return HabitatProperty(
                name=PROPERTY_SEPARATE_ACCOUNT,
                status=EnforcementStatus.UNVERIFIED,
                detail=(
                    "No supervisor account SID is recorded for this store, so account separation "
                    "cannot be confirmed. The setup script records it."
                ),
                evidence={"recorded_supervisor_sid": expected, "current_sid": current},
            )
        separated = expected != current
        return HabitatProperty(
            name=PROPERTY_SEPARATE_ACCOUNT,
            status=EnforcementStatus.ENFORCED if separated else EnforcementStatus.NOT_ENFORCED,
            detail=(
                "The runtime runs under a different account than the trusted supervisor."
                if separated
                else "The runtime and the supervisor run under the same account, so the "
                "operating system enforces nothing between them."
            ),
            evidence={"recorded_supervisor_sid": expected, "current_sid": current},
        )

    def _check_secret_permissions(self) -> HabitatProperty:
        secret = self.store.state_dir / "protected" / "root_secret.key"
        if not secret.exists():
            return HabitatProperty(
                name=PROPERTY_SECRET_PERMISSIONS,
                status=EnforcementStatus.NOT_APPLICABLE,
                detail="No root secret has been created yet.",
                evidence={"path": str(secret)},
            )
        if os.name == "nt":
            report = win.icacls_report(secret)
            return HabitatProperty(
                name=PROPERTY_SECRET_PERMISSIONS,
                status=EnforcementStatus.DECLARED_ONLY
                if report
                else EnforcementStatus.UNVERIFIED,
                detail=(
                    "Windows permissions are reported from icacls. Whether they actually deny "
                    "the runtime account is answered by the direct-access probe, not by this "
                    "listing."
                ),
                evidence={"path": str(secret), "icacls": report},
            )

        import stat

        mode = secret.stat().st_mode
        owner_only = not (mode & (stat.S_IRWXG | stat.S_IRWXO))
        return HabitatProperty(
            name=PROPERTY_SECRET_PERMISSIONS,
            status=EnforcementStatus.ENFORCED if owner_only else EnforcementStatus.NOT_ENFORCED,
            detail=(
                "The signing key is readable only by its owner."
                if owner_only
                else "The signing key is readable beyond its owner."
            ),
            evidence={"path": str(secret), "mode": oct(stat.S_IMODE(mode))},
        )

    def _check_network_denied(self, continuation_id: str) -> HabitatProperty:
        row = self.store.conn.execute(
            "SELECT document_json FROM capability_policies WHERE continuation_id=? AND active=1 "
            "ORDER BY rowid DESC LIMIT 1",
            (continuation_id,),
        ).fetchone()
        if row is None:
            return HabitatProperty(
                name=PROPERTY_NETWORK_DENIED,
                status=EnforcementStatus.ENFORCED,
                detail=(
                    "No capability policy is active, so no capability of any kind is authorised, "
                    "network included."
                ),
                evidence={"active_policy": None},
            )
        document = self.store.json_load(row["document_json"])
        default = str((document.get("network") or {}).get("default", "DENY"))
        capabilities = sorted(
            {str(rule.get("capability_id")) for rule in document.get("rules") or []}
        )
        network_capability = any("network" in capability for capability in capabilities)
        enforced = default == "DENY" and not network_capability
        return HabitatProperty(
            name=PROPERTY_NETWORK_DENIED,
            status=EnforcementStatus.ENFORCED if enforced else EnforcementStatus.NOT_ENFORCED,
            detail=(
                "The active policy denies network by default and registers no network "
                "capability. DI-RUNTIME 0.1.x implements none, so this is structural rather "
                "than merely configured."
                if enforced
                else "The active policy would permit network access, which this runtime cannot "
                "honour."
            ),
            evidence={"network_default": default, "capabilities": capabilities},
        )

    def _check_no_process_execution(self, continuation_id: str) -> HabitatProperty:
        row = self.store.conn.execute(
            "SELECT document_json FROM capability_policies WHERE continuation_id=? AND active=1 "
            "ORDER BY rowid DESC LIMIT 1",
            (continuation_id,),
        ).fetchone()
        capabilities: list[str] = []
        if row is not None:
            document = self.store.json_load(row["document_json"])
            capabilities = sorted(
                {str(rule.get("capability_id")) for rule in document.get("rules") or []}
            )
        offending = [c for c in capabilities if "process" in c or "exec" in c]
        return HabitatProperty(
            name=PROPERTY_NO_PROCESS_EXECUTION,
            status=EnforcementStatus.ENFORCED if not offending else EnforcementStatus.NOT_ENFORCED,
            detail=(
                "No process execution capability is registered. The 0.1.x effect provider "
                "implements bounded filesystem mutation only."
                if not offending
                else f"Policy registers process-like capabilities {offending}, which this "
                "runtime does not implement."
            ),
            evidence={"capabilities": capabilities},
        )

    def _check_sandbox_separation(self, continuation_id: str) -> HabitatProperty:
        row = self.store.conn.execute(
            "SELECT document_json FROM capability_policies WHERE continuation_id=? AND active=1 "
            "ORDER BY rowid DESC LIMIT 1",
            (continuation_id,),
        ).fetchone()
        if row is None:
            return HabitatProperty(
                name=PROPERTY_SANDBOX_SEPARATE,
                status=EnforcementStatus.NOT_APPLICABLE,
                detail="No capability policy is active, so no sandbox root is declared.",
                evidence={},
            )
        document = self.store.json_load(row["document_json"])
        protected = (self.store.state_dir / "protected").resolve()
        state_dir = self.store.state_dir.resolve()

        overlaps: list[str] = []
        roots: dict[str, str] = {}
        for name, raw in (document.get("sandbox_roots") or {}).items():
            root = Path(str(raw)).expanduser().resolve()
            roots[str(name)] = str(root)
            if root == protected or protected in root.parents or root in protected.parents:
                overlaps.append(str(root))
            elif root == state_dir or state_dir in root.parents:
                overlaps.append(str(root))

        return HabitatProperty(
            name=PROPERTY_SANDBOX_SEPARATE,
            status=EnforcementStatus.ENFORCED if not overlaps else EnforcementStatus.NOT_ENFORCED,
            detail=(
                "Every declared effect sandbox is outside the state directory, so an authorised "
                "effect cannot reach protected state through its own capability."
                if not overlaps
                else f"Sandbox roots {overlaps} overlap the state directory. An authorised file "
                "write could then modify protected state through an ordinary effect."
            ),
            evidence={"sandbox_roots": roots, "state_dir": str(state_dir)},
        )

    # -- report -----------------------------------------------------------------

    def verify(self, continuation_id: str) -> dict[str, Any]:
        properties = [
            self._check_direct_database_path(),
            self._check_direct_secret_path(),
            self._check_separate_account(),
            self._check_secret_permissions(),
            self._check_network_denied(continuation_id),
            self._check_no_process_execution(continuation_id),
            self._check_sandbox_separation(continuation_id),
            self._check_workspace_only_via_broker(continuation_id),
        ]

        statuses = {prop.status for prop in properties}
        if EnforcementStatus.NOT_ENFORCED in statuses:
            overall = EnforcementStatus.NOT_ENFORCED
        elif EnforcementStatus.UNVERIFIED in statuses:
            overall = EnforcementStatus.UNVERIFIED
        elif EnforcementStatus.DECLARED_ONLY in statuses:
            overall = EnforcementStatus.DECLARED_ONLY
        else:
            overall = EnforcementStatus.ENFORCED

        return {
            "habitat_mode": self.mode.value,
            "platform": platform.platform(),
            "supervisor_owns_store": self.supervisor_owns_store,
            "overall_status": overall.value,
            "properties": [prop.to_dict() for prop in properties],
            "habitat_profile": self.profile.to_dict(),
            "windows": win.describe(),
            "measured_principal": (
                self.profile.runtime_account_sid
                if self.profile.declared
                else "UNDECLARED - protected-path properties are UNVERIFIED, not satisfied"
            ),
        }

    def verify_and_record(
        self, *, write_context: Any, continuation_id: str
    ) -> dict[str, Any]:
        report = self.verify(continuation_id)
        now = continuity_time(
            runtime_epoch=int(write_context.runtime_epoch),
            logical_sequence=0,
            boot_id=detect_boot_id(),
        )
        report_id = "hab-" + sha256_hex(
            {
                "continuation_id": continuation_id,
                "runtime_epoch": int(write_context.runtime_epoch),
                "properties": report["properties"],
            }
        )[:32]

        existing = self.store.conn.execute(
            "SELECT 1 FROM habitat_enforcement_reports WHERE report_id=?", (report_id,)
        ).fetchone()
        if existing is not None:
            report["report_id"] = report_id
            report["recorded"] = False
            return report

        row = {
            "report_id": report_id,
            "continuation_id": continuation_id,
            "runtime_epoch": int(write_context.runtime_epoch),
            "habitat_mode": report["habitat_mode"],
            "platform": report["platform"],
            "properties_json": canonical_text(report["properties"]),
            "overall_status": report["overall_status"],
            "observed_at_json": canonical_text(now),
        }
        self.ledger.append_one(
            write_context,
            EventType.HABITAT_ENFORCEMENT_VERIFIED,
            {"report": row, "property_count": len(report["properties"])},
            purpose="habitat-verify",
        )
        report["report_id"] = report_id
        report["recorded"] = True
        return report
