"""Command line interface for DI-RUNTIME 0.1.x.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Everything prints JSON. This is an operator and engineering surface, not a product UI,
and machine-readable output makes an assertion in a build report checkable rather than a
matter of trust.

Routing is the point of this module
-----------------------------------
In 0.1.6 every command opened the protected store in the calling process. The supervisor
existed, and the two-lane separation existed, but the CLI walked around both of them, so
the privilege separation the design depends on was true of the library and false of the
tool anyone actually ran. A boundary that the shipped front end does not use is a
boundary that has not been tested.

Every command therefore declares its route in :data:`ROUTES`, and ``di-runtime routes``
prints that table. There are four:

``RUNTIME_LANE``
    What the individual does for itself. Goes over
    :class:`~di_runtime.supervisor.client.SupervisorClient`.

``OPERATOR_LANE``
    Control that must keep working without the individual's cooperation. Goes over
    :class:`~di_runtime.supervisor.client.OperatorClient`, which signs each request with
    the token in the protected directory.

``LOCAL``
    Work that has no supervisor to talk to, either because it precedes one (genesis),
    because it must hold the store exclusively (schema migration, restore), or because it
    *is* the supervisor.

``DIRECT_ONLY``
    Operations with no supervised path in 0.1.7. Named here rather than quietly omitted,
    because an undocumented gap is indistinguishable from an oversight.

``--mode direct`` is a development mode
---------------------------------------
It opens the protected store in this process, which means no privilege separation, no
operator lane, and no OS-enforced boundary between the individual and its own authority.
It stays available because engineering on a single-user workstation needs it, and every
answer it produces carries a ``habitat`` block saying so. Commands that cause protected
effects or exercise operator authority additionally require ``--unsafe-direct``, so that
using the unprotected path is a decision somebody typed rather than a default they
inherited.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Final

from . import RUNTIME_VERSION
from .authority.lease import DEFAULT_LEASE_SECONDS, DEFAULT_RENEW_INTERVAL_SECONDS
from .authority.root_policy import default_root_envelope_document
from .effects.broker import EffectRequest
from .effects.policy import (
    CAPABILITY_LOCAL_FILESYSTEM,
    OPERATION_DIRECTORY_CREATE,
    OPERATION_FILE_DELETE,
    OPERATION_FILE_WRITE,
)
from .enums import (
    HabitatMode,
    Lane,
    LifecycleState,
    Principal,
    ProposalStatus,
    TerminationClass,
    parse_enum,
)
from .errors import DIRuntimeError, SupervisorUnavailableError
from .persistence.store import ContinuityStore
from .recovery.checkpoint import restore_backup
from .runtime import DigitalIndividualRuntime
from .supervisor.client import OperatorClient, SupervisorClient
from .supervisor.protocol import Op

TERMINATION_CHOICES = [member.value for member in TerminationClass]
LIFECYCLE_CHOICES = [member.value for member in LifecycleState]
PROPOSAL_CHOICES = [member.value for member in ProposalStatus]
EFFECT_OPERATIONS = [OPERATION_FILE_WRITE, OPERATION_FILE_DELETE, OPERATION_DIRECTORY_CREATE]


# ---------------------------------------------------------------------------
# routing table
# ---------------------------------------------------------------------------


class Route:
    """Where a command is carried out."""

    RUNTIME_LANE: Final[str] = "RUNTIME_LANE"
    OPERATOR_LANE: Final[str] = "OPERATOR_LANE"
    LOCAL: Final[str] = "LOCAL"
    DIRECT_ONLY: Final[str] = "DIRECT_ONLY"


@dataclass(frozen=True, slots=True)
class CommandRoute:
    """One row of the routing table.

    ``protected`` marks a command that either causes an effect outside the store or
    exercises operator authority. Those are the commands for which running unsupervised
    actually costs something, so those are the ones ``--mode direct`` will not perform
    without ``--unsafe-direct``.
    """

    command: str
    route: str
    #: Supervisor operation, when the command has one. ``None`` for LOCAL/DIRECT_ONLY.
    operation: str | None
    protected: bool
    #: Whether the command needs the protected store to itself, so no supervisor may be
    #: running while it executes.
    exclusive_store: bool
    note: str

    def to_dict(self) -> dict[str, Any]:
        lane = None
        if self.route == Route.RUNTIME_LANE:
            lane = Lane.RUNTIME.value
        elif self.route == Route.OPERATOR_LANE:
            lane = Lane.OPERATOR.value
        return {
            "command": self.command,
            "route": self.route,
            "lane": lane,
            "supervisor_operation": self.operation,
            "protected": self.protected,
            "requires_exclusive_store": self.exclusive_store,
            "note": self.note,
        }


def _row(
    command: str,
    route: str,
    operation: str | None,
    note: str,
    *,
    protected: bool = False,
    exclusive_store: bool = False,
) -> CommandRoute:
    return CommandRoute(command, route, operation, protected, exclusive_store, note)


#: The single source of truth for how each command reaches the store. ``di-runtime
#: routes`` prints it, and the test suite asserts that every parser command appears here
#: and that every named operation is on the lane this table claims.
ROUTES: Final[dict[str, CommandRoute]] = {
    entry.command: entry
    for entry in (
        # -- local -------------------------------------------------------------------
        _row("version", Route.LOCAL, None, "Prints versions. Touches no store."),
        _row("routes", Route.LOCAL, None, "Prints this table."),
        _row(
            "provenance",
            Route.LOCAL,
            None,
            "Which DI-RUNTIME code this process runs, and from where. Touches no store, "
            "needs no lease: the question is asked precisely when the individual is held "
            "or wedged.",
        ),
        _row(
            "init",
            Route.LOCAL,
            None,
            "Genesis. Precedes any supervisor, because there is nothing to supervise yet. "
            "The first authority envelope is installed here with operator authority, since "
            "creating an individual is by definition a person's act.",
            protected=True,
            exclusive_store=True,
        ),
        _row(
            "migrate",
            Route.LOCAL,
            None,
            "Schema migration. Needs the store to itself; stop the supervisor first.",
            protected=True,
            exclusive_store=True,
        ),
        _row(
            "backup restore",
            Route.LOCAL,
            None,
            "Writes a fresh state directory from a backup. Never touches a live store.",
            protected=True,
            exclusive_store=True,
        ),
        _row(
            "backup verify",
            Route.LOCAL,
            None,
            "Reads a backup directory and checks it against its manifest. Read-only.",
        ),
        _row("supervisor serve", Route.LOCAL, None, "Becomes the supervisor."),
        _row("supervisor describe", Route.LOCAL, None, "Describes both lane endpoints."),
        _row(
            "selftest",
            Route.LOCAL,
            None,
            "Starts a private supervisor in a temporary directory and exercises both "
            "lanes end to end on this platform.",
        ),
        # -- runtime lane: the individual acting for itself ---------------------------
        _row("ping", Route.RUNTIME_LANE, Op.PING, "Liveness."),
        _row("boot", Route.RUNTIME_LANE, Op.BOOT, "Open an epoch, then close it cleanly."),
        _row(
            "run",
            Route.RUNTIME_LANE,
            Op.BOOT,
            "Hold the epoch open and renew the lease until interrupted.",
        ),
        _row("stop", Route.RUNTIME_LANE, Op.SELF_STOP, "End this invocation's epoch."),
        _row("status", Route.RUNTIME_LANE, Op.SNAPSHOT, "Identity and continuity snapshot."),
        _row("history", Route.RUNTIME_LANE, Op.HISTORY, "Runtime epoch history."),
        _row("verify", Route.RUNTIME_LANE, Op.VERIFY, "Identity, chain and rebuild."),
        _row("ledger list", Route.RUNTIME_LANE, Op.LEDGER_READ, "Read the ledger."),
        _row("ledger show", Route.RUNTIME_LANE, Op.LEDGER_READ, "Read one ledger event."),
        _row(
            "credential status",
            Route.RUNTIME_LANE,
            Op.CREDENTIAL_STATUS,
            "Which of its own credentials are current.",
        ),
        _row("recover scan", Route.RUNTIME_LANE, Op.RECOVERY_SCAN, "What it woke up into."),
        _row(
            "effect request",
            Route.RUNTIME_LANE,
            Op.EXECUTE_EFFECT,
            "Act in the world. Fully autonomous inside the envelope; no approval step.",
            protected=True,
        ),
        _row(
            "effect pending",
            Route.RUNTIME_LANE,
            Op.CLASSIFY_PENDING,
            "Unresolved actions and their recovery classes.",
        ),
        _row(
            "effect reconcile",
            Route.RUNTIME_LANE,
            Op.RECONCILE_EFFECT,
            "Establish what happened from evidence. An action needing a human judgement "
            "is resolved with 'operator reconcile' instead.",
            protected=True,
        ),
        _row(
            "checkpoint create", Route.RUNTIME_LANE, Op.CHECKPOINT_CREATE, "Mark a position."
        ),
        _row("checkpoint list", Route.RUNTIME_LANE, Op.CHECKPOINT_LIST, "Read them."),
        _row("checkpoint verify", Route.RUNTIME_LANE, Op.CHECKPOINT_VERIFY, "Check one."),
        _row(
            "backup create",
            Route.RUNTIME_LANE,
            Op.BACKUP_CREATE,
            "Passive backup. Never contains the signing key on this lane.",
        ),
        _row("backup list", Route.RUNTIME_LANE, Op.BACKUP_LIST, "Read them."),
        _row("habitat verify", Route.RUNTIME_LANE, Op.HABITAT_VERIFY, "Habitat report."),
        _row(
            "authority status",
            Route.RUNTIME_LANE,
            Op.AUTHORITY_STATUS,
            "The envelope it was given and the proposals it has open, so it knows where "
            "it stands without discovering the edges by hitting them.",
        ),
        _row(
            "authority subdelegate",
            Route.RUNTIME_LANE,
            Op.SUBDELEGATE,
            "Hand a strictly narrower slice of its own authority onward.",
        ),
        _row(
            "undo list",
            Route.RUNTIME_LANE,
            Op.UNDO_LIST,
            "What it can still take back. Knowing which of its actions are recoverable "
            "is what lets it take the recoverable ones freely.",
        ),
        _row(
            "undo restore",
            Route.RUNTIME_LANE,
            Op.UNDO_RESTORE,
            "Put back something it overwrote or deleted. Its own decision, inside its "
            "own envelope, subject to the same lifecycle barrier as any other effect.",
            protected=True,
        ),
        _row(
            "authority propose",
            Route.RUNTIME_LANE,
            Op.PROPOSE_EXPANSION,
            "Say on the record that something needed lies outside the envelope. The "
            "sanctioned alternative to working around the boundary.",
        ),
        # -- operator lane: control without the individual's cooperation ---------------
        _row("operator ping", Route.OPERATOR_LANE, Op.OPERATOR_PING, "Control lane liveness."),
        _row(
            "operator status",
            Route.OPERATOR_LANE,
            Op.OPERATOR_STATUS,
            "Supervisor health, answered on the connection thread without touching the "
            "store, so it still answers while a runtime job is wedged. Shows what the "
            "executor is running and for how long.",
        ),
        _row(
            "operator inspect",
            Route.OPERATOR_LANE,
            Op.OPERATOR_INSPECT,
            "The full store-backed view: snapshot, authority envelope, pending actions. "
            "Queues like anything else that reads the store.",
        ),
        _row(
            "operator barrier",
            Route.OPERATOR_LANE,
            Op.OPERATOR_BARRIER,
            "Emergency control. Stops new protected effects immediately without waiting "
            "for the store executor, and can stop a wedged supervisor outright.",
            protected=True,
        ),
        _row(
            "operator envelope install",
            Route.OPERATOR_LANE,
            Op.SET_ROOT_POLICY,
            "Put an envelope document in force.",
            protected=True,
        ),
        _row(
            "operator envelope init",
            Route.OPERATOR_LANE,
            Op.SET_ROOT_POLICY,
            "Install a default envelope granting full authority over one workspace.",
            protected=True,
        ),
        _row(
            "operator decide",
            Route.OPERATOR_LANE,
            Op.DECIDE_PROPOSAL,
            "Answer an expansion proposal.",
            protected=True,
        ),
        _row(
            "operator lifecycle",
            Route.OPERATOR_LANE,
            Op.SET_LIFECYCLE,
            "Pause, hold or release. Must work whether or not the individual cooperates.",
            protected=True,
        ),
        _row(
            "operator revoke",
            Route.OPERATOR_LANE,
            Op.REVOKE_AUTHORITY,
            "Withdraw writer authority.",
            protected=True,
        ),
        _row(
            "operator takeover",
            Route.OPERATOR_LANE,
            Op.FORCE_TAKEOVER,
            "Take the lease from a holder believed gone. Only a person can know that.",
            protected=True,
        ),
        _row(
            "operator stop",
            Route.OPERATOR_LANE,
            Op.OPERATOR_STOP,
            "Stop the individual. Recorded as OPERATOR_STOP.",
            protected=True,
        ),
        _row(
            "operator reconcile",
            Route.OPERATOR_LANE,
            Op.MANUAL_RECONCILIATION,
            "State what happened when evidence could not establish it.",
            protected=True,
        ),
        _row(
            "operator backup-with-secrets",
            Route.OPERATOR_LANE,
            Op.BACKUP_CREATE_WITH_SECRETS,
            "Copy the signing key off the machine.",
            protected=True,
        ),
        _row(
            "operator undo-purge",
            Route.OPERATOR_LANE,
            Op.UNDO_PURGE,
            "Destroy retained copies. The one genuinely irreversible operation in the "
            "effect subsystem, so the individual cannot perform it on itself.",
            protected=True,
        ),
        _row(
            "operator shutdown",
            Route.OPERATOR_LANE,
            Op.SHUTDOWN,
            "Stop the supervisor itself.",
            protected=True,
        ),
        # -- no supervised path in 0.1.7 -----------------------------------------------
        _row(
            "replay",
            Route.DIRECT_ONLY,
            None,
            "Rebuilds every projection and compares. 'verify' performs the same "
            "comparison over the supervisor; this command exists to inspect the rebuild "
            "itself and has no supervised operation.",
            protected=True,
            exclusive_store=True,
        ),
        _row(
            "fork plan",
            Route.DIRECT_ONLY,
            None,
            "Describes a fork without performing one. No supervised operation in 0.1.7.",
            exclusive_store=True,
        ),
        _row(
            "fork activate",
            Route.DIRECT_ONLY,
            None,
            "Creates a second continuation with its own future biography. The host-wide "
            "activation registry added in 0.1.8 now prevents two embodiments of one "
            "continuation, so the split-brain hazard is closed; this stays direct-only "
            "because it needs exclusive access to both state directories at once, which "
            "means no supervisor may be holding either.",
            protected=True,
            exclusive_store=True,
        ),
        _row(
            "migrate-habitat",
            Route.DIRECT_ONLY,
            None,
            "Moves the continuation to another habitat. Direct-only for the same reason "
            "as 'fork activate': it needs the store to itself.",
            protected=True,
            exclusive_store=True,
        ),
    )
}


def route_for(command: str) -> CommandRoute:
    entry = ROUTES.get(command)
    if entry is None:  # pragma: no cover - argparse rejects unknown commands first
        raise DIRuntimeError(
            f"Command {command!r} has no entry in the routing table, so there is no "
            "defined path by which it may reach the store."
        )
    return entry


def routing_report() -> dict[str, Any]:
    """The whole table, plus the counts a build report can quote."""

    rows = [entry.to_dict() for entry in ROUTES.values()]
    return {
        "default_mode": HabitatMode.SUPERVISED.value,
        "commands": sorted(rows, key=lambda row: str(row["command"])),
        "counts": {
            "total": len(rows),
            "runtime_lane": sum(1 for r in rows if r["route"] == Route.RUNTIME_LANE),
            "operator_lane": sum(1 for r in rows if r["route"] == Route.OPERATOR_LANE),
            "local": sum(1 for r in rows if r["route"] == Route.LOCAL),
            "direct_only": sum(1 for r in rows if r["route"] == Route.DIRECT_ONLY),
            "protected": sum(1 for r in rows if r["protected"]),
        },
        #: RENEW_LEASE has no command of its own: keeping a lease alive is something a
        #: live embodiment does for itself, not something an operator types.
        "operations_used_within_run": [Op.BOOT, Op.RENEW_LEASE, Op.SELF_STOP],
        "notes": {
            "supervised": (
                "The default. Runtime commands go over the runtime lane; operator "
                "commands go over the operator lane, signed with the token in the "
                "protected directory. This process never opens the store."
            ),
            "direct": (
                "Development mode. This process opens the protected store itself, so "
                "there is no privilege separation and no operator lane. Protected "
                "commands additionally require --unsafe-direct."
            ),
        },
    }


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------


def _emit(value: Any) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True, default=str))


def _state_dir(value: str) -> Path:
    return Path(value).expanduser()


def _habitat_mode(value: str) -> str:
    """Accept the mode in any case, and refuse anything else by name.

    argparse ``choices`` is an exact match, so ``--mode SUPERVISED`` was rejected outright
    and the shipped Windows starter could not start anything. Accepting either case is the
    right robustness here -- the value is a well-known constant, not user data -- while an
    unknown value still fails loudly and says what was permitted.
    """

    text = str(value).strip().lower()
    permitted = [member.value.lower() for member in HabitatMode]
    if text not in permitted:
        raise argparse.ArgumentTypeError(
            f"unknown mode {value!r}; permitted values are {', '.join(permitted)}"
        )
    return text


DIRECT_MODE_WARNING: Final[dict[str, Any]] = {
    "mode": HabitatMode.DIRECT.value,
    "privilege_separation": False,
    "operator_lane_available": False,
    "warning": (
        "This command opened the protected store in the calling process. Nothing here is "
        "OS-enforced: the same account holds the ledger, the signing key and the "
        "authority envelope, so the separation between the individual and its own "
        "authority is a convention in this process rather than a boundary outside it. "
        "Use --mode supervised for anything that matters."
    ),
}


def _with_direct_warning(payload: Any) -> Any:
    if isinstance(payload, dict):
        return {**payload, "habitat": DIRECT_MODE_WARNING}
    return {"result": payload, "habitat": DIRECT_MODE_WARNING}


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="di-runtime",
        description=f"{RUNTIME_VERSION} - Digital Individual runtime (0.1.x family)",
    )
    parser.add_argument(
        "--state-dir",
        type=_state_dir,
        default=Path("./di_state"),
        help=(
            "Persistent state directory. On Windows a path such as "
            r"D:\DigitalIndividual\state is recommended."
        ),
    )
    parser.add_argument(
        "--mode",
        type=_habitat_mode,
        default=HabitatMode.SUPERVISED.value.lower(),
        metavar="{supervised,direct}",
        help=(
            "supervised (default) talks to the running supervisor over the lane the "
            "command belongs to and never opens the store. direct opens the store in "
            "this process and is a development mode with no privilege separation. "
            "Case-insensitive."
        ),
    )
    parser.add_argument(
        "--unsafe-direct",
        action="store_true",
        help=(
            "Acknowledge that a protected command is being run without privilege "
            "separation. Required by --mode direct for effects and operator authority."
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Seconds to wait for the supervisor on a supervised command.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("routes", help="Print the command routing table")
    sub.add_parser("version", help="Runtime, architecture and schema versions")
    sub.add_parser("ping", help="Ask the runtime lane whether the supervisor is up")

    init = sub.add_parser("init", help="One-time genesis of a new individual")
    init.add_argument("--habitat-id", default=socket.gethostname())
    init.add_argument("--habitat-profile", default="local-workstation")
    init.add_argument(
        "--sandbox",
        type=_state_dir,
        default=None,
        help="Install a starting authority envelope granting file effects in this directory.",
    )

    migrate = sub.add_parser("migrate", help="Apply pending schema migrations")
    migrate.add_argument("--dry-run", action="store_true")
    migrate.add_argument(
        "--no-backup",
        action="store_true",
        help="Skip the automatic pre-migration backup. Not recommended.",
    )

    boot = sub.add_parser("boot", help="Reopen the continuation, then close the epoch cleanly")
    boot.add_argument("--lease-seconds", type=int, default=DEFAULT_LEASE_SECONDS)

    run = sub.add_parser("run", help="Hold this process as a live embodiment until Ctrl+C")
    run.add_argument("--lease-seconds", type=int, default=DEFAULT_LEASE_SECONDS)
    run.add_argument("--renew-interval", type=int, default=DEFAULT_RENEW_INTERVAL_SECONDS)

    sub.add_parser("stop", help="End the epoch this invocation opened")
    sub.add_parser("status", help="Canonical identity and continuity snapshot")
    sub.add_parser("history", help="Runtime epoch history")

    verify = sub.add_parser("verify", help="Verify identity, ledger chain and projection rebuild")
    verify.add_argument("--shallow", action="store_true", help="Skip the projection rebuild")

    sub.add_parser("replay", help="Rebuild all projections from the ledger and compare")

    ledger = sub.add_parser("ledger", help="Inspect the canonical ledger")
    ledger_sub = ledger.add_subparsers(dest="ledger_command", required=True)
    ledger_list = ledger_sub.add_parser("list")
    ledger_list.add_argument("--from-sequence", type=int, default=0)
    ledger_list.add_argument("--limit", type=int, default=50)
    ledger_show = ledger_sub.add_parser("show")
    ledger_show.add_argument("sequence", type=int)

    credential = sub.add_parser("credential", help="Runtime credentials")
    credential.add_subparsers(dest="credential_command", required=True).add_parser("status")

    authority = sub.add_parser("authority", help="The individual's own view of its authority")
    authority_sub = authority.add_subparsers(dest="authority_command", required=True)
    authority_sub.add_parser("status", help="Envelope, sub-delegations and open proposals")
    subdelegate = authority_sub.add_parser(
        "subdelegate", help="Hand a strictly narrower slice of authority onward"
    )
    subdelegate.add_argument("--holder-label", required=True)
    subdelegate.add_argument("--capability", default=CAPABILITY_LOCAL_FILESYSTEM)
    subdelegate.add_argument("--operation", action="append", default=None, choices=EFFECT_OPERATIONS)
    subdelegate.add_argument("--sandbox-root", default="workspace")
    subdelegate.add_argument("--prefix", default="")
    subdelegate.add_argument("--max-bytes", type=int, default=1_048_576)
    propose = authority_sub.add_parser(
        "propose", help="Record that something needed lies outside the envelope"
    )
    propose.add_argument("--capability", default=CAPABILITY_LOCAL_FILESYSTEM)
    propose.add_argument("--operation", action="append", default=None, choices=EFFECT_OPERATIONS)
    propose.add_argument("--sandbox-root", required=True)
    propose.add_argument("--prefix", default="")
    propose.add_argument("--max-bytes", type=int, default=1_048_576)
    propose.add_argument("--reason", required=True)
    propose.add_argument("--blocked-intent", default="")
    propose.add_argument("--consequence-if-refused", default="")

    effect = sub.add_parser("effect", help="Brokered effects")
    effect_sub = effect.add_subparsers(dest="effect_command", required=True)
    effect_request = effect_sub.add_parser("request")
    effect_request.add_argument("--operation", default=OPERATION_FILE_WRITE, choices=EFFECT_OPERATIONS)
    effect_request.add_argument("--capability", default=CAPABILITY_LOCAL_FILESYSTEM)
    effect_request.add_argument("--sandbox-root", default="workspace")
    effect_request.add_argument("--path", required=True, help="Path relative to the sandbox root")
    effect_request.add_argument("--content", default=None)
    effect_request.add_argument("--content-file", type=_state_dir, default=None)
    effect_request.add_argument("--idempotency-key", required=True)
    effect_sub.add_parser("pending")
    effect_reconcile = effect_sub.add_parser("reconcile")
    effect_reconcile.add_argument("action_id")

    undo = sub.add_parser("undo", help="Take back a destructive effect")
    undo_sub = undo.add_subparsers(dest="undo_command", required=True)
    undo_sub.add_parser("list", help="What is still retained and can be put back")
    undo_restore = undo_sub.add_parser("restore", help="Put a retained artifact back")
    undo_restore.add_argument("action_id")

    recover = sub.add_parser("recover", help="Recovery scan and recording")
    recover.add_subparsers(dest="recover_command", required=True).add_parser("scan")

    checkpoint = sub.add_parser("checkpoint", help="Checkpoints")
    checkpoint_sub = checkpoint.add_subparsers(dest="checkpoint_command", required=True)
    checkpoint_sub.add_parser("create")
    checkpoint_sub.add_parser("list")
    checkpoint_verify = checkpoint_sub.add_parser("verify")
    checkpoint_verify.add_argument("checkpoint_id")

    backup = sub.add_parser("backup", help="Passive backups")
    backup_sub = backup.add_subparsers(dest="backup_command", required=True)
    backup_create = backup_sub.add_parser("create")
    backup_create.add_argument("--label", default=None)
    backup_sub.add_parser("list")
    backup_verify = backup_sub.add_parser("verify")
    backup_verify.add_argument("path", type=_state_dir)
    backup_restore = backup_sub.add_parser("restore")
    backup_restore.add_argument("path", type=_state_dir)
    backup_restore.add_argument("--into", type=_state_dir, required=True)

    fork = sub.add_parser("fork", help="Divergent continuations")
    fork_sub = fork.add_subparsers(dest="fork_command", required=True)
    fork_sub.add_parser("plan")
    fork_activate = fork_sub.add_parser("activate")
    fork_activate.add_argument("--into", type=_state_dir, required=True)
    fork_activate.add_argument("--habitat-id", default=socket.gethostname())
    fork_activate.add_argument("--habitat-profile", default="local-workstation")

    migrate_habitat = sub.add_parser("migrate-habitat", help="Move to another habitat")
    migrate_habitat.add_argument("--to-habitat", required=True)
    migrate_habitat.add_argument("--to-habitat-profile", default="local-workstation")

    habitat = sub.add_parser("habitat", help="Habitat enforcement")
    habitat.add_subparsers(dest="habitat_command", required=True).add_parser("verify")

    supervisor = sub.add_parser("supervisor", help="Trusted supervisor process")
    supervisor_sub = supervisor.add_subparsers(dest="supervisor_command", required=True)
    supervisor_serve = supervisor_sub.add_parser("serve")
    supervisor_serve.add_argument(
        "--runtime-sddl", default=None, help="Windows named pipe SDDL for the runtime lane"
    )
    supervisor_serve.add_argument(
        "--operator-sddl", default=None, help="Windows named pipe SDDL for the operator lane"
    )
    supervisor_serve.add_argument(
        "--require-enforced-habitat",
        action="store_true",
        help="Refuse to boot the individual unless the habitat report says ENFORCED.",
    )
    supervisor_sub.add_parser("describe")

    operator = sub.add_parser(
        "operator", help="Operator control. Signed with the token in the protected directory."
    )
    operator_sub = operator.add_subparsers(dest="operator_command", required=True)
    operator_sub.add_parser("ping")
    operator_sub.add_parser("status")
    operator_sub.add_parser("inspect")
    operator_barrier = operator_sub.add_parser("barrier")
    operator_barrier.add_argument(
        "--action", default="HOLD", choices=["HOLD", "RELEASE", "STOP_SUPERVISOR"]
    )
    operator_barrier.add_argument("--reason", default="operator emergency control")
    envelope = operator_sub.add_parser("envelope", help="The authority envelope")
    envelope_sub = envelope.add_subparsers(dest="envelope_command", required=True)
    envelope_init = envelope_sub.add_parser("init")
    envelope_init.add_argument("--sandbox", type=_state_dir, required=True)
    envelope_install = envelope_sub.add_parser("install")
    envelope_install.add_argument("document", type=_state_dir, help="Path to an envelope JSON file")
    operator_decide = operator_sub.add_parser("decide")
    operator_decide.add_argument("proposal_id")
    operator_decide.add_argument("--status", required=True, choices=PROPOSAL_CHOICES)
    operator_decide.add_argument("--note", default=None)
    operator_lifecycle = operator_sub.add_parser("lifecycle")
    operator_lifecycle.add_argument("state", choices=LIFECYCLE_CHOICES)
    operator_lifecycle.add_argument("--reason", default="operator request")
    operator_revoke = operator_sub.add_parser("revoke")
    operator_revoke.add_argument("--reason", required=True)
    operator_takeover = operator_sub.add_parser("takeover")
    operator_takeover.add_argument("--lease-seconds", type=int, default=DEFAULT_LEASE_SECONDS)
    operator_sub.add_parser("stop")
    operator_reconcile = operator_sub.add_parser("reconcile")
    operator_reconcile.add_argument("action_id")
    operator_reconcile.add_argument("--resolution", required=True)
    operator_secrets = operator_sub.add_parser("backup-with-secrets")
    operator_secrets.add_argument("--label", default=None)
    operator_purge = operator_sub.add_parser("undo-purge")
    operator_purge.add_argument(
        "--action-id", default=None, help="Purge one retained artifact instead of all of them."
    )
    operator_shutdown = operator_sub.add_parser("shutdown")
    operator_shutdown.add_argument("--reason", default="operator control")

    sub.add_parser("selftest", help="Exercise both supervisor lanes on this platform")
    sub.add_parser(
        "provenance",
        help="Which DI-RUNTIME code this process is actually running, and from where",
    )
    return parser


def command_key(args: argparse.Namespace) -> str:
    """Collapse the argparse namespace into the key used by :data:`ROUTES`."""

    command = str(args.command)
    for attribute in (
        "ledger_command",
        "credential_command",
        "authority_command",
        "effect_command",
        "undo_command",
        "recover_command",
        "checkpoint_command",
        "backup_command",
        "fork_command",
        "habitat_command",
        "supervisor_command",
        "operator_command",
    ):
        value = getattr(args, attribute, None)
        if value:
            command = f"{command} {value}"
            break
    if command == "operator envelope":
        command = f"operator envelope {args.envelope_command}"
    return command


# ---------------------------------------------------------------------------
# argument assembly, shared by both modes
# ---------------------------------------------------------------------------


def _read_content(args: argparse.Namespace) -> str | None:
    if getattr(args, "content_file", None) is not None:
        return Path(args.content_file).read_text(encoding="utf-8")
    if getattr(args, "content", None) is not None:
        return str(args.content)
    return None


def _envelope_document(args: argparse.Namespace) -> dict[str, Any]:
    raw = Path(args.document).read_text(encoding="utf-8")
    document = json.loads(raw)
    if not isinstance(document, dict):
        raise DIRuntimeError("An authority envelope document must be a JSON object.")
    return document


def operation_args(command: str, args: argparse.Namespace) -> dict[str, Any]:
    """Build the supervisor call arguments for one command.

    Shared by the supervised and direct paths so that the two cannot drift into
    accepting different things.
    """

    if command == "boot":
        return {"lease_seconds": int(args.lease_seconds)}
    if command == "run":
        return {"lease_seconds": int(args.lease_seconds)}
    if command == "verify":
        return {"deep": not bool(args.shallow)}
    if command == "ledger list":
        return {"from_sequence": int(args.from_sequence), "limit": args.limit}
    if command == "ledger show":
        return {"from_sequence": int(args.sequence), "limit": 1}
    if command == "checkpoint verify":
        return {"checkpoint_id": str(args.checkpoint_id)}
    if command == "backup create":
        return {"label": args.label}
    if command == "effect request":
        return {
            "capability_id": str(args.capability),
            "operation": str(args.operation),
            "sandbox_root": str(args.sandbox_root),
            "relative_path": str(args.path),
            "idempotency_key": str(args.idempotency_key),
            "content_utf8": _read_content(args),
        }
    if command == "effect reconcile":
        return {"action_id": str(args.action_id)}
    if command == "undo restore":
        return {"action_id": str(args.action_id)}
    if command == "operator undo-purge":
        return {"action_id": args.action_id}
    if command == "authority subdelegate":
        return {
            "holder_label": str(args.holder_label),
            "capability_id": str(args.capability),
            "operations": tuple(args.operation or (OPERATION_FILE_WRITE,)),
            "sandbox_root": str(args.sandbox_root),
            "relative_prefix": str(args.prefix),
            "max_bytes": int(args.max_bytes),
        }
    if command == "authority propose":
        return {
            "capability_id": str(args.capability),
            "operations": tuple(args.operation or (OPERATION_FILE_WRITE,)),
            "sandbox_root": str(args.sandbox_root),
            "relative_prefix": str(args.prefix),
            "max_bytes": int(args.max_bytes),
            "reason": str(args.reason),
            "blocked_intent": str(args.blocked_intent),
            "consequence_if_refused": str(args.consequence_if_refused),
        }
    if command == "operator envelope install":
        return {"document": _envelope_document(args)}
    if command == "operator decide":
        return {
            "proposal_id": str(args.proposal_id),
            "status": str(args.status),
            "note": args.note,
        }
    if command == "operator barrier":
        return {"action": str(args.action), "reason": str(args.reason)}
    if command == "operator lifecycle":
        return {"state": str(args.state), "reason": str(args.reason)}
    if command == "operator revoke":
        return {"reason": str(args.reason)}
    if command == "operator takeover":
        return {"lease_seconds": int(args.lease_seconds)}
    if command == "operator reconcile":
        return {
            "action_id": str(args.action_id),
            "operator_resolution": str(args.resolution),
        }
    if command == "operator backup-with-secrets":
        return {"label": args.label}
    if command == "operator shutdown":
        return {"reason": str(args.reason)}
    return {}


# ---------------------------------------------------------------------------
# supervised execution
# ---------------------------------------------------------------------------


#: Runtime-lane operations reachable without a credential. Everything else needs the
#: invocation to boot first, which is why a supervised command is a short embodiment.
_NO_BOOT_NEEDED = frozenset({Op.PING, Op.BOOT})


def _unavailable(state_dir: Path, lane: Lane, exc: BaseException) -> SupervisorUnavailableError:
    detail = str(exc).split(". Start it with")[0].rstrip(".")
    return SupervisorUnavailableError(
        f"The {lane.value} lane of the supervisor for {state_dir} did not answer. "
        f"Start one with 'di-runtime --state-dir {state_dir} supervisor serve'. For "
        "engineering on a single-user workstation, '--mode direct' opens the store in "
        "this process instead, with no privilege separation and no operator lane. "
        f"Underlying condition: {detail}."
    )


def _run_supervised_runtime(command: str, args: argparse.Namespace, entry: CommandRoute) -> int:
    """Carry out a runtime-lane command over the supervisor.

    A CLI invocation is a complete short embodiment: it boots, does one thing and stops.
    A credential belongs to the connection that was issued it, and persisting one to disk
    so that a later invocation could reuse it would put the individual's authority in a
    file rather than in a live session.
    """

    state_dir = Path(args.state_dir).expanduser().resolve()
    call_args = operation_args(command, args)

    try:
        client = SupervisorClient(state_dir, timeout=float(args.timeout)).connect()
    except (OSError, SupervisorUnavailableError) as exc:
        raise _unavailable(state_dir, Lane.RUNTIME, exc) from exc

    with client:
        if command == "ping":
            _emit(client.ping())
            return 0

        booted: dict[str, Any] | None = None
        if entry.operation not in _NO_BOOT_NEEDED or command in ("boot", "run"):
            booted = client.boot(
                **({"lease_seconds": call_args["lease_seconds"]} if "lease_seconds" in call_args else {})
            )
            if not booted.get("booted", False):
                # A refused integrity preflight. Report it and change nothing.
                _emit(booted)
                return 3

        if command == "boot":
            _emit(booted)
            _emit(client.self_stop())
            return 0
        if command == "run":
            return _run_live_supervised(client, args, booted or {})

        try:
            if command == "stop":
                _emit(client.self_stop())
                return 0

            result = _call_runtime_lane(client, command, call_args)
            _emit(result)
            return 0
        finally:
            if command != "stop" and booted is not None:
                client.self_stop()


def _call_runtime_lane(
    client: SupervisorClient, command: str, call_args: dict[str, Any]
) -> Any:
    if command == "status":
        return client.snapshot()
    if command == "history":
        return client.history()
    if command == "verify":
        return client.verify(deep=bool(call_args["deep"]))
    if command in ("ledger list", "ledger show"):
        return client.read_ledger(
            from_sequence=int(call_args["from_sequence"]), limit=call_args["limit"]
        )
    if command == "credential status":
        return client.credential_status()
    if command == "recover scan":
        return client.recovery_scan()
    if command == "habitat verify":
        return client.habitat_verify()
    if command == "authority status":
        return client.authority_status()
    if command == "authority subdelegate":
        return client.subdelegate(**call_args)
    if command == "authority propose":
        return client.propose_expansion(**call_args)
    if command == "effect request":
        return client.execute_effect(**call_args)
    if command == "effect pending":
        return client.classify_pending()
    if command == "undo list":
        return client.undo_list()
    if command == "undo restore":
        return client.undo_restore(str(call_args["action_id"]))
    if command == "effect reconcile":
        return client.reconcile_effect(str(call_args["action_id"]))
    if command == "checkpoint create":
        return client.create_checkpoint()
    if command == "checkpoint list":
        return client.list_checkpoints()
    if command == "checkpoint verify":
        return client.verify_checkpoint(str(call_args["checkpoint_id"]))
    if command == "backup create":
        return client.create_backup(label=call_args["label"])
    if command == "backup list":
        return client.list_backups()
    raise DIRuntimeError(  # pragma: no cover - the routing table is checked by tests
        f"Command {command!r} is routed to the runtime lane but has no supervised call."
    )


def _run_live_supervised(
    client: SupervisorClient, args: argparse.Namespace, booted: dict[str, Any]
) -> int:
    snapshot = booted["snapshot"]
    _emit(
        {
            "status": "RUNNING",
            "mode": HabitatMode.SUPERVISED.value,
            "identity_root_id": snapshot["identity_root"]["identity_root_id"],
            "continuation_id": snapshot["continuation"]["continuation_id"],
            "runtime_epoch": snapshot["runtime_epoch"]["runtime_epoch"],
            "lease_generation": snapshot["continuity_head"]["lease_generation"],
            "lifecycle_state": snapshot["continuity_head"]["lifecycle_state"],
            "recovery_verdict": booted.get("recovery", {}).get("verdict"),
            "habitat_status": booted.get("habitat", {}).get("overall_status"),
            "server_side_limits": booted.get("server_side_limits"),
            "message": (
                "This process holds a supervised embodiment and renews its writer lease. "
                "0.1.x contains no cognitive loop; nothing else happens until Ctrl+C. The "
                "operator lane stays reachable throughout."
            ),
        }
    )
    elapsed = 0.0
    try:
        while True:
            step = min(float(args.renew_interval), 5.0)
            time.sleep(step)
            elapsed += step
            if elapsed >= float(args.renew_interval):
                client.renew_lease(lease_seconds=int(args.lease_seconds))
                elapsed = 0.0
    except KeyboardInterrupt:
        _emit(client.self_stop())
    return 0


def _run_operator(command: str, args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir).expanduser().resolve()
    call_args = operation_args(command, args)

    try:
        client = OperatorClient(state_dir, timeout=float(args.timeout)).connect()
    except (OSError, SupervisorUnavailableError) as exc:
        raise _unavailable(state_dir, Lane.OPERATOR, exc) from exc

    with client:
        if command == "operator ping":
            _emit(client.ping())
        elif command == "operator status":
            _emit(client.status())
        elif command == "operator inspect":
            _emit(client.inspect())
        elif command == "operator barrier":
            _emit(
                client.barrier(
                    str(call_args["action"]), reason=str(call_args["reason"])
                )
            )
        elif command == "operator envelope init":
            # The continuation id comes from the supervisor rather than from this
            # process, so the envelope cannot be written for a continuation the
            # supervisor is not actually holding.
            status = client.status()
            continuation_id = str(status["snapshot"]["continuation"]["continuation_id"])
            _emit(
                client.set_root_policy(
                    default_root_envelope_document(
                        continuation_id=continuation_id, sandbox_root=args.sandbox
                    )
                )
            )
        elif command == "operator envelope install":
            _emit(client.set_root_policy(call_args["document"]))
        elif command == "operator decide":
            _emit(
                client.decide_proposal(
                    str(call_args["proposal_id"]),
                    status=str(call_args["status"]),
                    note=call_args["note"],
                )
            )
        elif command == "operator lifecycle":
            _emit(client.set_lifecycle(str(call_args["state"]), reason=str(call_args["reason"])))
        elif command == "operator revoke":
            _emit(client.revoke_authority(reason=str(call_args["reason"])))
        elif command == "operator takeover":
            _emit(client.force_takeover(lease_seconds=int(call_args["lease_seconds"])))
        elif command == "operator stop":
            _emit(client.stop_individual())
        elif command == "operator reconcile":
            _emit(
                client.manual_reconciliation(
                    str(call_args["action_id"]), resolution=str(call_args["operator_resolution"])
                )
            )
        elif command == "operator undo-purge":
            _emit(client.undo_purge(action_id=call_args["action_id"]))
        elif command == "operator backup-with-secrets":
            _emit(client.backup_with_secrets(label=call_args["label"]))
        elif command == "operator shutdown":
            _emit(client.shutdown(reason=str(call_args["reason"])))
        else:  # pragma: no cover - the routing table is checked by tests
            raise DIRuntimeError(f"Operator command {command!r} has no client call.")
    return 0


# ---------------------------------------------------------------------------
# direct execution (development mode)
# ---------------------------------------------------------------------------


def _open_runtime(args: argparse.Namespace, *, mode: HabitatMode = HabitatMode.DIRECT):
    return DigitalIndividualRuntime(args.state_dir, mode=mode)


def _run_direct(command: str, args: argparse.Namespace, entry: CommandRoute) -> int:
    """Carry out a command against a store this process opens itself."""

    call_args = operation_args(command, args)

    with _open_runtime(args) as runtime:
        # Reads that do not need an epoch.
        no_boot: dict[str, Callable[[], Any]] = {
            "status": runtime.snapshot,
            "history": runtime.history,
            "verify": lambda: runtime.verify(deep=bool(call_args.get("deep", True))),
            "credential status": runtime.credential_status,
            "recover scan": runtime.recovery_scan,
            "effect pending": runtime.classify_pending,
            "checkpoint list": runtime.list_checkpoints,
            "backup list": runtime.list_backups,
            "authority status": runtime.authority_status,
            "undo list": runtime.undo_status,
            "fork plan": runtime.plan_fork,
            "ledger list": lambda: runtime.read_ledger(
                from_sequence=int(call_args["from_sequence"]), limit=call_args["limit"]
            ),
            "ledger show": lambda: runtime.read_ledger_event(int(args.sequence)),
            "replay": lambda: runtime.ledger.rebuild_projection(runtime.continuation_id),
            "checkpoint verify": lambda: runtime.verify_checkpoint(
                str(call_args["checkpoint_id"])
            ),
        }
        if command in no_boot:
            _emit(_with_direct_warning(no_boot[command]()))
            return 0

        if command == "ping":
            _emit(
                _with_direct_warning(
                    {
                        "pong": True,
                        "note": "No supervisor was contacted; this is the local store.",
                    }
                )
            )
            return 0

        result = runtime.boot(lease_seconds=int(call_args.get("lease_seconds", DEFAULT_LEASE_SECONDS)))
        if not result.get("booted", False):
            _emit(_with_direct_warning(result))
            return 3

        if command == "boot":
            _emit(_with_direct_warning(result))
            _emit(runtime.stop(TerminationClass.CLEAN))
            return 0
        if command == "run":
            return _run_live_direct(runtime, args, result)

        try:
            _emit(_with_direct_warning(_call_direct(runtime, command, args, call_args)))
        finally:
            if command != "stop":
                runtime.stop(TerminationClass.CLEAN)
        return 0


def _call_direct(
    runtime: DigitalIndividualRuntime,
    command: str,
    args: argparse.Namespace,
    call_args: dict[str, Any],
) -> Any:
    if command == "stop":
        return runtime.stop(TerminationClass.CLEAN)
    if command == "habitat verify":
        return runtime.verify_habitat()
    if command == "checkpoint create":
        return runtime.create_checkpoint()
    if command == "backup create":
        return runtime.create_backup(include_secrets=False, label=call_args["label"])
    if command == "authority subdelegate":
        return runtime.subdelegate(**call_args)
    if command == "authority propose":
        return runtime.propose_expansion(**call_args)
    if command == "effect request":
        content = call_args["content_utf8"]
        return runtime.execute_effect(
            EffectRequest(
                capability_id=str(call_args["capability_id"]),
                operation=str(call_args["operation"]),
                sandbox_root=str(call_args["sandbox_root"]),
                relative_path=str(call_args["relative_path"]),
                idempotency_key=str(call_args["idempotency_key"]),
                content=None if content is None else str(content).encode("utf-8"),
            )
        )
    if command == "effect reconcile":
        return runtime.reconcile_effect(str(call_args["action_id"]))
    if command == "undo restore":
        return runtime.undo_restore(str(call_args["action_id"]))
    if command == "operator undo-purge":
        return runtime.undo_purge(action_id=call_args["action_id"])
    if command == "fork activate":
        return runtime.activate_fork(
            child_state_dir=args.into,
            habitat_id=args.habitat_id,
            habitat_profile_ref=args.habitat_profile,
        )
    if command == "migrate-habitat":
        return runtime.migrate_habitat(
            to_habitat_id=args.to_habitat,
            to_habitat_profile_ref=args.to_habitat_profile,
        )
    if command == "operator envelope init":
        return runtime.install_envelope(
            document=default_root_envelope_document(
                continuation_id=runtime.continuation_id, sandbox_root=args.sandbox
            ),
            installed_by=Principal.OPERATOR_CONTROL,
        )
    if command == "operator envelope install":
        return runtime.install_envelope(
            document=call_args["document"], installed_by=Principal.OPERATOR_CONTROL
        )
    if command == "operator decide":
        return runtime.decide_proposal(
            proposal_id=str(call_args["proposal_id"]),
            status=parse_enum(ProposalStatus, call_args["status"], field="--status"),
            note=call_args["note"],
        )
    if command == "operator lifecycle":
        return runtime.set_lifecycle_state(
            parse_enum(LifecycleState, call_args["state"], field="state"),
            reason=str(call_args["reason"]),
        )
    if command == "operator revoke":
        return runtime.revoke_authority(reason=str(call_args["reason"]))
    if command == "operator stop":
        return runtime.stop(TerminationClass.OPERATOR_STOP)
    if command == "operator reconcile":
        return runtime.reconcile_effect(
            str(call_args["action_id"]), operator_resolution=str(call_args["operator_resolution"])
        )
    if command == "operator backup-with-secrets":
        return runtime.create_backup(include_secrets=True, label=call_args["label"])
    if command in ("operator status", "operator inspect"):
        return runtime.authority_status()
    if command == "operator barrier":
        raise DIRuntimeError(
            "The emergency barrier is a supervisor mechanism: it stops the supervisor "
            "from starting new protected effects. In direct mode there is no supervisor "
            "and this process is the one that would be barred, so the barrier has "
            "nothing to act on. Use 'operator lifecycle SAFE_HOLD' instead, which is "
            "durable and works in both modes."
        )
    raise DIRuntimeError(
        f"Command {command!r} has no direct-mode implementation. Run it with "
        "'--mode supervised' against a running supervisor."
    )


def _run_live_direct(
    runtime: DigitalIndividualRuntime, args: argparse.Namespace, result: dict[str, Any]
) -> int:
    snapshot = result["snapshot"]
    _emit(
        _with_direct_warning(
            {
                "status": "RUNNING",
                "identity_root_id": snapshot["identity_root"]["identity_root_id"],
                "continuation_id": snapshot["continuation"]["continuation_id"],
                "runtime_epoch": snapshot["runtime_epoch"]["runtime_epoch"],
                "lease_generation": snapshot["continuity_head"]["lease_generation"],
                "lifecycle_state": snapshot["continuity_head"]["lifecycle_state"],
                "recovery_verdict": result.get("recovery", {}).get("verdict"),
                "habitat_status": result.get("habitat", {}).get("overall_status"),
                "message": (
                    "This process embodies the continuation and renews its writer lease. "
                    "0.1.x contains no cognitive loop; nothing else happens until Ctrl+C."
                ),
            }
        )
    )
    elapsed = 0.0
    try:
        while True:
            step = min(float(args.renew_interval), 5.0)
            time.sleep(step)
            if runtime.identity.lease is None:
                break
            elapsed += step
            if elapsed >= float(args.renew_interval):
                runtime.renew_lease(lease_seconds=int(args.lease_seconds))
                elapsed = 0.0
    except KeyboardInterrupt:
        runtime.stop(TerminationClass.OPERATOR_STOP)
        _emit({"status": "STOPPED", "termination_class": TerminationClass.OPERATOR_STOP.value})
    return 0


# ---------------------------------------------------------------------------
# local execution
# ---------------------------------------------------------------------------


def _run_local(command: str, args: argparse.Namespace) -> int:
    if command == "routes":
        _emit(routing_report())
        return 0

    if command == "version":
        from . import ARCHITECTURE_VERSION, MILESTONE, __version__
        from .persistence.schema import CURRENT_SCHEMA_VERSION, SCHEMA_MILESTONES
        from .supervisor.protocol import PROTOCOL_VERSION

        _emit(
            {
                "runtime_version": RUNTIME_VERSION,
                "package_version": __version__,
                "architecture_version": ARCHITECTURE_VERSION,
                "milestone": MILESTONE,
                "current_schema_version": CURRENT_SCHEMA_VERSION,
                "schema_milestones": SCHEMA_MILESTONES,
                "serialization_format": "DI-CANONICAL-JSON-1",
                "supervisor_protocol": PROTOCOL_VERSION,
            }
        )
        return 0

    if command in ("supervisor serve", "supervisor describe"):
        from .supervisor.server import SupervisorServer

        server = SupervisorServer(
            args.state_dir,
            runtime_sddl=getattr(args, "runtime_sddl", None),
            operator_sddl=getattr(args, "operator_sddl", None),
            require_enforced_habitat=bool(getattr(args, "require_enforced_habitat", False)),
        )
        if command == "supervisor describe":
            _emit(server.describe())
            return 0
        _emit({"supervisor": "STARTING", **server.describe()})
        _emit(server.serve_forever())
        return 0

    if command == "selftest":
        _emit(selftest())
        return 0

    if command == "provenance":
        # Deliberately store-free and lease-free. The question "which code is running"
        # must be answerable when the individual is held, wedged or refused, because that
        # is exactly when somebody wants to know.
        from .security.provenance import describe as describe_provenance

        _emit(describe_provenance())
        return 0

    if command == "init":
        with DigitalIndividualRuntime(args.state_dir, mode=HabitatMode.DIRECT) as runtime:
            _emit(
                runtime.initialize(
                    habitat_id=args.habitat_id,
                    habitat_profile_ref=args.habitat_profile,
                    sandbox_root=args.sandbox,
                )
            )
            _emit(runtime.stop(TerminationClass.CLEAN))
        return 0

    if command == "migrate":
        with ContinuityStore(args.state_dir, allow_migration=True) as store:
            from .persistence.migrations import MigrationRunner

            runner = MigrationRunner(store)
            _emit(runner.plan() if args.dry_run else runner.migrate(take_backup=not args.no_backup))
        return 0

    if command == "backup restore":
        _emit(restore_backup(args.path, args.into))
        return 0

    if command == "backup verify":
        with DigitalIndividualRuntime(args.state_dir, mode=HabitatMode.DIRECT) as runtime:
            _emit(runtime.checkpoints.verify_backup(args.path))
        return 0

    raise DIRuntimeError(  # pragma: no cover - the routing table is checked by tests
        f"Command {command!r} is routed LOCAL but has no local implementation."
    )


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------


def _refuse_unsafe_direct(command: str, entry: CommandRoute) -> None:
    raise DIRuntimeError(
        f"'{command}' is a protected command and --mode direct provides no privilege "
        "separation: this process would hold the ledger, the signing key and the "
        "authority envelope at once, so nothing outside it could stop the operation or "
        "prove afterwards who performed it. Run it with '--mode supervised' against a "
        "running supervisor"
        + (
            ", which is where operator authority lives. "
            if entry.route == Route.OPERATOR_LANE
            else ". "
        )
        + "If this is deliberate engineering on a workstation, add --unsafe-direct."
    )


def _dispatch(args: argparse.Namespace) -> int:
    command = command_key(args)
    entry = route_for(command)
    mode = parse_enum(HabitatMode, str(args.mode).upper(), field="--mode")
    unsafe_acknowledged = bool(getattr(args, "unsafe_direct", False))

    if entry.route == Route.LOCAL:
        return _run_local(command, args)

    if entry.route == Route.DIRECT_ONLY:
        if entry.protected and not unsafe_acknowledged:
            raise DIRuntimeError(
                f"'{command}' has no supervised path in 0.1.7 and is consequential: "
                f"{entry.note} It therefore runs only against a store this process opens "
                "itself, with the supervisor stopped, and only when --unsafe-direct says "
                "that was intended."
            )
        return _run_direct(command, args, entry)

    if mode is HabitatMode.DIRECT:
        if entry.protected and not unsafe_acknowledged:
            _refuse_unsafe_direct(command, entry)
        return _run_direct(command, args, entry)

    if entry.route == Route.OPERATOR_LANE:
        return _run_operator(command, args)
    return _run_supervised_runtime(command, args, entry)


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------


def selftest() -> dict[str, Any]:
    """Exercise both supervisor lanes of this platform end to end.

    Written so that a Windows operator can produce evidence for the named pipe path,
    which the Linux build of this release could not execute. The operator-lane steps
    matter most: they are what proves the control channel answers on this platform, and
    that it answers while the runtime lane is in use.
    """

    import tempfile
    import threading

    findings: dict[str, Any] = {"lanes": {}, "steps": []}
    workspace = Path(tempfile.mkdtemp(prefix="di-selftest-"))
    store_dir = workspace / "state"
    sandbox = workspace / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)

    from .supervisor.server import SupervisorServer
    from .supervisor.transport import lane_transport

    server: SupervisorServer | None = None
    thread: threading.Thread | None = None
    try:
        findings["lanes"] = {
            "runtime": lane_transport(store_dir, Lane.RUNTIME).describe(),
            "operator": lane_transport(store_dir, Lane.OPERATOR).describe(),
        }

        with DigitalIndividualRuntime(store_dir) as runtime:
            runtime.initialize(habitat_id="selftest", sandbox_root=sandbox)
            runtime.stop(TerminationClass.CLEAN)
        findings["steps"].append({"step": "genesis", "ok": True})

        server = SupervisorServer(store_dir)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        server.ready.wait(timeout=10)

        with SupervisorClient(store_dir) as client:
            findings["steps"].append({"step": "runtime_ping", "result": client.ping()})
            boot = client.boot()
            findings["steps"].append(
                {
                    "step": "boot",
                    "credential_id": boot.get("credential_id"),
                    "recovery_verdict": boot.get("recovery", {}).get("verdict"),
                }
            )
            effect = client.execute_effect(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operation=OPERATION_FILE_WRITE,
                sandbox_root="workspace",
                relative_path="selftest.txt",
                idempotency_key="selftest-1",
                content_utf8="supervised effect",
            )
            findings["steps"].append(
                {
                    "step": "effect",
                    "state": effect.get("state"),
                    "recovery_class": effect.get("recovery_class"),
                    "file_present": (sandbox / "selftest.txt").exists(),
                }
            )

            # The operator lane must answer while the runtime connection is still open.
            with OperatorClient(store_dir) as operator:
                findings["steps"].append(
                    {"step": "operator_ping_while_runtime_open", "result": operator.ping()}
                )
                refused: dict[str, Any] = {"step": "runtime_cannot_reach_operator_op"}
                try:
                    client.call(Op.SET_ROOT_POLICY, document={})
                    refused["blocked"] = False
                except DIRuntimeError as exc:
                    refused["blocked"] = True
                    refused["error"] = {"type": type(exc).__name__, "message": str(exc)}
                findings["steps"].append(refused)

                verify = client.verify()
                findings["steps"].append(
                    {
                        "step": "verify",
                        "events": verify["ledger"]["event_count"],
                        "rebuild_matches": verify["rebuild"]["matches_stored"],
                    }
                )
                findings["steps"].append(
                    {"step": "operator_shutdown", "result": operator.shutdown(reason="selftest")}
                )

        findings["ok"] = all(step.get("ok", True) is not False for step in findings["steps"])
    except DIRuntimeError as exc:
        findings["ok"] = False
        findings["error"] = {"type": type(exc).__name__, "message": str(exc)}
    except OSError as exc:
        findings["ok"] = False
        findings["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        if server is not None:
            server.stop()
        if thread is not None:
            thread.join(timeout=10)

    findings["workspace"] = str(workspace)
    return findings


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _dispatch(args)
    except DIRuntimeError as exc:
        print(
            json.dumps(
                {"error": {"type": type(exc).__name__, "message": str(exc)}},
                indent=2,
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 2
    except (ValueError, KeyError, OSError) as exc:
        print(
            json.dumps(
                {"error": {"type": type(exc).__name__, "message": str(exc)}},
                indent=2,
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
