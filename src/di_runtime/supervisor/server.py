"""The trusted supervisor: two lanes, one serialised executor.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Architecture
------------
Two endpoints, each with its own accept thread. Every accepted connection gets its own
short-lived handler thread, which does no work of its own: it reads a frame, puts a job
on a queue, waits for the answer and writes it back.

One executor thread owns the protected store and drains that queue. Operator jobs are
drained ahead of runtime jobs.

Three things follow from that shape, and each closes a finding from the 0.1.6 audit.

*The operator is never locked out.* In 0.1.6 the server handled one accepted connection
in an inner loop until the peer closed it, so a runtime client that simply held its
connection open made the supervisor unreachable. Now a busy runtime lane cannot starve
the operator lane: different accept threads, different queue priority.

*State mutation stays serial.* A SQLite connection belongs to the thread that opened it,
and the plan asks for boring, auditable infrastructure in the trusted computing base. One
executor thread means there is no lock ordering to get wrong.

*Operator control is unreachable from the individual.* Not because a check says so --
though one does -- but because the operator lane is a different socket or pipe whose
access control excludes the runtime account, and because every operator request must
carry a signature made with a key in the protected directory.

What the individual keeps
-------------------------
Everything on the runtime lane, without asking anyone: effects inside its envelope,
checkpoints, backups, reads, sub-delegation, and the ability to say on the record that it
needs more. No human is in any of those paths.
"""

from __future__ import annotations

import os
import queue
import signal
import time
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..authority.credentials import RuntimeCredential
from ..authority.principals import (
    contract_for,
    ensure_operator_token,
    require_lane,
    token_fingerprint,
    verify_operator_request,
)
from ..canonical import canonical_text, sha256_hex
from ..effects.broker import EffectRequest
from ..enums import (
    HabitatMode,
    Lane,
    LifecycleState,
    Principal,
    ProposalStatus,
    TerminationClass,
    parse_enum,
)
from ..errors import (
    CredentialInvalidError,
    DIRuntimeError,
    PrincipalViolationError,
    SupervisorProtocolError,
)
from ..ledger.events import EventType
from ..runtime import DigitalIndividualRuntime
from ..security import windows as win
from ..security import provenance
from ..security.emergency import EmergencyControlJournal
from ..security.resource_limits import ResourceBudget, ResourceLimiter
from ..timebase import continuity_time, detect_boot_id, utc_now_iso
from .protocol import Op, build_error, build_ok, validate_request
from .transport import lane_transport

#: Server-side ceilings. A caller may ask for less; it may not ask for more. In 0.1.6
#: these came straight from an unauthenticated request, so a caller could mint itself a
#: day-long lease and credential.
MAX_LEASE_SECONDS = 900
MAX_CREDENTIAL_SECONDS = 600

#: How long a single queued job may take before its caller is told it timed out. Bounds
#: the request lifetime so that one slow operation cannot pin a lane indefinitely.
JOB_TIMEOUT_SECONDS = 60.0

_OPERATOR_PRIORITY = 0
_RUNTIME_PRIORITY = 1

#: Process exit code for an operator-forced emergency stop, so the reason is visible to
#: whatever started the supervisor.
EXIT_EMERGENCY_STOP = 89


@dataclass(order=True)
class _Job:
    priority: int
    sequence: int
    op: str = field(compare=False)
    args: dict[str, Any] = field(compare=False, default_factory=dict)
    credential: dict[str, Any] | None = field(compare=False, default=None)
    lane: Lane = field(compare=False, default=Lane.RUNTIME)
    peer: dict[str, Any] = field(compare=False, default_factory=dict)
    done: threading.Event = field(compare=False, default_factory=threading.Event)
    result: Any = field(compare=False, default=None)
    error: BaseException | None = field(compare=False, default=None)


class SupervisorServer:
    """Serves the runtime lane and the operator lane from one protected store."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        runtime_sddl: str | None = None,
        operator_sddl: str | None = None,
        require_enforced_habitat: bool = False,
        resource_budget: ResourceBudget | None = None,
        apply_resource_limits: bool = True,
        supervisor_budget: ResourceBudget | None = None,
    ) -> None:
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.runtime_transport = lane_transport(
            self.state_dir, Lane.RUNTIME, runtime_sddl=runtime_sddl
        )
        self.operator_transport = lane_transport(
            self.state_dir, Lane.OPERATOR, operator_sddl=operator_sddl
        )
        #: In a production supervised habitat an unenforced habitat is a boot gate
        #: rather than a warning. Off by default so that a development machine still
        #: works, and the habitat report always says which it is.
        self.require_enforced_habitat = require_enforced_habitat

        #: Guard rails against a runaway process, applied by the supervisor before the
        #: individual does anything and not raisable from inside afterwards. Reported in
        #: describe() and at boot, because an individual that has to discover its memory
        #: ceiling by being killed learns nothing except that the ground is unreliable.
        self.resource_limiter = ResourceLimiter(
            resource_budget, supervisor_budget=supervisor_budget
        )
        self.apply_resource_limits = apply_resource_limits
        self._resource_report: dict[str, Any] = {
            "status": "NOT_APPLIED",
            "reason": "The supervisor has not started yet.",
        }

        self._runtime: DigitalIndividualRuntime | None = None
        self._operator_token: bytes | None = None
        self._stop = threading.Event()
        self._queue: "queue.PriorityQueue[_Job]" = queue.PriorityQueue()
        self._sequence = 0
        self._sequence_lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self._session_id = "sup-" + uuid.uuid4().hex[:16]
        self._counts = {"runtime": 0, "operator": 0, "refused": 0, "immediate": 0}
        self.ready = threading.Event()

        #: Set from a connection thread, read from the executor thread. This is what
        #: makes emergency control immediate: the operator does not have to wait for a
        #: running job to finish before new protected effects stop starting. It does not
        #: and cannot un-do an effect already past its commit point -- nothing can -- and
        #: the status reports that distinction rather than blurring it.
        self._barrier = threading.Event()
        self._barrier_detail: dict[str, Any] = {}
        #: The durable half. Written from the connection thread with an atomic replace,
        #: so an emergency hold survives the crash of a supervisor that could not write
        #: anything else.
        self.emergency_journal = EmergencyControlJournal(self.state_dir)

        #: What the executor is doing right now, so an operator can see a wedged job
        #: instead of inferring one from silence.
        self._running: dict[str, Any] | None = None
        self._running_lock = threading.Lock()

        #: Per-lane health, so a lane that dies is visible rather than merely quiet.
        self._lane_health: dict[str, dict[str, Any]] = {}

        #: The thread draining the queue, so a forced stop can tell whether it is still
        #: wedged rather than assuming.
        self._executor_thread: threading.Thread | None = None
        #: Replaceable so a test can prove the forced exit happens without ending the
        #: test process. The default ends the process for real.
        self.forced_exit_hook: Any | None = None
        self._forced_exit_calls: list[dict[str, Any]] = []

        #: Per-lane connection accounting. Separate counters, deliberately: see
        #: MAX_RUNTIME_CONNECTIONS.
        #: Hashed once, at construction. The control lane must answer in milliseconds and
        #: digesting the package is dozens of file reads; a value that changed between
        #: calls would also mean the code had been swapped underneath a running process,
        #: which is a different alarm than this field is for.
        self._provenance = provenance.describe()

        self._connections_lock = threading.Lock()
        self._connections = {"runtime": 0, "operator": 0}
        self._connection_peak = {"runtime": 0, "operator": 0}
        self._connection_refusals = {"runtime": 0, "operator": 0}
        self._connection_silent_drops = {"runtime": 0, "operator": 0}
        self._refusals: dict[str, Any] = {
            "runtime": queue.Queue(maxsize=self.MAX_PENDING_REFUSALS),
            "operator": queue.Queue(maxsize=self.MAX_PENDING_REFUSALS),
        }

    # -- lifecycle -------------------------------------------------------------

    @property
    def runtime(self) -> DigitalIndividualRuntime:
        if self._runtime is None:
            raise DIRuntimeError("The supervisor is not serving; no protected store is open.")
        return self._runtime

    def describe(self) -> dict[str, Any]:
        return {
            "session_id": self._session_id,
            "state_dir": str(self.state_dir),
            "protocol_lanes": {
                "runtime": self.runtime_transport.describe(),
                "operator": self.operator_transport.describe(),
            },
            "supervisor_account_sid": win.current_user_sid(),
            "runtime_operations": sorted(Op.RUNTIME_LANE),
            "operator_operations": sorted(Op.OPERATOR_LANE),
            "server_side_limits": {
                "max_lease_seconds": MAX_LEASE_SECONDS,
                "max_credential_seconds": MAX_CREDENTIAL_SECONDS,
                "job_timeout_seconds": int(JOB_TIMEOUT_SECONDS),
            },
            "require_enforced_habitat": self.require_enforced_habitat,
            "resource_limits": self._resource_report,
            # The trusted side attests its own code. Hashing the interpreter is not this:
            # the same python.exe imports whatever its sys.path finds first, and on the
            # build machine that was demonstrably a 0.1.6 package from a stale directory.
            "provenance": provenance.describe(),
        }

    def serve_forever(self, *, accept_timeout: float = 0.25) -> dict[str, Any]:
        if self.apply_resource_limits:
            # The container is created before the store is opened and before either lane
            # is listening, so it exists before anything can connect to be put in it. The
            # runtime process itself is bound at BOOT, when the kernel tells us which
            # process connected -- 0.1.7 bound this process instead, which left the
            # individual unbounded and the trusted supervisor constrained.
            self._resource_report = self.resource_limiter.prepare()
        else:
            self._resource_report = {
                "status": "NOT_APPLIED",
                "reason": "This supervisor was started with resource limits disabled.",
                "runtime_budget": self.resource_limiter.runtime_budget.to_dict(),
            }

        self._runtime = DigitalIndividualRuntime(
            self.state_dir, mode=HabitatMode.SUPERVISED, supervisor_owns_store=True
        )
        # Consulted by the effect broker at pre-authorization and again at commit time.
        # The operator sets it from a connection thread; the executor sees it on its very
        # next barrier check, with no queue in between.
        self._runtime.emergency_barrier = self._emergency_barrier_state
        self._operator_token = ensure_operator_token(self.state_dir / "protected")

        # Both listeners are created before anything is declared ready. A supervisor
        # that cannot create an endpoint must fail at startup, where somebody is
        # watching, rather than on an accept thread whose error nobody sees.
        try:
            # The backlog is sized above each lane's cap on purpose. If the kernel's
            # pending queue were the smaller of the two it would do the refusing, and its
            # refusal is a bare ECONNREFUSED -- indistinguishable from "no supervisor".
            # The cap is the limit that can explain itself, so it must be the one that
            # bites first.
            self.runtime_transport.listen(backlog=self.MAX_RUNTIME_CONNECTIONS + 32)
            self.operator_transport.listen(backlog=self.MAX_OPERATOR_CONNECTIONS + 16)
        except DIRuntimeError:
            self.runtime_transport.close()
            self.operator_transport.close()
            if self._runtime is not None:
                self._runtime.close()
                self._runtime = None
            raise
        self._record_session_open()
        _install_signal_handlers(self._stop.set)

        for transport, lane in (
            (self.runtime_transport, Lane.RUNTIME),
            (self.operator_transport, Lane.OPERATOR),
        ):
            thread = threading.Thread(
                target=self._accept_loop,
                args=(transport, lane, accept_timeout),
                name=f"di-accept-{lane.value.lower()}",
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)

            # One refuser per lane, started here rather than on demand, so the flood that
            # needs it does not also have to create it.
            refuser = threading.Thread(
                target=self._refusal_loop,
                args=(lane,),
                name=f"di-refuse-{lane.value.lower()}",
                daemon=True,
            )
            refuser.start()
            self._threads.append(refuser)

        self.ready.set()
        self._executor_thread = threading.current_thread()
        try:
            self._execute_loop()
        finally:
            self._record_session_close()
            self.runtime_transport.close()
            self.operator_transport.close()
            for thread in self._threads:
                thread.join(timeout=2)
            if self._runtime is not None:
                self._runtime.close()
                self._runtime = None
            self.resource_limiter.close()
            self.ready.clear()

        return {"session_id": self._session_id, **self._counts}

    def stop(self) -> None:
        self._stop.set()
        # Wake the executor so it notices immediately rather than at the next job.
        self._queue.put(_Job(priority=_OPERATOR_PRIORITY, sequence=-1, op="__WAKE__"))

    # -- accept and handle ------------------------------------------------------

    #: How many consecutive accept failures a lane tolerates before it gives up. A
    #: transient marshalling or resource error must not remove a lane permanently; a
    #: genuinely broken endpoint must not spin forever pretending to serve.
    MAX_CONSECUTIVE_ACCEPT_FAILURES = 20

    def _accept_loop(self, transport: Any, lane: Lane, accept_timeout: float) -> None:
        """Accept connections, and stay alive through recoverable failures.

        0.1.8 returned from this loop on any ``DIRuntimeError``, with no record. A single
        transient error therefore removed a lane for the life of the process while the
        supervisor went on reporting itself healthy -- and if that lane was the operator
        lane, the control channel was gone and nothing said so.
        """

        key = lane.value.lower()
        failures = 0
        backoff = 0.05
        self._lane_health[key] = {"state": "LISTENING", "accept_failures": 0}

        while not self._stop.is_set():
            try:
                connection = transport.accept(timeout=accept_timeout)
            except (DIRuntimeError, OSError) as exc:
                failures += 1
                self._lane_health[key] = {
                    "state": "DEGRADED",
                    "accept_failures": failures,
                    "last_error": f"{type(exc).__name__}: {exc}",
                    "last_error_at_utc": utc_now_iso(),
                }
                if failures >= self.MAX_CONSECUTIVE_ACCEPT_FAILURES:
                    self._lane_health[key] = {
                        "state": "FAILED",
                        "accept_failures": failures,
                        "last_error": f"{type(exc).__name__}: {exc}",
                        "failed_at_utc": utc_now_iso(),
                        "note": (
                            "This lane stopped accepting after repeated failures. The "
                            "supervisor keeps running so the other lane and this "
                            "diagnostic remain reachable."
                        ),
                    }
                    return
                # Bounded backoff, so a failing endpoint does not become a busy loop.
                self._stop.wait(min(backoff, 1.0))
                backoff *= 2
                continue

            failures = 0
            backoff = 0.05
            self._lane_health[key] = {"state": "LISTENING", "accept_failures": 0}
            if connection is None:
                continue
            if not self._admit(lane):
                self._refuse_over_cap(connection, lane)
                continue
            handler = threading.Thread(
                target=self._handle_connection,
                args=(connection, lane),
                name=f"di-conn-{lane.value.lower()}",
                daemon=True,
            )
            handler.start()

    # -- connection capacity ---------------------------------------------------

    #: Concurrent handlers each lane may run. The two numbers are **separate budgets on
    #: separate endpoints**, not shares of one pool, and that is the whole property: no
    #: number of runtime connections can consume operator capacity, because there is no
    #: quantity they both draw from. A cap enforced by subtraction from a shared total
    #: would be a cap the flood could still win.
    #:
    #: Without any cap the runtime lane was unbounded. An individual that opened
    #: connections in a loop -- not maliciously; a retry bug is enough -- would spawn a
    #: thread each time until the process could not create another, and the next thing
    #: that fails to start is the operator's. "The operator is never locked out" cannot
    #: rest on the individual choosing not to.
    MAX_RUNTIME_CONNECTIONS = 64
    MAX_OPERATOR_CONNECTIONS = 16

    def _capacity(self, lane: Lane) -> int:
        if lane is Lane.OPERATOR:
            return self.MAX_OPERATOR_CONNECTIONS
        return self.MAX_RUNTIME_CONNECTIONS

    def _admit(self, lane: Lane) -> bool:
        key = lane.value.lower()
        with self._connections_lock:
            if self._connections[key] >= self._capacity(lane):
                self._connection_refusals[key] += 1
                return False
            self._connections[key] += 1
            self._connection_peak[key] = max(self._connection_peak[key], self._connections[key])
            return True

    def _release_connection(self, lane: Lane) -> None:
        key = lane.value.lower()
        with self._connections_lock:
            self._connections[key] = max(0, self._connections[key] - 1)

    #: Refusals waiting to be delivered, per lane. Small on purpose: it exists so the
    #: accept loop never blocks on a rejected peer, not to buffer a flood.
    MAX_PENDING_REFUSALS = 32

    def _refuse_over_cap(self, connection: Any, lane: Lane) -> None:
        """Say no, in words, and let the endpoint go.

        Closing in silence would be cheaper. But a runtime at its cap is usually a retry
        loop rather than an attack, and an individual that gets a closed socket with no
        reason cannot tell the difference between "you are asking too often" and "your
        supervisor is gone" -- so it retries harder. The refusal names the cap.

        Delivered by one long-lived thread per lane draining a bounded queue. A thread
        per refusal would have reintroduced, on the refusal path, precisely the unbounded
        growth the cap above exists to prevent -- and a flood produces far more refusals
        than admissions, so it would have been worse there than anywhere.
        """

        try:
            self._refusals[lane.value.lower()].put_nowait(connection)
        except queue.Full:
            # Past the buffer the connection is dropped without a word. Honest about it
            # in the status rather than silent.
            with self._connections_lock:
                self._connection_silent_drops[lane.value.lower()] += 1
            try:
                connection.close()
            except Exception:  # noqa: BLE001
                pass

    def _refusal_loop(self, lane: Lane) -> None:
        pending = self._refusals[lane.value.lower()]
        while not self._stop.is_set():
            try:
                connection = pending.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                connection.send(
                    build_error(
                        "unknown",
                        DIRuntimeError(
                            f"The {lane.value} lane is at its concurrent connection cap of "
                            f"{self._capacity(lane)} and refused this one. Existing "
                            "connections are unaffected, and the operator lane has its own "
                            "separate capacity that this lane cannot consume. Close idle "
                            "connections and retry."
                        ),
                    )
                )
            except Exception:  # noqa: BLE001 - the refusal is best-effort by design
                pass
            finally:
                try:
                    connection.close()
                except Exception:  # noqa: BLE001
                    pass

    def connection_capacity(self) -> dict[str, Any]:
        with self._connections_lock:
            live = dict(self._connections)
            peak = dict(self._connection_peak)
            refused = dict(self._connection_refusals)
            dropped = dict(self._connection_silent_drops)
        return {
            "live": live,
            "peak": peak,
            "refused_over_cap": refused,
            "dropped_without_notice": dropped,
            "limits": {
                "runtime": self.MAX_RUNTIME_CONNECTIONS,
                "operator": self.MAX_OPERATOR_CONNECTIONS,
            },
            "reservation": (
                "Separate budgets on separate endpoints, not shares of one pool. The "
                "runtime lane cannot consume operator capacity because there is no "
                "shared quantity for it to consume."
            ),
        }

    def _handle_connection(self, connection: Any, lane: Lane) -> None:
        """Read frames, hand each to the executor, write the answer back.

        Does no protected work itself, which is why one client cannot block another.
        """

        peer = connection.peer_identity()
        try:
            while not self._stop.is_set():
                try:
                    frame = connection.receive()
                except SupervisorProtocolError as exc:
                    connection.send(build_error("unknown", exc))
                    return
                if frame is None:
                    return

                try:
                    request = validate_request(frame, lane=lane)
                except SupervisorProtocolError as exc:
                    self._counts["refused"] += 1
                    connection.send(build_error(str(frame.get("request_id", "unknown")), exc))
                    continue

                # Lane membership and the operator signature are checked here, on the
                # connection thread, because neither touches the store. Credential
                # verification reads the store and therefore happens on the executor
                # thread: a SQLite connection belongs to the thread that opened it.
                try:
                    self._check_lane_and_operator(request, lane=lane)
                except DIRuntimeError as exc:
                    self._counts["refused"] += 1
                    connection.send(build_error(request.request_id, exc))
                    continue

                # Answered here, on the connection thread, without touching the store
                # or the executor queue. This is the 0.1.8 fix: liveness and emergency
                # control must not be able to queue behind a running runtime job.
                if request.op in Op.IMMEDIATE:
                    self._counts["immediate"] += 1
                    try:
                        result = self._handle_immediate(request, peer)
                        connection.send(build_ok(request.request_id, result))
                    except Exception as exc:  # noqa: BLE001 - deliberately broad
                        # Broad on purpose. This is the operator's control channel, and
                        # the one thing it must never do is fall silent. An exception
                        # here that is not a DIRuntimeError -- a canonical encoding
                        # failure, say -- would otherwise kill this thread mid-answer and
                        # the operator would see a closed connection with no reason.
                        self._counts["refused"] += 1
                        connection.send(
                            build_error(
                                request.request_id,
                                DIRuntimeError(
                                    f"The supervisor failed while answering {request.op} "
                                    f"on the connection thread: {type(exc).__name__}: {exc}"
                                ),
                            )
                        )
                    continue

                job = self._submit(request.op, request.args, request.credential, lane, peer)
                if not job.done.wait(timeout=JOB_TIMEOUT_SECONDS):
                    connection.send(
                        build_error(
                            request.request_id,
                            DIRuntimeError(
                                f"{request.op} did not complete within {int(JOB_TIMEOUT_SECONDS)} "
                                "seconds and was abandoned by this connection. The operator lane "
                                "remained reachable throughout."
                            ),
                        )
                    )
                    return

                if job.error is not None:
                    self._counts["refused"] += 1
                    connection.send(build_error(request.request_id, job.error))
                else:
                    connection.send(build_ok(request.request_id, job.result))

                if request.op == Op.SHUTDOWN and job.error is None:
                    self.stop()
                    return
        finally:
            # Released before the close, and in a finally, because a slot that leaks on
            # an exceptional exit is a cap that erodes with every error until the lane is
            # shut for reasons nobody can see.
            self._release_connection(lane)
            connection.close()

    # -- immediate operator control ------------------------------------------------

    def _handle_immediate(self, request: Any, peer: dict[str, Any]) -> dict[str, Any]:
        """Answer an operator control request without the store executor."""

        if request.op == Op.OPERATOR_PING:
            return {
                "pong": True,
                "lane": Lane.OPERATOR.value,
                "session_id": self._session_id,
                "server_time_utc": utc_now_iso(),
                "answered_by": "connection thread",
                "executor_busy": self._running is not None,
                "note": (
                    "Answered without the store executor, so a running runtime job "
                    "cannot delay it."
                ),
            }
        if request.op == Op.OPERATOR_STATUS:
            return self._immediate_status()
        if request.op == Op.OPERATOR_BARRIER:
            return self._operator_barrier(request, peer)
        raise DIRuntimeError(f"{request.op} is not an immediate operation.")

    def _immediate_status(self) -> dict[str, Any]:
        """Supervisor health, always answerable, deliberately store-free.

        What an operator needs when things are wedged is exactly what a store read
        cannot give them: whether the supervisor is alive, what it is stuck on, and how
        long it has been stuck. The store-backed view is OPERATOR_INSPECT, which queues
        like everything else that touches the store and says so.
        """

        with self._running_lock:
            running = dict(self._running) if self._running else None
        if running is not None:
            # Integer milliseconds, not fractional seconds. DI-CANONICAL-JSON-1 refuses
            # floats outright, and a float here killed the connection thread the first
            # time this was written -- the encoder raised, the raise was not a
            # DIRuntimeError, and the thread died silently mid-answer.
            elapsed_ms = int((time.monotonic() - float(running["started_monotonic"])) * 1000)
            running["running_for_ms"] = elapsed_ms
            running.pop("started_monotonic", None)
            running["overdue"] = elapsed_ms > int(JOB_TIMEOUT_SECONDS * 1000)
            running["job_timeout_ms"] = int(JOB_TIMEOUT_SECONDS * 1000)

        return {
            "session_id": self._session_id,
            "state_dir": str(self.state_dir),
            "server_time_utc": utc_now_iso(),
            "answered_by": "connection thread",
            "store_consulted": False,
            "queue_depth": self._queue.qsize(),
            "counts": dict(self._counts),
            "executor_running": running,
            "barrier": self.barrier_status(),
            "emergency_hold": self.emergency_journal.describe(),
            "lane_health": dict(self._lane_health),
            "connections": self.connection_capacity(),
            "provenance": self._provenance,
            # Live, not the cached preparation report. RC1 returned the snapshot taken
            # before any runtime had connected, so a correctly bound runtime read as
            # "nothing bound" in the Windows evidence.
            "resource_limits": (
                self.resource_limiter.describe()
                if self.apply_resource_limits
                else self._resource_report
            ),
            "note": (
                "Store-free by design, so it answers while the executor is busy. Use "
                "OPERATOR_INSPECT for the snapshot, authority envelope and pending "
                "actions; that one reads the store and therefore queues."
            ),
        }

    def _operator_barrier(self, request: Any, peer: dict[str, Any]) -> dict[str, Any]:
        """Stop new protected effects now, or stop the supervisor outright.

        Neither path touches the store, because the case this exists for is the one in
        which the store executor is not answering. The durable record follows when the
        executor is free again; the *effect* does not wait for it.
        """

        action = str(request.args.get("action", "HOLD")).upper()
        reason = str(request.args.get("reason", "operator emergency control"))

        if action == "HOLD":
            self._barrier.set()
            self._barrier_detail = {
                "reason": reason,
                "placed_at_utc": utc_now_iso(),
                "peer": peer,
            }
            # Durable immediately, and without the store executor. RC1 kept this in
            # memory only, so a crash between the operator's decision and the ledger
            # append lost it -- and the individual came back with full authority as
            # though nobody had pulled the stop.
            try:
                persisted = self.emergency_journal.place_hold(reason=reason, placed_by=peer)
                durable = "written"
            except OSError as exc:
                persisted = None
                durable = f"FAILED: {type(exc).__name__}: {exc}"
            return {
                "action": action,
                "in_force": True,
                **self.barrier_status(),
                "durable_record": durable,
                "persisted": persisted,
                "note": (
                    "No protected effect will start from now on. An effect already past "
                    "its commit point completes -- nothing can un-write a file mid-write "
                    "-- and OPERATOR_INSPECT will show it. Follow with "
                    "'operator lifecycle SAFE_HOLD' for the durable hold once the "
                    "executor is free."
                ),
            }
        if action == "RELEASE":
            self._barrier.clear()
            self._barrier_detail = {"released_at_utc": utc_now_iso(), "reason": reason}
            try:
                self.emergency_journal.release(reason=reason)
                durable = "written"
            except OSError as exc:
                durable = f"FAILED: {type(exc).__name__}: {exc}"
            return {
                "action": action,
                "in_force": False,
                "durable_record": durable,
                **self.barrier_status(),
            }
        if action == "STOP_SUPERVISOR":
            # The last resort, and honest about its cost: the runtime epoch is not
            # finalized, so the next boot sees a crash and recovery classifies it. That
            # is what recovery is for, and an operator who cannot stop a wedged
            # supervisor has no control lane at all.
            self._barrier.set()
            self._barrier_detail = {
                "reason": reason,
                "placed_at_utc": utc_now_iso(),
                "escalated_to": "STOP_SUPERVISOR",
            }
            try:
                self.emergency_journal.place_hold(
                    reason=f"emergency supervisor stop: {reason}", placed_by=peer
                )
                durable = "written"
            except OSError as exc:
                durable = f"FAILED: {type(exc).__name__}: {exc}"
            forced = self._emergency_stop(reason=reason)
            return {
                "action": action,
                "in_force": True,
                "stopping": True,
                "clean_shutdown": False,
                "durable_record": durable,
                "forced_exit": forced,
                "note": (
                    "The supervisor is stopping without finalizing the open runtime "
                    "epoch. The next boot will see an unclean termination and recovery "
                    "will classify it. Use OPERATOR_STOP or SHUTDOWN when the executor "
                    "is responsive; this is the path for when it is not."
                ),
            }
        raise DIRuntimeError(
            f"Unknown barrier action {action!r}; permitted are HOLD, RELEASE, "
            "STOP_SUPERVISOR."
        )

    #: How long a forced stop waits for the executor to finish what it is doing before
    #: ending the process outright. Long enough for an ordinary job to complete, short
    #: enough that an operator does not sit watching a wedged supervisor.
    #:
    #: Declared in **integer milliseconds** because this number is answered on the
    #: operator's control channel, and DI-CANONICAL-JSON-1 refuses floats. The first
    #: version of this constant was ``5.0`` seconds and it went straight onto the wire:
    #: every ``STOP_SUPERVISOR`` failed to encode, and the operator got an error instead
    #: of the stop they had asked for. That is the second time a float reached this
    #: channel. Keeping the declaration in the unit the wire uses is what stops there
    #: being a third: the seconds value below is derived for arithmetic and never sent.
    EMERGENCY_STOP_GRACE_MS = 5000

    @property
    def emergency_stop_grace_seconds(self) -> float:
        """The grace period as seconds, for ``time.monotonic()`` arithmetic only."""

        return self.EMERGENCY_STOP_GRACE_MS / 1000.0

    def _emergency_stop(self, *, reason: str) -> dict[str, Any]:
        """End the supervisor, even if the executor will never come back.

        RC1 set the stop flag and returned ``stopping: true``. That was an answer, not an
        outcome: the executor thread was blocked inside a job, the loop condition it would
        have checked was never reached, and the supervisor kept running until the job
        released. An operator watching a wedged supervisor would have been told it was
        stopping while it was not.

        So this closes both lanes first -- no new work, and any client waiting learns
        immediately -- then gives the executor a bounded grace period to finish what it
        holds, and if it does not, ends the process.

        Ending the process is honest about its cost. The runtime epoch is not finalized,
        so the next boot sees an unclean termination and recovery classifies it; that is
        what recovery is for. An operator who cannot stop a wedged supervisor has no
        control lane, and no amount of graceful design is worth that.
        """

        self._stop.set()
        self._wake_executor()

        # Close the endpoints from here rather than waiting for serve_forever's finally
        # block, which is on the thread that may never resume.
        for transport in (self.runtime_transport, self.operator_transport):
            try:
                transport.close()
            except Exception:  # noqa: BLE001 - shutting down; nothing to report to
                pass

        executor = threading.current_thread()

        def _reaper() -> None:
            deadline = time.monotonic() + self.emergency_stop_grace_seconds
            while time.monotonic() < deadline:
                if not self._executor_alive():
                    return
                time.sleep(0.05)
            # Still running. The executor is not coming back on its own.
            self._forced_exit(reason)

        threading.Thread(target=_reaper, name="di-emergency-stop", daemon=True).start()
        return {
            "grace_ms": self.EMERGENCY_STOP_GRACE_MS,
            "lanes_closed": True,
            "note": (
                "Both endpoints are closed already. If the executor has not finished "
                f"within {self.EMERGENCY_STOP_GRACE_MS} ms the process ends, "
                "leaving the runtime epoch unfinalized for recovery to classify."
            ),
        }

    def _executor_alive(self) -> bool:
        return bool(self._executor_thread and self._executor_thread.is_alive())

    def _forced_exit(self, reason: str) -> None:
        """End the process. Overridable so a test can observe it without dying.

        The default really is ``os._exit``: a wedged executor holds the GIL-independent
        block that ``sys.exit`` cannot interrupt, and an atexit-driven shutdown would
        queue behind the same thing that is stuck.
        """

        self._forced_exit_calls.append({"reason": reason, "at_utc": utc_now_iso()})
        if self.forced_exit_hook is not None:
            self.forced_exit_hook(reason)
            return
        os._exit(EXIT_EMERGENCY_STOP)

    def barrier_status(self) -> dict[str, Any]:
        return {
            "in_force": self._barrier.is_set(),
            "detail": dict(self._barrier_detail),
            "mechanism": "in-memory, set from the connection thread, read by the effect broker",
        }

    def _emergency_barrier_state(self) -> dict[str, Any] | None:
        """Hook the runtime calls before every protected effect."""

        if not self._barrier.is_set():
            return None
        return {
            "reason": self._barrier_detail.get("reason", "operator emergency control"),
            "placed_at_utc": self._barrier_detail.get("placed_at_utc"),
        }

    def _wake_executor(self) -> None:
        self._queue.put(_Job(priority=_OPERATOR_PRIORITY, sequence=-1, op="__WAKE__"))

    def _submit(
        self,
        op: str,
        args: dict[str, Any],
        credential: dict[str, Any] | None,
        lane: Lane,
        peer: dict[str, Any],
    ) -> _Job:
        with self._sequence_lock:
            self._sequence += 1
            sequence = self._sequence
        self._counts["operator" if lane is Lane.OPERATOR else "runtime"] += 1
        job = _Job(
            priority=_OPERATOR_PRIORITY if lane is Lane.OPERATOR else _RUNTIME_PRIORITY,
            sequence=sequence,
            op=op,
            args=args,
            credential=credential,
            lane=lane,
            peer=peer,
        )
        self._queue.put(job)
        return job

    def _execute_loop(self) -> None:
        while not self._stop.is_set():
            try:
                job = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue
            if job.op == "__WAKE__":
                continue
            with self._running_lock:
                self._running = {
                    "op": job.op,
                    "lane": job.lane.value,
                    "sequence": job.sequence,
                    "started_monotonic": time.monotonic(),
                    "started_at_utc": utc_now_iso(),
                }
            try:
                job.result = self._dispatch(job)
            except (DIRuntimeError, ValueError, KeyError, OSError) as exc:
                job.error = exc
            except Exception as exc:  # noqa: BLE001 - deliberately broad; see below
                # One unexpected failure must not take the executor thread down with it.
                # If it did, the operator lane would die alongside the runtime lane, and
                # the moment an operator most needs to reach the supervisor is exactly
                # the moment something unexpected has happened.
                job.error = DIRuntimeError(
                    f"The supervisor failed while executing {job.op}: "
                    f"{type(exc).__name__}: {exc}"
                )
                self._counts["refused"] += 1
            finally:
                with self._running_lock:
                    self._running = None
                job.done.set()

    # -- authentication ---------------------------------------------------------

    def _check_lane_and_operator(self, request: Any, *, lane: Lane) -> None:
        """Confirm the caller may ask for this, on this lane.

        Runs on the connection thread. Touches no store, so a flood of malformed or
        misdirected requests is refused without ever reaching the executor.
        """

        require_lane(request.op, lane)

        if lane is Lane.OPERATOR:
            if self._operator_token is None:
                raise DIRuntimeError("The operator token is not loaded.")
            verify_operator_request(
                self._operator_token,
                operation=request.op,
                request_id=request.request_id,
                args=request.args,
                signature=request.operator_signature,
            )

    def _verify_credential(self, job: _Job) -> None:
        """Verify the runtime credential. Runs on the executor thread, which owns the store."""

        if job.lane is Lane.OPERATOR:
            return
        contract = contract_for(job.op)
        if not contract.requires_credential:
            return
        if job.credential is None:
            raise CredentialInvalidError(
                f"{job.op} requires a runtime credential. Call BOOT first."
            )
        credential = RuntimeCredential.from_dict(job.credential)
        self.runtime.credentials.verify(
            credential,
            required_scope=contract.scope,
            expect_continuation_id=self.runtime.continuation_id,
        )

    # -- dispatch ----------------------------------------------------------------

    def _dispatch(self, job: _Job) -> Any:
        self._verify_credential(job)
        handler = self._handlers().get(job.op)
        if handler is None:
            raise PrincipalViolationError(f"No handler for {job.op}.")
        result = handler(job)
        if job.lane is Lane.OPERATOR and job.op not in (
            Op.OPERATOR_PING,
            Op.OPERATOR_STATUS,
            Op.OPERATOR_INSPECT,
        ):
            self._record_operator_action(job, outcome="OK")
        return result

    def _handlers(self) -> dict[str, Callable[[_Job], Any]]:
        runtime = self.runtime
        return {
            # -- runtime lane -----------------------------------------------------
            Op.PING: lambda job: {
                "pong": True,
                "lane": job.lane.value,
                "session_id": self._session_id,
                "state_dir": str(self.state_dir),
                "server_time_utc": utc_now_iso(),
            },
            Op.BOOT: self._op_boot,
            Op.SNAPSHOT: lambda job: runtime.snapshot(),
            Op.VERIFY: lambda job: runtime.verify(deep=bool(job.args.get("deep", True))),
            Op.HISTORY: lambda job: runtime.history(),
            Op.LEDGER_READ: lambda job: runtime.read_ledger(
                from_sequence=int(job.args.get("from_sequence", 0)),
                limit=job.args.get("limit", 50),
            ),
            Op.RECOVERY_SCAN: lambda job: runtime.recovery_scan(),
            Op.CREDENTIAL_STATUS: lambda job: runtime.credential_status(),
            Op.CLASSIFY_PENDING: lambda job: runtime.classify_pending(),
            Op.AUTHORITY_STATUS: lambda job: runtime.authority_status(),
            Op.EXECUTE_EFFECT: self._op_execute_effect,
            Op.RECONCILE_EFFECT: self._op_reconcile_effect,
            Op.RENEW_LEASE: lambda job: runtime.renew_lease(
                lease_seconds=min(int(job.args.get("lease_seconds", 300)), MAX_LEASE_SECONDS)
            ),
            Op.SELF_STOP: self._op_self_stop,
            Op.CHECKPOINT_CREATE: lambda job: runtime.create_checkpoint(),
            Op.CHECKPOINT_LIST: lambda job: runtime.list_checkpoints(),
            Op.CHECKPOINT_VERIFY: lambda job: runtime.verify_checkpoint(
                str(job.args["checkpoint_id"])
            ),
            Op.BACKUP_CREATE: lambda job: runtime.create_backup(
                include_secrets=False, label=job.args.get("label")
            ),
            Op.BACKUP_LIST: lambda job: runtime.list_backups(),
            Op.SUBDELEGATE: lambda job: runtime.subdelegate(
                holder_label=str(job.args["holder_label"]),
                capability_id=str(job.args["capability_id"]),
                operations=tuple(job.args.get("operations") or ()),
                sandbox_root=str(job.args["sandbox_root"]),
                relative_prefix=str(job.args.get("relative_prefix", "")),
                max_bytes=int(job.args.get("max_bytes", 1_048_576)),
            ),
            Op.PROPOSE_EXPANSION: lambda job: runtime.propose_expansion(
                capability_id=str(job.args["capability_id"]),
                operations=tuple(job.args.get("operations") or ()),
                sandbox_root=str(job.args["sandbox_root"]),
                relative_prefix=str(job.args.get("relative_prefix", "")),
                max_bytes=int(job.args.get("max_bytes", 1_048_576)),
                reason=str(job.args.get("reason", "")),
                blocked_intent=str(job.args.get("blocked_intent", "")),
                consequence_if_refused=str(job.args.get("consequence_if_refused", "")),
            ),
            Op.HABITAT_VERIFY: lambda job: runtime.verify_habitat(),
            Op.UNDO_LIST: lambda job: runtime.undo_status(),
            Op.UNDO_RESTORE: lambda job: runtime.undo_restore(str(job.args["action_id"])),
            # -- operator lane ------------------------------------------------------
            Op.OPERATOR_PING: lambda job: {
                "pong": True,
                "lane": Lane.OPERATOR.value,
                "session_id": self._session_id,
                "queue_depth": self._queue.qsize(),
                "server_time_utc": utc_now_iso(),
                "note": "The operator lane answered while the runtime lane was in use.",
            },
            Op.OPERATOR_INSPECT: self._op_operator_status,
            Op.FORCE_TAKEOVER: self._op_force_takeover,
            Op.SET_ROOT_POLICY: lambda job: runtime.install_envelope(
                document=dict(job.args["document"]),
                installed_by=Principal.OPERATOR_CONTROL,
            ),
            Op.DECIDE_PROPOSAL: lambda job: runtime.decide_proposal(
                proposal_id=str(job.args["proposal_id"]),
                status=parse_enum(ProposalStatus, job.args["status"], field="status"),
                note=job.args.get("note"),
            ),
            Op.REVOKE_AUTHORITY: lambda job: runtime.revoke_authority(
                reason=str(job.args.get("reason", "operator control"))
            ),
            Op.SET_LIFECYCLE: lambda job: runtime.set_lifecycle_state(
                parse_enum(LifecycleState, job.args["state"], field="state"),
                reason=str(job.args.get("reason", "operator control")),
                changed_by=Principal.OPERATOR_CONTROL,
            ),
            Op.OPERATOR_STOP: lambda job: runtime.stop(
                TerminationClass.OPERATOR_STOP, changed_by=Principal.OPERATOR_CONTROL
            ),
            Op.MANUAL_RECONCILIATION: lambda job: runtime.reconcile_effect(
                str(job.args["action_id"]),
                operator_resolution=str(job.args["operator_resolution"]),
            ),
            Op.BACKUP_CREATE_WITH_SECRETS: lambda job: runtime.create_backup(
                include_secrets=True, label=job.args.get("label")
            ),
            Op.UNDO_PURGE: lambda job: runtime.undo_purge(
                action_id=job.args.get("action_id") or None
            ),
            Op.SHUTDOWN: self._op_shutdown,
        }

    # -- individual operations ---------------------------------------------------

    def _bind_peer_resources(self, job: _Job) -> dict[str, Any]:
        """Put the process that connected under the runtime resource limits.

        The pid comes from the kernel via the transport's peer identity, never from
        anything the caller said about itself.
        """

        if not self.apply_resource_limits:
            return {"bound": False, "reason": "Resource limits are disabled on this supervisor."}
        peer = job.peer or {}
        if not peer.get("available") or not peer.get("pid"):
            return {
                "bound": False,
                "reason": (
                    "The transport could not identify the connecting process, so there is "
                    f"no pid to bound: {peer.get('reason', 'no peer identity')}."
                ),
            }
        # bind_active, not bind: a successful BOOT binding is what makes this process
        # *the* live embodiment. RC2 inferred that from max(bound pids), so after a
        # restart the evidence could name a process that had exited.
        outcome = self.resource_limiter.bind_active(int(peer["pid"]))
        if outcome.get("bound"):
            outcome["verified"] = self.resource_limiter.verify(int(peer["pid"]))
        return outcome

    def _enforcement_refusal(self, resources: dict[str, Any], job: _Job) -> str | None:
        """Why a production BOOT must not proceed, or ``None`` if it may.

        Four questions, and the gate must answer yes to all four. RC2 asked only the
        first, which is the distinction W018-23 was raised about and the one this project
        keeps having to relearn: **"the API returned success" and "the kernel is enforcing
        it" are different claims, and only the second is evidence.**

        1. Did the assignment succeed?
        2. Does the kernel confirm it, against the specific DI job (Windows) or the
           limits actually read back (POSIX)?
        3. Is the bounded process the one that connected -- the pid the kernel gave us,
           not one remembered from an earlier embodiment?
        4. Is the supervisor itself outside that job? If it is inside, the 0.1.7 defect
           has returned and the trusted side is the one being constrained.

        Unknown counts as no. A verification that could not be performed is not a
        verification that passed, and on this gate the safe direction is refusal.
        """

        if not resources.get("bound"):
            return (
                "This supervisor requires an enforced habitat and could not place the "
                f"connecting runtime process under its resource limits: "
                f"{resources.get('reason') or resources.get('errors')}. Start the runtime "
                "so that the supervisor can identify and bound it, or start the "
                "supervisor without the production gate for development."
            )

        verified = resources.get("verified") or {}
        confirmed = self._kernel_confirms(verified)
        if confirmed is not True:
            detail = verified or "no verification was performed"
            return (
                "This supervisor requires an enforced habitat. The resource assignment "
                f"reported success, but the kernel did not confirm it: {detail}. "
                "'The API returned success' and 'the kernel is enforcing this on that "
                "process' are different claims, and only the second one is enforcement. "
                "Refusing the boot rather than issuing a credential to an individual "
                "that may be unbounded."
            )

        peer_pid = (job.peer or {}).get("pid")
        active = self.resource_limiter.active_runtime_pid()
        if peer_pid is None or active is None or int(peer_pid) != int(active):
            return (
                "This supervisor requires an enforced habitat and the process it bounded "
                f"is not the process that connected (kernel peer pid {peer_pid}, active "
                f"runtime pid {active}). Enforcement that lands on a different process is "
                "the 0.1.7 defect, and it is not detectable afterwards from the outside."
            )

        # Read once, and require exactly False.
        #
        # RC8-P0-01. This was ``supervisor_in_job() is True``, which turns the fourth
        # invariant from "prove the supervisor is outside the job" into "refuse only if
        # positively known to be inside". ``None`` -- the value this method returns when
        # the Win32 verification could not be performed at all -- fell through to a
        # credential. Reproduced with the other three invariants satisfied: booted True,
        # credential issued.
        #
        # The docstring above has said "unknown counts as no" since RC3. The other three
        # checks implement it. This one did not, and it is the check about the *trusted*
        # side being constrained by the individual's budget.
        #
        # Read once, because two calls can disagree: the first could answer False and the
        # second raise, and a gate that asks twice decides on whichever answer it happens
        # to keep.
        try:
            outside = self.resource_limiter.supervisor_in_job()
        except Exception as exc:  # noqa: BLE001 - a question that raised is unanswered
            return (
                "This supervisor requires an enforced habitat and could not determine "
                f"whether it is inside the individual's own job object: "
                f"{type(exc).__name__}: {exc}. A verification that could not be performed "
                "is not a verification that passed. Refusing the boot."
            )

        if outside is True:
            return (
                "This supervisor requires an enforced habitat and finds itself inside the "
                "individual's own job object. That is the 0.1.7 defect returning: the "
                "trusted side would be constrained by the individual's budget while the "
                "individual runs unbounded. Refusing the boot."
            )

        if outside is not False:
            return (
                "This supervisor requires an enforced habitat and whether it is inside "
                "the individual's own job object is unknown (supervisor_in_job() returned "
                f"{outside!r}, and only an exact False is proof of being outside). "
                "Unknown counts as no on this gate: an unverified trusted side may be "
                "constrained by the individual's budget while the individual runs "
                "unbounded. Refusing the boot."
            )

        return None

    def _kernel_confirms(self, verified: dict[str, Any]) -> bool | None:
        """Does the read-back say the limits this supervisor intended are in force?

        Returns ``None`` when it cannot be determined, and every caller treats that as a
        refusal rather than as a pass.

        The POSIX branch compares against the budget that was applied, rather than
        checking that the numbers look plausible. A check that any process would satisfy
        is not a check -- it is the shape of defect this whole release keeps finding, and
        writing one into the gate built to prevent it would be absurd. **Both** halves are
        compared: a soft limit the bounded process can raise back is not a limit, which
        is the 0.1.7 finding this line of work started from.
        """

        if not verified:
            return None
        if os.name == "nt":
            in_job = verified.get("in_job")
            return True if in_job is True else (False if in_job is False else None)

        limits = verified.get("limits")
        if not limits:
            return None
        budget = self.resource_limiter.runtime_budget
        expected = {
            "open_files": budget.max_open_files,
            "address_space_bytes": budget.max_process_memory_bytes,
            "file_bytes": budget.max_file_bytes,
        }
        confirmed_any = False
        for name, wanted in expected.items():
            actual = limits.get(name)
            if not actual or "soft" not in actual or "hard" not in actual:
                continue
            soft, hard = actual["soft"], actual["hard"]
            if soft == "unlimited" or hard == "unlimited":
                return False
            if int(soft) > int(wanted) or int(hard) > int(wanted):
                return False
            confirmed_any = True
        return True if confirmed_any else None

    def _op_self_stop(self, job: _Job) -> dict[str, Any]:
        """The individual ends its own epoch, and stops being the live embodiment.

        Clearing the active pid here is what keeps the Windows evidence honest across a
        restart: after this, ``active_runtime_pid`` is ``None`` until another BOOT binds
        one, so a collector run between embodiments reports "nothing bound" instead of
        certifying a process that has stopped.
        """

        result = self.runtime.stop(TerminationClass.CLEAN)
        peer_pid = (job.peer or {}).get("pid")
        self.resource_limiter.clear_active_runtime(int(peer_pid) if peer_pid else None)
        return result

    def _op_boot(self, job: _Job) -> dict[str, Any]:
        """Bring the individual up. Cannot force, cannot skip a gate, cannot pick a TTL.

        Every one of those was caller-controlled in 0.1.6 over an unauthenticated
        request. Forcing a takeover is now an operator operation on the operator lane;
        the recovery and habitat gates are the supervisor's, not the caller's; and the
        lease and credential lifetimes are clamped here.
        """

        runtime = self.runtime
        result = runtime.boot(
            lease_seconds=min(int(job.args.get("lease_seconds", 300)), MAX_LEASE_SECONDS),
            credential_seconds=min(
                int(job.args.get("credential_seconds", 240)), MAX_CREDENTIAL_SECONDS
            ),
            force=False,
            run_recovery=True,
            verify_habitat=True,
        )

        if not result.get("booted", False):
            # The integrity preflight refused. No lease, no epoch, no credential.
            return {**result, "credential": None}

        resources = self._bind_peer_resources(job)

        if self.require_enforced_habitat:
            status = (result.get("habitat") or {}).get("overall_status")
            if status != "ENFORCED":
                runtime.stop(TerminationClass.CLEAN)
                raise DIRuntimeError(
                    f"This supervisor requires an enforced habitat and the report says {status}. "
                    "Apply the habitat setup, or start the supervisor without the production "
                    "gate for development."
                )
            if self.apply_resource_limits:
                refusal = self._enforcement_refusal(resources, job)
                if refusal is not None:
                    # A production supervisor that cannot bound the individual's process
                    # has not enforced anything, whatever the file ACLs say. Refusing here
                    # is the difference between a limit and an intention.
                    runtime.stop(TerminationClass.CLEAN)
                    self.resource_limiter.clear_active_runtime()
                    raise DIRuntimeError(refusal)

        credential = runtime.credential
        if credential is None:
            raise DIRuntimeError("Boot completed without issuing a credential.")

        self._record_session_continuation()
        return {
            **result,
            "credential": credential.to_dict(),
            "peer": job.peer,
            "server_side_limits": {
                "max_lease_seconds": MAX_LEASE_SECONDS,
                "max_credential_seconds": MAX_CREDENTIAL_SECONDS,
            },
            "resource_limits": {**self._resource_report, "this_process": resources},
        }

    def _op_execute_effect(self, job: _Job) -> dict[str, Any]:
        content = job.args.get("content_utf8")
        request = EffectRequest(
            capability_id=str(job.args["capability_id"]),
            operation=str(job.args["operation"]),
            sandbox_root=str(job.args["sandbox_root"]),
            relative_path=str(job.args["relative_path"]),
            idempotency_key=str(job.args["idempotency_key"]),
            content=None if content is None else str(content).encode("utf-8"),
            decision_id=job.args.get("decision_id"),
            commitment_refs=tuple(job.args.get("commitment_refs") or ()),
            prediction_refs=tuple(job.args.get("prediction_refs") or ()),
            resource_reservation_refs=tuple(job.args.get("resource_reservation_refs") or ()),
        )
        return self.runtime.execute_effect(request)

    def _op_reconcile_effect(self, job: _Job) -> dict[str, Any]:
        """Evidence-based reconciliation only.

        An action whose strategy is MANUAL_RECONCILIATION_REQUIRED needs a person to say
        what happened. Letting the individual supply its own ``operator_resolution``
        would make "only an operator can resolve this" a comment rather than a rule.
        """

        if job.args.get("operator_resolution"):
            raise PrincipalViolationError(
                "An operator resolution cannot be supplied on the runtime lane. Manual "
                "reconciliation is an operator operation, because it is a judgement about "
                "what happened in the world that evidence could not settle."
            )
        return self.runtime.reconcile_effect(str(job.args["action_id"]))

    def _op_force_takeover(self, job: _Job) -> dict[str, Any]:
        runtime = self.runtime
        result = runtime.boot(
            lease_seconds=min(int(job.args.get("lease_seconds", 300)), MAX_LEASE_SECONDS),
            credential_seconds=min(
                int(job.args.get("credential_seconds", 240)), MAX_CREDENTIAL_SECONDS
            ),
            force=True,
            run_recovery=True,
            verify_habitat=True,
        )
        return {
            **result,
            "forced_by": Principal.OPERATOR_CONTROL.value,
            "note": (
                "A forced takeover asserts that the previous holder is not coming back. "
                "Only a person can know that, which is why it lives here."
            ),
        }

    def _op_operator_status(self, job: _Job) -> dict[str, Any]:
        runtime = self.runtime
        continuation_id = runtime.continuation_id
        return {
            "session_id": self._session_id,
            "queue_depth": self._queue.qsize(),
            "counts": dict(self._counts),
            "integrity_preflight": runtime.integrity_preflight(),
            "snapshot": runtime.snapshot(),
            "authority": runtime.authority_status(),
            "pending_actions": runtime.classify_pending(),
            # Read through the supervisor's own already-open runtime, which is the only
            # way an operator can get this while an individual is live. The 0.1.9 RC1
            # evidence collector shelled out to `di-runtime habitat verify`; that opens a
            # *second* embodiment of the same continuation, the activation claim refuses
            # it -- correctly -- and the collector recorded the refusal as a failure to
            # collect. The tool asking the question was tripping the boundary it was
            # sent to measure.
            "habitat": runtime.verify_habitat(),
            "connections": self.connection_capacity(),
            "provenance": self._provenance,
            "resource_limits": (
                self.resource_limiter.describe()
                if self.apply_resource_limits
                else self._resource_report
            ),
            "operator_token_fingerprint": (
                None if self._operator_token is None else token_fingerprint(self._operator_token)
            ),
        }

    def _op_shutdown(self, job: _Job) -> dict[str, Any]:
        stopped = None
        if self._runtime is not None and self._runtime.identity.lease is not None:
            stopped = self._runtime.stop(TerminationClass.CLEAN)
        return {
            "shutting_down": True,
            "session_id": self._session_id,
            "reason": str(job.args.get("reason", "operator control")),
            "operator_control": "SAFE_SHUTDOWN",
            "runtime_epoch_finalized": stopped is not None,
        }

    # -- audit --------------------------------------------------------------------

    def _record_operator_action(self, job: _Job, *, outcome: str) -> None:
        """Record every use of the operator lane in the individual's biography.

        Control should be as auditable as action. An operator who pauses, revokes or
        rewrites the envelope leaves the same kind of trace the individual does when it
        acts, so the history reads as one story rather than two.
        """

        runtime = self._runtime
        if runtime is None:
            return

        # The audit line must exist whether or not an epoch is open. In 0.1.6 this
        # returned early when there was no lease, so exactly the operator actions taken
        # against a stopped individual -- the ones most worth recording -- left no trace.
        lease = runtime.identity.lease
        if lease is not None:
            context = runtime.write_context()
            epoch = int(lease.runtime_epoch)
        else:
            try:
                context = runtime.operator_control_context(
                    f"operator {job.op} recorded with no epoch open"
                )
                epoch = int(context.runtime_epoch)
            except DIRuntimeError:
                return

        now = continuity_time(
            runtime_epoch=epoch, logical_sequence=0, boot_id=detect_boot_id()
        )
        action_id = "opa-" + sha256_hex(
            {"session": self._session_id, "sequence": job.sequence, "op": job.op}
        )[:32]
        try:
            runtime.ledger.append_one(
                context,
                EventType.OPERATOR_CONTROL_EXERCISED,
                {
                    "action": {
                        "operator_action_id": action_id,
                        "continuation_id": runtime.continuation_id,
                        "operation": job.op,
                        "arguments_digest": sha256_hex(job.args),
                        "outcome": outcome,
                        "peer_description_json": canonical_text(job.peer),
                        "recorded_at_json": canonical_text(now),
                    },
                    "lane": Lane.OPERATOR.value,
                    "principal": Principal.OPERATOR_CONTROL.value,
                },
                purpose="operator-control",
            )
        except DIRuntimeError:
            # Losing the audit line must not undo the control action itself. An operator
            # stopping a runaway individual needs the stop to happen even if the ledger
            # is in a state that refuses appends.
            pass

    # -- session bookkeeping ---------------------------------------------------------

    def _record_session_open(self) -> None:
        now = continuity_time(runtime_epoch=0, logical_sequence=0, boot_id=detect_boot_id())
        with self.runtime.store.immediate_transaction() as conn:
            conn.execute(
                "INSERT INTO supervisor_sessions"
                "(session_id, continuation_id, transport, peer_description_json, "
                " opened_at_json, closed_at_json, request_count, refused_count) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (
                    self._session_id,
                    None,
                    "two-lane",
                    canonical_text(
                        {
                            "runtime": self.runtime_transport.describe(),
                            "operator": self.operator_transport.describe(),
                        }
                    ),
                    canonical_text(now),
                    None,
                    0,
                    0,
                ),
            )
            sid = win.current_user_sid()
            if sid is not None:
                self.runtime.store.set_meta("supervisor_account_sid", sid)

    def _record_session_continuation(self) -> None:
        with self.runtime.store.immediate_transaction() as conn:
            conn.execute(
                "UPDATE supervisor_sessions SET continuation_id=? WHERE session_id=?",
                (self.runtime.continuation_id, self._session_id),
            )

    def _record_session_close(self) -> None:
        if self._runtime is None:
            return
        now = continuity_time(runtime_epoch=0, logical_sequence=0, boot_id=detect_boot_id())
        try:
            with self._runtime.store.immediate_transaction() as conn:
                conn.execute(
                    "UPDATE supervisor_sessions SET closed_at_json=?, request_count=?, "
                    "refused_count=? WHERE session_id=?",
                    (
                        canonical_text(now),
                        self._counts["runtime"] + self._counts["operator"],
                        self._counts["refused"],
                        self._session_id,
                    ),
                )
        except DIRuntimeError:
            # Session bookkeeping is audit data, not history. Its loss must not mask a
            # real shutdown.
            pass


def _install_signal_handlers(callback: Callable[[], None]) -> None:
    def handler(signum: int, frame: Any) -> None:  # pragma: no cover - signal path
        callback()

    for name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        signal_number = getattr(signal, name, None)
        if signal_number is None:
            continue
        try:
            signal.signal(signal_number, handler)
        except (ValueError, OSError):
            # Not the main thread, or unsupported here. The server still stops through
            # stop(); only the convenience of Ctrl+C is lost.
            pass
