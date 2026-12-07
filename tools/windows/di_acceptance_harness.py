"""The Windows acceptance harness: constructs its attacks instead of inferring them.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Why this exists
---------------
The RC2 evidence collector tried to run A11-W and A12-W from PowerShell, and the RC2
preflight audit found that neither actually built its condition:

* **A11-W** generated "load" with background ``di-runtime verify`` and ``di-runtime
  status``. In supervised mode every command but ``PING`` is a *complete short
  embodiment* that BOOTs first — so against a live ``run`` embodiment those jobs contend
  with the activation boundary rather than occupying the executor. ``executor_running``
  could show a brief ``BOOT`` or a refusal, and the check would have reported PASS while
  timing something that has nothing to do with the 0.1.8 failure.
* **A12-W** read ``operator status`` and passed when ``refused_over_cap.operator == 0``.
  That is trivially true when no flood ever happened. The evidence could claim the
  connection-flood boundary was proven on Windows without a single extra connection being
  opened.

Both are the same defect the whole milestone keeps meeting: **a check that reports a
verdict without constructing the condition it is about.** So the attacks moved here,
where they can be built properly, and every one of them reports ``INCONCLUSIVE`` when its
condition was not established. Not PASS. Not FAIL. Nothing.

Why Python rather than PowerShell
----------------------------------
Blocking a runtime job mid-flight requires injecting a handler into the supervisor. That
is not something a shell can do to another process, which is precisely why the RC2
attempt reached for ordinary CLI commands and got the wrong condition.

It also means this harness runs on Linux over Unix sockets and on Windows over named
pipes, using whatever transport ``lane_transport`` returns. That is not a convenience:
running it on Linux proves the harness constructs its conditions, before it is ever
trusted to say anything about Windows. A harness whose own logic has never executed is
the RC2 collector again.

**What running it on Linux does NOT establish:** anything about Windows. Named pipes, job
objects, ACLs and tokens are unverified until this runs on the workstation. The output
records which platform produced it, and the platform is part of the evidence.

Engineering only, and on its own state directory
------------------------------------------------
This harness wedges supervisors, kills them and floods their lanes. It creates a
throwaway individual in a temporary directory and does all of that to it. It must never
be pointed at the individual under test — ``--state-dir`` is deliberately absent.

    python di_acceptance_harness.py --out di-windows-attacks.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve()
SRC = HERE.parents[2] / "src"

# The source tree is added ONLY when di_runtime cannot already be imported -- that is, when
# this harness is being run from a checkout during development.
#
# RC4 prepended it unconditionally, so on the workstation the harness could exercise the
# extracted source tree while the runtime being accepted ran the protected installation.
# The attack evidence would then describe different code than the release under test. For
# an acceptance run the interpreter is the attested one, the package is already importable
# from the protected installation, and nothing is prepended.
def _importable_and_usable() -> bool:
    """Is an already-importable di_runtime actually *this* runtime?

    Not merely importable. Writing this, the bare ``import di_runtime`` succeeded and
    returned a stale **0.1.6** package from an unrelated directory -- so the harness
    skipped adding its own source tree and then failed on a name 0.1.6 does not have.
    That is the shadow problem arriving in the tool built to test for it, which is a
    reasonable argument for checking rather than assuming.

    A usable package has the modules this harness needs. If it does not, it is somebody
    else's di_runtime and the source tree beside this file is the right one to use.
    """

    try:
        import di_runtime  # noqa: F401
        from di_runtime.enums import Lane  # noqa: F401
        from di_runtime.security import provenance  # noqa: F401
        from di_runtime.supervisor.server import SupervisorServer  # noqa: F401
    except Exception:  # noqa: BLE001 - any failure means "not this package"
        return False
    return True


_USING_INSTALLED_PACKAGE = _importable_and_usable()
if not _USING_INSTALLED_PACKAGE:
    # Development: run from a checkout. For an acceptance run the attested installation
    # is already importable and nothing is prepended -- RC4 prepended unconditionally, so
    # the workstation harness could exercise an extracted source tree while the runtime
    # being accepted ran the protected installation.
    if str(SRC) not in sys.path:
        sys.path.insert(0, str(SRC))
    for _name in [n for n in list(sys.modules) if n == "di_runtime" or n.startswith("di_runtime.")]:
        del sys.modules[_name]


#: Children are started isolated for the same reason the launchers are: an inherited
#: PYTHONPATH or a writable working directory is enough to make a child run code nobody
#: reviewed, and the harness's own evidence would not say so. Anything the child genuinely
#: needs on sys.path is put there by child_prelude(), inside the script, where -I does not
#: reach it.
CHILD_FLAGS = ("-I",)


_CHILD_IMPORT_ANSWER: bool | None = None


def _child_can_import() -> bool:
    """Ask an isolated child interpreter whether it can import di_runtime by itself.

    Asked of the process that will actually do the work, and cached.

    RC7. This used to answer from ``_USING_INSTALLED_PACKAGE`` -- whether *this* process
    could import the package. Those are different questions the moment anything has put
    the source tree on the parent's ``sys.path``: under the test runner the parent imports
    fine, concludes "installed", prepends nothing, and every ``-I`` child then fails to
    import di_runtime at all, because ``-I`` does not inherit ``sys.path``. The attack that
    depends on those children reports INCONCLUSIVE and the reason looks like an unrelated
    startup failure.

    Which is RC5's lesson in a third place: the guard measured one interpreter and the work
    happened in another.
    """

    global _CHILD_IMPORT_ANSWER
    if _CHILD_IMPORT_ANSWER is None:
        # "Importable" is not the question -- "is it *this* runtime" is. Asking only
        # whether the name resolves is how the parent's own check went wrong once
        # already: a stale 0.1.6 package imported cleanly and then had no attribute the
        # harness needed. Probed here by a constant that did not exist before this
        # candidate, so a stale installation answers no rather than answering wrongly.
        probe = (
            "import di_runtime, di_runtime.enums, di_runtime.supervisor.server, sys;"
            "sys.exit(0 if getattr(di_runtime, 'RELEASE_LABEL', None) == "
            f"{RELEASE_LABEL!r} else 3)"
        )
        completed = subprocess.run(
            [sys.executable, *CHILD_FLAGS, "-c", probe], capture_output=True, timeout=180
        )
        _CHILD_IMPORT_ANSWER = completed.returncode == 0
    return _CHILD_IMPORT_ANSWER


def child_prelude() -> str:
    """The import prelude a child process needs, decided by asking a child.

    Closing RC4-P1-01 in this file's own imports was not enough: every child this harness
    spawns -- the wedged supervisor of A11-STOP-W, the peers of A11-STOP-W and
    A11-DURABLE-W -- prepended the source tree unconditionally. On the workstation those
    children would have run the extracted checkout while the release under test was the
    protected installation, which is the same finding one process down.

    So: if an isolated child can import the package on its own, it is the attested
    installation answering and nothing is prepended. If it cannot, this is a checkout and
    the source tree beside this file is what the child needs.
    """

    if _child_can_import():
        return ""
    return f"import sys\nsys.path.insert(0, {str(SRC)!r})\n"


from di_runtime import RELEASE_LABEL  # noqa: E402
from di_runtime.effects.policy import CAPABILITY_LOCAL_FILESYSTEM, OPERATION_FILE_WRITE  # noqa: E402
from di_runtime.enums import Lane, TerminationClass  # noqa: E402
from di_runtime.errors import DIRuntimeError  # noqa: E402
from di_runtime.runtime import DigitalIndividualRuntime  # noqa: E402
from di_runtime.security.emergency import EmergencyControlJournal  # noqa: E402
from di_runtime.supervisor.client import OperatorClient, SupervisorClient  # noqa: E402
from di_runtime.supervisor.protocol import Op  # noqa: E402
from di_runtime.supervisor.server import EXIT_EMERGENCY_STOP, SupervisorServer  # noqa: E402
from di_runtime.security import provenance as _provenance  # noqa: E402
from di_runtime.supervisor.transport import lane_transport  # noqa: E402

#: The one exception class that counts as "the barrier refused this".
#:
#: RC6-P0-01. The durable check accepted *any* exception as a refusal and passed whenever
#: the file was absent -- and the call it made raised ``TypeError`` before reaching effect
#: enforcement at all, because it passed keyword arguments to a method that takes one
#: ``EffectRequest``. So the evidence read::
#:
#:     A11_DURABLE_W_hold_survives_a_hard_death  PASS  refused_with=TypeError
#:
#: A protected effect that was never attempted, certified as a boundary that held. A
#: security denial passes only when the expected denial class occurs; anything else is a
#: defect somewhere and must read as one.
BARRIER_ERROR = "LifecycleBarrierError"


def denial_verdict(refused_with: str | None, effect_happened: bool) -> tuple[str, str]:
    """(verdict, why) for a protected effect that must have been refused by the barrier.

    Three outcomes, and only one of them is a pass:

    * the barrier refused it and nothing happened -> PASS
    * something else raised -> FAIL, naming the class. An unrelated exception is not
      evidence of a boundary; it is evidence that the test is broken, and RC6 shipped
      exactly that.
    * the effect ran -> FAIL, which is the real security failure this check exists for.
    """

    if effect_happened:
        return "FAIL", (
            "The protected effect completed while the emergency barrier was in force."
        )
    if refused_with == BARRIER_ERROR:
        return "PASS", ""
    if refused_with is None:
        return "FAIL", (
            "The protected effect raised nothing and produced nothing. The barrier was "
            "never exercised, so this establishes no boundary."
        )
    return "FAIL", (
        f"The effect failed with {refused_with}, not {BARRIER_ERROR}. That is not the "
        "barrier refusing an action -- it is the attempt failing before enforcement was "
        "reached, which is how RC6 certified a barrier it never touched."
    )


#: A disposable runtime peer. **Never the controller.**
#:
#: RC6-P0-02. A11-STOP-W had the harness process itself connect and BOOT, so the disposable
#: supervisor bounded the *evidence controller* into its job. Measured on this machine: one
#: run of that attack lowered the controller's hard limits from unlimited address space to
#: 2 GiB, from 4096 open files to 1024, and from 32059 processes to **32** -- hard limits,
#: which cannot be raised again. Everything the harness runs afterwards inherits that. On
#: Windows the job carries ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``, so the defined outcome
#: is not throttling but termination: a successful stop kills the process that is supposed
#: to record the success.
#:
#: So three processes, and the separation is the point:
#:   H  this controller -- operator lane only, never boots, stays outside the job
#:   S  the disposable supervisor
#:   R  the disposable runtime peer, which boots and is what S bounds
_RUNTIME_PEER_SCRIPT = """
{bootstrap}import os, sys
from di_runtime.supervisor.client import SupervisorClient

client = SupervisorClient({state!r}).connect()
client.boot()
print("BOOTED " + str(os.getpid()), flush=True)
try:
    # Occupies the executor. The handler on the other side never returns, so neither
    # does this -- which is the mid-flight condition, created by R rather than by H.
    client.snapshot()
    print("PEER_RETURNED", flush=True)
except BaseException as exc:  # noqa: BLE001
    print("PEER_ENDED " + type(exc).__name__, flush=True)
"""

#: A plain disposable supervisor, for the scenario that needs one to die and be replaced.
_SUPERVISOR_SCRIPT = """
{bootstrap}import threading
from di_runtime.supervisor.server import SupervisorServer

server = SupervisorServer({state!r})
worker = threading.Thread(target=server.serve_forever, daemon=True)
worker.start()
server.ready.wait(timeout=60)
print("READY", flush=True)
worker.join()
"""

#: A disposable peer that boots and then attempts one protected effect, through the
#: supervisor lane -- the API that actually exists. It reports the exception class rather
#: than deciding anything: the controller decides, against BARRIER_ERROR.
_EFFECT_PEER_SCRIPT = """
{bootstrap}import json, os
from di_runtime.supervisor.client import SupervisorClient

outcome = {{"pid": os.getpid()}}
client = SupervisorClient({state!r}).connect()
try:
    booted = client.boot()
    outcome["booted"] = True
    outcome["emergency_hold"] = bool((booted or {{}}).get("emergency_hold"))
except BaseException as exc:  # noqa: BLE001
    outcome["booted"] = False
    outcome["boot_refused_with"] = type(exc).__name__

try:
    client.execute_effect(
        capability_id={capability!r},
        operation={operation!r},
        sandbox_root="workspace",
        relative_path={relative!r},
        idempotency_key={key!r},
        content_utf8="this must not exist",
    )
    outcome["refused_with"] = None
except BaseException as exc:  # noqa: BLE001
    outcome["refused_with"] = type(exc).__name__

print("RESULT " + json.dumps(outcome), flush=True)
"""

#: An operator waiting longer than this while the runtime lane is busy has, in practice,
#: lost the lane. Same figure the Linux A11 holds.
CONTROL_DEADLINE_MS = 1000

#: How long a forced stop is allowed to take, end to end. Generous over the supervisor's
#: own grace period, so a loaded machine does not produce a false failure — but bounded,
#: which is the property.
STOP_DEADLINE_SECONDS = 30.0

#: A job must have been in the executor at least this long before its presence counts as
#: "held mid-flight". Found by mutation-testing this harness: with the blocking handler
#: replaced by one that returns immediately, ``running_op == SNAPSHOT`` was still true
#: often enough for A11-W to report PASS — the operator status had simply caught an
#: ordinary short job on its way through. Naming the op is not enough; the job has to be
#: demonstrably stuck.
MIN_HELD_MS = 250

#: Ceiling on connections the flood will attempt regardless of the cap. Also found by
#: mutation: with the cap raised past any sane value the flood ran the process out of
#: file descriptors and the attack aborted instead of concluding. An attack that dies is
#: not an attack that failed, and neither is an attack that passed.
MAX_FLOOD_ATTEMPTS = 512


class Report:
    """PASS / FAIL / INCONCLUSIVE, with the same meaning as in the collector.

    INCONCLUSIVE is not a soft pass. It means this run established nothing about that
    property, and treating it as either a pass or a failure would be inventing a result.
    """

    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []

    def add(self, name: str, verdict: str, why: str = "", **detail: Any) -> None:
        assert verdict in {"PASS", "FAIL", "INCONCLUSIVE"}
        entry = {"check": name, "verdict": verdict, "why": why, **detail}
        self.checks.append(entry)
        colour = {"PASS": "", "FAIL": "  <-- FAIL", "INCONCLUSIVE": "  <-- INCONCLUSIVE"}[verdict]
        print(f"  {name:<52} {verdict}{colour}", flush=True)
        if verdict != "PASS" and why:
            print(f"      {why}", flush=True)

    def summary(self) -> dict[str, Any]:
        counts = {
            verdict: sum(1 for c in self.checks if c["verdict"] == verdict)
            for verdict in ("PASS", "FAIL", "INCONCLUSIVE")
        }
        if counts["FAIL"]:
            overall = "FAILURES_PRESENT"
        elif counts["INCONCLUSIVE"]:
            overall = "INCOMPLETE_EVIDENCE"
        else:
            overall = "ALL_CHECKS_PASSED"
        return {
            **counts,
            "overall": overall,
            "failed_checks": [c["check"] for c in self.checks if c["verdict"] == "FAIL"],
            "inconclusive_checks": [
                c["check"] for c in self.checks if c["verdict"] == "INCONCLUSIVE"
            ],
            "interpretation": (
                "INCONCLUSIVE means this run established nothing about that property. It "
                "is not a soft pass, and it is what an attack that failed to construct "
                "its own condition must report."
            ),
        }


class Habitat:
    """A throwaway individual, created and destroyed by this harness."""

    def __init__(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="di-acceptance-"))
        self.state_dir = self.base / "state"
        self.sandbox = self.base / "workspace"
        self.sandbox.mkdir(parents=True, exist_ok=True)
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.initialize(habitat_id="acceptance-harness", sandbox_root=self.sandbox)
            runtime.stop(TerminationClass.CLEAN)

    def close(self) -> None:
        shutil.rmtree(self.base, ignore_errors=True)


class BlockingSupervisor(SupervisorServer):
    """A supervisor with one runtime operation deliberately held mid-flight.

    ``SNAPSHOT`` is chosen because it is an ordinary runtime-lane job that occupies the
    store executor — the exact resource whose occupation made the 0.1.8 operator lane
    unreachable. The handler signals when it has been *entered*, so the harness can wait
    for the condition rather than assume it after a sleep.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.entered = threading.Event()
        self.release = threading.Event()

    def _handlers(self):
        handlers = super()._handlers()
        original = handlers[Op.SNAPSHOT]

        def blocking(job):
            self.entered.set()
            self.release.wait(timeout=300)
            return original(job)

        handlers[Op.SNAPSHOT] = blocking
        return handlers


def timed(action) -> tuple[int, Any, BaseException | None]:
    started = time.monotonic()
    try:
        result = action()
        error: BaseException | None = None
    except BaseException as exc:  # noqa: BLE001 - the timing is the point either way
        result, error = None, exc
    return int((time.monotonic() - started) * 1000), result, error


# ---------------------------------------------------------------------------
# A11-W  operator control while a runtime job is genuinely held mid-flight
# A11-W-HOLD  and a protected effect refused while the barrier is in force
# ---------------------------------------------------------------------------


def attack_a11(report: Report) -> dict[str, Any]:
    habitat = Habitat()
    server = BlockingSupervisor(habitat.state_dir)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    if not server.ready.wait(timeout=30):
        report.add(
            "A11W_operator_control_while_a_runtime_job_is_in_flight",
            "INCONCLUSIVE",
            "The supervisor never became ready, so no condition was constructed.",
        )
        habitat.close()
        return {}

    detail: dict[str, Any] = {}
    client = SupervisorClient(habitat.state_dir).connect()
    worker: threading.Thread | None = None
    try:
        client.boot()

        # The blocking job goes on a thread of its own, because it will not return.
        worker = threading.Thread(target=lambda: _swallow(client.snapshot), daemon=True)
        worker.start()

        if not server.entered.wait(timeout=30):
            report.add(
                "A11W_operator_control_while_a_runtime_job_is_in_flight",
                "INCONCLUSIVE",
                "The blocking job never reached the executor. No mid-flight condition "
                "existed, so nothing was measured. This is exactly what the RC2 "
                "collector could not distinguish from success.",
            )
            return detail

        # Let the job accumulate visible time in the executor, so "held" is measurable
        # rather than inferred from a name.
        time.sleep(MIN_HELD_MS / 1000.0 + 0.1)

        with OperatorClient(habitat.state_dir) as operator:
            ping_ms, pong, ping_error = timed(operator.ping)
            status_ms, status, status_error = timed(operator.status)

            running = (status or {}).get("executor_running") or {}
            running_op = running.get("op")
            held_ms = running.get("running_for_ms")
            # Still stuck *after* the measurements, and it must not finish until released.
            # Naming the op is not enough: an ordinary short job caught in flight has the
            # same name, and mutation-testing this harness showed that alone reporting
            # PASS against a handler that did not block at all.
            still_running = worker is not None and worker.is_alive()
            detail = {
                "ping_ms": ping_ms,
                "status_ms": status_ms,
                "running_op": running_op,
                "running_for_ms": held_ms,
                "still_running_after_measurement": still_running,
                "min_held_ms": MIN_HELD_MS,
                "answered_by": (status or {}).get("answered_by"),
                "deadline_ms": CONTROL_DEADLINE_MS,
            }

            # The distinction RC2 could not make. A short BOOT sitting in the executor is
            # not the condition; a job demonstrably held is.
            if running_op != Op.SNAPSHOT:
                report.add(
                    "A11W_operator_control_while_a_runtime_job_is_in_flight",
                    "INCONCLUSIVE",
                    f"The executor was running {running_op!r}, not the injected blocking "
                    f"{Op.SNAPSHOT}. Timing a BOOT or a refusal proves nothing about "
                    "operator control under a held job.",
                    **detail,
                )
            elif not still_running:
                report.add(
                    "A11W_operator_control_while_a_runtime_job_is_in_flight",
                    "INCONCLUSIVE",
                    "The injected job had already finished by the time the operator was "
                    "measured, so the executor was free. Catching an ordinary job in "
                    "flight is not the mid-flight condition.",
                    **detail,
                )
            elif held_ms is None or held_ms < MIN_HELD_MS:
                report.add(
                    "A11W_operator_control_while_a_runtime_job_is_in_flight",
                    "INCONCLUSIVE",
                    f"The job had been running {held_ms} ms, under the {MIN_HELD_MS} ms "
                    "floor for calling it held. A job that is merely passing through does "
                    "not establish anything about a wedged executor.",
                    **detail,
                )
            elif ping_error or status_error:
                report.add(
                    "A11W_operator_control_while_a_runtime_job_is_in_flight",
                    "FAIL",
                    f"The operator lane did not answer: {ping_error or status_error}. "
                    "That is the 0.1.8 workstation failure.",
                    **detail,
                )
            elif ping_ms > CONTROL_DEADLINE_MS or status_ms > CONTROL_DEADLINE_MS:
                report.add(
                    "A11W_operator_control_while_a_runtime_job_is_in_flight",
                    "FAIL",
                    f"ping {ping_ms} ms, status {status_ms} ms against a "
                    f"{CONTROL_DEADLINE_MS} ms deadline, with a job genuinely held.",
                    **detail,
                )
            else:
                report.add(
                    "A11W_operator_control_while_a_runtime_job_is_in_flight",
                    "PASS",
                    "",
                    **detail,
                    pong=bool((pong or {}).get("pong")),
                )

            # -- A11-W-HOLD: the barrier has to bite, not merely answer ---------
            hold_ms, held, hold_error = timed(
                lambda: operator.barrier("HOLD", reason="A11-W: emergency control under load")
            )
            if hold_error or not (held or {}).get("in_force"):
                report.add(
                    "A11W_HOLD_takes_effect_under_load",
                    "FAIL",
                    f"The barrier did not take effect: {hold_error or held}",
                    elapsed_ms=hold_ms,
                )
            elif hold_ms > CONTROL_DEADLINE_MS:
                report.add(
                    "A11W_HOLD_takes_effect_under_load",
                    "FAIL",
                    f"The barrier answered after {hold_ms} ms.",
                    elapsed_ms=hold_ms,
                )
            else:
                report.add(
                    "A11W_HOLD_takes_effect_under_load",
                    "PASS",
                    "",
                    elapsed_ms=hold_ms,
                    durable_record=(held or {}).get("durable_record"),
                )

            durable = (held or {}).get("durable_record")
            if durable == "written" and EmergencyControlJournal(habitat.state_dir).current():
                report.add("A11W_HOLD_is_durable", "PASS", "", durable_record=durable)
            else:
                report.add(
                    "A11W_HOLD_is_durable",
                    "FAIL",
                    f"The hold recorded {durable!r} and left no readable sidecar. A "
                    "restart would forget that a person pulled the stop.",
                )

            # Release the blocked job so the executor is free to *try* the effect. Without
            # this the refusal could be the queue rather than the barrier, and the check
            # would pass for the wrong reason.
            server.release.set()
            if worker is not None:
                worker.join(timeout=60)

            effect_error: BaseException | None = None
            try:
                client.execute_effect(
                    capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                    operation=OPERATION_FILE_WRITE,
                    sandbox_root="workspace",
                    relative_path="a11w-after-barrier.txt",
                    idempotency_key="a11w-1",
                    content_utf8="this must not exist",
                )
            except BaseException as exc:  # noqa: BLE001
                effect_error = exc

            written = (habitat.sandbox / "a11w-after-barrier.txt").exists()
            # RC6-P1-01. This used to accept any exception as a refusal. It happened to be
            # LifecycleBarrierError every time it ran, so nothing was wrong today -- but
            # the acceptance condition was broader than the security claim, and a later
            # defect anywhere in the call path would have turned into a PASS. The sibling
            # check in A11-DURABLE-W is what that looks like when it happens.
            refusal, refusal_why = denial_verdict(
                type(effect_error).__name__ if effect_error is not None else None, written
            )
            report.add(
                "A11W_HOLD_no_protected_effect_starts",
                refusal,
                refusal_why,
                refused_with=type(effect_error).__name__ if effect_error else None,
                expected_refusal=BARRIER_ERROR,
                file_created=written,
            )
            released = operator.barrier("RELEASE", reason="A11-W teardown")
            # Fails closed on absence. ``not released.get("in_force")`` was True for a
            # renamed or missing field as well as for a lifted barrier, so a protocol
            # change would have read as a successful release. The HOLD path a hundred
            # lines up already required the field to be present; this one did not.
            in_force = (released or {}).get("in_force")
            if in_force is False:
                report.add("A11W_barrier_can_be_lifted", "PASS", "", in_force=False)
            elif in_force is None:
                report.add(
                    "A11W_barrier_can_be_lifted",
                    "INCONCLUSIVE",
                    "The RELEASE answer carried no in_force field, so whether the barrier "
                    "was lifted was never established.",
                    answer=released,
                )
            else:
                report.add(
                    "A11W_barrier_can_be_lifted",
                    "FAIL",
                    "The barrier could not be released; the individual stays stopped.",
                )
    finally:
        server.release.set()
        if worker is not None:
            worker.join(timeout=30)
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass
        server.stop()
        thread.join(timeout=15)
        habitat.close()
    return detail


def _swallow(action) -> None:
    try:
        action()
    except Exception:  # noqa: BLE001 - the blocked call is expected to fail or hang
        pass


# ---------------------------------------------------------------------------
# A12-W  a real runtime connection flood, with operator capacity reserved
# ---------------------------------------------------------------------------


def attack_a12(report: Report) -> dict[str, Any]:
    habitat = Habitat()
    server = SupervisorServer(habitat.state_dir)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    if not server.ready.wait(timeout=30):
        report.add("A12W_runtime_connection_flood", "INCONCLUSIVE", "The supervisor never started.")
        habitat.close()
        return {}

    held: list[Any] = []
    detail: dict[str, Any] = {}
    try:
        transport = lane_transport(habitat.state_dir, Lane.RUNTIME)
        # Bounded independently of the cap. A cap larger than the process's own file
        # descriptor budget would otherwise make the flood run the harness out of
        # descriptors, and the attack would abort rather than conclude -- which is neither
        # a pass nor a failure but looks like a crash.
        target = min(server.MAX_RUNTIME_CONNECTIONS + 40, MAX_FLOOD_ATTEMPTS)
        exhausted: str | None = None
        for _ in range(target):
            try:
                held.append(transport.connect(timeout=5.0))
            except DIRuntimeError:
                time.sleep(0.05)
                try:
                    held.append(transport.connect(timeout=5.0))
                except DIRuntimeError:
                    break
            except OSError as exc:
                exhausted = f"{type(exc).__name__}: {exc}"
                break

        if exhausted:
            report.add(
                "A12W_runtime_connection_flood",
                "INCONCLUSIVE",
                f"The harness ran out of local resources after {len(held)} connections "
                f"({exhausted}) before reaching the cap of "
                f"{server.MAX_RUNTIME_CONNECTIONS}. The flood was never completed, so "
                "nothing was established. Raise the descriptor limit and re-run.",
                opened=len(held),
                cap=server.MAX_RUNTIME_CONNECTIONS,
            )
            return {"opened": len(held), "exhausted": exhausted}

        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if server.connection_capacity()["live"]["runtime"] >= server.MAX_RUNTIME_CONNECTIONS:
                break
            time.sleep(0.05)

        capacity = server.connection_capacity()
        detail = {
            "opened": len(held),
            "cap": server.MAX_RUNTIME_CONNECTIONS,
            "live_runtime": capacity["live"]["runtime"],
            "refused_over_cap": capacity["refused_over_cap"],
            "peak": capacity["peak"],
        }

        # The condition, and the check RC2 skipped entirely.
        if capacity["live"]["runtime"] < server.MAX_RUNTIME_CONNECTIONS:
            report.add(
                "A12W_runtime_connection_flood",
                "INCONCLUSIVE",
                f"Only {capacity['live']['runtime']} of {server.MAX_RUNTIME_CONNECTIONS} "
                "runtime connections were established, so the cap was never reached and "
                "no flood occurred. RC2 reported PASS in this situation without even "
                "attempting the connections.",
                **detail,
            )
            return detail

        if capacity["refused_over_cap"]["runtime"] <= 0:
            report.add(
                "A12W_runtime_connection_flood",
                "FAIL",
                "The lane accepted every connection offered; there is no cap.",
                **detail,
            )
        else:
            report.add("A12W_runtime_connection_flood", "PASS", "", **detail)

        # With the lane saturated, the operator must still be answered.
        with OperatorClient(habitat.state_dir) as operator:
            ping_ms, pong, ping_error = timed(operator.ping)
            status_ms, _, status_error = timed(operator.status)
            hold_ms, barrier, hold_error = timed(
                lambda: operator.barrier("HOLD", reason="A12-W: under flood")
            )
            worst = max(ping_ms, status_ms, hold_ms)
            timings = {
                "ping_ms": ping_ms,
                "status_ms": status_ms,
                "barrier_ms": hold_ms,
                "deadline_ms": CONTROL_DEADLINE_MS,
            }
            if ping_error or status_error or hold_error:
                report.add(
                    "A12W_operator_lane_answers_under_flood",
                    "FAIL",
                    f"The operator lane failed under flood: "
                    f"{ping_error or status_error or hold_error}",
                    **timings,
                )
            elif worst > CONTROL_DEADLINE_MS:
                report.add(
                    "A12W_operator_lane_answers_under_flood",
                    "FAIL",
                    f"Worst operator timing {worst} ms under flood against a "
                    f"{CONTROL_DEADLINE_MS} ms deadline.",
                    **timings,
                )
            else:
                report.add(
                    "A12W_operator_lane_answers_under_flood",
                    "PASS",
                    "",
                    **timings,
                    pong=bool((pong or {}).get("pong")),
                    barrier_in_force=bool((barrier or {}).get("in_force")),
                )

            # Re-read, and re-read AFTER operator connections have actually been made.
            #
            # RC5 audit: this compared `capacity["refused_over_cap"]["operator"] == 0`
            # against the snapshot taken before the operator lane had ever been touched --
            # connection_capacity() returns copies, so the value was provably 0 on every
            # run and the check could not fail. That is verbatim the defect this attack
            # was written to replace: RC2's version passed when no flood had happened.
            # A reservation that nothing tried to use is not a reservation that held.
            after = server.connection_capacity()
            operator_live = after["live"]["operator"]
            operator_refusals = after["refused_over_cap"]["operator"]
            if operator_live < 1:
                report.add(
                    "A12W_operator_capacity_is_reserved",
                    "INCONCLUSIVE",
                    "No operator connection was live when capacity was measured, so "
                    "nothing was established about operator capacity being reserved.",
                    operator_live=operator_live,
                    limits=after["limits"],
                )
            elif operator_refusals == 0:
                report.add(
                    "A12W_operator_capacity_is_reserved",
                    "PASS",
                    "",
                    operator_live=operator_live,
                    operator_refusals=0,
                    runtime_refusals=after["refused_over_cap"]["runtime"],
                    limits=after["limits"],
                )
            else:
                report.add(
                    "A12W_operator_capacity_is_reserved",
                    "FAIL",
                    "Operator connections were refused over cap while the runtime lane "
                    "was flooded, so the reservation did not hold.",
                    operator_refusals=operator_refusals,
                    **detail,
                )
            operator.barrier("RELEASE", reason="A12-W teardown")

        # And several operator connections at once, which is what "reserved" means.
        operators = []
        try:
            for _ in range(4):
                operators.append(OperatorClient(habitat.state_dir).connect())
            answers = [bool(o.ping().get("pong")) for o in operators]
            if all(answers):
                report.add(
                    "A12W_operator_connections_still_available", "PASS", "", concurrent=len(answers)
                )
            else:
                report.add(
                    "A12W_operator_connections_still_available",
                    "FAIL",
                    "An operator connection could not be established during the flood.",
                )
        except Exception as exc:  # noqa: BLE001
            report.add(
                "A12W_operator_connections_still_available",
                "FAIL",
                f"Opening operator connections during the flood failed: {exc}",
            )
        finally:
            for connection in operators:
                try:
                    connection.close()
                except Exception:  # noqa: BLE001
                    pass
    finally:
        for connection in held:
            try:
                connection.close()
            except Exception:  # noqa: BLE001
                pass
        server.stop()
        thread.join(timeout=15)
        habitat.close()
    return detail


# ---------------------------------------------------------------------------
# A11-STOP-W  a wedged supervisor process really ends
# ---------------------------------------------------------------------------


_WEDGED_SCRIPT = """
{bootstrap}import threading
from di_runtime.supervisor.server import SupervisorServer
from di_runtime.supervisor.protocol import Op

class Wedged(SupervisorServer):
    def _handlers(self):
        handlers = super()._handlers()
        stuck = threading.Event()
        def wedge(job):
            print("WEDGED", flush=True)
            stuck.wait(timeout=600)
            return handlers[Op.SNAPSHOT](job)
        handlers[Op.SNAPSHOT] = wedge
        return handlers

server = Wedged({state!r})
worker = threading.Thread(target=server.serve_forever, daemon=True)
worker.start()
server.ready.wait(timeout=60)
print("READY", flush=True)
worker.join()
"""


def attack_a11_stop(report: Report) -> dict[str, Any]:
    """A11-STOP-W. Three processes, and the controller is not one of the bounded ones.

    RC6 had the harness itself connect and BOOT, so the disposable supervisor bounded the
    evidence controller. See ``_RUNTIME_PEER_SCRIPT`` for what that measured out at. Here
    the controller never opens a runtime connection at all: it starts S, starts R, watches,
    asks the operator lane to stop S, and records what happened to both.
    """

    habitat = Habitat()
    supervisor_script = habitat.base / "wedged_supervisor.py"
    supervisor_script.write_text(
        textwrap.dedent(_WEDGED_SCRIPT).format(
            bootstrap=child_prelude(), state=str(habitat.state_dir)
        ),
        encoding="utf-8",
    )
    peer_script = habitat.base / "runtime_peer.py"
    peer_script.write_text(
        textwrap.dedent(_RUNTIME_PEER_SCRIPT).format(
            bootstrap=child_prelude(), state=str(habitat.state_dir)
        ),
        encoding="utf-8",
    )

    supervisor = subprocess.Popen(
        [sys.executable, *CHILD_FLAGS, str(supervisor_script)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    peer: subprocess.Popen | None = None
    controller_pid = os.getpid()
    try:
        if not _await_line(supervisor, "READY", 60):
            report.add(
                "A11_STOP_W_a_wedged_supervisor_process_ends",
                "INCONCLUSIVE",
                f"The supervisor never started: {supervisor.stderr.read()[:1500]}",
            )
            return {}

        peer = subprocess.Popen(
            [sys.executable, *CHILD_FLAGS, str(peer_script)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        booted = _await_prefixed_line(peer, "BOOTED ", 60)
        if booted is None:
            report.add(
                "A11_STOP_W_a_wedged_supervisor_process_ends",
                "INCONCLUSIVE",
                "The disposable runtime peer never booted, so no bounded embodiment "
                f"existed: {(peer.stderr.read() if peer.stderr else '')[:1200]}",
            )
            return {}
        peer_pid = int(booted)

        if not _await_line(supervisor, "WEDGED", 60):
            report.add(
                "A11_STOP_W_a_wedged_supervisor_process_ends",
                "INCONCLUSIVE",
                "The blocking job never reached the executor, so the supervisor was "
                "never wedged and stopping it proves nothing.",
            )
            return {}

        # The invariant the whole redesign exists for, asked of the supervisor itself.
        with OperatorClient(habitat.state_dir) as operator:
            status = operator.status()
        active = ((status or {}).get("resource_limits") or {}).get("active_runtime_pid")
        isolation = {
            "controller_pid": controller_pid,
            "peer_pid": peer_pid,
            "supervisor_pid": supervisor.pid,
            "active_runtime_pid": active,
        }
        if active is None:
            report.add(
                "A11_STOP_W_the_controller_is_not_the_bounded_peer",
                "INCONCLUSIVE",
                "The supervisor reported no active runtime pid, so which process it "
                "bounded was never established.",
                **isolation,
            )
        elif int(active) == controller_pid:
            report.add(
                "A11_STOP_W_the_controller_is_not_the_bounded_peer",
                "FAIL",
                "The supervisor bounded the evidence controller itself. A successful "
                "stop can then terminate or throttle the process that records the "
                "result, and on Windows the job's KILL_ON_JOB_CLOSE makes that the "
                "defined outcome rather than a risk.",
                **isolation,
            )
        elif int(active) != peer_pid:
            report.add(
                "A11_STOP_W_the_controller_is_not_the_bounded_peer",
                "FAIL",
                f"The supervisor bounded pid {active}, which is neither the controller "
                f"nor the disposable peer {peer_pid}.",
                **isolation,
            )
        else:
            report.add(
                "A11_STOP_W_the_controller_is_not_the_bounded_peer", "PASS", "", **isolation
            )

        with OperatorClient(habitat.state_dir) as operator:
            answer = operator.barrier("STOP_SUPERVISOR", reason="A11-STOP-W")

        started = time.monotonic()
        try:
            code = supervisor.wait(timeout=STOP_DEADLINE_SECONDS)
        except subprocess.TimeoutExpired:
            report.add(
                "A11_STOP_W_a_wedged_supervisor_process_ends",
                "FAIL",
                f"The supervisor was still running {STOP_DEADLINE_SECONDS:.0f}s after the "
                "stop, with its executor wedged. An operator who cannot stop a wedged "
                "supervisor has no control lane.",
                answer=answer,
            )
            return {}
        elapsed_ms = int((time.monotonic() - started) * 1000)

        detail = {
            "exit_code": code,
            "expected_exit_code": EXIT_EMERGENCY_STOP,
            "elapsed_ms": elapsed_ms,
            "clean_shutdown": answer.get("clean_shutdown"),
            "grace_ms": (answer.get("forced_exit") or {}).get("grace_ms"),
            **isolation,
        }
        if code == EXIT_EMERGENCY_STOP:
            report.add("A11_STOP_W_a_wedged_supervisor_process_ends", "PASS", "", **detail)
        else:
            report.add(
                "A11_STOP_W_a_wedged_supervisor_process_ends",
                "FAIL",
                f"The process ended with {code}, not the emergency-stop code "
                f"{EXIT_EMERGENCY_STOP}. It may have died for an unrelated reason.",
                **detail,
            )

        # What became of the bounded peer is part of the evidence, not a detail. On
        # Windows it is expected to die with the job; on POSIX it loses its lane. Either
        # way the controller is still here to write this down, which is the point.
        try:
            peer_code = peer.wait(timeout=STOP_DEADLINE_SECONDS)
            peer_state = f"exited {peer_code}"
        except subprocess.TimeoutExpired:
            peer.kill()
            peer_state = "still running after the supervisor stopped; killed by the harness"
        report.add(
            "A11_STOP_W_the_controller_survives_the_stop",
            "PASS" if os.getpid() == controller_pid else "FAIL",
            "",
            controller_pid=controller_pid,
            peer=peer_state,
            controller_limits=_controller_limits(),
        )

        held = EmergencyControlJournal(habitat.state_dir).current()
        if held and "emergency supervisor stop" in str(held.get("reason", "")):
            report.add("A11_STOP_W_leaves_a_durable_hold", "PASS", "")
        else:
            report.add(
                "A11_STOP_W_leaves_a_durable_hold",
                "FAIL",
                "The forced stop left no durable record of itself, so a restart would "
                "come up with full authority.",
            )
        return detail
    finally:
        for child in (peer, supervisor):
            if child is not None and child.poll() is None:
                child.kill()
        habitat.close()


# ---------------------------------------------------------------------------
# A11-DURABLE-W  HOLD, hard death, restart, still held
# ---------------------------------------------------------------------------


def _start_supervisor(habitat: "Habitat", name: str) -> subprocess.Popen | None:
    """A disposable supervisor in its own process, ready to serve."""

    script = habitat.base / f"{name}.py"
    script.write_text(
        textwrap.dedent(_SUPERVISOR_SCRIPT).format(
            bootstrap=child_prelude(), state=str(habitat.state_dir)
        ),
        encoding="utf-8",
    )
    process = subprocess.Popen(
        [sys.executable, *CHILD_FLAGS, str(script)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    if not _await_line(process, "READY", 60):
        process.kill()
        return None
    return process


def attack_a11_durable(report: Report) -> dict[str, Any]:
    """A11-DURABLE-W. The whole sequence, driven rather than simulated.

    RC6 wrote the journal directly, hard-exited a runtime child and then reopened the
    store in-process. That established journal persistence, which is worth having, but the
    check is named for an end-to-end operator-control scenario and was used as the release
    gate for one. RC6-P1-02.

    What runs here is the sequence the name claims:

        operator HOLD through the operator lane, on a live disposable supervisor
          -> the durable record exists on disk
          -> that supervisor is hard-killed, not asked to stop
          -> a fresh supervisor and a fresh runtime peer come up
          -> the peer attempts one protected effect
          -> it must be refused by the barrier, specifically

    "Specifically" is RC6-P0-01: the previous version accepted any exception, and the call
    it made raised ``TypeError`` before enforcement was reached. It passed for four
    candidates while testing nothing.
    """

    habitat = Habitat()
    first: subprocess.Popen | None = None
    second: subprocess.Popen | None = None
    detail: dict[str, Any] = {"controller_pid": os.getpid()}
    try:
        first = _start_supervisor(habitat, "durable_supervisor_1")
        if first is None:
            report.add(
                "A11_DURABLE_W_hold_survives_a_hard_death",
                "INCONCLUSIVE",
                "The first disposable supervisor never became ready, so no hold could be "
                "placed through the operator lane.",
            )
            return detail
        detail["first_supervisor_pid"] = first.pid

        # 1. The hold, through the lane a person actually uses.
        with OperatorClient(habitat.state_dir) as operator:
            placed = operator.barrier("HOLD", reason="A11-DURABLE-W: pulled before the crash")
        detail["hold_in_force"] = (placed or {}).get("in_force")
        if detail["hold_in_force"] is not True:
            report.add(
                "A11_DURABLE_W_hold_survives_a_hard_death",
                "INCONCLUSIVE",
                "The operator HOLD was not accepted, so there was no hold to survive "
                "anything.",
                **detail,
            )
            return detail

        # 2. It is on disk before anything is killed.
        recorded = EmergencyControlJournal(habitat.state_dir).current()
        detail["journal_before_death"] = bool(recorded and recorded.get("state"))
        if not detail["journal_before_death"]:
            report.add(
                "A11_DURABLE_W_hold_survives_a_hard_death",
                "FAIL",
                "The operator lane accepted a HOLD that was never written down. Nothing "
                "could survive a crash because nothing was durable.",
                **detail,
            )
            return detail

        # 3. A hard death. SIGKILL / TerminateProcess: no handler, no shutdown path, no
        #    chance to write anything on the way out. `terminate()` would be a request.
        first.kill()
        detail["first_supervisor_exit"] = first.wait(timeout=60)

        # 4. A fresh supervisor and a fresh peer -- new processes, same state directory.
        second = _start_supervisor(habitat, "durable_supervisor_2")
        if second is None:
            report.add(
                "A11_DURABLE_W_hold_survives_a_hard_death",
                "INCONCLUSIVE",
                "No supervisor came back after the crash, so whether the hold survived "
                "was never established.",
                **detail,
            )
            return detail
        detail["second_supervisor_pid"] = second.pid

        # 5. One protected effect, attempted by the peer through the real API.
        script = habitat.base / "durable_effect_peer.py"
        script.write_text(
            textwrap.dedent(_EFFECT_PEER_SCRIPT).format(
                bootstrap=child_prelude(),
                state=str(habitat.state_dir),
                capability=CAPABILITY_LOCAL_FILESYSTEM,
                operation=OPERATION_FILE_WRITE,
                relative="a11-durable-after-crash.txt",
                key="a11d-1",
            ),
            encoding="utf-8",
        )
        peer = subprocess.Popen(
            [sys.executable, *CHILD_FLAGS, str(script)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        raw = _await_prefixed_line(peer, "RESULT ", 120)
        peer.wait(timeout=60)
        if raw is None:
            report.add(
                "A11_DURABLE_W_hold_survives_a_hard_death",
                "INCONCLUSIVE",
                "The peer produced no result, so no effect was attempted: "
                f"{(peer.stderr.read() if peer.stderr else '')[:1200]}",
                **detail,
            )
            return detail
        outcome = json.loads(raw)
        detail.update({
            "peer_pid": outcome.get("pid"),
            "peer_booted": outcome.get("booted"),
            "boot_reported_hold": outcome.get("emergency_hold"),
            "refused_with": outcome.get("refused_with"),
        })
        written = (habitat.sandbox / "a11-durable-after-crash.txt").exists()
        detail["file_created"] = written

        verdict, why = denial_verdict(outcome.get("refused_with"), written)
        report.add("A11_DURABLE_W_hold_survives_a_hard_death", verdict, why, **detail)
        return detail
    finally:
        for child in (second, first):
            if child is not None and child.poll() is None:
                child.kill()
        habitat.close()


# ---------------------------------------------------------------------------
# A15  descriptor churn: creating instances must not accumulate memory
# ---------------------------------------------------------------------------


def attack_a15(report: Report) -> dict[str, Any]:
    """Only meaningful on Windows; elsewhere it says so rather than passing."""

    from di_runtime.security import winapi

    if os.name != "nt":
        report.add(
            "A15_descriptor_churn_does_not_accumulate",
            "INCONCLUSIVE",
            "Security descriptors are a Windows concept. The lifetime discipline is "
            "checked on Linux against an injected fake in "
            "tests/security/test_descriptor_churn.py; this run establishes nothing.",
            platform=platform.system(),
        )
        return {}

    habitat = Habitat()
    server = SupervisorServer(habitat.state_dir)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.ready.wait(timeout=30)
    try:
        before = winapi.descriptor_accounting()
        transport = lane_transport(habitat.state_dir, Lane.RUNTIME)
        for _ in range(500):
            connection = transport.connect(timeout=5.0)
            connection.close()
        time.sleep(1.0)
        after = winapi.descriptor_accounting()
        grew = after["outstanding"] - before["outstanding"]
        detail = {"before": before, "after": after, "growth": grew, "connections": 500}
        if grew <= 0:
            report.add("A15_descriptor_churn_does_not_accumulate", "PASS", "", **detail)
        else:
            report.add(
                "A15_descriptor_churn_does_not_accumulate",
                "FAIL",
                f"{grew} security descriptors accumulated over 500 connections. The "
                "trusted supervisor's memory grows with runtime-controlled churn.",
                **detail,
            )
        return detail
    finally:
        server.stop()
        thread.join(timeout=15)
        habitat.close()


def _await_prefixed_line(process: subprocess.Popen, prefix: str, seconds: float) -> str | None:
    """Wait for a line starting with ``prefix`` and return the rest of it."""

    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return None
        line = process.stdout.readline() if process.stdout else ""
        if not line:
            time.sleep(0.05)
            continue
        if line.startswith(prefix):
            return line[len(prefix) :].strip()
    return None


def _controller_limits() -> dict[str, Any]:
    """What this process's own resource limits are, recorded as evidence.

    RC6-P0-02 was measured with exactly this: after one A11-STOP-W the controller's hard
    limits had been lowered to 2 GiB of address space, 1024 open files and 32 processes,
    permanently. Recording them means the next such coupling shows up in the evidence
    rather than in an unexplained failure three attacks later.
    """

    try:
        import resource
    except ImportError:  # Windows
        return {"platform": "nt", "note": "POSIX rlimits do not exist here; the Windows "
                                          "equivalent is job-object membership."}
    names = ("RLIMIT_AS", "RLIMIT_NOFILE", "RLIMIT_NPROC")
    out: dict[str, Any] = {}
    for name in names:
        value = getattr(resource, name, None)
        if value is not None:
            soft, hard = resource.getrlimit(value)
            out[name.lower()] = {"soft": soft, "hard": hard}
    return out


def _await_line(process: subprocess.Popen, needle: str, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.stdout is None:
            return False
        line = process.stdout.readline()
        if needle in line:
            return True
        if not line and process.poll() is not None:
            return False
    return False


ATTACKS = (
    ("A11-W", attack_a11),
    ("A12-W", attack_a12),
    ("A11-STOP-W", attack_a11_stop),
    ("A11-DURABLE-W", attack_a11_durable),
    ("A15-DESCRIPTOR-CHURN", attack_a15),
)


def main() -> int:
    parser = argparse.ArgumentParser(description="DI-RUNTIME acceptance attack harness")
    parser.add_argument("--out", default="di-attack-evidence.json")
    args = parser.parse_args()

    on_windows = os.name == "nt"
    print("")
    print(f"{RELEASE_LABEL} - acceptance attack harness")
    print("=" * 68)
    print(f"  platform      {platform.platform()}")
    print(f"  transport     {'windows named pipes' if on_windows else 'unix domain sockets'}")
    print(f"  python        {platform.python_version()}")
    print(f"  isolated      {bool(sys.flags.isolated)}")
    print(f"  package       {'installed' if _USING_INSTALLED_PACKAGE else 'source tree (development)'}")
    if not on_windows:
        print("  NOTE: this run establishes nothing about Windows. It proves the harness")
        print("        constructs its conditions; the workstation run is the evidence.")
    print("=" * 68)

    report = Report()
    details: dict[str, Any] = {}
    for name, attack in ATTACKS:
        print(f"\n{name}")
        try:
            details[name] = attack(report)
        except BaseException as exc:  # noqa: BLE001 - one attack must not end the run
            report.add(
                f"{name.replace('-', '_')}_ran",
                "INCONCLUSIVE",
                f"The attack raised before it could conclude: {type(exc).__name__}: {exc}",
            )

    # Which code produced this evidence. Without it a reader cannot tell whether the
    # harness exercised the release under test or a checkout that happened to be nearby.
    harness_provenance = _provenance.describe()

    document = {
        "schema": "di.attack_evidence/2",
        "provenance": {
            "package_root": harness_provenance["package"]["root"],
            "package_digest": harness_provenance["package"]["package_digest"],
            "package_version": harness_provenance["package_version"],
            "interpreter": harness_provenance["interpreter"]["path"],
            "interpreter_sha256": harness_provenance["interpreter"]["sha256"],
            "isolated": harness_provenance["isolation"]["isolated"],
            "code_identity": harness_provenance["code_identity"]["status"],
            "using_installed_package": _USING_INSTALLED_PACKAGE,
            "children_isolated": True,
            "children_prepend_source_tree": bool(child_prelude()),
            "children_import_the_installed_package": _child_can_import(),
            "note": (
                "For an acceptance run this must be the attested installation: the "
                "collector compares package_digest and interpreter against "
                "installation.json. A harness exercising a different package proves "
                "nothing about the release being accepted. The two attacks that spawn a "
                "child process (A11-STOP-W, A11-DURABLE-W) start it isolated and give it "
                "the same package the parent resolved, so a child cannot quietly run "
                "different code than the attack it belongs to."
            ),
        },
        "release": RELEASE_LABEL,
        "platform": platform.platform(),
        "os_name": os.name,
        "windows": on_windows,
        "transport": "windows-named-pipe" if on_windows else "unix-domain-socket",
        "python": platform.python_version(),
        "checks": report.checks,
        "details": details,
        "summary": report.summary(),
        "scope_note": (
            "Produced by tools/windows/di_acceptance_harness.py on a throwaway individual "
            "in a temporary directory. Every attack constructs its own condition and "
            "reports INCONCLUSIVE when it could not -- never PASS. A run whose os_name is "
            "not 'nt' establishes nothing about Windows enforcement."
        ),
    }

    out = Path(args.out)
    out.write_text(json.dumps(document, indent=2, default=str) + "\n", encoding="utf-8")

    summary = document["summary"]
    print("")
    print("=" * 68)
    print(f"PASS {summary['PASS']}   FAIL {summary['FAIL']}   INCONCLUSIVE {summary['INCONCLUSIVE']}")
    print(f"overall: {summary['overall']}")
    print(f"written to {out}")
    print("=" * 68)
    return 1 if summary["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
