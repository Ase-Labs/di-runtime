"""Hard resource limits, applied to the process they are meant to bound.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The 0.1.7 defect this module was rewritten to fix
--------------------------------------------------
0.1.7 called ``AssignProcessToJobObject(job, GetCurrentProcess())`` inside the supervisor
and ``setrlimit`` on the supervisor's own process. The supervisor is the *trusted* side.
The process that needed bounding -- the unprivileged runtime, running under a different
account, in a different process -- was never in the job at all. The documentation claimed
"resource limits are applied by the kernel before the individual is reachable", and in
this architecture that was simply not true.

It also lowered only the POSIX *soft* limit and left the hard limit alone, so the bounded
process could raise it straight back:

    before  (4096, 4096)  ->  after apply  (128, 4096)  ->  raised back to (4096, 4096)

Both are fixed here. Limits are applied to the runtime process by pid, and the hard limit
comes down with the soft one, which is what makes the ceiling a ceiling.

Two ways to bound the right process
-----------------------------------
*Adoption.* The runtime connects to the supervisor, and the kernel -- not the peer --
says which process it is: ``SO_PEERCRED`` on POSIX, ``GetNamedPipeClientProcessId`` on
Windows. At ``BOOT`` the supervisor takes that pid and binds it: ``prlimit`` on Linux,
``AssignProcessToJobObject`` on Windows. This fits the existing two-process model, where
the runtime is started separately under its own account.

*Launch.* The supervisor starts the runtime itself, already inside the job or already
under the lowered limits. Stronger, because the process is bounded before it executes a
single instruction, and available for habitats that want it.

Adoption has one honest gap, stated here rather than buried: it happens at boot, so a
runtime process is unbounded between ``exec`` and its first ``BOOT`` call. In that window
it has no credential and can do nothing but ``PING`` and ``BOOT``. Launch mode closes the
window entirely, and a supervisor started with ``require_enforced_habitat`` refuses to
boot an individual it could not bind.

0.1.8 claimed launch mode closed that window on Windows too, and it did not: the code
called an ordinary ``Popen`` and bound afterwards, which is adoption with extra steps. The
suspended-launch sequence is implemented in 0.1.9 and is still unexecuted on Windows.

What each platform enforces
---------------------------
Linux ``prlimit`` sets another process's limits directly, for a process of the same user
or with ``CAP_SYS_RESOURCE``. When the runtime runs under a different account and the
supervisor lacks that capability the call fails, and this module reports the failure
rather than reporting a limit it did not set.

Windows Job Objects bound memory, process count and CPU rate, and
``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` means the bounded processes die with the
supervisor rather than outliving the thing that was supposed to bound them. The Windows
path has **not been executed on Windows** in the build that produced this release.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Final, Sequence

#: Deliberately generous. These are guard rails against a runaway process, not a budget:
#: an individual that spends its time working around its own limits is not being kept
#: safe, it is being taught that the limits are the adversary.
DEFAULT_MAX_PROCESS_MEMORY_BYTES: Final[int] = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_JOB_MEMORY_BYTES: Final[int] = 4 * 1024 * 1024 * 1024
DEFAULT_MAX_ACTIVE_PROCESSES: Final[int] = 32
DEFAULT_MAX_OPEN_FILES: Final[int] = 1024
DEFAULT_MAX_CPU_SECONDS: Final[int] = 0  # 0 means "do not bound total CPU time"
DEFAULT_MAX_FILE_BYTES: Final[int] = 1024 * 1024 * 1024
DEFAULT_CPU_HARD_CAP_PERCENT: Final[int | None] = None


@dataclass(frozen=True, slots=True)
class ResourceBudget:
    """What the supervisor is willing to let the individual consume."""

    max_process_memory_bytes: int = DEFAULT_MAX_PROCESS_MEMORY_BYTES
    max_job_memory_bytes: int = DEFAULT_MAX_JOB_MEMORY_BYTES
    max_active_processes: int = DEFAULT_MAX_ACTIVE_PROCESSES
    max_open_files: int = DEFAULT_MAX_OPEN_FILES
    max_cpu_seconds: int = DEFAULT_MAX_CPU_SECONDS
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    cpu_hard_cap_percent: int | None = DEFAULT_CPU_HARD_CAP_PERCENT

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_process_memory_bytes": self.max_process_memory_bytes,
            "max_job_memory_bytes": self.max_job_memory_bytes,
            "max_active_processes": self.max_active_processes,
            "max_open_files": self.max_open_files,
            "max_cpu_seconds": self.max_cpu_seconds or None,
            "max_file_bytes": self.max_file_bytes,
            "cpu_hard_cap_percent": self.cpu_hard_cap_percent,
        }


def _posix_limit_plan(budget: ResourceBudget) -> list[tuple[str, int, int]]:
    """Which rlimits this budget maps to, as ``(name, RLIMIT_*, value)``."""

    import resource

    plan: list[tuple[str, int, int]] = [
        ("address_space_bytes", resource.RLIMIT_AS, budget.max_process_memory_bytes),
        ("open_files", resource.RLIMIT_NOFILE, budget.max_open_files),
        ("file_bytes", resource.RLIMIT_FSIZE, budget.max_file_bytes),
    ]
    if budget.max_cpu_seconds:
        plan.append(("cpu_seconds", resource.RLIMIT_CPU, budget.max_cpu_seconds))
    if hasattr(resource, "RLIMIT_NPROC"):
        plan.append(("processes", resource.RLIMIT_NPROC, budget.max_active_processes))
    return plan


def apply_posix_limits_to_self(budget: ResourceBudget) -> dict[str, Any]:
    """Lower this process's limits, hard ceiling included.

    The hard limit comes down with the soft one. Lowering only the soft limit leaves the
    bounded process free to raise it straight back to the hard limit, which is exactly
    what a bounded process would do, and 0.1.7 shipped that mistake.

    An existing hard limit that is already lower is never raised: a process cannot raise
    its own hard limit, and a privileged one should not quietly widen a ceiling somebody
    else set.
    """

    import resource

    applied: dict[str, Any] = {}
    errors: list[str] = []
    for name, which, value in _posix_limit_plan(budget):
        try:
            soft, hard = resource.getrlimit(which)
            ceiling = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(which, (ceiling, ceiling))
            applied[name] = {
                "requested": value,
                "soft": ceiling,
                "hard": ceiling,
                "previous_soft": "unlimited" if soft == resource.RLIM_INFINITY else soft,
                "previous_hard": "unlimited" if hard == resource.RLIM_INFINITY else hard,
                "raisable_from_inside": False,
            }
        except (ValueError, OSError) as exc:
            errors.append(f"{name}: {type(exc).__name__}: {exc}")
            applied[name] = None
    return {"applied": applied, "errors": errors}


def read_posix_limits(pid: int | None = None) -> dict[str, Any]:
    """Read the limits in force for a process without changing anything."""

    try:
        import resource
    except ImportError:  # pragma: no cover
        return {"readable": False, "reason": "No resource module."}

    names = {
        "address_space_bytes": resource.RLIMIT_AS,
        "open_files": resource.RLIMIT_NOFILE,
        "file_bytes": resource.RLIMIT_FSIZE,
        "cpu_seconds": resource.RLIMIT_CPU,
    }
    if hasattr(resource, "RLIMIT_NPROC"):
        names["processes"] = resource.RLIMIT_NPROC

    def _fmt(value: int) -> Any:
        return "unlimited" if value == resource.RLIM_INFINITY else value

    limits: dict[str, Any] = {}
    for name, which in names.items():
        try:
            if pid is None or not hasattr(resource, "prlimit"):
                soft, hard = resource.getrlimit(which)
            else:
                soft, hard = resource.prlimit(pid, which)
            limits[name] = {"soft": _fmt(soft), "hard": _fmt(hard)}
        except (OSError, ValueError) as exc:
            limits[name] = {"error": f"{type(exc).__name__}: {exc}"}
    return {"readable": True, "pid": pid, "limits": limits}


def _reported(field: str, produce: Any) -> Any:
    """Call ``produce`` and return its answer, or a recorded failure instead of raising.

    Used only for fields derived from Win32 calls in ``ResourceLimiter.describe``, which
    runs during supervisor startup. See W019-RC7-P0-01 in ``security/winapi.py``: a
    ``ctypes.ArgumentError`` from a token walk aborted ``serve_forever`` before the pipes
    were created, so the operator lane -- the thing that keeps working when nothing else
    does -- never existed.

    This is deliberately narrow. It does not touch ``container_ready`` or
    ``preparation_errors``, which are what the production gate refuses on. Enforcement
    still fails closed; only the reporting degrades, and it degrades into a sentence that
    names the exception rather than into silence.
    """

    try:
        return produce()
    except Exception as exc:  # noqa: BLE001 - recorded, never raised out of describe()
        return {
            "available": False,
            "reason": f"{field} could not be determined: {type(exc).__name__}: {exc}",
            "error_class": type(exc).__name__,
        }


class ResourceLimiter:
    """Bounds the runtime process. Reports honestly on what actually took effect."""

    def __init__(
        self,
        runtime_budget: ResourceBudget | None = None,
        *,
        supervisor_budget: ResourceBudget | None = None,
    ) -> None:
        #: What the individual's process may consume.
        self.runtime_budget = runtime_budget or ResourceBudget()
        #: Optional, separate, and deliberately not the same object. Bounding the trusted
        #: supervisor is a different decision from bounding the individual, and a badly
        #: chosen limit here kills the control lane at the moment it is needed.
        self.supervisor_budget = supervisor_budget
        self._job_handle: Any | None = None
        self._self_report: dict[str, Any] = {
            "status": "NOT_APPLIED",
            "reason": (
                "The trusted supervisor is not bounded by the individual's budget. "
                "Bounding it is a separate, explicit operator decision."
            ),
        }
        self._bound: dict[int, dict[str, Any]] = {}
        #: The live embodiment, set explicitly when a BOOT binding succeeds. Never
        #: inferred from _bound: see active_runtime_pid() for why that inference was
        #: wrong in two independent ways.
        self._active_runtime_pid: int | None = None
        self._prepare_errors: list[str] = []

    # -- preparation -----------------------------------------------------------

    def prepare(self) -> dict[str, Any]:
        """Create whatever holds the limits, before the individual is reachable.

        On Windows that is the Job Object; on POSIX nothing needs creating, because
        ``prlimit`` acts directly on a pid. Either way this happens before either lane
        is listening, so the container exists before anything can connect to be put in
        it.
        """

        if os.name == "nt":
            from . import winapi

            result = winapi.create_limited_job_object(
                name=None,
                max_process_memory_bytes=self.runtime_budget.max_process_memory_bytes,
                max_job_memory_bytes=self.runtime_budget.max_job_memory_bytes,
                max_active_processes=self.runtime_budget.max_active_processes,
                cpu_hard_cap_percent=self.runtime_budget.cpu_hard_cap_percent,
            )
            if not result.get("available"):
                self._prepare_errors.append(str(result.get("reason")))
            else:
                self._job_handle = result["handle"]

        if self.supervisor_budget is not None:
            if os.name == "nt":
                self._self_report = {
                    "status": "NOT_APPLIED",
                    "reason": (
                        "A supervisor self-budget on Windows would need a second Job "
                        "Object for the supervisor. Not implemented in 0.1.8."
                    ),
                }
            else:
                outcome = apply_posix_limits_to_self(self.supervisor_budget)
                self._self_report = {
                    "status": "ENFORCED" if not outcome["errors"] else "PARTIAL",
                    "mechanism": "POSIX_SETRLIMIT",
                    "requested": self.supervisor_budget.to_dict(),
                    **outcome,
                }
        return self.describe()

    # -- binding the runtime process --------------------------------------------

    def bind(self, *, pid: int, note: str = "adopted at BOOT") -> dict[str, Any]:
        """Put the runtime process under this limiter. Never raises.

        The pid comes from the kernel -- ``SO_PEERCRED`` or
        ``GetNamedPipeClientProcessId`` -- not from anything the peer said about itself.
        A peer that could name its own pid could name somebody else's.
        """

        if pid <= 0:
            return {"bound": False, "reason": f"Refusing to bind an implausible pid {pid}."}
        if pid == os.getpid():
            # This is the 0.1.7 bug in its purest form. Refuse it loudly rather than
            # succeeding at the wrong thing.
            return {
                "bound": False,
                "pid": pid,
                "reason": (
                    "Refusing to bind the supervisor's own process. The runtime budget "
                    "is for the individual; applying it here would bound the trusted "
                    "side and leave the individual unbounded, which is exactly the "
                    "defect this release fixes."
                ),
            }

        outcome = self._bind_windows(pid) if os.name == "nt" else self._bind_posix(pid)
        outcome["pid"] = pid
        outcome["note"] = note
        if outcome.get("bound"):
            self._bound[pid] = outcome
        return outcome

    def _bind_posix(self, pid: int) -> dict[str, Any]:
        try:
            import resource
        except ImportError:  # pragma: no cover
            return {"bound": False, "reason": "No resource module on this platform."}
        if not hasattr(resource, "prlimit"):
            return {
                "bound": False,
                "mechanism": "POSIX_PRLIMIT",
                "reason": (
                    "resource.prlimit is unavailable on this platform, so this supervisor "
                    "cannot bound another process's limits. Use launch mode instead."
                ),
            }

        applied: dict[str, Any] = {}
        errors: list[str] = []
        for name, which, value in _posix_limit_plan(self.runtime_budget):
            try:
                soft, hard = resource.prlimit(pid, which)
                ceiling = value if hard == resource.RLIM_INFINITY else min(value, hard)
                resource.prlimit(pid, which, (ceiling, ceiling))
                applied[name] = {
                    "requested": value,
                    "soft": ceiling,
                    "hard": ceiling,
                    "previous_soft": "unlimited" if soft == resource.RLIM_INFINITY else soft,
                    "raisable_from_inside": False,
                }
            except PermissionError as exc:
                errors.append(
                    f"{name}: the supervisor may not set limits on pid {pid} ({exc}). This "
                    "happens when the runtime runs under a different account and the "
                    "supervisor lacks CAP_SYS_RESOURCE."
                )
                applied[name] = None
            except (OSError, ValueError) as exc:
                errors.append(f"{name}: {type(exc).__name__}: {exc}")
                applied[name] = None

        bound = bool(applied) and not errors
        return {
            "bound": bound,
            "mechanism": "POSIX_PRLIMIT",
            "applied": applied,
            "errors": errors,
            "enforced_by": "operating system kernel",
        }

    def _bind_windows(self, pid: int) -> dict[str, Any]:
        from . import winapi

        if self._job_handle is None:
            return {
                "bound": False,
                "mechanism": "WINDOWS_JOB_OBJECT",
                "reason": "No Job Object was created; see the preparation errors.",
            }
        result = winapi.assign_pid_to_job(self._job_handle, pid)
        return {
            "bound": bool(result.get("available")),
            "mechanism": "WINDOWS_JOB_OBJECT",
            "detail": result,
            "enforced_by": "operating system kernel",
        }

    # -- launching the runtime already bounded ------------------------------------

    def launch(self, argv: Sequence[str], **popen_kwargs: Any) -> dict[str, Any]:
        """Start the runtime already inside the limits.

        Stronger than adoption, because there is no window in which the process exists
        and is unbounded:

        * POSIX -- the limits are set in the child between ``fork`` and ``exec``, so the
          program that eventually runs has never been outside them.
        * Windows -- the child is created with ``CREATE_SUSPENDED``, assigned to the job
          while it is still suspended, and only then resumed.

        The Windows half of that sentence was **false in 0.1.8**. The docstring described
        this sequence and the code called an ordinary ``Popen`` followed by
        ``bind(pid)``, which leaves exactly the window the paragraph above denies. The
        0.1.8 audit caught it as W018-24. It is implemented now -- and, like everything
        else Windows here, it has not been executed on Windows.
        """

        import subprocess

        if os.name == "nt":
            from . import winapi

            started = winapi.launch_suspended(argv)
            if not started.get("available"):
                return {"pid": None, "process": None, "binding": started, "launched": False}

            process = started["process"]
            pid = int(started["pid"])

            # Bound while still suspended: the child has not executed an instruction.
            binding = self.bind(pid=pid, note="launched suspended by the supervisor")
            verified = self.verify(pid)

            # Fail closed. RC1 resumed the child whatever happened here, so a failed job
            # assignment produced a running, unbounded runtime -- launch mode's entire
            # promise, inverted. A child that could not be bounded is killed, not resumed:
            # no individual at all is a recoverable state, an unbounded one is not.
            if not binding.get("bound") or verified.get("in_job") is not True:
                process.kill()
                return {
                    "pid": pid,
                    "process": process,
                    "binding": binding,
                    "verified": verified,
                    "launched": False,
                    "killed": True,
                    "reason": (
                        "The child was created suspended and could not be placed in the "
                        "DI job object, or membership could not be confirmed against that "
                        "specific job handle. It was killed rather than resumed unbounded."
                    ),
                }

            resumed = winapi.resume_process_main_thread(pid)
            if not resumed.get("available"):
                # A child that cannot be resumed must not be left suspended forever.
                process.kill()
                return {
                    "pid": pid,
                    "process": process,
                    "binding": binding,
                    "verified": verified,
                    "launched": False,
                    "killed": True,
                    "resume": resumed,
                    "note": (
                        "The child was created suspended and could not be resumed, so it "
                        "was killed rather than left frozen."
                    ),
                }
            return {
                "pid": pid,
                "process": process,
                "binding": binding,
                "verified": verified,
                "launched": True,
                "resume": resumed,
                "unbounded_window": None,
                "order": "CREATE_SUSPENDED -> assign -> verify -> ResumeThread",
                "verification_status": "IMPLEMENTED_UNVERIFIED_WINDOWS",
            }

        def _preexec() -> None:  # pragma: no cover - runs in the forked child
            apply_posix_limits_to_self(self.runtime_budget)

        process = subprocess.Popen(list(argv), preexec_fn=_preexec, **popen_kwargs)
        self._bound[process.pid] = {
            "bound": True,
            "mechanism": "POSIX_SETRLIMIT_IN_CHILD",
            "note": "applied between fork and exec, so the child was never unbounded",
        }
        return {
            "pid": process.pid,
            "process": process,
            "binding": self._bound[process.pid],
            "launched": True,
            "unbounded_window": None,
            "verification_status": "EXECUTED_ON_THIS_PLATFORM",
        }

    # -- evidence ---------------------------------------------------------------

    def verify(self, pid: int) -> dict[str, Any]:
        """Read back what the OS says is in force for ``pid``.

        Separate from :meth:`bind` on purpose. "We called the API and it returned
        success" and "the kernel is enforcing this on that process" are different
        claims, and only the second one is evidence.
        """

        if os.name == "nt":
            from . import winapi

            membership = winapi.process_in_job(self._job_handle, pid)
            return {
                "pid": pid,
                "mechanism": "WINDOWS_JOB_OBJECT",
                "in_job": membership.get("in_job"),
                "detail": membership,
            }
        return {
            "pid": pid,
            "mechanism": "POSIX_PRLIMIT",
            **read_posix_limits(pid),
        }

    def bind_active(self, pid: int, **kwargs: Any) -> dict[str, Any]:
        """Bind ``pid`` and, if that succeeds, make it *the* active runtime.

        Called from the supervisor's BOOT path. Binding on its own does not make a
        process the live embodiment; a successful BOOT does, which is why the two are
        separate calls.
        """

        outcome = self.bind(pid=pid, **kwargs)
        if outcome.get("bound"):
            self.set_active_runtime(pid)
        return outcome

    def set_active_runtime(self, pid: int) -> None:
        self._active_runtime_pid = int(pid)

    def clear_active_runtime(self, pid: int | None = None) -> None:
        """Forget the live embodiment when it stops or its connection goes.

        ``pid`` guards against a late clear from a previous embodiment wiping the
        identity of the one that replaced it.
        """

        if pid is None or self._active_runtime_pid == int(pid):
            self._active_runtime_pid = None

    def active_runtime_pid(self) -> int | None:
        """The process that is currently the live embodiment, or ``None``.

        Explicitly tracked. RC2 returned ``max(self._bound)``, which is wrong twice over:

        * **A pid is an identifier, not a timestamp.** Process ids wrap and are reused, so
          the largest one is not the newest. After a wrap the *oldest* surviving binding
          wins, permanently.
        * **Nothing is ever removed from** ``_bound``. So after a restart the set holds
          every process the supervisor has ever bounded, and the Windows evidence could
          certify a pid that exited hours ago as the process under enforcement.

        Both failures are silent and both produce a *reassuring* answer, which is the
        worst direction for an evidence path to fail in.
        """

        if self._active_runtime_pid is None:
            return None
        # A pid that is no longer alive is not the active runtime, whatever was recorded.
        # The evidence must not name a dead process as the enforced one.
        if not self._process_alive(self._active_runtime_pid):
            return None
        return self._active_runtime_pid

    @staticmethod
    def _process_alive(pid: int) -> bool:
        if os.name == "nt":
            from . import winapi

            return bool(winapi.process_is_alive(pid))
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            # Alive, owned by someone else. On an enforced habitat the runtime runs as a
            # different account, so this is the ordinary case rather than an error.
            return True
        except OSError:
            return False
        return True

    def process_provenance(self, pid: int | None) -> dict[str, Any]:
        """Which executable a live process is actually running, and who owns it.

        Resolved from the pid by the kernel. RC2's evidence hashed whatever
        ``di-runtime`` resolved to in the *collector's* PATH -- an elevated
        administrator session -- so it described the administrator's installation while
        the individual could be running a different binary entirely. Provenance that is
        not bound to the running process is provenance of something else.
        """

        if pid is None:
            return {"available": False, "reason": "No active runtime process to resolve."}

        import hashlib

        detail: dict[str, Any] = {"pid": int(pid)}
        if os.name == "nt":
            from . import winapi

            # Nothing in this block may raise. W019-RC7-P0-01: a ctypes.ArgumentError
            # from the token walk came up through prepare() into serve_forever() and the
            # supervisor died before creating either named pipe. Provenance is evidence,
            # not enforcement -- an answer that cannot be produced is recorded as absent,
            # which the collector reads as INCONCLUSIVE, and the trusted process stays up.
            try:
                resolved = winapi.process_executable(int(pid))
            except Exception as exc:  # noqa: BLE001
                return {**detail, "available": False,
                        "reason": f"process_executable failed: {type(exc).__name__}: {exc}",
                        "error_class": type(exc).__name__}
            if not resolved.get("available"):
                return {**detail, "available": False, "reason": resolved.get("reason")}
            path = resolved["path"]
            try:
                detail["owner"] = winapi.process_owner(int(pid))
            except Exception as exc:  # noqa: BLE001
                detail["owner"] = {
                    "available": False,
                    "reason": f"process_owner failed: {type(exc).__name__}: {exc}",
                    "error_class": type(exc).__name__,
                }
        else:
            try:
                path = os.readlink(f"/proc/{int(pid)}/exe")
            except OSError as exc:
                return {**detail, "available": False, "reason": f"{type(exc).__name__}: {exc}"}
            try:
                stat = os.stat(f"/proc/{int(pid)}")
                detail["owner"] = {"uid": stat.st_uid, "gid": stat.st_gid}
            except OSError:
                detail["owner"] = None

        detail["path"] = path
        try:
            digest = hashlib.sha256()
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
            detail["sha256"] = digest.hexdigest()
            detail["size_bytes"] = os.path.getsize(path)
        except OSError as exc:
            # An unreadable image is not a hash of zero. Say so rather than omitting it.
            detail["sha256"] = None
            detail["hash_error"] = f"{type(exc).__name__}: {exc}"
        detail["available"] = True
        return detail

    def describe(self) -> dict[str, Any]:
        """The current state, re-read every time. Never a cached snapshot.

        RC1 built this once at ``prepare()`` -- before any runtime had connected -- and
        the supervisor then returned that stale copy forever. A correctly bound runtime
        showed up in the evidence as "no process bound", so the Windows report could read
        INCONCLUSIVE for a habitat that was in fact enforced.
        """

        mechanism = "WINDOWS_JOB_OBJECT" if os.name == "nt" else "POSIX_PRLIMIT"
        ready = self._job_handle is not None if os.name == "nt" else True
        return {
            "mechanism": mechanism,
            "enforced_by": "operating system kernel",
            "target": "the runtime process, identified by the kernel at connect time",
            "runtime_budget": self.runtime_budget.to_dict(),
            "container_ready": ready and not self._prepare_errors,
            "preparation_errors": list(self._prepare_errors),
            "bound_pids": sorted(self._bound),
            "bindings": {str(pid): outcome for pid, outcome in self._bound.items()},
            "supervisor_self_limits": self._self_report,
            "supervisor_pid": os.getpid(),
            # The three facts the Windows evidence collector needs, stated directly so it
            # does not have to infer them from a nested structure it might read wrongly.
            "active_runtime_pid": self.active_runtime_pid(),
            # Every field below reaches into Win32, and describe() is called from
            # serve_forever() BEFORE either named pipe exists. W019-RC7-P0-01: one of them
            # raised on the first real workstation run and the trusted process never
            # started. These are evidence fields; an evidence field that cannot be filled
            # in is recorded as absent, and the collector reads absent as INCONCLUSIVE.
            # What must not happen is that the supervisor does not exist to be asked.
            "runtime_in_di_job": _reported("runtime_in_di_job", self._runtime_in_job),
            "supervisor_in_same_di_job": _reported(
                "supervisor_in_same_di_job", self.supervisor_in_job
            ),
            # Bound to the live processes, by pid, so the Windows evidence describes what
            # is actually running rather than what the collector's PATH happens to find.
            "runtime_executable": _reported(
                "runtime_executable",
                lambda: self.process_provenance(self.active_runtime_pid()),
            ),
            "supervisor_executable": _reported(
                "supervisor_executable", lambda: self.process_provenance(os.getpid())
            ),
            "verification_status": (
                "IMPLEMENTED_UNVERIFIED_WINDOWS"
                if os.name == "nt"
                else "EXECUTED_ON_THIS_PLATFORM"
            ),
            "known_gap": (
                "Adoption happens at BOOT, so a runtime process is unbounded between exec "
                "and its first BOOT call. It holds no credential in that window and can "
                "only PING and BOOT. Launch mode closes the window entirely."
            ),
            "note": (
                "Guard rails against a runaway process, not a budget to work around. "
                "Reported so the individual can read its own room rather than discover "
                "it by being killed; a ceiling genuinely too low for the work is a case "
                "for an authority expansion proposal like any other shortfall."
            ),
        }

    def _runtime_in_job(self) -> bool | None:
        """Verified against the kernel now, not remembered from the binding call."""

        pid = self.active_runtime_pid()
        if pid is None:
            return None
        outcome = self.verify(pid)
        if os.name == "nt":
            return outcome.get("in_job")
        limits = (outcome.get("limits") or {}).get("open_files") or {}
        if "soft" not in limits:
            return None
        return limits.get("soft") == self.runtime_budget.max_open_files

    def supervisor_in_job(self) -> bool | None:
        """Must be False. If it is ever True, the 0.1.7 defect has returned.

        Public because the production BOOT gate asks it directly; a gate that reaches
        into a private helper is a gate that will be missed when the helper moves.
        """

        if os.getpid() in self._bound:
            return True
        if os.name == "nt":
            outcome = self.verify(os.getpid())
            return outcome.get("in_job")
        return False

    def close(self) -> None:
        if self._job_handle is not None:
            from . import winapi

            winapi.close_handle(self._job_handle)
            self._job_handle = None


def current_limits() -> dict[str, Any]:
    """Read back this process's own limits, without changing anything."""

    if os.name == "nt":
        return {
            "mechanism": "WINDOWS_JOB_OBJECT",
            "readable": False,
            "reason": (
                "Job Object limits are read with QueryInformationJobObject, which this "
                "release does not call. The supervisor reports what it applied instead."
            ),
        }
    return {"mechanism": "POSIX_SETRLIMIT", **read_posix_limits(None)}
