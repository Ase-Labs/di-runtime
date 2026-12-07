"""Host-wide activation registry: one live embodiment per continuation.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The gap this closes
-------------------
Writer fencing makes concurrent writes to *one state directory* safe. It says nothing
about two state directories that both believe they are the same continuation — a restored
backup started alongside the original, a fork whose child was activated while the parent
still runs, a habitat migration performed twice. Each of those produces two processes
that would each answer "I am continuation X", and the ledger of neither contains the
other's events. There is no later reconciliation for that: two biographies have diverged
under one identity.

It was tolerable in 0.1.x because the runtime has no cognition and no memory, so a
divergence was a bookkeeping problem. From 0.2.0 the individual begins to perceive, decide
and remember, and two embodiments of one identity stop being a bookkeeping problem.

How it works
------------
A claim is a file in a host-wide directory, named for the continuation, held open under an
exclusive OS lock for as long as the embodiment lives — ``fcntl.flock`` on POSIX,
``msvcrt.locking`` on Windows. The lock is what does the work, not the file's contents: an
advisory record could be copied, edited or ignored, whereas a lock the kernel holds is
released only when the holder exits, however it exits. That last part matters most,
because the interesting failure is a crash, not a polite shutdown.

The claim records who holds it, so a refusal can say *which* process to look at rather
than only that something else got there first.

What it does not do
-------------------
It is per host. Two machines each running the same restored backup are outside anything
this can see, and the registry says so in its own description rather than implying a
guarantee it cannot make. Detecting that needs the identity root to be registered
somewhere both machines can reach, which is a 0.2.x design problem and not this one.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Final

from ..errors import ContinuationLockError
from ..timebase import detect_boot_id, process_fingerprint, utc_now_iso

#: Directory naming, in order of preference. The first writable one wins, and the choice
#: is reported, because "the registry is at a path only this user can see" is a materially
#: weaker claim than "the registry is host-wide" and the difference must be visible.
_HOST_CANDIDATES: Final[tuple[tuple[str, str], ...]] = (
    ("DI_RUNTIME_ACTIVATION_DIR", ""),
    ("PROGRAMDATA", "DigitalIndividual/activations"),
    ("", "/var/lib/di-runtime/activations"),
    ("", "/run/di-runtime/activations"),
    ("XDG_RUNTIME_DIR", "di-runtime/activations"),
    ("TMPDIR", "di-runtime-activations"),
    ("", tempfile.gettempdir() + "/di-runtime-activations"),
)


def host_registry_dir() -> tuple[Path, str]:
    """Pick the activation directory, and say how host-wide it really is."""

    for variable, suffix in _HOST_CANDIDATES:
        base = os.environ.get(variable) if variable else None
        if variable and not base:
            continue
        candidate = Path(base) / suffix if base else Path(suffix)
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            probe = candidate / ".di-registry-probe"
            probe.write_text("", encoding="utf-8")
            probe.unlink()
        except OSError:
            continue
        scope = (
            "HOST_WIDE"
            if str(candidate).startswith(("/var/lib", "/run"))
            or (os.name == "nt" and variable == "PROGRAMDATA")
            else "USER_OR_SESSION_SCOPED"
        )
        return candidate, scope
    raise ContinuationLockError(
        "No writable directory was found for the activation registry, so this runtime "
        "cannot establish that it is the only live embodiment of its continuation."
    )


class ActivationClaim:
    """An exclusive, kernel-held claim on one continuation.

    Held for the lifetime of the embodiment. Released by :meth:`release`, and by process
    exit of any kind — which is the case that matters, because a crashed holder that left
    a file behind would otherwise lock its own individual out forever.
    """

    def __init__(self, continuation_id: str, *, state_dir: Path | str) -> None:
        self.continuation_id = str(continuation_id)
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.directory, self.scope = host_registry_dir()
        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in self.continuation_id)
        self.path = self.directory / f"{safe}.claim"
        self._handle: Any | None = None
        self.acquired = False

    # -- acquire and release ----------------------------------------------------

    def acquire(self) -> dict[str, Any]:
        """Take the claim, or explain precisely who already holds it."""

        handle = open(self.path, "a+", encoding="utf-8")
        try:
            self._lock(handle)
        except BlockingIOError as exc:
            holder = self._read_holder(handle)
            handle.close()
            raise ContinuationLockError(
                f"Continuation {self.continuation_id} is already live on this host: "
                f"{self._describe_holder(holder)}. Two embodiments of one continuation "
                "would write two biographies under one identity, and nothing later could "
                "merge them. Stop the other one first, or, if this state directory is a "
                "restored copy that should become its own individual, activate it as a "
                "fork so it gets its own continuation id."
            ) from exc
        except OSError as exc:
            handle.close()
            raise ContinuationLockError(
                f"The activation registry at {self.path} could not be locked: {exc}. This "
                "runtime cannot establish that it is the only live embodiment, and it will "
                "not proceed on the assumption that it is."
            ) from exc

        record = {
            "continuation_id": self.continuation_id,
            "state_dir": str(self.state_dir),
            "pid": os.getpid(),
            "boot_id": detect_boot_id(),
            "acquired_at_utc": utc_now_iso(),
            "process": process_fingerprint(),
        }
        handle.seek(0)
        handle.truncate()
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True))
        handle.flush()
        os.fsync(handle.fileno())
        self._handle = handle
        self.acquired = True
        return {**record, "registry": str(self.directory), "scope": self.scope}

    def release(self) -> None:
        if self._handle is None:
            return
        try:
            self._unlock(self._handle)
        except OSError:
            pass
        try:
            self._handle.close()
        finally:
            self._handle = None
            self.acquired = False

    def __enter__(self) -> "ActivationClaim":
        self.acquire()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.release()

    # -- platform locking -------------------------------------------------------

    @staticmethod
    def _lock(handle: Any) -> None:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            # Raises OSError with EACCES when another process holds the region.
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            return
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    @staticmethod
    def _unlock(handle: Any) -> None:
        if os.name == "nt":
            import msvcrt

            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            return
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    # -- reporting --------------------------------------------------------------

    @staticmethod
    def _read_holder(handle: Any) -> dict[str, Any] | None:
        try:
            handle.seek(0)
            text = handle.read()
            return json.loads(text) if text.strip() else None
        except (OSError, ValueError):
            return None

    @staticmethod
    def _describe_holder(holder: dict[str, Any] | None) -> str:
        if not holder:
            return "the holding process left no description"
        return (
            f"pid {holder.get('pid')} on state directory {holder.get('state_dir')}, "
            f"claimed at {holder.get('acquired_at_utc')}"
        )

    def describe(self) -> dict[str, Any]:
        return {
            "continuation_id": self.continuation_id,
            "claim_path": str(self.path),
            "registry": str(self.directory),
            "scope": self.scope,
            "held": self.acquired,
            "mechanism": "msvcrt.locking" if os.name == "nt" else "fcntl.flock",
            "released_on_process_exit": True,
            "limits": (
                "Per host. Two machines each running a restored copy of the same "
                "continuation are outside what this registry can see, and it does not "
                "claim otherwise."
            ),
        }


def current_holder(continuation_id: str) -> dict[str, Any] | None:
    """Who holds this continuation right now, if anyone. Takes no lock itself."""

    directory, _ = host_registry_dir()
    safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in str(continuation_id))
    path = directory / f"{safe}.claim"
    if not path.exists():
        return None

    probe = ActivationClaim(continuation_id, state_dir=Path.cwd())
    handle = open(path, "a+", encoding="utf-8")
    try:
        try:
            probe._lock(handle)
        except (BlockingIOError, OSError):
            return {"held": True, "holder": ActivationClaim._read_holder(handle)}
        probe._unlock(handle)
        return {"held": False, "last_holder": ActivationClaim._read_holder(handle)}
    finally:
        handle.close()
