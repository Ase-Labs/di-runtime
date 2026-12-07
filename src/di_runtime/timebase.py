"""Hybrid time primitives for continuity records.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Two rules from DI-SPEC v0.6.1 shape this module.

First, wall clock is context, not causal order. Every record therefore carries a
logical sequence alongside its wall time, and nothing in the runtime orders events
by comparing timestamps.

Second, monotonic time should govern same-boot durations where possible. A lease
that expires "in 30 seconds of wall time" can be defeated by a clock adjustment; a
lease that expires at a monotonic deadline within a known boot cannot. Monotonic
readings are only comparable inside one boot of one machine, so every monotonic
value is stored together with the ``boot_id`` it was taken under, and comparisons
across differing boot ids fall back to wall time and say so.

All durations are integer nanoseconds. DI-CANONICAL-JSON-1 rejects floats, so
``time.monotonic()`` never reaches a hashed record.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import platform
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final

CLOCK_SOURCE: Final[str] = "system_utc+python_monotonic_ns"

#: Comparison confidence returned by :func:`compare_monotonic_deadline`.
DEADLINE_MONOTONIC: Final[str] = "MONOTONIC_SAME_BOOT"
DEADLINE_WALL_FALLBACK: Final[str] = "WALL_CLOCK_FALLBACK_DIFFERENT_BOOT"

NANOS_PER_SECOND: Final[int] = 1_000_000_000


def utc_now_iso() -> str:
    """Return the current UTC time as a fixed-width ISO-8601 string with ``Z``."""

    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def parse_utc_iso(value: str) -> datetime:
    """Parse a timestamp produced by :func:`utc_now_iso`."""

    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def monotonic_ns() -> int:
    """Return the monotonic clock as integer nanoseconds."""

    return time.monotonic_ns()


def wall_ns() -> int:
    """Return the wall clock as integer nanoseconds since the Unix epoch."""

    return time.time_ns()


def _linux_boot_id() -> str | None:
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return value or None


def _windows_boot_id() -> str | None:
    """Derive a per-boot fingerprint on Windows from host identity and uptime.

    Windows exposes no kernel boot UUID. ``GetTickCount64`` gives milliseconds since
    boot, so ``now - uptime`` approximates the boot instant. The quotient by 4
    seconds absorbs the jitter between two readings taken at different moments in the
    same boot, which would otherwise produce two different ids for one boot.
    """

    if os.name != "nt":
        return None
    # Through the typed gateway. Called directly with an undeclared prototype,
    # GetTickCount64's 64-bit result truncates to 32 signed bits and wraps after 24.85
    # days -- and a boot id that changes during one boot defeats the monotonic deadline
    # comparison that writer fencing relies on.
    from .security.winapi import system_uptime_ms

    uptime_ms = system_uptime_ms()
    if uptime_ms is None:
        return None
    boot_epoch_s = int(time.time() - (uptime_ms / 1000.0))
    material = f"{platform.node()}|{boot_epoch_s // 4}".encode("utf-8")
    return "win-" + hashlib.sha256(material).hexdigest()[:32]


def detect_boot_id() -> str:
    """Return an OS boot fingerprint. This is never a process identity.

    The final fallback is labelled ``weak-`` so that no downstream check can mistake
    a host-name-only fingerprint for an authoritative boot identity.
    """

    return (
        _linux_boot_id()
        or _windows_boot_id()
        or f"weak-{socket.gethostname()}-{platform.system().lower()}"
    )


def process_fingerprint() -> dict[str, Any]:
    """Describe the current OS process. Identity never derives from this."""

    return {
        "pid": os.getpid(),
        "hostname": socket.gethostname(),
        "python": platform.python_version(),
        "executable": os.path.abspath(sys.executable),
        "platform": platform.platform(),
        "observed_at_utc": utc_now_iso(),
    }


def continuity_time(
    *,
    runtime_epoch: int,
    logical_sequence: int,
    boot_id: str,
) -> dict[str, Any]:
    """Build a canonical ``ContinuityTime`` embedded value.

    ``monotonic_ns`` is an integer so that the value survives DI-CANONICAL-JSON-1
    without loss, and is only meaningful in combination with ``boot_id``.
    """

    return {
        "wall_time_utc": utc_now_iso(),
        "monotonic_ns": monotonic_ns(),
        "boot_id": boot_id,
        "runtime_epoch": int(runtime_epoch),
        "logical_sequence": int(logical_sequence),
        "clock_source": CLOCK_SOURCE,
        "time_uncertainty": {"classification": "UNQUANTIFIED"},
    }


def compare_monotonic_deadline(
    *,
    deadline_monotonic_ns: int | None,
    deadline_boot_id: str | None,
    deadline_wall_utc: str,
    current_boot_id: str,
) -> tuple[bool, str]:
    """Decide whether a deadline has passed, preferring monotonic time.

    Returns ``(expired, basis)``. The basis names which clock actually decided, so
    that a caller can record honestly whether an expiry was established by the
    strong same-boot monotonic path or the weaker wall-clock fallback.
    """

    if (
        deadline_monotonic_ns is not None
        and deadline_boot_id is not None
        and deadline_boot_id == current_boot_id
        and not current_boot_id.startswith("weak-")
    ):
        return monotonic_ns() >= deadline_monotonic_ns, DEADLINE_MONOTONIC

    now = datetime.now(timezone.utc)
    return now >= parse_utc_iso(deadline_wall_utc), DEADLINE_WALL_FALLBACK


def deadline_from_now(seconds: int) -> dict[str, Any]:
    """Build a deadline carrying both a monotonic and a wall-clock expression."""

    if seconds <= 0:
        raise ValueError("deadline seconds must be positive")
    wall = datetime.fromtimestamp(time.time() + seconds, tz=timezone.utc)
    return {
        "monotonic_ns": monotonic_ns() + seconds * NANOS_PER_SECOND,
        "boot_id": detect_boot_id(),
        "wall_time_utc": wall.isoformat(timespec="microseconds").replace("+00:00", "Z"),
    }
