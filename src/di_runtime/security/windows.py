"""Compatibility surface over :mod:`di_runtime.security.winapi`.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Everything Win32 now lives in :mod:`winapi`, declared once with exact 64-bit
``argtypes`` and ``restype``. This module re-exports what the rest of the runtime already
imports, plus the empirical open-attempt probes, which are not Win32 calls at all: they
work identically on POSIX and are what says something about *this* process rather than
about a SID.

Which probe answers which question
----------------------------------
:func:`file_is_readable` and :func:`file_is_writable` answer "can the process running
right now reach this file". That is the decisive evidence when the runtime itself runs
the check, and the wrong question entirely when the supervisor runs it -- the supervisor
is supposed to have access. For "can the *runtime account* reach this file", asked from
the supervisor, use :func:`winapi.effective_access_for_sid`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .winapi import (  # noqa: F401 - re-exported for existing callers
    DEFAULT_PIPE_SDDL,
    FILE_FLAG_FIRST_PIPE_INSTANCE,
    GENERIC_READ,
    GENERIC_WRITE,
    INVALID_HANDLE_VALUE,
    IS_WINDOWS,
    OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
    PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
    SDDL_REVISION_1,
    build_security_attributes,
    close_handle,
    current_user_sid,
    describe,
    effective_access_for_sid,
    icacls_report,
    named_pipe_peer,
    pipe_sddl_for_account,
    process_sid,
)

__all__ = [
    "DEFAULT_PIPE_SDDL",
    "FILE_FLAG_FIRST_PIPE_INSTANCE",
    "GENERIC_READ",
    "GENERIC_WRITE",
    "INVALID_HANDLE_VALUE",
    "IS_WINDOWS",
    "OPEN_EXISTING",
    "PIPE_ACCESS_DUPLEX",
    "PIPE_READMODE_BYTE",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "PIPE_TYPE_BYTE",
    "PIPE_UNLIMITED_INSTANCES",
    "PIPE_WAIT",
    "SDDL_REVISION_1",
    "access_evidence",
    "build_security_attributes",
    "close_handle",
    "current_user_sid",
    "describe",
    "directory_is_writable",
    "effective_access_for_sid",
    "file_is_readable",
    "file_is_writable",
    "icacls_report",
    "named_pipe_peer",
    "pipe_sddl_for_account",
    "process_sid",
]


def file_is_readable(path: Path | str) -> bool | None:
    """Try to actually open a file for reading, from this process.

    An empirical probe rather than an ACL parse: only an open attempt answers whether
    the operating system will refuse.
    """

    target = Path(path)
    if not target.exists():
        return None
    try:
        with open(target, "rb") as handle:
            handle.read(1)
        return True
    except PermissionError:
        return False
    except OSError:
        return None


def file_is_writable(path: Path | str) -> bool | None:
    target = Path(path)
    if not target.exists():
        return None
    try:
        handle = open(target, "r+b")
    except PermissionError:
        return False
    except OSError:
        return None
    handle.close()
    return True


def directory_is_writable(path: Path | str) -> bool | None:
    """Whether this process can create a file in a directory.

    Distinct from :func:`file_is_writable`, and the distinction matters for the brokered
    workspace: a directory whose existing files are read-only but which still accepts new
    entries is writable in the way that counts, because an unbrokered write can simply
    choose a new name.
    """

    target = Path(path)
    if not target.is_dir():
        return None
    probe = target / ".di-write-probe"
    try:
        with open(probe, "wb") as handle:
            handle.write(b"")
    except PermissionError:
        return False
    except OSError:
        return None
    try:
        probe.unlink()
    except OSError:
        pass
    return True


def access_evidence(path: Path | str, runtime_sid: str | None) -> dict[str, Any]:
    """Both kinds of evidence about one path, each labelled with its principal.

    Kept together deliberately. The two answers are about different principals, and the
    0.1.6 defect was exactly that one was presented as though it were the other.
    """

    target = Path(path)
    evidence: dict[str, Any] = {
        "path": str(target),
        "this_process": {
            "principal": current_user_sid() or "current process account",
            "readable": file_is_readable(target),
            "writable": (
                directory_is_writable(target) if target.is_dir() else file_is_writable(target)
            ),
            "method": "OPEN_ATTEMPT",
        },
    }
    if runtime_sid:
        evidence["runtime_account"] = effective_access_for_sid(target, runtime_sid)
    else:
        evidence["runtime_account"] = {
            "available": False,
            "reason": (
                "No runtime account SID is recorded for this habitat, so nothing can be "
                "said about what that account may do. Record one with the habitat setup "
                "script; an unmeasured account must not be reported as denied."
            ),
        }
    return evidence
