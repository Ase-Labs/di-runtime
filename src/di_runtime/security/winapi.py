"""One ctypes layer for every Win32 call the runtime makes.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Why this module exists
----------------------
The 0.1.6 audit found the same class of defect in several places: ``ctypes`` calls made
without declaring ``argtypes`` and ``restype``. On 64-bit Windows that is not a style
question. ``ctypes`` defaults an undeclared return value to ``c_int``, so a ``HANDLE``
-- a 64-bit pointer -- comes back truncated to 32 bits and sign-extended. The call
appears to succeed and the handle is silently wrong. A pointer argument passed as a
Python int has the mirror problem.

Every signature below is declared once, here, and every caller goes through this module.
There is no second place where a Win32 prototype can be written differently.

Honesty about what has and has not run
--------------------------------------
This module was written against the documented Win32 API and has **not been executed on
Windows** in the build that produced this release, which was made on Linux. Every
function returns a structured "unavailable" answer rather than raising when it cannot
determine something, so the habitat verifier can report ``UNVERIFIED`` instead of
inventing a result, and ``VERSION.json`` marks these paths
``IMPLEMENTED_UNVERIFIED_WINDOWS``. A claim that has not been tested is worth less than
one that has, and it is worth nothing at all if it is not labelled as such.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Final, Sequence

IS_WINDOWS: Final[bool] = os.name == "nt"

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

TOKEN_QUERY: Final[int] = 0x0008
TOKEN_USER: Final[int] = 1
TOKEN_IMPERSONATE: Final[int] = 0x0004
TOKEN_DUPLICATE: Final[int] = 0x0002

ERROR_INSUFFICIENT_BUFFER: Final[int] = 122

PIPE_ACCESS_DUPLEX: Final[int] = 0x00000003
FILE_FLAG_FIRST_PIPE_INSTANCE: Final[int] = 0x00080000
PIPE_TYPE_BYTE: Final[int] = 0x00000000
PIPE_READMODE_BYTE: Final[int] = 0x00000000
PIPE_WAIT: Final[int] = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS: Final[int] = 0x00000008
PIPE_UNLIMITED_INSTANCES: Final[int] = 255

GENERIC_READ: Final[int] = 0x80000000
GENERIC_WRITE: Final[int] = 0x40000000
FILE_READ_DATA: Final[int] = 0x0001
FILE_WRITE_DATA: Final[int] = 0x0002
FILE_APPEND_DATA: Final[int] = 0x0004
DELETE: Final[int] = 0x00010000
OPEN_EXISTING: Final[int] = 3

#: ``INVALID_HANDLE_VALUE`` is ``(HANDLE)-1``, and a HANDLE is pointer-wide. When a
#: function declares ``restype = HANDLE`` (a ``c_void_p``), ctypes hands back an
#: *unsigned* Python integer, so a failed call returns 18446744073709551615 on a 64-bit
#: build -- never -1.
#:
#: 0.1.9 RC1 compared against the literal ``-1`` and therefore never matched. Every failed
#: ``CreateNamedPipeW`` and ``CreateFileW`` passed its own error check and the invalid
#: handle was used as though it were real. That is the same 64-bit-pointer-versus-32-bit
#: mistake this module exists to prevent, introduced while fixing the first instance of
#: it. :func:`is_invalid_handle` is the only sanctioned check.
INVALID_HANDLE_VALUE: Final[int] = -1


def _pointer_sized_invalid() -> int:
    """``(HANDLE)-1`` as the unsigned integer ctypes actually returns, for this build."""

    import ctypes

    return int(ctypes.c_void_p(-1).value or 0)


def is_invalid_handle(handle: Any) -> bool:
    """True when a Win32 call returned no usable handle.

    Accepts every shape the value can arrive in: ``None`` and ``0`` for a null return,
    the signed ``-1`` a caller might write literally, and the unsigned pointer-sized
    value ctypes produces from ``INVALID_HANDLE_VALUE``. Getting any of these wrong means
    treating a failure as a success, which is how a bad handle reaches an API that then
    fails somewhere unrelated.
    """

    if handle is None:
        return True
    try:
        value = int(handle)
    except (TypeError, ValueError):
        # A ctypes object rather than an int; take its .value if it has one.
        value = int(getattr(handle, "value", 0) or 0)
    if value == 0:
        return True
    return value in (-1, _pointer_sized_invalid(), 0xFFFFFFFF)

SDDL_REVISION_1: Final[int] = 1

FILE_FLAG_OVERLAPPED: Final[int] = 0x40000000
FILE_SHARE_READ: Final[int] = 0x00000001
FILE_SHARE_WRITE: Final[int] = 0x00000002

#: Named-pipe error codes that mean something specific and must not be flattened into
#: "unavailable". The workstation audit saw 231 and 121 and could tell exactly what had
#: gone wrong precisely because the numbers survived.
ERROR_FILE_NOT_FOUND: Final[int] = 2
ERROR_ACCESS_DENIED: Final[int] = 5
ERROR_INVALID_HANDLE: Final[int] = 6
ERROR_BROKEN_PIPE: Final[int] = 109
ERROR_SEM_TIMEOUT: Final[int] = 121
ERROR_PIPE_BUSY: Final[int] = 231
ERROR_NO_DATA: Final[int] = 232
ERROR_PIPE_NOT_CONNECTED: Final[int] = 233
ERROR_MORE_DATA: Final[int] = 234
ERROR_IO_INCOMPLETE: Final[int] = 996
ERROR_IO_PENDING: Final[int] = 997
ERROR_OPERATION_ABORTED: Final[int] = 995
ERROR_PIPE_CONNECTED: Final[int] = 535
ERROR_PIPE_LISTENING: Final[int] = 536

WAIT_OBJECT_0: Final[int] = 0x00000000
WAIT_TIMEOUT: Final[int] = 0x00000102
WAIT_FAILED: Final[int] = 0xFFFFFFFF

NMPWAIT_USE_DEFAULT_WAIT: Final[int] = 0x00000000

#: GetExitCodeProcess returns this while a process is still running. Any other value is
#: an exit code, and a pid whose process has exited may already belong to something else.
STILL_ACTIVE: Final[int] = 259

CREATE_SUSPENDED: Final[int] = 0x00000004
THREAD_SUSPEND_RESUME: Final[int] = 0x0002
#: Required by ``CancelSynchronousIo`` on the target thread, per its documented access
#: check. Nothing is terminated; the right is what the call demands.
THREAD_TERMINATE: Final[int] = 0x0001

#: Human-readable names for the codes above, so a report says what happened rather than
#: only that something did.
WIN32_ERROR_NAMES: Final[dict[int, str]] = {
    2: "ERROR_FILE_NOT_FOUND",
    5: "ERROR_ACCESS_DENIED",
    6: "ERROR_INVALID_HANDLE",
    109: "ERROR_BROKEN_PIPE",
    121: "ERROR_SEM_TIMEOUT",
    231: "ERROR_PIPE_BUSY",
    232: "ERROR_NO_DATA",
    233: "ERROR_PIPE_NOT_CONNECTED",
    234: "ERROR_MORE_DATA",
    535: "ERROR_PIPE_CONNECTED",
    536: "ERROR_PIPE_LISTENING",
    995: "ERROR_OPERATION_ABORTED",
    996: "ERROR_IO_INCOMPLETE",
    997: "ERROR_IO_PENDING",
}


def error_name(code: int) -> str:
    return WIN32_ERROR_NAMES.get(int(code), f"WIN32_ERROR_{int(code)}")

OWNER_SECURITY_INFORMATION: Final[int] = 0x00000001
GROUP_SECURITY_INFORMATION: Final[int] = 0x00000002
DACL_SECURITY_INFORMATION: Final[int] = 0x00000004

PROCESS_QUERY_LIMITED_INFORMATION: Final[int] = 0x00001000
PROCESS_SET_QUOTA: Final[int] = 0x00000100
PROCESS_TERMINATE: Final[int] = 0x00000001

#: JOBOBJECTINFOCLASS values used for the resource limits in 0.1.7.
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: Final[int] = 9
JOB_OBJECT_BASIC_UI_RESTRICTIONS: Final[int] = 4
JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION: Final[int] = 15

JOB_OBJECT_LIMIT_PROCESS_MEMORY: Final[int] = 0x00000100
JOB_OBJECT_LIMIT_JOB_MEMORY: Final[int] = 0x00000200
JOB_OBJECT_LIMIT_ACTIVE_PROCESS: Final[int] = 0x00000008
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Final[int] = 0x00002000
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: Final[int] = 0x00000400
JOB_OBJECT_LIMIT_BREAKAWAY_OK: Final[int] = 0x00000800

JOB_OBJECT_CPU_RATE_CONTROL_ENABLE: Final[int] = 0x1
JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP: Final[int] = 0x4

JOB_OBJECT_UILIMIT_HANDLES: Final[int] = 0x00000001
JOB_OBJECT_UILIMIT_WRITECLIPBOARD: Final[int] = 0x00000004
JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS: Final[int] = 0x00000008
JOB_OBJECT_UILIMIT_GLOBALATOMS: Final[int] = 0x00000020

#: Grant full control to SYSTEM (SY), Administrators (BA) and the creator owner (CO).
#: A runtime account must be added explicitly with generic read/write to connect.
DEFAULT_PIPE_SDDL: Final[str] = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;CO)"


def pipe_sddl_for_account(account_sid: str) -> str:
    """SDDL granting the supervisor full control and one named account read/write."""

    return f"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;CO)(A;;GRGW;;;{account_sid})"


def unavailable(reason: str) -> dict[str, Any]:
    return {"available": False, "reason": reason}


def marshalling_failure(where: str, exc: BaseException) -> dict[str, Any]:
    """A Win32 call that could not be made at all, reported rather than raised.

    W019-RC7-P0-01 is why this exists. A ``ctypes.ArgumentError`` from a provenance
    lookup travelled up through ``ResourceLimiter.prepare`` into
    ``SupervisorServer.serve_forever`` and killed the trusted process **before either
    named pipe was created**. An operator whose supervisor will not start has no control
    lane at all -- which is a worse outcome than an evidence field that says it could not
    be filled in.

    So a marshalling error becomes an ``available: False`` with the exception class in it.
    That is not a softening of the verdict: the collector treats an absent provenance
    answer as INCONCLUSIVE, so ``ALL_CHECKS_PASSED`` stays unreachable and the run cannot
    be certified. What changes is that the supervisor is still there to be talked to.
    """

    return {
        "available": False,
        "reason": (
            f"{where} could not complete: {type(exc).__name__}: {exc}. This is a Win32 "
            "marshalling or permission failure, not an answer -- nothing about the "
            "process it was asked about has been established."
        ),
        "error_class": type(exc).__name__,
        "where": where,
    }


# ---------------------------------------------------------------------------
# prototypes
# ---------------------------------------------------------------------------

_PROTOTYPES_DECLARED = False

#: The declared libraries, kept. **This is the fix for W019-RC7-P0-01.**
#:
#: ``ctypes`` caches a foreign function on the library *object* that produced it, and
#: ``argtypes`` is set on that cached function. ``ctypes.WinDLL("kernel32")`` builds a NEW
#: object every time it is called. So the previous version of this function --
#:
#:     kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)   # a fresh object
#:     ...
#:     if _PROTOTYPES_DECLARED:
#:         return kernel32, advapi32, authz                        # ...with no argtypes
#:
#: declared every prototype exactly once, on objects it then threw away, and returned
#: **undeclared** libraries on every subsequent call in the process. The module whose one
#: purpose is "declare the signatures so a 64-bit value is not truncated" was running
#: undeclared from its second call onwards. That is W018-13, inside the file written to
#: prevent W018-13.
#:
#: Why nothing caught it: on Linux ``sizeof(long) == 8``, so ctypes' undeclared-argument
#: path converts a 64-bit pointer without complaint. On Windows ``long`` is 32 bits. The
#: first real workstation run reached ``ConvertSidToStringSidW`` and died with
#: ``ArgumentError: argument 1: OverflowError: int too long to convert`` -- before the
#: supervisor had opened either named pipe.
_LIBRARIES: Any | None = None


def _load_libraries() -> Any:
    """Load the three Win32 libraries. Separated so a test can substitute fakes.

    The seam exists because the defect above is *not* observable on Linux by running the
    code -- ``ctypes.WinDLL`` does not exist here. It is observable by asking whether
    ``_declare()`` hands back the same objects it declared, which is what
    ``tests/security/test_win32_marshalling.py`` does.
    """

    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    try:
        authz = ctypes.WinDLL("authz", use_last_error=True)
    except OSError:  # pragma: no cover - authz is present on every supported Windows
        authz = None
    return kernel32, advapi32, authz


def _declare() -> Any:
    """Declare every prototype exactly once and return **those** libraries.

    Returns ``None`` on any non-Windows platform. Declaring the signatures is the whole
    point of the module: an undeclared 64-bit handle return value is truncated by
    ``ctypes`` and the bug that follows looks like a permissions problem rather than a
    marshalling one.
    """

    global _PROTOTYPES_DECLARED, _LIBRARIES
    if not IS_WINDOWS:
        return None

    if _LIBRARIES is not None:
        return _LIBRARIES

    import ctypes
    from ctypes import wintypes

    kernel32, advapi32, authz = _load_libraries()

    LPVOID = ctypes.c_void_p
    PSID = ctypes.c_void_p
    HANDLE = wintypes.HANDLE

    # -- kernel32 ------------------------------------------------------------
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = HANDLE

    kernel32.CloseHandle.argtypes = [HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    kernel32.LocalFree.argtypes = [HANDLE]
    kernel32.LocalFree.restype = HANDLE

    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = HANDLE

    kernel32.GetNamedPipeClientProcessId.argtypes = [HANDLE, ctypes.POINTER(wintypes.ULONG)]
    kernel32.GetNamedPipeClientProcessId.restype = wintypes.BOOL

    kernel32.CreateJobObjectW.argtypes = [LPVOID, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = HANDLE

    kernel32.SetInformationJobObject.argtypes = [
        HANDLE,
        ctypes.c_int,
        LPVOID,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL

    kernel32.AssignProcessToJobObject.argtypes = [HANDLE, HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    kernel32.IsProcessInJob.argtypes = [HANDLE, HANDLE, ctypes.POINTER(wintypes.BOOL)]
    kernel32.IsProcessInJob.restype = wintypes.BOOL

    # -- named pipes ---------------------------------------------------------
    # Every one of these returns or takes a HANDLE. Without these declarations ctypes
    # assumes a 32-bit int, and a 64-bit handle is silently truncated: the call appears
    # to succeed and every later use of the handle operates on a different object. The
    # 0.1.8 workstation run failed exactly here.
    kernel32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR,   # lpName
        wintypes.DWORD,     # dwOpenMode
        wintypes.DWORD,     # dwPipeMode
        wintypes.DWORD,     # nMaxInstances
        wintypes.DWORD,     # nOutBufferSize
        wintypes.DWORD,     # nInBufferSize
        wintypes.DWORD,     # nDefaultTimeOut
        LPVOID,             # lpSecurityAttributes
    ]
    kernel32.CreateNamedPipeW.restype = HANDLE

    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        HANDLE,
    ]
    kernel32.CreateFileW.restype = HANDLE

    kernel32.ConnectNamedPipe.argtypes = [HANDLE, LPVOID]
    kernel32.ConnectNamedPipe.restype = wintypes.BOOL

    kernel32.DisconnectNamedPipe.argtypes = [HANDLE]
    kernel32.DisconnectNamedPipe.restype = wintypes.BOOL

    kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    kernel32.WaitNamedPipeW.restype = wintypes.BOOL

    kernel32.ReadFile.argtypes = [
        HANDLE, LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), LPVOID
    ]
    kernel32.ReadFile.restype = wintypes.BOOL

    kernel32.WriteFile.argtypes = [
        HANDLE, LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), LPVOID
    ]
    kernel32.WriteFile.restype = wintypes.BOOL

    kernel32.FlushFileBuffers.argtypes = [HANDLE]
    kernel32.FlushFileBuffers.restype = wintypes.BOOL

    kernel32.CreateEventW.argtypes = [LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateEventW.restype = HANDLE

    kernel32.WaitForSingleObject.argtypes = [HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD

    kernel32.GetOverlappedResult.argtypes = [
        HANDLE, LPVOID, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL
    ]
    kernel32.GetOverlappedResult.restype = wintypes.BOOL

    kernel32.CancelIoEx.argtypes = [HANDLE, LPVOID]
    kernel32.CancelIoEx.restype = wintypes.BOOL

    kernel32.ResumeThread.argtypes = [HANDLE]
    kernel32.ResumeThread.restype = wintypes.DWORD

    kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenThread.restype = HANDLE

    kernel32.GetCurrentThreadId.argtypes = []
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD

    kernel32.GetExitCodeProcess.argtypes = [HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL

    kernel32.QueryFullProcessImageNameW.argtypes = [
        HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

    # The documented way to interrupt a *synchronous* call that is blocking a thread.
    # CancelIoEx addresses a file handle and outstanding overlapped operations;
    # FlushFileBuffers on a pipe server is neither, so it is the wrong tool here.
    kernel32.CancelSynchronousIo.argtypes = [HANDLE]
    kernel32.CancelSynchronousIo.restype = wintypes.BOOL

    # ULONGLONG. Undeclared, ctypes would return the low 32 bits sign-extended, so the
    # value goes wrong after 24.85 days of uptime -- and the boot id derived from it
    # would then differ across one boot, which is the one thing that identifier must
    # never do. Found by the Win32 discipline test, not by review.
    kernel32.GetTickCount64.argtypes = []
    kernel32.GetTickCount64.restype = ctypes.c_ulonglong

    # -- advapi32 ------------------------------------------------------------
    advapi32.OpenProcessToken.argtypes = [HANDLE, wintypes.DWORD, ctypes.POINTER(HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL

    advapi32.GetTokenInformation.argtypes = [
        HANDLE,
        ctypes.c_int,
        LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL

    advapi32.ConvertSidToStringSidW.argtypes = [PSID, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(PSID)]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(LPVOID),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    advapi32.GetFileSecurityW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetFileSecurityW.restype = wintypes.BOOL

    advapi32.IsValidSecurityDescriptor.argtypes = [LPVOID]
    advapi32.IsValidSecurityDescriptor.restype = wintypes.BOOL

    # -- authz ---------------------------------------------------------------
    if authz is not None:
        authz.AuthzInitializeResourceManager.argtypes = [
            wintypes.DWORD,
            LPVOID,
            LPVOID,
            LPVOID,
            wintypes.LPCWSTR,
            ctypes.POINTER(LPVOID),
        ]
        authz.AuthzInitializeResourceManager.restype = wintypes.BOOL

        authz.AuthzInitializeContextFromSid.argtypes = [
            wintypes.DWORD,
            PSID,
            LPVOID,
            ctypes.c_longlong,
            ctypes.c_longlong,
            LPVOID,
            ctypes.POINTER(LPVOID),
        ]
        authz.AuthzInitializeContextFromSid.restype = wintypes.BOOL

        authz.AuthzAccessCheck.argtypes = [
            wintypes.DWORD,
            LPVOID,
            LPVOID,
            LPVOID,
            LPVOID,
            LPVOID,
            wintypes.DWORD,
            LPVOID,
            ctypes.POINTER(LPVOID),
        ]
        authz.AuthzAccessCheck.restype = wintypes.BOOL

        authz.AuthzFreeContext.argtypes = [LPVOID]
        authz.AuthzFreeContext.restype = wintypes.BOOL

        authz.AuthzFreeResourceManager.argtypes = [LPVOID]
        authz.AuthzFreeResourceManager.restype = wintypes.BOOL

    _PROTOTYPES_DECLARED = True
    _LIBRARIES = (kernel32, advapi32, authz)
    return _LIBRARIES


# ---------------------------------------------------------------------------
# identity
# ---------------------------------------------------------------------------


def current_user_sid() -> str | None:
    """The SID string of the account this process runs as."""

    libraries = _declare()
    if libraries is None:
        return None
    kernel32, advapi32, _ = libraries

    import ctypes
    from ctypes import wintypes

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)
    ):
        return None
    try:
        return _sid_string_from_token(advapi32, kernel32, token)
    finally:
        kernel32.CloseHandle(token)


def process_sid(pid: int) -> str | None:
    """The SID a given process runs as, if this process may open it."""

    libraries = _declare()
    if libraries is None:
        return None
    kernel32, advapi32, _ = libraries

    import ctypes
    from ctypes import wintypes

    process = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not process:
        return None
    try:
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(process, TOKEN_QUERY, ctypes.byref(token)):
            return None
        try:
            return _sid_string_from_token(advapi32, kernel32, token)
        finally:
            kernel32.CloseHandle(token)
    finally:
        kernel32.CloseHandle(process)


def _token_user_structure() -> Any:
    """``TOKEN_USER``, modelled rather than indexed.

    The previous version reached into the buffer with
    ``ctypes.cast(buffer, POINTER(c_void_p))[0]``, which is correct about the *layout* and
    wrong about the *type*: indexing a ``POINTER(c_void_p)`` yields a plain Python ``int``.
    That integer then crossed the FFI boundary as an integer, and what happened to it
    depended entirely on whether ``argtypes`` were in force -- which, because of the
    caching defect above, they were not.

    A declared structure keeps the field pointer-typed the whole way. There is no step at
    which the pointer is a number that something might convert.
    """

    import ctypes
    from ctypes import wintypes

    class SID_AND_ATTRIBUTES(ctypes.Structure):  # noqa: N801 - the Win32 name
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class TOKEN_USER_STRUCT(ctypes.Structure):  # noqa: N801 - the Win32 name
        _fields_ = [("User", SID_AND_ATTRIBUTES)]

    return TOKEN_USER_STRUCT


def _sid_string_from_token(advapi32: Any, kernel32: Any, token: Any) -> str | None:
    """The SID behind a token, as ``S-1-5-...``.

    W019-RC7-P0-01, from the first real Windows run. The supervisor died here, inside
    ``ResourceLimiter.prepare`` -> ``describe`` -> ``process_provenance``, before either
    named pipe existed::

        ctypes.ArgumentError: argument 1: OverflowError: int too long to convert

    Two things were wrong and both are fixed. The pointer crossed the boundary as an
    integer (below), and the libraries it crossed into had no ``argtypes`` at all (above).
    """

    import ctypes
    from ctypes import wintypes

    size = wintypes.DWORD(0)
    advapi32.GetTokenInformation(token, TOKEN_USER, None, 0, ctypes.byref(size))
    if size.value == 0:
        return None
    buffer = ctypes.create_string_buffer(size.value)
    if not advapi32.GetTokenInformation(
        token, TOKEN_USER, buffer, size, ctypes.byref(size)
    ):
        return None

    token_user = ctypes.cast(buffer, ctypes.POINTER(_token_user_structure())).contents
    # Wrapped explicitly, belt and braces: ``Sid`` is already a c_void_p field, and
    # rebuilding one here means the value can never reach the call as a bare int even if
    # somebody later changes the field type.
    sid_pointer = ctypes.c_void_p(token_user.User.Sid)
    if not sid_pointer.value:
        return None

    text = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid_pointer, ctypes.byref(text)):
        return None
    try:
        return str(text.value)
    finally:
        # LocalFree takes an HLOCAL, declared here as c_void_p. Handing it the LPWSTR
        # instance is a second type error waiting immediately behind the first: cast it.
        kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))


def sid_from_string(sid_text: str) -> Any | None:
    """Convert an ``S-1-5-...`` string into a PSID the caller must ``LocalFree``."""

    libraries = _declare()
    if libraries is None:
        return None
    _, advapi32, _ = libraries

    import ctypes

    sid = ctypes.c_void_p()
    if not advapi32.ConvertStringSidToSidW(ctypes.c_wchar_p(sid_text), ctypes.byref(sid)):
        return None
    return sid


# ---------------------------------------------------------------------------
# access check for a principal that is not this process
# ---------------------------------------------------------------------------

#: The three questions the habitat verifier actually needs answered.
ACCESS_QUESTIONS: Final[dict[str, int]] = {
    "read": FILE_READ_DATA,
    "write": FILE_WRITE_DATA | FILE_APPEND_DATA,
    "delete": DELETE,
}


def effective_access_for_sid(path: Path | str, sid_text: str) -> dict[str, Any]:
    """What ``sid_text`` may do to ``path``, decided by the OS rather than by us.

    This is the finding the 0.1.6 audit called P0-09. The verifier used to open the
    protected file from the process it happened to be running in -- which, when the
    verifier runs inside the supervisor, is the *supervisor's* access. It then reported
    that answer as though it described the runtime account. Measuring the wrong
    principal and labelling the result ENFORCED is worse than not measuring at all,
    because it looks like evidence.

    ``AuthzInitializeContextFromSid`` builds a client context from a SID without needing
    that account's password or a logon session, which is what makes this answerable from
    the supervisor at all.
    """

    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")
    kernel32, advapi32, authz = libraries
    if authz is None:
        return unavailable("authz.dll is not available on this system.")

    import ctypes
    from ctypes import wintypes

    class ACCESS_MASK_ARRAY(ctypes.Structure):
        _fields_ = [("mask", wintypes.DWORD)]

    class AUTHZ_ACCESS_REQUEST(ctypes.Structure):
        _fields_ = [
            ("DesiredAccess", wintypes.DWORD),
            ("PrincipalSelfSid", ctypes.c_void_p),
            ("ObjectTypeList", ctypes.c_void_p),
            ("ObjectTypeListLength", wintypes.DWORD),
            ("OptionalArguments", ctypes.c_void_p),
        ]

    class AUTHZ_ACCESS_REPLY(ctypes.Structure):
        _fields_ = [
            ("ResultListLength", wintypes.DWORD),
            ("GrantedAccessMask", ctypes.POINTER(wintypes.DWORD)),
            ("SaclEvaluationResults", ctypes.POINTER(wintypes.DWORD)),
            ("Error", ctypes.POINTER(wintypes.DWORD)),
        ]

    target = Path(path)
    if not target.exists():
        return unavailable(f"{target} does not exist.")

    descriptor = _file_security_descriptor(advapi32, target)
    if descriptor is None:
        return unavailable(f"Could not read the security descriptor of {target}.")

    sid = sid_from_string(sid_text)
    if sid is None:
        return unavailable(f"{sid_text!r} is not a valid SID string.")

    manager = ctypes.c_void_p()
    context = ctypes.c_void_p()
    try:
        AUTHZ_RM_FLAG_NO_AUDIT = 0x1
        if not authz.AuthzInitializeResourceManager(
            AUTHZ_RM_FLAG_NO_AUDIT, None, None, None, None, ctypes.byref(manager)
        ):
            return unavailable(
                f"AuthzInitializeResourceManager failed with {ctypes.get_last_error()}"
            )
        if not authz.AuthzInitializeContextFromSid(
            0, sid, manager, 0, 0, None, ctypes.byref(context)
        ):
            return unavailable(
                f"AuthzInitializeContextFromSid failed with {ctypes.get_last_error()}"
            )

        answers: dict[str, Any] = {}
        for name, mask in ACCESS_QUESTIONS.items():
            request = AUTHZ_ACCESS_REQUEST()
            request.DesiredAccess = mask
            request.PrincipalSelfSid = None
            request.ObjectTypeList = None
            request.ObjectTypeListLength = 0
            request.OptionalArguments = None

            granted = wintypes.DWORD(0)
            error = wintypes.DWORD(0)
            reply = AUTHZ_ACCESS_REPLY()
            reply.ResultListLength = 1
            reply.GrantedAccessMask = ctypes.pointer(granted)
            reply.SaclEvaluationResults = None
            reply.Error = ctypes.pointer(error)

            ok = authz.AuthzAccessCheck(
                0,
                context,
                ctypes.byref(request),
                None,
                descriptor,
                None,
                0,
                ctypes.byref(reply),
                None,
            )
            if not ok:
                answers[name] = None
            else:
                answers[name] = bool(granted.value & mask)

        return {
            "available": True,
            "source": "AuthzAccessCheck",
            "path": str(target),
            "sid": sid_text,
            "granted": answers,
            "executed_on_windows": True,
        }
    finally:
        if context:
            authz.AuthzFreeContext(context)
        if manager:
            authz.AuthzFreeResourceManager(manager)
        kernel32.LocalFree(sid)


def _file_security_descriptor(advapi32: Any, path: Path) -> Any | None:
    import ctypes
    from ctypes import wintypes

    information = (
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
    )
    needed = wintypes.DWORD(0)
    advapi32.GetFileSecurityW(
        ctypes.c_wchar_p(str(path)), information, None, 0, ctypes.byref(needed)
    )
    if needed.value == 0:
        return None
    buffer = ctypes.create_string_buffer(needed.value)
    if not advapi32.GetFileSecurityW(
        ctypes.c_wchar_p(str(path)), information, buffer, needed, ctypes.byref(needed)
    ):
        return None
    if not advapi32.IsValidSecurityDescriptor(buffer):
        return None
    return buffer


# ---------------------------------------------------------------------------
# named pipes
# ---------------------------------------------------------------------------


class _DescriptorAccounting:
    """How many LocalAlloc security descriptors this process is still holding.

    Not diagnostics. This is the only way to state the property "creating pipe instances
    does not accumulate descriptors" as something a test can check, and RC2 needed it:
    every ``CreateNamedPipeW`` allocated a descriptor that was appended to a list and
    freed only at supervisor shutdown. One instance is created per accepted connection,
    so a runtime opening and closing connections in a loop grew the **trusted**
    supervisor's memory without bound -- on the same path A12's connection cap exists to
    protect. The cap bounded concurrent connections; nothing bounded the churn.

    ``outstanding`` should return to its baseline after any number of instance creations.
    """

    def __init__(self) -> None:
        import threading

        self._lock = threading.Lock()
        self.allocations = 0
        self.frees = 0

    def allocated(self) -> None:
        with self._lock:
            self.allocations += 1

    def freed(self) -> None:
        with self._lock:
            self.frees += 1

    @property
    def outstanding(self) -> int:
        with self._lock:
            return self.allocations - self.frees

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "allocated": self.allocations,
                "freed": self.frees,
                "outstanding": self.allocations - self.frees,
            }


_DESCRIPTORS = _DescriptorAccounting()


def descriptor_accounting() -> dict[str, int]:
    """Exported so the supervisor status can carry it into the Windows evidence."""

    return _DESCRIPTORS.snapshot()


def build_security_attributes(sddl: str) -> tuple[Any, Any] | None:
    """Turn an SDDL string into SECURITY_ATTRIBUTES for pipe creation."""

    libraries = _declare()
    if libraries is None:
        return None
    _, advapi32, _ = libraries

    import ctypes
    from ctypes import wintypes

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    descriptor = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        ctypes.c_wchar_p(sddl), SDDL_REVISION_1, ctypes.byref(descriptor), None
    ):
        return None
    attributes = SECURITY_ATTRIBUTES()
    attributes.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
    attributes.lpSecurityDescriptor = descriptor
    attributes.bInheritHandle = False
    _DESCRIPTORS.allocated()
    # The descriptor travels back so the caller can free it. It must be freed as soon as
    # the API that reads it has returned -- see create_pipe_instance.
    return attributes, descriptor


def named_pipe_peer(handle: Any) -> dict[str, Any]:
    """Name the process at the other end of a named pipe instance.

    ``GetNamedPipeClientProcessId`` is answered by the kernel, not by the peer, so a
    credential bound to this value cannot be claimed by a process that merely says it is
    someone else.
    """

    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")
    kernel32, _, _ = libraries

    import ctypes
    from ctypes import wintypes

    pid = wintypes.ULONG(0)
    if not kernel32.GetNamedPipeClientProcessId(handle, ctypes.byref(pid)):
        return unavailable(
            f"GetNamedPipeClientProcessId failed with {ctypes.get_last_error()}"
        )
    return {
        "available": True,
        "source": "GetNamedPipeClientProcessId",
        "pid": int(pid.value),
        "sid": process_sid(int(pid.value)),
    }




# ---------------------------------------------------------------------------
# named pipe primitives
# ---------------------------------------------------------------------------
#
# Every Win32 call the pipe transport makes lives here, typed. 0.1.8 made these calls
# from ``transport.py`` through bare ``ctypes.windll.kernel32``, which is why this
# section exists at all: the 0.1.8 workstation run could not open either lane, and an
# untyped ``CreateNamedPipeW`` returning a truncated 64-bit HANDLE is the explanation
# that fits both observed error codes.
#
# All instances are created with ``FILE_FLAG_OVERLAPPED`` and every operation goes
# through :func:`_overlapped_wait`. Synchronous named-pipe I/O cannot be cancelled, so
# an accept thread could not observe a shutdown deadline and a close could block
# indefinitely on a client that was not reading. Overlapped I/O with a bounded wait
# fixes all three, at the cost of the plumbing below.


def _make_overlapped(event_handle: Any) -> Any:
    """Build an OVERLAPPED whose completion is signalled on ``event_handle``."""

    import ctypes
    from ctypes import wintypes

    class OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    overlapped = OVERLAPPED()
    ctypes.memset(ctypes.byref(overlapped), 0, ctypes.sizeof(overlapped))
    overlapped.hEvent = event_handle
    return overlapped


def _overlapped_wait(
    kernel32: Any, handle: Any, overlapped: Any, event_handle: Any, timeout_ms: int
) -> dict[str, Any]:
    """Wait for one overlapped operation, cancelling it if the deadline passes.

    Returns ``{"status": "COMPLETED"|"TIMEOUT"|"ERROR", ...}``. A timeout cancels the
    operation with ``CancelIoEx`` and then reaps it, so the handle is left in a state the
    caller can close without leaking a pending I/O.
    """

    import ctypes
    from ctypes import wintypes

    waited = kernel32.WaitForSingleObject(event_handle, wintypes.DWORD(timeout_ms))
    if waited == WAIT_TIMEOUT:
        kernel32.CancelIoEx(handle, ctypes.byref(overlapped))
        transferred = wintypes.DWORD(0)
        kernel32.GetOverlappedResult(handle, ctypes.byref(overlapped), ctypes.byref(transferred), True)
        return {"status": "TIMEOUT", "timeout_ms": timeout_ms}
    if waited != WAIT_OBJECT_0:
        code = ctypes.get_last_error()
        return {"status": "ERROR", "code": code, "error": error_name(code), "stage": "wait"}

    transferred = wintypes.DWORD(0)
    if not kernel32.GetOverlappedResult(
        handle, ctypes.byref(overlapped), ctypes.byref(transferred), False
    ):
        code = ctypes.get_last_error()
        return {"status": "ERROR", "code": code, "error": error_name(code), "stage": "result"}
    return {"status": "COMPLETED", "transferred": int(transferred.value)}


def create_pipe_instance(pipe_name: str, sddl: str, *, first: bool) -> dict[str, Any]:
    """Create one listening instance of a named pipe with an explicit descriptor.

    ``first`` adds ``FILE_FLAG_FIRST_PIPE_INSTANCE``, which makes creation fail if
    another process already owns this name. That is a feature: it stops a second
    supervisor, or something impersonating one, from quietly serving the same endpoint.
    """

    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")
    kernel32, _, _ = libraries

    import ctypes

    built = build_security_attributes(sddl)
    if built is None:
        return unavailable(
            f"Could not build a security descriptor from SDDL {sddl!r}. Refusing to "
            "create an unprotected pipe."
        )
    attributes, descriptor = built

    open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
    if first:
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE

    try:
        handle = kernel32.CreateNamedPipeW(
            pipe_name,
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            ctypes.byref(attributes),
        )
        code = ctypes.get_last_error() if is_invalid_handle(handle) else 0
    finally:
        # Freed here, on every path, because ``CreateNamedPipeW`` reads the descriptor
        # during the call and the kernel keeps its own copy in the pipe object. Nothing
        # afterwards needs this memory.
        #
        # RC2 returned it to the caller instead, and the caller kept every one in a list
        # until shutdown. Since a fresh instance is created for each accepted connection,
        # connection churn grew the trusted supervisor's memory without bound -- and the
        # process doing the churning is the one the boundary exists to contain.
        local_free(descriptor)

    if code:
        return {
            "available": False,
            "code": code,
            "error": error_name(code),
            "reason": f"CreateNamedPipeW failed for {pipe_name} with {error_name(code)} ({code}).",
        }
    return {
        "available": True,
        "handle": handle,
        # No descriptor. It is already released, and handing back a freed pointer would
        # invite exactly the use-after-free this change exists to prevent.
        "descriptor_released": True,
    }


def connect_pipe_instance(handle: Any, *, timeout_ms: int) -> dict[str, Any]:
    """Wait for a client on this instance, for at most ``timeout_ms``.

    0.1.8 called ``ConnectNamedPipe(handle, None)`` and blocked forever, so an accept
    thread could never observe shutdown and the ``timeout`` argument it accepted was
    decorative.
    """

    libraries = _declare()
    if libraries is None:
        return {"status": "ERROR", "reason": "Not Windows."}
    kernel32, _, _ = libraries

    import ctypes

    event = kernel32.CreateEventW(None, True, False, None)
    if not event:
        code = ctypes.get_last_error()
        return {"status": "ERROR", "code": code, "error": error_name(code), "stage": "event"}
    try:
        overlapped = _make_overlapped(event)
        ok = kernel32.ConnectNamedPipe(handle, ctypes.byref(overlapped))
        if ok:
            return {"status": "CONNECTED", "note": "completed synchronously"}
        code = ctypes.get_last_error()
        if code == ERROR_PIPE_CONNECTED:
            # A client connected between creation and this call. Success, not failure.
            return {"status": "CONNECTED", "note": "client arrived before ConnectNamedPipe"}
        if code != ERROR_IO_PENDING:
            return {"status": "ERROR", "code": code, "error": error_name(code), "stage": "connect"}
        outcome = _overlapped_wait(kernel32, handle, overlapped, event, timeout_ms)
        if outcome["status"] == "COMPLETED":
            return {"status": "CONNECTED"}
        return {"status": outcome["status"], **outcome}
    finally:
        kernel32.CloseHandle(event)


def connect_pipe_client(pipe_name: str, *, deadline_seconds: float) -> dict[str, Any]:
    """Open a client end, honouring the deadline and retrying a busy pipe.

    ``ERROR_PIPE_BUSY`` means every instance is currently serving a client -- it does not
    mean the supervisor is gone. 0.1.8 made one ``CreateFileW`` attempt and reported busy
    as unavailable, which is exactly what the workstation saw (error 231). The documented
    pattern is CreateFile, and on busy, ``WaitNamedPipe`` then retry.
    """

    libraries = _declare()
    if libraries is None:
        return {"connected": False, "reason": "Not Windows."}
    kernel32, _, _ = libraries

    import ctypes
    import time

    started = time.monotonic()
    attempts = 0
    last: dict[str, Any] = {}
    while True:
        attempts += 1
        handle = kernel32.CreateFileW(
            pipe_name,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
        if not is_invalid_handle(handle):
            return {"connected": True, "handle": handle, "attempts": attempts}

        code = ctypes.get_last_error()
        last = {"code": code, "error": error_name(code)}
        remaining = deadline_seconds - (time.monotonic() - started)
        if remaining <= 0:
            break
        if code == ERROR_PIPE_BUSY:
            # Every instance is in use. Wait for one to free up, then try again.
            wait_ms = max(1, int(min(remaining, 1.0) * 1000))
            kernel32.WaitNamedPipeW(pipe_name, wait_ms)
            continue
        if code == ERROR_FILE_NOT_FOUND:
            # No supervisor yet. Worth retrying briefly: a client racing a starting
            # supervisor is ordinary, and failing instantly makes startup order matter.
            time.sleep(min(0.05, max(0.0, remaining)))
            continue
        break

    return {
        "connected": False,
        "attempts": attempts,
        **last,
        "reason": (
            f"Could not open {pipe_name} within {deadline_seconds:.1f}s: "
            f"{last.get('error', 'unknown')} ({last.get('code')})."
        ),
    }


def pipe_read(handle: Any, count: int, *, timeout_ms: int) -> dict[str, Any]:
    """Read up to ``count`` bytes with a bounded wait."""

    libraries = _declare()
    if libraries is None:
        return {"status": "ERROR", "reason": "Not Windows."}
    kernel32, _, _ = libraries

    import ctypes
    from ctypes import wintypes

    event = kernel32.CreateEventW(None, True, False, None)
    if not event:
        code = ctypes.get_last_error()
        return {"status": "ERROR", "code": code, "error": error_name(code)}
    try:
        buffer = ctypes.create_string_buffer(count)
        overlapped = _make_overlapped(event)
        read = wintypes.DWORD(0)
        ok = kernel32.ReadFile(handle, buffer, count, ctypes.byref(read), ctypes.byref(overlapped))
        if ok:
            return {"status": "COMPLETED", "data": buffer.raw[: read.value]}
        code = ctypes.get_last_error()
        if code in (ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED):
            return {"status": "CLOSED", "code": code, "error": error_name(code)}
        if code != ERROR_IO_PENDING:
            return {"status": "ERROR", "code": code, "error": error_name(code)}
        outcome = _overlapped_wait(kernel32, handle, overlapped, event, timeout_ms)
        if outcome["status"] != "COMPLETED":
            return outcome
        return {"status": "COMPLETED", "data": buffer.raw[: outcome["transferred"]]}
    finally:
        kernel32.CloseHandle(event)


def pipe_write(handle: Any, data: bytes, *, timeout_ms: int) -> dict[str, Any]:
    """Write all of ``data`` with a bounded wait per chunk."""

    libraries = _declare()
    if libraries is None:
        return {"status": "ERROR", "reason": "Not Windows."}
    kernel32, _, _ = libraries

    import ctypes
    from ctypes import wintypes

    event = kernel32.CreateEventW(None, True, False, None)
    if not event:
        code = ctypes.get_last_error()
        return {"status": "ERROR", "code": code, "error": error_name(code)}
    try:
        offset = 0
        while offset < len(data):
            chunk = data[offset:]
            overlapped = _make_overlapped(event)
            written = wintypes.DWORD(0)
            ok = kernel32.WriteFile(
                handle, chunk, len(chunk), ctypes.byref(written), ctypes.byref(overlapped)
            )
            if ok:
                offset += written.value
                continue
            code = ctypes.get_last_error()
            if code in (ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED):
                return {"status": "CLOSED", "code": code, "error": error_name(code), "written": offset}
            if code != ERROR_IO_PENDING:
                return {"status": "ERROR", "code": code, "error": error_name(code), "written": offset}
            outcome = _overlapped_wait(kernel32, handle, overlapped, event, timeout_ms)
            if outcome["status"] != "COMPLETED":
                return {**outcome, "written": offset}
            offset += outcome["transferred"]
        return {"status": "COMPLETED", "written": offset}
    finally:
        kernel32.CloseHandle(event)


class PipeCloseReaper:
    """One thread that closes every server-side pipe end, however slow the peer is.

    Why this exists at all
    ----------------------
    On a named-pipe server ``FlushFileBuffers`` waits until the client has read what is
    buffered. 0.1.8 called it inline on every close, so a client that stopped reading
    pinned a handler thread and a pipe instance for as long as it liked -- and pinning
    instances is how a lane runs out of listeners.

    RC1 answered that by spawning a helper thread per close and abandoning it after a
    deadline. That fixed the stall and introduced two worse things:

    * **A thread per connection.** Under the connection flood the runtime lane now caps,
      every close leaked another thread, each one blocked in ``FlushFileBuffers``
      forever. The bound on connections would have been undone by the closes.
    * **A use-after-close on a kernel handle.** The abandoned helper still held
      ``handle`` when the caller went on to ``CloseHandle(handle)``. Windows recycles
      handle values aggressively, so that thread could later flush *a different object* --
      whatever inherited the number. That is not a leak, it is a wrong-target write, and
      it is the same class of mistake as the truncated HANDLE in W018-13: a handle used
      after it stopped meaning what the code thought.

    The shape that fixes both
    -------------------------
    One long-lived worker owns each handle from flush to close, so nothing else can close
    it underneath, and one long-lived watchdog interrupts the worker when a peer will not
    read. Two threads for the whole process, no matter how many connections.

    ``CancelSynchronousIo`` is what makes the wait bounded without abandoning the handle:
    the blocked ``FlushFileBuffers`` returns ``ERROR_OPERATION_ABORTED`` and the worker
    proceeds to disconnect and close in order. A peer that will not read forfeits its
    buffered answer -- keeping the lane healthy matters more than delivering it -- but it
    does not get to take a handle with it.

    Windows status: **written, not executed.** The queueing, the single-thread ownership
    and the bounded hand-off are exercised on Linux against an injected fake in
    ``tests/security/test_pipe_close_reaper.py``; the ``CancelSynchronousIo`` call itself
    has never run.
    """

    #: How long the worker waits for a peer to drain its answer before the watchdog
    #: interrupts the flush.
    FLUSH_TIMEOUT_MS: Final[int] = 250

    #: Bound on closes waiting to be serviced. Reached only if peers stop reading faster
    #: than the reaper can time them out; past it a close skips the flush entirely rather
    #: than growing the queue without limit.
    MAX_PENDING: Final[int] = 256

    def __init__(self, kernel32: Any, *, flush_timeout_ms: int | None = None) -> None:
        import queue
        import threading

        self._kernel32 = kernel32
        self._flush_timeout_ms = int(
            self.FLUSH_TIMEOUT_MS if flush_timeout_ms is None else flush_timeout_ms
        )
        self._queue: Any = queue.Queue(maxsize=self.MAX_PENDING)
        self._lock = threading.Lock()
        self._started = False
        self._worker_thread_id: int | None = None
        #: (handle, monotonic deadline) for whatever the worker is flushing right now.
        self._in_flight: tuple[Any, float] | None = None
        self._stats = {"queued": 0, "flushed": 0, "cancelled": 0, "skipped_queue_full": 0}

    # -- public -----------------------------------------------------------------

    def close_server_end(self, handle: Any) -> dict[str, Any]:
        """Hand a server-side handle over. Returns immediately; the reaper finishes it."""

        import queue

        self._ensure_started()
        try:
            self._queue.put_nowait(handle)
        except queue.Full:
            # The queue is full only when many peers are simultaneously refusing to read.
            # Dropping the flush is the right trade: the answer is already forfeit, and
            # the handle still gets disconnected and closed, here, by this thread.
            self._stats["skipped_queue_full"] += 1
            self._disconnect_and_close(handle)
            return {
                "available": True,
                "queued": False,
                "flushed": False,
                "note": (
                    f"More than {self.MAX_PENDING} closes were already waiting on "
                    "unresponsive peers, so this one was disconnected without a flush "
                    "rather than queued. The handle is closed either way."
                ),
            }
        self._stats["queued"] += 1
        return {"available": True, "queued": True, "reaper": "shared", "threads": 2}

    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    # -- internals --------------------------------------------------------------

    def _ensure_started(self) -> None:
        import threading

        with self._lock:
            if self._started:
                return
            self._started = True
            threading.Thread(target=self._serve, name="di-pipe-reaper", daemon=True).start()
            threading.Thread(
                target=self._watch, name="di-pipe-reaper-watchdog", daemon=True
            ).start()

    def _serve(self) -> None:
        import time

        self._worker_thread_id = int(self._kernel32.GetCurrentThreadId())
        while True:
            handle = self._queue.get()
            deadline = time.monotonic() + self._flush_timeout_ms / 1000.0
            self._in_flight = (handle, deadline)
            try:
                self._kernel32.FlushFileBuffers(handle)
                self._stats["flushed"] += 1
            except Exception:  # noqa: BLE001 - closing down; the disconnect still happens
                pass
            finally:
                self._in_flight = None
                self._disconnect_and_close(handle)

    def _watch(self) -> None:
        """Interrupt a flush that has outlived its deadline, without touching the handle.

        Only the worker ever closes a handle. This thread's whole job is to make the
        worker's *call* return.
        """

        import time

        while True:
            time.sleep(0.05)
            in_flight = self._in_flight
            thread_id = self._worker_thread_id
            if in_flight is None or thread_id is None:
                continue
            _, deadline = in_flight
            if time.monotonic() < deadline:
                continue
            thread = self._kernel32.OpenThread(THREAD_TERMINATE, False, thread_id)
            if is_invalid_handle(thread):
                continue
            try:
                self._kernel32.CancelSynchronousIo(thread)
                self._stats["cancelled"] += 1
            finally:
                self._kernel32.CloseHandle(thread)

    def _disconnect_and_close(self, handle: Any) -> None:
        try:
            self._kernel32.DisconnectNamedPipe(handle)
        finally:
            self._kernel32.CloseHandle(handle)


_REAPER: PipeCloseReaper | None = None
_REAPER_LOCK: Any = None


def _reaper_for(kernel32: Any) -> PipeCloseReaper:
    global _REAPER, _REAPER_LOCK
    import threading

    if _REAPER_LOCK is None:
        _REAPER_LOCK = threading.Lock()
    with _REAPER_LOCK:
        if _REAPER is None:
            _REAPER = PipeCloseReaper(kernel32)
        return _REAPER


def close_pipe(handle: Any, *, is_server: bool) -> dict[str, Any]:
    """Close one end of a pipe without letting a peer hold the close open.

    The server end goes to the shared reaper (see :class:`PipeCloseReaper`), which is why
    this returns immediately and why there is no per-close thread. The client end has
    nothing to flush and closes here.
    """

    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")
    kernel32, _, _ = libraries

    if is_server:
        return _reaper_for(kernel32).close_server_end(handle)
    kernel32.CloseHandle(handle)
    return {"available": True, "queued": False, "flushed": None}


def launch_suspended(argv: Sequence[str]) -> dict[str, Any]:
    """Create a process suspended, so a caller can bound it before it runs.

    Returns the process and thread handles and the pid; the caller assigns the process to
    a job and then calls :func:`resume_thread`. 0.1.8 *documented* this sequence and did
    not implement it -- it called ordinary ``Popen`` and bound afterwards, which leaves a
    window in which the child runs unbounded. The claim is now either true or absent.
    """

    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")

    import subprocess

    # CREATE_SUSPENDED through subprocess, so the child is not running when Popen
    # returns. The handles Popen keeps are enough: the pid identifies the process for
    # AssignProcessToJobObject, and the main thread is resumed below.
    process = subprocess.Popen(list(argv), creationflags=CREATE_SUSPENDED)
    return {"available": True, "process": process, "pid": process.pid, "suspended": True}


def resume_process_main_thread(pid: int) -> dict[str, Any]:
    """Resume the main thread of a process created with :func:`launch_suspended`."""

    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")
    kernel32, _, _ = libraries

    import ctypes

    # Find the process's main thread. Toolhelp is the documented route; a process created
    # suspended has exactly one thread, so the first match is the right one.
    TH32CS_SNAPTHREAD = 0x00000004

    class THREADENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_ulong),
            ("cntUsage", ctypes.c_ulong),
            ("th32ThreadID", ctypes.c_ulong),
            ("th32OwnerProcessID", ctypes.c_ulong),
            ("tpBasePri", ctypes.c_long),
            ("tpDeltaPri", ctypes.c_long),
            ("dwFlags", ctypes.c_ulong),
        ]

    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.c_ulong, ctypes.c_ulong]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
    kernel32.Thread32First.argtypes = [ctypes.c_void_p, ctypes.POINTER(THREADENTRY32)]
    kernel32.Thread32First.restype = ctypes.c_int
    kernel32.Thread32Next.argtypes = [ctypes.c_void_p, ctypes.POINTER(THREADENTRY32)]
    kernel32.Thread32Next.restype = ctypes.c_int

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if is_invalid_handle(snapshot):
        code = ctypes.get_last_error()
        return unavailable(f"CreateToolhelp32Snapshot failed with {error_name(code)} ({code}).")
    try:
        entry = THREADENTRY32()
        entry.dwSize = ctypes.sizeof(THREADENTRY32)
        found = kernel32.Thread32First(snapshot, ctypes.byref(entry))
        while found:
            if entry.th32OwnerProcessID == int(pid):
                thread = kernel32.OpenThread(THREAD_SUSPEND_RESUME, False, entry.th32ThreadID)
                if not thread:
                    code = ctypes.get_last_error()
                    return unavailable(f"OpenThread failed with {error_name(code)} ({code}).")
                try:
                    previous = kernel32.ResumeThread(thread)
                    if previous == 0xFFFFFFFF:
                        code = ctypes.get_last_error()
                        return unavailable(
                            f"ResumeThread failed with {error_name(code)} ({code})."
                        )
                    return {
                        "available": True,
                        "resumed": True,
                        "thread_id": int(entry.th32ThreadID),
                        "previous_suspend_count": int(previous),
                    }
                finally:
                    kernel32.CloseHandle(thread)
            found = kernel32.Thread32Next(snapshot, ctypes.byref(entry))
        return unavailable(f"No thread found for pid {pid}.")
    finally:
        kernel32.CloseHandle(snapshot)


# ---------------------------------------------------------------------------
# job objects
# ---------------------------------------------------------------------------


def create_limited_job_object(
    *,
    name: str | None = None,
    max_process_memory_bytes: int,
    max_job_memory_bytes: int,
    max_active_processes: int,
    cpu_hard_cap_percent: int | None = None,
) -> dict[str, Any]:
    """Create a Job Object whose limits the kernel enforces, and return its handle.

    The limits are the point. A supervisor that can only ask the runtime to behave has
    no answer to a runtime that does not, and "the individual must not damage the system"
    cannot rest on the individual's cooperation. ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``
    means the children die with the supervisor rather than outliving the thing that was
    supposed to bound them.
    """

    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")
    kernel32, _, _ = libraries

    import ctypes
    from ctypes import wintypes

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.POINTER(ctypes.c_ulong)),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class JOBOBJECT_CPU_RATE_CONTROL_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("ControlFlags", wintypes.DWORD),
            ("CpuRate", wintypes.DWORD),
        ]

    job = kernel32.CreateJobObjectW(None, ctypes.c_wchar_p(name) if name else None)
    if not job:
        return unavailable(f"CreateJobObjectW failed with {ctypes.get_last_error()}")

    limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    limits.BasicLimitInformation.LimitFlags = (
        JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
    )
    limits.BasicLimitInformation.ActiveProcessLimit = int(max_active_processes)
    limits.ProcessMemoryLimit = int(max_process_memory_bytes)
    limits.JobMemoryLimit = int(max_job_memory_bytes)

    if not kernel32.SetInformationJobObject(
        job,
        JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        ctypes.byref(limits),
        ctypes.sizeof(limits),
    ):
        error = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        return unavailable(f"SetInformationJobObject(extended) failed with {error}")

    applied: dict[str, Any] = {
        "max_process_memory_bytes": int(max_process_memory_bytes),
        "max_job_memory_bytes": int(max_job_memory_bytes),
        "max_active_processes": int(max_active_processes),
        "kill_on_job_close": True,
    }

    if cpu_hard_cap_percent is not None:
        rate = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION()
        rate.ControlFlags = (
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
        )
        # CpuRate is expressed in hundredths of a percent.
        rate.CpuRate = max(1, min(100, int(cpu_hard_cap_percent))) * 100
        if kernel32.SetInformationJobObject(
            job, JOB_OBJECT_CPU_RATE_CONTROL_INFORMATION, ctypes.byref(rate), ctypes.sizeof(rate)
        ):
            applied["cpu_hard_cap_percent"] = int(cpu_hard_cap_percent)
        else:
            applied["cpu_hard_cap_percent"] = None
            applied["cpu_cap_error"] = ctypes.get_last_error()

    return {"available": True, "handle": job, "applied": applied}


def assign_process_to_job(job_handle: Any, process_handle: Any) -> dict[str, Any]:
    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")
    kernel32, _, _ = libraries

    import ctypes

    if not kernel32.AssignProcessToJobObject(job_handle, process_handle):
        return unavailable(f"AssignProcessToJobObject failed with {ctypes.get_last_error()}")
    return {"available": True, "assigned": True}


def assign_pid_to_job(job_handle: Any, pid: int) -> dict[str, Any]:
    """Put another process into the job, by pid.

    This is the call 0.1.7 needed and did not make. It opened the job and then assigned
    ``GetCurrentProcess()`` -- the supervisor -- so the trusted side was bounded and the
    individual was not. The pid here comes from ``GetNamedPipeClientProcessId``, which
    the kernel answers, so it names the process that actually connected.
    """

    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")
    kernel32, _, _ = libraries

    import ctypes

    access = PROCESS_SET_QUOTA | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION
    process = kernel32.OpenProcess(access, False, int(pid))
    if not process:
        return unavailable(
            f"OpenProcess({pid}) failed with {ctypes.get_last_error()}. The supervisor "
            "needs PROCESS_SET_QUOTA and PROCESS_TERMINATE on the runtime process."
        )
    try:
        if not kernel32.AssignProcessToJobObject(job_handle, process):
            return unavailable(
                f"AssignProcessToJobObject({pid}) failed with {ctypes.get_last_error()}"
            )
        return {"available": True, "assigned": True, "pid": int(pid)}
    finally:
        kernel32.CloseHandle(process)


def process_in_job(job_handle: Any, pid: int) -> dict[str, Any]:
    """Ask the kernel whether a process is in a job. Evidence, not an assumption.

    "AssignProcessToJobObject returned success" and "the kernel is enforcing this job on
    that process" are different claims. This answers the second one, and it is what the
    habitat evidence should quote.
    """

    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")
    kernel32, _, _ = libraries

    import ctypes
    from ctypes import wintypes

    process = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not process:
        return unavailable(f"OpenProcess({pid}) failed with {ctypes.get_last_error()}")
    try:
        result = wintypes.BOOL(0)
        if not kernel32.IsProcessInJob(process, job_handle, ctypes.byref(result)):
            return unavailable(f"IsProcessInJob failed with {ctypes.get_last_error()}")
        return {"available": True, "pid": int(pid), "in_job": bool(result.value)}
    finally:
        kernel32.CloseHandle(process)


def process_is_alive(pid: int) -> bool:
    """Is this pid a running process right now?

    Windows reuses process ids, so a recorded pid is a claim about the past. Evidence
    that names "the enforced runtime process" has to establish that the process still
    exists, or it may be describing whatever inherited the number.

    ``STILL_ACTIVE`` (259) from ``GetExitCodeProcess`` distinguishes a running process
    from a handle that is merely still open on a dead one.
    """

    libraries = _declare()
    if libraries is None:
        return False
    kernel32, _, _ = libraries

    import ctypes
    from ctypes import wintypes

    process = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if is_invalid_handle(process):
        return False
    try:
        code = wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(process, ctypes.byref(code)):
            return False
        return int(code.value) == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(process)


def process_executable(pid: int) -> dict[str, Any]:
    """The full path of the image a running process is executing.

    Asked of the kernel, by pid. The Windows evidence needs this because the alternative
    -- hashing whatever ``di-runtime`` resolves to in the *collector's* PATH -- describes
    the administrator's installation rather than the individual's, which is what RC2 did.
    """

    libraries = _declare()
    if libraries is None:
        return unavailable("Not Windows.")
    kernel32, _, _ = libraries

    import ctypes
    from ctypes import wintypes

    process = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if is_invalid_handle(process):
        code = ctypes.get_last_error()
        return unavailable(f"OpenProcess({pid}) failed with {error_name(code)} ({code}).")
    try:
        size = wintypes.DWORD(32768)
        buffer = ctypes.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(process, 0, buffer, ctypes.byref(size)):
            code = ctypes.get_last_error()
            return unavailable(
                f"QueryFullProcessImageNameW({pid}) failed with {error_name(code)} ({code})."
            )
        return {"available": True, "pid": int(pid), "path": buffer.value}
    finally:
        kernel32.CloseHandle(process)


def process_owner(pid: int) -> dict[str, Any]:
    """The account a running process belongs to, as a SID.

    A thin, reporting-shaped wrapper over :func:`process_sid`, which already existed --
    writing a second implementation of the same token walk would have been a way for the
    two to disagree later.

    The Windows evidence needs this to answer a question RC2 left open: the ACL probes ran
    as ``DI_Runtime``, but nothing checked that the *live embodiment* was that account.
    Correct refusals for the probe account say nothing about a runtime executing as
    somebody else.
    """

    if not IS_WINDOWS:
        return unavailable("Not Windows.")
    try:
        sid = process_sid(int(pid))
    except Exception as exc:  # noqa: BLE001 - reported, never raised past here
        return {**marshalling_failure(f"process_owner({pid})", exc), "pid": int(pid)}
    if sid is None:
        return {
            "available": False,
            "pid": int(pid),
            "reason": (
                f"Could not read the token of process {pid}. Its owner is unknown, which "
                "is not the same as it being correct."
            ),
        }
    return {"available": True, "pid": int(pid), "sid": sid}


def local_free(pointer: Any) -> None:
    """Release memory allocated by a Win32 ``Local*`` allocator.

    A security descriptor built by
    ``ConvertStringSecurityDescriptorToSecurityDescriptorW`` comes from ``LocalAlloc``. It
    is not a kernel object, so ``CloseHandle`` is the wrong release function for it --
    which is what 0.1.9 RC1 called.
    """

    libraries = _declare()
    if libraries is None:
        return
    kernel32, _, _ = libraries
    if pointer:
        kernel32.LocalFree(pointer)
        _DESCRIPTORS.freed()


def close_handle(handle: Any) -> None:
    libraries = _declare()
    if libraries is None:
        return
    kernel32, _, _ = libraries
    kernel32.CloseHandle(handle)


# ---------------------------------------------------------------------------
# supporting evidence
# ---------------------------------------------------------------------------


def system_uptime_ms() -> int | None:
    """Milliseconds since this Windows host booted, as an unsigned 64-bit value.

    Used to derive a stable boot id. ``GetTickCount64`` returns ``ULONGLONG``; read
    through an undeclared prototype it truncates to 32 signed bits and wraps after
    24.85 days, which would give one boot two different ids.
    """

    libraries = _declare()
    if libraries is None:
        return None
    kernel32, _, _ = libraries
    try:
        return int(kernel32.GetTickCount64())
    except (AttributeError, OSError, ValueError):
        return None


def icacls_report(path: Path | str) -> str | None:
    """``icacls`` output, as supporting evidence for an ACL claim.

    Supporting, not decisive. :func:`effective_access_for_sid` is what decides.
    """

    if not IS_WINDOWS:
        return None
    import subprocess

    try:
        completed = subprocess.run(
            ["icacls", str(path)], capture_output=True, text=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return completed.stdout.strip() or None


def describe() -> dict[str, Any]:
    """What this platform can and cannot enforce, and by which mechanism."""

    import platform
    import socket as socket_module

    libraries = _declare()
    authz_available = bool(libraries and libraries[2] is not None)
    return {
        "is_windows": IS_WINDOWS,
        "platform": platform.platform(),
        "current_user_sid": current_user_sid(),
        "named_pipe_supported": IS_WINDOWS,
        "unix_socket_supported": hasattr(socket_module, "AF_UNIX"),
        "authz_access_check_available": authz_available,
        "job_object_available": IS_WINDOWS,
        "prototypes_declared": _PROTOTYPES_DECLARED,
        "verification_status": (
            "EXECUTED" if IS_WINDOWS else "IMPLEMENTED_UNVERIFIED_WINDOWS"
        ),
    }
