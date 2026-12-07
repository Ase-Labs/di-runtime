"""Transports for the supervisor endpoint.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Two transports, chosen by platform:

* POSIX uses a Unix domain socket inside the protected directory with mode 0600.
* Windows uses a named pipe with an explicit security descriptor, created through
  ``ctypes``. CPython does not expose ``AF_UNIX`` on Windows, and a loopback TCP
  socket would be reachable by every account on the machine, which is exactly the
  property the enforced habitat is trying to remove.

A loopback TCP fallback exists but must be requested explicitly and is labelled as
weaker wherever it is reported, because it cannot restrict which local account
connects.

Verification status
-------------------
The Unix transport and the whole protocol layer are exercised by the test suite in
this build. The Windows named pipe path is written against the documented Win32 API but
was not executed during this build, which ran on Linux. ``di-runtime selftest`` runs it
on a real Windows host and reports the outcome; until that is run, treat the named pipe
transport as unverified on that platform.
"""

from __future__ import annotations

import hashlib
import os
import socket
import stat
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Iterator

import struct

from ..enums import Lane
from ..errors import SupervisorProtocolError, SupervisorUnavailableError
from ..security import winapi
from ..security import windows as win
from .protocol import MAX_FRAME_BYTES, decode_frame, encode_frame

RUNTIME_SOCKET_FILENAME = "supervisor-runtime.sock"
OPERATOR_SOCKET_FILENAME = "supervisor-operator.sock"

#: Kept so that a 0.1.6 layout is recognisable; no longer created.
LEGACY_SOCKET_FILENAME = "supervisor.sock"


class Connection(ABC):
    """One accepted client connection or one client-side link."""

    @abstractmethod
    def _read_exactly(self, count: int) -> bytes: ...

    @abstractmethod
    def _write_all(self, data: bytes) -> None: ...

    @abstractmethod
    def close(self) -> None: ...

    def peer_identity(self) -> dict[str, Any]:
        """Describe the process on the other end, as far as the OS will say.

        Used to bind a credential to the peer that actually asked for it. A credential
        that is not bound to a peer says only "somebody who could reach this endpoint";
        one that is says "this process". Returns what it could determine and names what
        it could not, rather than guessing.
        """

        return {"available": False, "reason": "This transport exposes no peer identity."}

    def send(self, payload: dict[str, Any]) -> None:
        self._write_all(encode_frame(payload))

    def receive(self) -> dict[str, Any] | None:
        header = self._read_exactly(4)
        if not header:
            return None
        length = int.from_bytes(header, "big")
        if length > MAX_FRAME_BYTES:
            raise SupervisorProtocolError(
                f"Peer announced a {length} byte frame, above the {MAX_FRAME_BYTES} byte limit."
            )
        body = self._read_exactly(length)
        if len(body) != length:
            raise SupervisorProtocolError("Peer closed the connection mid-frame.")
        return decode_frame(body)

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# POSIX unix domain socket
# ---------------------------------------------------------------------------


class _SocketConnection(Connection):
    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock

    def peer_identity(self) -> dict[str, Any]:
        """Read the peer's credentials from the kernel via SO_PEERCRED.

        The kernel supplies these; the peer cannot state them itself, which is what
        makes them worth binding a credential to.
        """

        so_peercred = getattr(socket, "SO_PEERCRED", None)
        if so_peercred is None:
            return {
                "available": False,
                "reason": "SO_PEERCRED is not available on this platform.",
            }
        try:
            raw = self._sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
            pid, uid, gid = struct.unpack("3i", raw)
        except OSError as exc:
            return {"available": False, "reason": f"SO_PEERCRED failed: {exc}"}
        return {
            "available": True,
            "source": "SO_PEERCRED",
            "pid": int(pid),
            "uid": int(uid),
            "gid": int(gid),
        }

    def _read_exactly(self, count: int) -> bytes:
        chunks: list[bytes] = []
        remaining = count
        while remaining:
            chunk = self._sock.recv(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _write_all(self, data: bytes) -> None:
        self._sock.sendall(data)

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


class UnixSocketTransport:
    """Unix domain socket transport. The socket file carries the access control."""

    name = "unix-domain-socket"

    def __init__(self, endpoint: Path) -> None:
        self.endpoint = Path(endpoint)
        self._server: socket.socket | None = None

    def listen(self, backlog: int = 8) -> None:
        self.endpoint.parent.mkdir(parents=True, exist_ok=True)
        if self.endpoint.exists():
            self.endpoint.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.endpoint))
        os.chmod(self.endpoint, stat.S_IRUSR | stat.S_IWUSR)
        server.listen(backlog)
        self._server = server

    def accept(self, timeout: float | None = None) -> Connection | None:
        if self._server is None:
            raise SupervisorUnavailableError("Transport is not listening.")
        self._server.settimeout(timeout)
        try:
            client, _ = self._server.accept()
        except socket.timeout:
            return None
        except OSError as exc:
            raise SupervisorUnavailableError(f"Accept failed: {exc}") from exc
        return _SocketConnection(client)

    def connect(self, timeout: float = 10.0) -> Connection:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(timeout)
        try:
            client.connect(str(self.endpoint))
        except OSError as exc:
            client.close()
            raise SupervisorUnavailableError(
                f"Could not reach the supervisor at {self.endpoint}: {exc}. Start it with "
                "'di-runtime supervisor serve'."
            ) from exc
        return _SocketConnection(client)

    def close(self) -> None:
        if self._server is not None:
            try:
                self._server.close()
            finally:
                self._server = None
        if self.endpoint.exists():
            try:
                self.endpoint.unlink()
            except OSError:
                pass

    def describe(self) -> dict[str, Any]:
        return {
            "transport": self.name,
            "endpoint": str(self.endpoint),
            "access_control": "filesystem permissions 0600 on the socket file",
            "restricts_local_accounts": True,
        }


# ---------------------------------------------------------------------------
# Windows named pipe
# ---------------------------------------------------------------------------


class _PipeConnection(Connection):
    """One end of a named pipe instance.

    Every Win32 call goes through :mod:`di_runtime.security.winapi`, where the
    prototypes are declared. 0.1.8 made these calls here through bare
    ``ctypes.windll.kernel32`` with no ``argtypes`` or ``restype``, so a 64-bit HANDLE
    was truncated to a 32-bit int and every later use of it addressed something else.
    That is the most likely explanation for the 0.1.8 workstation run, in which neither
    lane ever presented an available instance.
    """

    #: Bound on any single read or write. A peer that stops reading must not be able to
    #: hold a handler thread, and therefore a pipe instance, indefinitely.
    IO_TIMEOUT_MS = 30_000

    def __init__(self, handle: Any, *, is_server: bool) -> None:
        self._handle = handle
        self._is_server = is_server
        self._closed = False

    def _read_exactly(self, count: int) -> bytes:
        chunks: list[bytes] = []
        remaining = count
        while remaining:
            outcome = winapi.pipe_read(self._handle, remaining, timeout_ms=self.IO_TIMEOUT_MS)
            status = outcome.get("status")
            if status == "CLOSED":
                break
            if status == "TIMEOUT":
                raise SupervisorUnavailableError(
                    f"The peer sent nothing for {self.IO_TIMEOUT_MS} ms while {remaining} "
                    "bytes of a frame were still outstanding."
                )
            if status != "COMPLETED":
                raise SupervisorUnavailableError(
                    f"Reading from the supervisor pipe failed: "
                    f"{outcome.get('error')} ({outcome.get('code')})."
                )
            data = outcome.get("data") or b""
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks)

    def _write_all(self, data: bytes) -> None:
        outcome = winapi.pipe_write(self._handle, data, timeout_ms=self.IO_TIMEOUT_MS)
        if outcome.get("status") != "COMPLETED":
            raise SupervisorUnavailableError(
                f"Writing to the supervisor pipe failed: {outcome.get('error')} "
                f"({outcome.get('code')}) after {outcome.get('written', 0)} bytes."
            )

    def peer_identity(self) -> dict[str, Any]:
        """Ask Windows which process is on the other end of this pipe instance."""

        if not self._is_server:
            return {"available": False, "reason": "Only the server end has a peer to name."}
        return winapi.named_pipe_peer(self._handle)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        winapi.close_pipe(self._handle, is_server=self._is_server)


class NamedPipeTransport:
    """Windows named pipe transport with an explicit security descriptor.

    One instance is created ahead of every accept, so the lane always presents a
    listener a client can reach. In 0.1.8 the next instance was only created after the
    previous accept returned, which leaves a window with no available instance -- and a
    client that arrives in that window gets ``ERROR_PIPE_BUSY``, which is what the
    workstation saw.
    """

    name = "windows-named-pipe"

    def __init__(self, pipe_name: str, *, sddl: str | None = None) -> None:
        self.pipe_name = pipe_name
        self.sddl = sddl or winapi.DEFAULT_PIPE_SDDL
        # No descriptor list. RC2 kept every security descriptor here until shutdown, one
        # per pipe instance and therefore one per accepted connection, so connection churn
        # grew the trusted supervisor's memory without bound. The descriptor is now freed
        # inside create_pipe_instance the moment CreateNamedPipeW returns, which is the
        # last instant anything reads it.
        self._pending: Any | None = None
        self._created_any = False
        self._instances_created = 0
        self._last_error: dict[str, Any] | None = None

    # -- server ----------------------------------------------------------------

    def listen(self, backlog: int = 8) -> None:
        """Create the first instance now, so failures surface at startup.

        0.1.8 deferred every instance to ``accept()``, so a supervisor whose pipe could
        not be created at all still reported itself ready and only failed later, on a
        thread whose error nobody saw.
        """

        if not winapi.IS_WINDOWS:
            raise SupervisorUnavailableError("Named pipes are only available on Windows.")
        self._pending = self._create_instance()

    def _create_instance(self) -> Any:
        result = winapi.create_pipe_instance(
            self.pipe_name, self.sddl, first=not self._created_any
        )
        if not result.get("available"):
            self._last_error = result
            raise SupervisorUnavailableError(
                result.get("reason")
                or f"Could not create a pipe instance for {self.pipe_name}."
            )
        self._created_any = True
        self._instances_created += 1
        return result["handle"]

    def accept(self, timeout: float | None = None) -> Connection | None:
        """Wait for a client on the pending instance, then immediately open the next.

        Returns ``None`` on timeout, which is not an error: it is how the accept loop
        gets to check whether it has been asked to stop.
        """

        if self._pending is None:
            self._pending = self._create_instance()
        handle = self._pending

        timeout_ms = int((timeout if timeout is not None else 0.25) * 1000)
        outcome = winapi.connect_pipe_instance(handle, timeout_ms=max(1, timeout_ms))
        status = outcome.get("status")

        if status == "TIMEOUT":
            # Keep the same instance pending; it is still listening.
            return None
        if status != "CONNECTED":
            self._last_error = outcome
            winapi.close_pipe(handle, is_server=True)
            self._pending = None
            raise SupervisorUnavailableError(
                f"Accepting on {self.pipe_name} failed: {outcome.get('error')} "
                f"({outcome.get('code')})."
            )

        # A client has this instance now, so open the next one before handing it over.
        # The order matters: between these two statements the lane must never be without
        # a listener.
        self._pending = None
        try:
            self._pending = self._create_instance()
        except SupervisorUnavailableError:
            # Report it, but do not lose the connection that already succeeded. The
            # accept loop will try again on its next pass.
            pass
        return _PipeConnection(handle, is_server=True)

    # -- client ----------------------------------------------------------------

    def connect(self, timeout: float = 10.0) -> Connection:
        """Open a client end, honouring ``timeout``.

        0.1.8 accepted this argument and ignored it: one ``CreateFileW`` attempt, and
        ``ERROR_PIPE_BUSY`` -- which only means every instance is currently serving
        somebody -- was reported as the supervisor being unavailable.
        """

        result = winapi.connect_pipe_client(self.pipe_name, deadline_seconds=float(timeout))
        if not result.get("connected"):
            raise SupervisorUnavailableError(
                f"{result.get('reason')} Start the supervisor with "
                "'di-runtime supervisor serve'."
            )
        return _PipeConnection(result["handle"], is_server=False)

    def close(self) -> None:
        # Only the listening instance. Security descriptors are no longer this object's
        # concern: each is freed inside create_pipe_instance as soon as CreateNamedPipeW
        # has read it. Releasing them here meant holding one per instance for the life of
        # the supervisor, which made connection churn a memory cost on the trusted side.
        if self._pending is not None:
            winapi.close_pipe(self._pending, is_server=True)
            self._pending = None

    def describe(self) -> dict[str, Any]:
        return {
            "transport": self.name,
            "endpoint": self.pipe_name,
            "sddl": self.sddl,
            "access_control": "named pipe security descriptor",
            "restricts_local_accounts": True,
            "instances_created": self._instances_created,
            "listener_pending": self._pending is not None,
            "last_error": self._last_error,
            "verification_status": (
                "Every Win32 call goes through the typed winapi layer. Written against "
                "the documented API; not executed on Windows during this build. Run "
                "'tools/windows/Collect-DiEvidence.ps1' on Windows to produce evidence."
            ),
        }


# ---------------------------------------------------------------------------
# selection
# ---------------------------------------------------------------------------


def pipe_name_for(state_dir: Path, lane: str) -> str:
    digest = hashlib.sha256(str(Path(state_dir).resolve()).encode("utf-8")).hexdigest()[:16]
    return rf"\\.\pipe\di-supervisor-{digest}-{lane.lower()}"


def lane_transport(
    state_dir: Path,
    lane: Lane,
    *,
    runtime_sddl: str | None = None,
    operator_sddl: str | None = None,
) -> Any:
    """Build the endpoint for one lane.

    Two endpoints, with different access control. The operator endpoint's descriptor
    never includes the runtime account, which is what makes operator control
    unreachable from the individual regardless of any check in the code above it.
    """

    if win.IS_WINDOWS:
        if lane is Lane.OPERATOR:
            return NamedPipeTransport(
                pipe_name_for(state_dir, "operator"),
                sddl=operator_sddl or win.DEFAULT_PIPE_SDDL,
            )
        return NamedPipeTransport(
            pipe_name_for(state_dir, "runtime"), sddl=runtime_sddl
        )

    if not hasattr(socket, "AF_UNIX"):
        raise SupervisorUnavailableError(
            "This platform offers neither Windows named pipes nor Unix domain sockets, so no "
            "transport can restrict which local account reaches the supervisor."
        )
    filename = (
        OPERATOR_SOCKET_FILENAME if lane is Lane.OPERATOR else RUNTIME_SOCKET_FILENAME
    )
    return UnixSocketTransport(Path(state_dir) / "protected" / filename)


def default_transport(state_dir: Path, *, sddl: str | None = None) -> Any:
    """The runtime lane endpoint. Kept for callers that only speak to the runtime lane."""

    return lane_transport(state_dir, Lane.RUNTIME, runtime_sddl=sddl)
