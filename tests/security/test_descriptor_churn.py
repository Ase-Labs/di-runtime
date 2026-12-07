"""A15 — Descriptor churn. Creating pipe instances must not accumulate memory.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The attack
----------
The runtime opens and closes connections in a loop. It does not need to hold them, so the
per-lane connection cap from A12 never engages: at any instant only one connection exists.

RC2 created a fresh pipe instance for every accepted connection — correct, and the fix for
W018-11/12 — and kept each instance's ``LocalAlloc`` security descriptor in a list until
the supervisor shut down. So the loop above grew the **trusted supervisor's** memory
without bound, driven entirely by the process the boundary exists to contain. A12 bounded
concurrency; nothing bounded churn, and churn is cheaper for the attacker.

The correction is where the descriptor is freed rather than whether: ``CreateNamedPipeW``
reads it during the call and the kernel keeps its own copy in the pipe object, so nothing
after that call needs the memory. It is released inside ``create_pipe_instance`` on every
path, success or failure.

What this file establishes, and what it does not
------------------------------------------------
The Win32 calls have never run. What is checked here is the **lifetime discipline**: that
allocation and release are paired, that the pairing holds across thousands of creations,
that a failed creation frees too, and that no freed pointer is handed back to a caller who
might use it. Those are the properties that were wrong, and they are structural.

Whether ``LocalFree`` on that pointer is correct on Windows is not established here.
``tests/unit/test_win32_discipline.py`` covers the prototype; only the workstation can
cover the behaviour.
"""

from __future__ import annotations

import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.security import winapi


class FakeKernel32:
    """Counts allocations and frees, and can fail creation on demand."""

    INVALID = 0xFFFFFFFFFFFFFFFF

    def __init__(self, *, fail_after: int | None = None) -> None:
        self.created = 0
        self.freed: list[int] = []
        self.fail_after = fail_after
        self.lock = threading.Lock()
        self.next_handle = 1000
        self.last_error = 0

    def CreateNamedPipeW(self, *args):  # noqa: N802 - the Win32 name is the point
        with self.lock:
            self.created += 1
            if self.fail_after is not None and self.created > self.fail_after:
                self.last_error = 231  # ERROR_PIPE_BUSY
                return self.INVALID
            self.next_handle += 1
            return self.next_handle

    def LocalFree(self, pointer):  # noqa: N802
        # A c_void_p arrives here, not an int -- which is exactly what LocalFree is given
        # in production too.
        value = getattr(pointer, "value", pointer)
        with self.lock:
            self.freed.append(int(value or 0))
        return 0


class FakeAdvapi32:
    def __init__(self) -> None:
        self.next_descriptor = 5000

    def ConvertStringSecurityDescriptorToSecurityDescriptorW(  # noqa: N802
        self, sddl, revision, out, size
    ):
        self.next_descriptor += 1
        out._obj.value = self.next_descriptor
        return 1


class DescriptorLifetimeTests(unittest.TestCase):
    """Allocation and release are paired, whatever happens."""

    def setUp(self) -> None:
        self.kernel = FakeKernel32()
        self.advapi = FakeAdvapi32()
        self._declare = winapi._declare
        self._last_error = None
        winapi._declare = lambda: (self.kernel, self.advapi, None)

        import ctypes

        # ctypes.get_last_error exists only on Windows, so it is injected rather than
        # replaced. In production this code is unreachable off Windows because _declare()
        # returns None there; here the fake makes it reachable on purpose.
        self._had_get_last_error = hasattr(ctypes, "get_last_error")
        self._get_last_error = getattr(ctypes, "get_last_error", None)
        ctypes.get_last_error = lambda: self.kernel.last_error
        self.baseline = winapi.descriptor_accounting()["outstanding"]

    def tearDown(self) -> None:
        import ctypes

        winapi._declare = self._declare
        if self._had_get_last_error:
            ctypes.get_last_error = self._get_last_error
        else:
            del ctypes.get_last_error

    def create(self, count: int) -> list[dict]:
        return [
            winapi.create_pipe_instance("\\\\.\\pipe\\di-test", "D:P", first=(index == 0))
            for index in range(count)
        ]

    def test_two_thousand_instances_leave_nothing_outstanding(self) -> None:
        """The churn attack, run."""

        results = self.create(2000)
        self.assertTrue(all(result["available"] for result in results))

        outstanding = winapi.descriptor_accounting()["outstanding"] - self.baseline
        self.assertEqual(
            outstanding,
            0,
            f"{outstanding} security descriptors are still held after 2000 pipe "
            "instances. Connection churn would grow the trusted supervisor's memory "
            "without bound, and the cap on concurrent connections does not touch it.",
        )
        self.assertEqual(len(self.kernel.freed), 2000)

    def test_a_failed_creation_frees_too(self) -> None:
        """The path RC1 got right and which must not regress while fixing the other."""

        self.kernel.fail_after = 3
        results = self.create(20)
        failed = [result for result in results if not result["available"]]
        self.assertEqual(len(failed), 17, "The fake never failed; this proved nothing.")
        self.assertEqual(failed[0]["error"], "ERROR_PIPE_BUSY")

        outstanding = winapi.descriptor_accounting()["outstanding"] - self.baseline
        self.assertEqual(outstanding, 0, "A failed creation leaked its descriptor.")
        self.assertEqual(len(self.kernel.freed), 20)

    def test_the_descriptor_is_never_handed_back(self) -> None:
        """A freed pointer returned to a caller invites a use-after-free."""

        result = self.create(1)[0]
        self.assertNotIn(
            "descriptor",
            result,
            "create_pipe_instance still returns the descriptor it has already freed.",
        )
        self.assertTrue(result["descriptor_released"])

    def test_the_free_happens_before_the_call_returns(self) -> None:
        """Not on a later close, and not on a list drained at shutdown."""

        before = len(self.kernel.freed)
        self.create(1)
        self.assertEqual(
            len(self.kernel.freed) - before,
            1,
            "The descriptor outlived create_pipe_instance, which is what made churn a "
            "resource attack in RC2.",
        )

    def test_concurrent_creation_still_balances(self) -> None:
        """Instances are created from accept threads on two lanes at once."""

        errors: list[BaseException] = []

        def worker() -> None:
            try:
                self.create(200)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)

        self.assertEqual(errors, [])
        outstanding = winapi.descriptor_accounting()["outstanding"] - self.baseline
        self.assertEqual(outstanding, 0)
        self.assertEqual(len(self.kernel.freed), 800)


class TheTransportKeepsNoDescriptorsTests(unittest.TestCase):
    """The other half: the caller must not have a place to accumulate them."""

    def test_the_named_pipe_transport_has_no_descriptor_list(self) -> None:
        from di_runtime.supervisor.transport import NamedPipeTransport

        transport = NamedPipeTransport("\\\\.\\pipe\\di-test")
        self.assertFalse(
            hasattr(transport, "_descriptors"),
            "The transport still keeps a descriptor list. Freeing inside "
            "create_pipe_instance is only half the fix if the caller retains them too.",
        )

    def test_the_source_no_longer_appends_descriptors(self) -> None:
        """A structural check, because the list is what made this unbounded."""

        source = (
            Path(__file__).resolve().parents[2]
            / "src"
            / "di_runtime"
            / "supervisor"
            / "transport.py"
        ).read_text(encoding="utf-8")
        code = "\n".join(
            line for line in source.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertNotIn("_descriptors", code)


if __name__ == "__main__":
    unittest.main()
