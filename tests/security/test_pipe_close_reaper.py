"""One thread closes every pipe, and it closes the handle it flushed.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The Win32 calls in :class:`PipeCloseReaper` have never run. What *can* be established off
Windows is the part that was actually wrong, and it was not the API surface:

* RC1 spawned a helper thread per close. Under the connection flood the runtime lane now
  caps, every close leaked another thread blocked in ``FlushFileBuffers`` forever -- the
  bound on connections undone by the closes.
* Worse, the abandoned helper still held the handle when the caller went on to close it.
  Windows recycles handle values, so that thread could later flush whatever inherited the
  number. Not a leak: a wrong-target operation, the same shape as the truncated HANDLE in
  W018-13.

Both are structural, so both are testable against a fake kernel32 that records the order
and the thread of every call. The tests below construct a peer that never drains and then
observe what the reaper does, rather than asserting that it intends to do it.
"""

from __future__ import annotations

import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.security.winapi import PipeCloseReaper


class FakeKernel32:
    """Records every call with the thread that made it, and can wedge a flush."""

    def __init__(self, *, wedge: set[int] | None = None) -> None:
        self.calls: list[tuple[str, int, str]] = []
        self.wedge = wedge or set()
        self.released = threading.Event()
        self.lock = threading.Lock()
        self.next_thread_id = 4242
        self.cancelled = threading.Event()

    def _record(self, name: str, handle: int) -> None:
        with self.lock:
            self.calls.append((name, int(handle), threading.current_thread().name))

    def GetCurrentThreadId(self) -> int:  # noqa: N802 - the Win32 name is the point
        return self.next_thread_id

    def FlushFileBuffers(self, handle) -> int:  # noqa: N802
        self._record("flush", handle)
        if int(handle) in self.wedge:
            # A peer that will not read. Only a cancellation gets this call back.
            self.released.wait(timeout=30)
        return 1

    def DisconnectNamedPipe(self, handle) -> int:  # noqa: N802
        self._record("disconnect", handle)
        return 1

    def CloseHandle(self, handle) -> int:  # noqa: N802
        self._record("close", handle)
        return 1

    def OpenThread(self, access, inherit, thread_id):  # noqa: N802
        return 0x1234

    def CancelSynchronousIo(self, thread) -> int:  # noqa: N802
        self._record("cancel", 0)
        self.cancelled.set()
        # The blocked FlushFileBuffers returns, as ERROR_OPERATION_ABORTED would.
        self.released.set()
        return 1

    # -- helpers ---------------------------------------------------------------

    def names_for(self, handle: int) -> list[str]:
        with self.lock:
            return [name for name, target, _ in self.calls if target == handle]

    def threads_for(self, handle: int) -> set[str]:
        with self.lock:
            return {thread for _, target, thread in self.calls if target == handle}

    def wait_for(self, name: str, handle: int, timeout: float = 10.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if name in self.names_for(handle):
                return True
            time.sleep(0.01)
        return False


class ThreadCountIsBoundedTests(unittest.TestCase):
    def test_two_hundred_closes_do_not_create_two_hundred_threads(self) -> None:
        """The RC1 shape: one helper thread per close, none of them ever exiting."""

        kernel = FakeKernel32()
        reaper = PipeCloseReaper(kernel, flush_timeout_ms=50)

        before = threading.active_count()
        for handle in range(1, 201):
            reaper.close_server_end(handle)
        self.assertTrue(kernel.wait_for("close", 200), "The reaper never drained the queue.")
        after = threading.active_count()

        # Two: the worker and the watchdog. Slack for whatever else the runner is doing.
        self.assertLess(
            after - before,
            8,
            f"200 closes added {after - before} threads. The reaper is meant to be a "
            "fixed pair regardless of connection count -- a thread per close is what "
            "made the connection cap meaningless in RC1.",
        )
        self.assertEqual(reaper.stats()["queued"], 200)

    def test_every_handle_is_flushed_disconnected_and_closed_in_that_order(self) -> None:
        kernel = FakeKernel32()
        reaper = PipeCloseReaper(kernel, flush_timeout_ms=50)
        for handle in (11, 12, 13):
            reaper.close_server_end(handle)
        for handle in (11, 12, 13):
            self.assertTrue(kernel.wait_for("close", handle))
            self.assertEqual(kernel.names_for(handle), ["flush", "disconnect", "close"])


class TheFlushingThreadIsTheClosingThreadTests(unittest.TestCase):
    """The use-after-close, asserted directly."""

    def test_a_wedged_flush_never_has_its_handle_closed_underneath_it(self) -> None:
        # The grace period is long here on purpose: the property under test is what
        # happens *while* a flush is in flight, so the window has to be wide enough to
        # observe. A short one would let the watchdog fire before the assertion ran, and
        # the test would pass without ever having looked at the state it names.
        kernel = FakeKernel32(wedge={99})
        reaper = PipeCloseReaper(kernel, flush_timeout_ms=2_000)

        reaper.close_server_end(99)
        self.assertTrue(kernel.wait_for("flush", 99), "The flush never started.")

        # While the flush is stuck, nothing may close that handle. RC1 closed it here,
        # from the caller, leaving the abandoned helper holding a number Windows was free
        # to hand to something else.
        time.sleep(0.5)
        self.assertNotIn(
            "close",
            kernel.names_for(99),
            "The handle was closed while a flush on it was still in flight.",
        )

        # The watchdog interrupts the call instead, and the same thread finishes it.
        self.assertTrue(kernel.cancelled.wait(timeout=10), "The watchdog never interrupted.")
        self.assertTrue(kernel.wait_for("close", 99))
        self.assertEqual(kernel.names_for(99), ["flush", "disconnect", "close"])
        self.assertEqual(
            len(kernel.threads_for(99)),
            1,
            "Flush and close ran on different threads, which is the race this fixes.",
        )

    def test_a_wedged_peer_does_not_block_the_next_close_forever(self) -> None:
        """Bounded, not merely ordered."""

        kernel = FakeKernel32(wedge={7})
        reaper = PipeCloseReaper(kernel, flush_timeout_ms=100)
        reaper.close_server_end(7)
        reaper.close_server_end(8)

        self.assertTrue(
            kernel.wait_for("close", 8, timeout=15),
            "A single unresponsive peer stalled every close behind it.",
        )
        self.assertGreaterEqual(reaper.stats()["cancelled"], 1)


class TheQueueIsBoundedTests(unittest.TestCase):
    def test_past_the_queue_the_handle_is_still_closed(self) -> None:
        """Dropping the flush is acceptable. Dropping the handle is not."""

        kernel = FakeKernel32(wedge=set(range(1, 5000)))
        reaper = PipeCloseReaper(kernel, flush_timeout_ms=100_000)

        results = [reaper.close_server_end(handle) for handle in range(1, PipeCloseReaper.MAX_PENDING + 60)]
        overflowed = [r for r in results if not r["queued"]]
        self.assertTrue(
            overflowed,
            "The queue never filled, so this test proved nothing about its bound.",
        )
        for result in overflowed:
            self.assertIn("closed either way", result["note"])
        self.assertEqual(reaper.stats()["skipped_queue_full"], len(overflowed))

    def test_an_overflowed_close_still_disconnects_and_closes(self) -> None:
        kernel = FakeKernel32(wedge=set(range(1, 5000)))
        reaper = PipeCloseReaper(kernel, flush_timeout_ms=100_000)
        dropped: list[int] = []
        for handle in range(1, PipeCloseReaper.MAX_PENDING + 60):
            if not reaper.close_server_end(handle)["queued"]:
                dropped.append(handle)
        self.assertTrue(dropped)
        for handle in dropped:
            self.assertEqual(kernel.names_for(handle), ["disconnect", "close"])


if __name__ == "__main__":
    unittest.main()
