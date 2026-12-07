"""A26 — the prototypes are declared on the libraries that are actually used.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The first real Windows run of this milestone got further than any before it — habitat,
protected installation, digest MATCH, `code identity: VERIFIED`, ACL applied, genesis,
supervisor preflight isolated — and then died here::

    File "...\\security\\resource_limits.py", line 636, in describe
      "supervisor_executable": self.process_provenance(os.getpid()),
    File "...\\security\\winapi.py", line 1705, in process_owner
      sid = process_sid(int(pid))
    File "...\\security\\winapi.py", line 530, in _sid_string_from_token
      if not advapi32.ConvertSidToStringSidW(sid_pointer, ctypes.byref(text)):
    ctypes.ArgumentError: argument 1: OverflowError: int too long to convert

Before either named pipe existed. **W019-RC7-P0-01.**

There were two defects, and the second one is the reason this file exists.

**The pointer crossed as an integer.** ``ctypes.cast(buffer, POINTER(c_void_p))[0]``
yields a Python ``int``. What then happens to it depends entirely on the declared
``argtypes``.

**And the argtypes were not there.** ``_declare()`` built its libraries with
``ctypes.WinDLL(...)`` — which returns a *new object every call* — declared every
prototype on those objects, and then, on every subsequent call, built fresh ones and
returned them undeclared::

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)   # a new object
    ...
    if _PROTOTYPES_DECLARED:
        return kernel32, advapi32, authz                        # ...with argtypes = None

So the module whose entire purpose is *"declare the signatures, because an undeclared
64-bit value is truncated and the bug that follows looks like a permissions problem"* was
running undeclared from its second call onwards. That is W018-13 — the original 0.1.8
workstation defect — living inside the file written to prevent W018-13.

**Why six audits and 510 green tests said nothing.** Every one of these calls is
``IS_WINDOWS``-gated, so on Linux ``_declare()`` returns ``None`` and none of it runs.
The Win32 discipline test that exists reads the *source* for undeclared ``ctypes.windll``
use; it cannot see that a correctly-written declaration is applied to a discarded object.

The property is not Windows-specific, though — it is about object identity and attribute
lifetime, and that is checkable anywhere. These tests substitute fake libraries for the
real ones and ask the questions the platform gate hid: are the declared objects the ones
handed back, and does a second call hand back the same ones?
"""

from __future__ import annotations

import ctypes
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from di_runtime.security import winapi


class FakeFunction:
    """A stand-in for a ctypes foreign function: remembers what was declared on it."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.argtypes = None
        self.restype = None

    def __call__(self, *args, **kwargs):  # pragma: no cover - never invoked here
        raise AssertionError(f"{self.name} was called during declaration")


class FakeLibrary:
    """A stand-in for ``ctypes.WinDLL``, with ctypes' actual caching behaviour.

    The point of the fake is this: ctypes caches a foreign function **on the library
    object**, and ``ctypes.WinDLL("kernel32")`` is a constructor, not a lookup. Two calls
    give two objects, and ``argtypes`` set on one is invisible to the other. Verified
    against real ``ctypes`` in ``TheCtypesBehaviourThisRestsOnTests`` below, so the fake
    cannot drift into being kinder than the thing it imitates.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        self._functions: dict[str, FakeFunction] = {}

    def __getattr__(self, item: str) -> FakeFunction:
        if item.startswith("_"):
            raise AttributeError(item)
        return self._functions.setdefault(item, FakeFunction(item))

    def declared(self) -> list[str]:
        return sorted(
            name for name, fn in self._functions.items() if fn.argtypes is not None
        )


class DeclaredLibrariesAreTheOnesReturnedTests(unittest.TestCase):
    """W019-RC7-P0-01, second half. Executed on this platform, not described."""

    def setUp(self) -> None:
        self.made: list[tuple[FakeLibrary, FakeLibrary, FakeLibrary]] = []

        def fake_loader():
            trio = (FakeLibrary("kernel32"), FakeLibrary("advapi32"), FakeLibrary("authz"))
            self.made.append(trio)
            return trio

        self._saved = (winapi.IS_WINDOWS, winapi._load_libraries, winapi._LIBRARIES,
                       winapi._PROTOTYPES_DECLARED)
        winapi.IS_WINDOWS = True
        winapi._load_libraries = fake_loader
        winapi._LIBRARIES = None
        winapi._PROTOTYPES_DECLARED = False

    def tearDown(self) -> None:
        (winapi.IS_WINDOWS, winapi._load_libraries, winapi._LIBRARIES,
         winapi._PROTOTYPES_DECLARED) = self._saved

    def test_the_prototypes_land_on_the_libraries_that_are_returned(self) -> None:
        """The defect, stated as the thing that must be true.

        RC7 declared onto ``self.made[0]`` and returned a fresh, undeclared trio.
        """

        kernel32, advapi32, _ = winapi._declare()
        self.assertTrue(
            kernel32.declared(),
            "The returned kernel32 has no argtypes on anything. Every Win32 call through "
            "it converts its arguments by ctypes' default rules, which is exactly the "
            "64-bit truncation this module exists to prevent.",
        )
        self.assertIn("CloseHandle", kernel32.declared())
        self.assertIn("ConvertSidToStringSidW", advapi32.declared())

    def test_the_second_call_returns_the_same_declared_libraries(self) -> None:
        """The exact shape of the failure: the first caller was fine, the rest were not."""

        first = winapi._declare()
        second = winapi._declare()
        self.assertIs(first[0], second[0])
        self.assertIs(first[1], second[1])
        self.assertEqual(
            len(self.made), 1,
            f"The libraries were loaded {len(self.made)} times. Each load produces new "
            "objects, and only the first was ever declared.",
        )
        self.assertIn("ConvertSidToStringSidW", second[1].declared())

    def test_every_function_the_module_calls_is_declared_somewhere(self) -> None:
        """A prototype nobody declared is a call ctypes marshals by guessing.

        Every ``kernel32.X(...)`` in the module must have a matching
        ``kernel32.X.argtypes = ...`` somewhere in it. Three functions --
        ``CreateToolhelp32Snapshot``, ``Thread32First``, ``Thread32Next`` -- are declared
        inside the function that uses them rather than in ``_declare()``. That is fine
        now that ``_declare()`` keeps its libraries: the declaration lands on the same
        cached object the call goes through. It was also fine before, by accident,
        because it happened immediately before the call on that call's own object. This
        checks the property rather than the location.
        """

        import re

        source = Path(winapi.__file__).read_text(encoding="utf-8")
        body = "\n".join(
            line for line in source.splitlines() if not line.lstrip().startswith("#")
        )
        pattern = r"\b(?:kernel32|advapi32|authz)\.([A-Z][A-Za-z0-9]+)"
        called = set(re.findall(pattern + r"\(", body))
        declared = set(re.findall(pattern + r"\.argtypes\s*=", body))

        missing = sorted(called - declared)
        self.assertEqual(
            missing, [],
            f"These Win32 functions are called but never declared: {missing}. ctypes "
            "marshals their arguments and return values by guessing, and on 64-bit "
            "Windows a guessed HANDLE comes back truncated and sign-extended -- which is "
            "W018-13, the defect that started this milestone.",
        )

    def test_every_declared_function_also_has_a_return_type(self) -> None:
        """``restype`` is the half that truncates a 64-bit HANDLE into a 32-bit int."""

        import re

        source = Path(winapi.__file__).read_text(encoding="utf-8")
        body = "\n".join(
            line for line in source.splitlines() if not line.lstrip().startswith("#")
        )
        pattern = r"\b(?:kernel32|advapi32|authz)\.([A-Z][A-Za-z0-9]+)"
        with_args = set(re.findall(pattern + r"\.argtypes\s*=", body))
        with_return = set(re.findall(pattern + r"\.restype\s*=", body))
        self.assertEqual(
            sorted(with_args - with_return), [],
            "These have argtypes and no restype, so ctypes assumes they return a 32-bit "
            "C int. For anything returning a HANDLE that is the 0.1.8 defect.",
        )


class TheCtypesBehaviourThisRestsOnTests(unittest.TestCase):
    """The premise, executed against real ctypes rather than assumed.

    If any of this stops being true, the fake above is lying and these tests are theatre.
    """

    def test_a_second_library_object_does_not_share_argtypes(self) -> None:
        first = ctypes.CDLL(None)
        first.strlen.argtypes = [ctypes.c_void_p]
        second = ctypes.CDLL(None)
        self.assertIsNot(first, second)
        self.assertEqual(first.strlen.argtypes, [ctypes.c_void_p])
        self.assertIsNone(
            second.strlen.argtypes,
            "A freshly constructed library object inherited argtypes from another. If "
            "that is now true, the RC7 defect could not have happened and this file can "
            "be reconsidered.",
        )

    def test_an_undeclared_argument_is_converted_by_guessing(self) -> None:
        """And the guess is what produced the workstation's exact message.

        ``ArgumentError: argument 1: OverflowError: int too long to convert`` is ctypes'
        undeclared-argument path failing to fit an integer into the C type it chose. The
        value that triggers it differs by platform — ``long`` is 64-bit here and 32-bit on
        Windows — which is precisely why Linux never saw it.
        """

        libc = ctypes.CDLL(None)
        with self.assertRaises(ctypes.ArgumentError) as caught:
            libc.abs(1 << 70)
        self.assertIn("too long to convert", str(caught.exception))


class TheSidNeverCrossesAsAnIntegerTests(unittest.TestCase):
    """W019-RC7-P0-01, first half. The layout is modelled, not indexed."""

    def test_the_token_user_structure_keeps_the_sid_pointer_typed(self) -> None:
        structure = winapi._token_user_structure()
        field = dict(structure._fields_)["User"]
        members = dict(field._fields_)
        self.assertIs(
            members["Sid"], ctypes.c_void_p,
            "TOKEN_USER.User.Sid is not pointer-typed, so reading it yields a number and "
            "the number is what crosses the FFI boundary.",
        )
        # The layout the Win32 header describes, checked rather than trusted.
        self.assertEqual(field.Sid.offset, 0)

    def test_the_extraction_yields_a_pointer_object_not_an_int(self) -> None:
        """Indexing a POINTER(c_void_p) gives an int; ``.contents`` of a struct does not."""

        buffer = ctypes.create_string_buffer(ctypes.sizeof(ctypes.c_void_p) * 2)
        ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0] = 0x1A2B3C4D5E0

        indexed = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        self.assertIsInstance(
            indexed, int,
            "The premise of the finding no longer holds; the old code would have been "
            "safe and this test can be relaxed.",
        )

        structure = winapi._token_user_structure()
        token_user = ctypes.cast(buffer, ctypes.POINTER(structure)).contents
        wrapped = ctypes.c_void_p(token_user.User.Sid)
        self.assertIsInstance(wrapped, ctypes.c_void_p)
        self.assertEqual(wrapped.value, 0x1A2B3C4D5E0)

    def test_the_source_no_longer_indexes_a_void_pointer_array(self) -> None:
        source = Path(winapi.__file__).read_text(encoding="utf-8")
        body = "\n".join(
            line for line in source.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertNotIn(
            "ctypes.POINTER(ctypes.c_void_p))[0]", body,
            "A pointer is being read out of a buffer as an integer again.",
        )

    def test_the_freed_string_is_cast_to_the_declared_type(self) -> None:
        """``LocalFree`` takes an ``HLOCAL``; handing it an ``LPWSTR`` is a second error."""

        source = Path(winapi.__file__).read_text(encoding="utf-8")
        self.assertIn("kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))", source)


class AProvenanceFailureDoesNotStopTheSupervisorTests(unittest.TestCase):
    """The consequence, which mattered more than the cause.

    An operator whose supervisor will not start has no control lane at all. A provenance
    field that cannot be filled in is INCONCLUSIVE to the collector, so the run still
    cannot be certified — but the trusted process is there to be talked to.
    """

    def test_describe_survives_a_win32_call_that_raises(self) -> None:
        from di_runtime.security.resource_limits import ResourceLimiter

        limiter = ResourceLimiter()

        def explode(*_args, **_kwargs):
            raise ctypes.ArgumentError("argument 1: OverflowError: int too long to convert")

        limiter.process_provenance = explode  # type: ignore[assignment]
        report = limiter.describe()

        self.assertFalse(report["supervisor_executable"]["available"])
        self.assertEqual(report["supervisor_executable"]["error_class"], "ArgumentError")
        self.assertIn("too long to convert", report["supervisor_executable"]["reason"])
        # Enforcement is untouched: the fields the production gate refuses on are still
        # the real ones, not a reassuring default.
        self.assertIn("container_ready", report)
        self.assertIn("preparation_errors", report)

    def test_process_owner_reports_a_marshalling_failure_rather_than_raising(self) -> None:
        saved = (winapi.IS_WINDOWS, winapi.process_sid)
        try:
            winapi.IS_WINDOWS = True

            def explode(_pid):
                raise ctypes.ArgumentError("argument 1: OverflowError: int too long to convert")

            winapi.process_sid = explode
            answer = winapi.process_owner(4321)
        finally:
            winapi.IS_WINDOWS, winapi.process_sid = saved

        self.assertFalse(answer["available"])
        self.assertEqual(answer["error_class"], "ArgumentError")
        self.assertEqual(answer["pid"], 4321)
        self.assertNotIn("sid", answer, "A failed lookup must not carry an owner.")


if __name__ == "__main__":
    unittest.main()
