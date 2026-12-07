"""Win32 calls go through the typed layer, and nothing else calls kernel32.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The rule and why it exists
--------------------------
``ctypes`` defaults an undeclared return type to ``c_int`` -- 32 bits, signed. A Win32
``HANDLE`` on a 64-bit system is a pointer. Call ``CreateNamedPipeW`` without a declared
``restype`` and the handle you get back is the low half of the real one, sign-extended.
The call reports success. Every later use of that handle addresses something else, and
the failure surfaces somewhere unrelated, looking like a permissions problem.

``security/winapi.py`` exists precisely to stop this, and in 0.1.8 the named-pipe
transport called ``ctypes.windll.kernel32`` directly anyway. The 0.1.8 workstation run
could not open either lane: ``ERROR_PIPE_BUSY`` on the client, ``WaitNamedPipe`` timing
out on both. The audit named the untyped calls as the root-cause candidate, and that
matches both error codes.

These tests run on every platform, because the point is to catch the *code* before it
reaches Windows -- which is the only place the bug can be observed and the one place this
build cannot run.
"""

from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

SRC = Path(__file__).resolve().parents[2] / "src" / "di_runtime"

#: Only this module may load a Win32 library. Everything else goes through it.
WIN32_GATEWAY = SRC / "security" / "winapi.py"


def _python_sources() -> list[Path]:
    return [p for p in SRC.rglob("*.py") if "__pycache__" not in p.parts]


class OnlyTheGatewayTouchesWin32Tests(unittest.TestCase):
    @staticmethod
    def _win32_loads(path: Path) -> list[int]:
        """Line numbers where this module actually loads a Win32 library.

        Parsed rather than grepped. A docstring is free to name the mistake -- several do,
        because the mistake is worth explaining -- and a text search cannot tell prose
        from a statement. The AST can: a string constant is not an attribute access.
        """

        tree = ast.parse(path.read_text(encoding="utf-8"))
        found: list[int] = []
        for node in ast.walk(tree):
            # ctypes.windll.<lib>
            if isinstance(node, ast.Attribute) and node.attr == "windll":
                if isinstance(node.value, ast.Name) and node.value.id == "ctypes":
                    found.append(node.lineno)
            # ctypes.WinDLL(...)
            if isinstance(node, ast.Attribute) and node.attr == "WinDLL":
                if isinstance(node.value, ast.Name) and node.value.id == "ctypes":
                    found.append(node.lineno)
        return sorted(set(found))

    def test_no_module_but_winapi_loads_a_win32_library(self) -> None:
        """One place declares the prototypes, so there is no second place to get wrong."""

        offenders = {
            str(path.relative_to(SRC)): lines
            for path in _python_sources()
            if path != WIN32_GATEWAY and (lines := self._win32_loads(path))
        }
        self.assertEqual(
            offenders,
            {},
            "These modules load a Win32 library directly instead of going through "
            f"security/winapi.py: {offenders}",
        )

    def test_the_transport_makes_no_direct_win32_call(self) -> None:
        """Named after the module that broke it, so the regression has a home."""

        lines = self._win32_loads(SRC / "supervisor" / "transport.py")
        self.assertEqual(lines, [], f"transport.py calls kernel32 directly at lines {lines}")

    def test_timebase_makes_no_direct_win32_call(self) -> None:
        """GetTickCount64 returns ULONGLONG; untyped it truncates and wraps at 24.85 days.

        A boot id derived from a wrapped uptime differs across one boot, which defeats the
        same-boot monotonic comparison writer fencing depends on. Found by the test above
        rather than by review, in a module nobody had looked at.
        """

        lines = self._win32_loads(SRC / "timebase.py")
        self.assertEqual(lines, [], f"timebase.py calls kernel32 directly at lines {lines}")


class EveryDeclaredCallHasATypedPrototypeTests(unittest.TestCase):
    """Every kernel32/advapi32/authz function used must have argtypes and restype set."""

    def _declared_names(self) -> set[str]:
        source = WIN32_GATEWAY.read_text(encoding="utf-8")
        return set(re.findall(r"(?:kernel32|advapi32|authz)\.(\w+)\.restype", source))

    def _called_names(self) -> set[str]:
        source = WIN32_GATEWAY.read_text(encoding="utf-8")
        tree = ast.parse(source)
        called: set[str] = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
                continue
            if func.value.id in ("kernel32", "advapi32", "authz"):
                called.add(func.attr)
        return called

    def test_every_called_win32_function_declares_its_return_type(self) -> None:
        called = self._called_names()
        declared = self._declared_names()

        # Declared inside a function body rather than in _declare(); still typed, just
        # locally. Collected separately so the check stays honest about where they are.
        source = WIN32_GATEWAY.read_text(encoding="utf-8")
        locally_typed = set(re.findall(r"kernel32\.(\w+)\.restype\s*=", source))

        undeclared = sorted(called - declared - locally_typed - {"GetLastError"})
        self.assertEqual(
            undeclared,
            [],
            "These Win32 functions are called without a declared restype. On 64-bit "
            f"Windows a returned HANDLE would be truncated: {undeclared}",
        )

    def test_every_called_win32_function_declares_its_argument_types(self) -> None:
        source = WIN32_GATEWAY.read_text(encoding="utf-8")
        declared = set(re.findall(r"(?:kernel32|advapi32|authz)\.(\w+)\.argtypes", source))
        undeclared = sorted(self._called_names() - declared - {"GetLastError"})
        self.assertEqual(
            undeclared,
            [],
            "These Win32 functions are called without declared argtypes, so a pointer "
            f"argument passed as a Python int would be truncated: {undeclared}",
        )

    def test_the_libraries_are_loaded_with_use_last_error(self) -> None:
        """Otherwise ``ctypes.get_last_error()`` reports something unrelated."""

        source = WIN32_GATEWAY.read_text(encoding="utf-8")
        for library in ("kernel32", "advapi32", "authz"):
            self.assertIn(
                f'ctypes.WinDLL("{library}", use_last_error=True)',
                source,
                f"{library} must be loaded with use_last_error=True.",
            )


class ErrorCodesSurviveTests(unittest.TestCase):
    """The workstation could diagnose the failure because the numbers survived."""

    def test_the_codes_the_workstation_saw_are_named(self) -> None:
        from di_runtime.security import winapi

        self.assertEqual(winapi.error_name(231), "ERROR_PIPE_BUSY")
        self.assertEqual(winapi.error_name(121), "ERROR_SEM_TIMEOUT")
        self.assertEqual(winapi.error_name(5), "ERROR_ACCESS_DENIED")

    def test_an_unknown_code_is_reported_rather_than_swallowed(self) -> None:
        from di_runtime.security import winapi

        self.assertEqual(winapi.error_name(4242), "WIN32_ERROR_4242")


class PipeNamingIsSingleSourcedTests(unittest.TestCase):
    """The evidence collector must probe the pipes the server actually creates.

    0.1.8's collector used hardcoded names while the runtime derives them from a hash of
    the state directory, so "the runtime cannot reach the operator pipe" passed because
    the pipe it tried did not exist. A boundary that passes for the wrong reason is worse
    than one that fails.
    """

    def test_pipe_names_are_derived_from_the_state_directory(self) -> None:
        from di_runtime.supervisor.transport import pipe_name_for

        one = pipe_name_for(Path("/tmp/alpha"), "runtime")
        two = pipe_name_for(Path("/tmp/beta"), "runtime")
        self.assertNotEqual(one, two, "Two individuals must not share an endpoint.")
        self.assertNotEqual(
            pipe_name_for(Path("/tmp/alpha"), "runtime"),
            pipe_name_for(Path("/tmp/alpha"), "operator"),
        )
        self.assertTrue(one.startswith(r"\\.\pipe\di-supervisor-"))

    def test_the_collector_does_not_hardcode_a_pipe_name(self) -> None:
        collector = (
            Path(__file__).resolve().parents[2] / "tools" / "windows" / "Collect-DiEvidence.ps1"
        )
        text = collector.read_text(encoding="utf-8")
        for line in text.splitlines():
            if "NamedPipeClientStream" in line:
                self.assertNotIn(
                    "'di-supervisor-",
                    line,
                    "The collector must take endpoint names from 'supervisor describe', "
                    "not from a literal.",
                )
        self.assertIn("supervisor describe", text)


if __name__ == "__main__":
    unittest.main()
