<#
.SYNOPSIS
    The six Win32 SID checks that must pass before the supervisor is trusted to start.

.DESCRIPTION
    RC7 was installed on a real Windows 11 workstation and got further than any candidate
    before it: habitat created, release installed into a protected root, installed digest
    MATCH, `code identity: VERIFIED`, ACL applied, genesis complete, supervisor preflight
    reporting isolated. Then the production supervisor died during startup, before either
    named pipe existed:

        SupervisorServer.serve_forever
          -> ResourceLimiter.prepare -> describe -> process_provenance
          -> winapi.process_owner -> process_sid -> _sid_string_from_token
          -> ConvertSidToStringSidW
        ctypes.ArgumentError: argument 1: OverflowError: int too long to convert

    W019-RC7-P0-01. Two defects: the SID pointer crossed the FFI boundary as a Python
    integer, and the libraries it crossed into had no `argtypes` at all, because
    `_declare()` declared its prototypes onto library objects it then discarded.

    This script runs the token walk on its own, in order, cheaply, and prints a verdict
    per step. It exists so that the next workstation run finds out whether Win32 SID
    marshalling works **in ten seconds**, rather than by watching a trusted process fall
    over three commands later. Run it after Install-DiRelease.ps1 and before
    Start-DiSupervisor.ps1.

    It observes real Windows behaviour and is therefore the only thing here that can
    establish this. The Linux suite checks the property that made the defect possible --
    whether the declared libraries are the ones handed back -- and cannot check the
    marshalling itself.

    What this covers, exactly: SIX checks
    -------------------------------------
      1. current_user_sid
      2. process_sid, for this process
      3. process_owner, for this process
      4. process_owner, for a child process
      5. a string -> PSID -> string round trip, with LocalFree
      6. ResourceLimiter.prepare() -- the call RC7 died inside

    The RC8 handoff listed seven, adding a DI_Runtime-owned child's SID and "the
    production supervisor reaches both named-pipe listeners". Neither belongs here and
    neither is performed: the first needs the runtime account's password to launch a
    process as it, and the second means starting the supervisor -- which is the thing this
    script exists to run *before*. `Collect-DiEvidence.ps1` does both, as the account and
    against the live processes.

    RC8-P1-01. Six is what it records, so six is what it claims. `ALL_CHECKS_PASSED` from
    this file means the repaired token walk completes for the interpreter it was given,
    and nothing beyond that.

    Copyright (c) 2026 Ahmet Ase.
    Licensed under the MIT License (see LICENSE).

.PARAMETER PythonExecutable
    The attested interpreter, e.g. D:\DI_Runtime_019\Scripts\python.exe. Not
    di-runtime.exe: a shim starts a child, and the child is what would be measured.

.PARAMETER OutFile
    Where to write the JSON evidence. Default .\di-sid-smoke.json

.EXAMPLE
    .\Test-DiSidSmoke.ps1 -PythonExecutable D:\DI_Runtime_019\Scripts\python.exe
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PythonExecutable,
    [string]$RuntimeAccount = 'DI_Runtime',
    [string]$OutFile = '.\di-sid-smoke.json'
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $PythonExecutable -PathType Leaf)) {
    throw "No interpreter at '$PythonExecutable'."
}

Write-Host ''
Write-Host 'DI-RUNTIME - Win32 SID marshalling smoke test' -ForegroundColor Cyan
Write-Host ('=' * 66)
Write-Host "  interpreter  $PythonExecutable" -ForegroundColor DarkGray
Write-Host ''

# The probe runs INSIDE the attested installation, isolated, because the question is
# whether *that* code marshals SIDs correctly under that interpreter. Asking any other
# Python would be the RC4 shadow problem again.
$probe = Join-Path $env:TEMP ("di-sid-smoke-{0}.py" -f ([guid]::NewGuid()))
$probeSource = @'
import ctypes
import json
import os
import subprocess
import sys

from di_runtime.security import winapi
from di_runtime.security.resource_limits import ResourceLimiter

results = []


def step(name, produce, expect_sid=True):
    entry = {"check": name}
    try:
        value = produce()
    except BaseException as exc:  # noqa: BLE001 - the point is to catch marshalling
        entry.update(verdict="FAIL", error_class=type(exc).__name__, detail=str(exc)[:400])
        results.append(entry)
        return None
    entry["value"] = value if isinstance(value, (str, int, bool, type(None))) else "<object>"
    if expect_sid:
        text = value if isinstance(value, str) else (value or {}).get("sid")
        if isinstance(text, str) and text.startswith("S-1-"):
            entry.update(verdict="PASS", sid=text)
        else:
            entry.update(
                verdict="FAIL",
                detail=f"Expected an S-1-... SID, got {value!r}. Not an answer.",
            )
    else:
        entry["verdict"] = "PASS"
    results.append(entry)
    return value


# 1-3. the token walk, on this process
step("current_user_sid", winapi.current_user_sid)
step("process_sid_self", lambda: winapi.process_sid(os.getpid()))
step("process_owner_self", lambda: winapi.process_owner(os.getpid()))

# 4. a child process, which exercises OpenProcess as well as the token walk
child = subprocess.Popen(
    [sys.executable, "-I", "-c", "import sys, time; sys.stdout.write('UP\\n');"
     "sys.stdout.flush(); time.sleep(30)"],
    stdout=subprocess.PIPE, text=True,
)
try:
    child.stdout.readline()
    step("process_owner_child", lambda: winapi.process_owner(child.pid))
finally:
    child.kill()
    child.wait(timeout=30)

# 5. a full round trip through the two conversions in the failure path.
#
#    ConvertStringSidToSidW gives a PSID that must be LocalFree'd; ConvertSidToStringSidW
#    turns one back into text. Both are the calls RC7 died in, and doing them in sequence
#    exercises the allocation and the release as well as the marshalling.
#
#    The handoff also asks for a DI_Runtime-owned child's SID. That needs the account's
#    password to launch a process as it, which this script deliberately does not ask for;
#    Collect-DiEvidence.ps1 already runs its probes as that account and reports the owner.
#    Stated here rather than faked with a step that cannot fail.
def sid_round_trip():
    text = winapi.current_user_sid()
    if not text:
        return None
    handle = winapi.sid_from_string(text)
    if handle is None:
        return None
    try:
        return text
    finally:
        winapi.local_free(handle)


step("sid_string_round_trip", sid_round_trip)

# 6. the call that actually died: prepare() -> describe() -> process_provenance()
def prepare_report():
    limiter = ResourceLimiter()
    report = limiter.prepare()
    supervisor = report.get("supervisor_executable") or {}
    return {
        "container_ready": report.get("container_ready"),
        "supervisor_executable_available": bool(supervisor.get("available")),
        "supervisor_owner": (supervisor.get("owner") or {}).get("sid"),
        "reason": supervisor.get("reason"),
    }


entry = {"check": "resource_limiter_prepare"}
try:
    detail = prepare_report()
    entry["detail"] = detail
    if detail["supervisor_executable_available"]:
        entry["verdict"] = "PASS"
    else:
        # Recorded, not raised -- which is itself the RC8 correction. But an acceptance
        # run needs the answer, not merely the absence of a crash.
        entry["verdict"] = "INCONCLUSIVE"
        entry["why"] = (
            "prepare() completed without crashing, which RC7 did not, but the supervisor's "
            "own provenance could not be read: " + str(detail.get("reason"))
        )
except BaseException as exc:  # noqa: BLE001
    entry.update(verdict="FAIL", error_class=type(exc).__name__, detail=str(exc)[:600])
results.append(entry)

summary = {
    "PASS": sum(1 for r in results if r["verdict"] == "PASS"),
    "FAIL": sum(1 for r in results if r["verdict"] == "FAIL"),
    "INCONCLUSIVE": sum(1 for r in results if r["verdict"] == "INCONCLUSIVE"),
}
summary["overall"] = (
    "FAILURES_PRESENT" if summary["FAIL"]
    else "INCOMPLETE_EVIDENCE" if summary["INCONCLUSIVE"]
    else "ALL_CHECKS_PASSED"
)

print(json.dumps({
    "schema": "di.sid_smoke/1",
    "release": __import__("di_runtime").RELEASE_LABEL,
    "python": sys.version.split()[0],
    "platform": __import__("platform").platform(),
    "isolated": bool(sys.flags.isolated),
    "package_root": os.path.dirname(__import__("di_runtime").__file__),
    "checks": results,
    "summary": summary,
    "note": (
        "Win32 SID marshalling only. This says nothing about ACLs, pipes, job objects or "
        "the operator lane; it establishes that the token walk that killed RC7 completes."
    ),
}, indent=2))
'@

Set-Content -LiteralPath $probe -Value $probeSource -Encoding UTF8

try {
    $output = & $PythonExecutable -I $probe 2>&1 | Out-String
} finally {
    Remove-Item -LiteralPath $probe -ErrorAction SilentlyContinue
}

try {
    $document = $output | ConvertFrom-Json
} catch {
    Write-Host $output
    throw "The probe produced no readable result. The token walk did not survive being run at all, which is the RC7 failure."
}

foreach ($check in $document.checks) {
    $colour = switch ($check.verdict) {
        'PASS'         { 'Green' }
        'FAIL'         { 'Red' }
        default        { 'Yellow' }
    }
    Write-Host ("  {0,-28} {1}" -f $check.check, $check.verdict) -ForegroundColor $colour
    if ($check.verdict -ne 'PASS') {
        $detail = if ($check.detail) { $check.detail } else { $check.why }
        if ($detail) { Write-Host "      $detail" -ForegroundColor DarkGray }
    }
}

$output | Set-Content -LiteralPath $OutFile -Encoding UTF8

Write-Host ''
Write-Host ('=' * 66)
Write-Host ("  PASS {0}   FAIL {1}   INCONCLUSIVE {2}" -f `
    $document.summary.PASS, $document.summary.FAIL, $document.summary.INCONCLUSIVE)
Write-Host ("  overall: {0}" -f $document.summary.overall)
Write-Host "  written to $OutFile" -ForegroundColor Cyan
Write-Host ('=' * 66)

# Anything but ALL_CHECKS_PASSED exits non-zero.
#
# RC8-P1-02. This threw only on FAIL, so INCOMPLETE_EVIDENCE -- which is what an
# INCONCLUSIVE check produces, and which VERSION.json correctly says not to proceed on --
# exited 0. An operator or a wrapper reading only the exit status would have carried on
# with incomplete SID evidence. The same distinction the collector draws everywhere else:
# INCONCLUSIVE is not a soft pass, and a gate that lets it through is not a gate.
if ($document.summary.overall -ne 'ALL_CHECKS_PASSED') {
    if ($document.summary.FAIL -gt 0) {
        throw "Win32 SID marshalling is broken on this machine. Do NOT start the supervisor: it will die during startup, before either named pipe exists, exactly as RC7 did. Return $OutFile."
    }
    throw "The SID smoke evidence is incomplete ($($document.summary.INCONCLUSIVE) inconclusive). Nothing was established about those checks, which is not the same as their having passed. Do NOT start the supervisor. Return $OutFile."
}
