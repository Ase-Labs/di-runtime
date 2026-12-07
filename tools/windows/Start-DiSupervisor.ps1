<#
.SYNOPSIS
    Starts the DI-RUNTIME trusted supervisor with both lanes correctly separated.

.DESCRIPTION
    Run this as the SUPERVISOR account, that is the account that owns the protected state
    directory. The supervisor is the only process that opens the database, reads the
    signing key and evaluates the authority envelope.

    Two pipes, two descriptors, and that is the point
    -------------------------------------------------
    0.1.7 replaced the single supervisor endpoint with two: a runtime lane and an operator
    lane. This script passed one --sddl to one endpoint, which 0.1.7 no longer accepts at
    all, and the obvious repair -- give the same descriptor to both pipes -- would undo
    the separation the split exists for. The runtime account must be able to reach the
    runtime pipe and must NOT be able to reach the operator pipe, because the operator
    lane is what keeps working when the individual does not cooperate.

    So: the runtime descriptor names the runtime account; the operator descriptor does not
    mention it at all.

    Production gate
    ---------------
    -Production adds --require-enforced-habitat, which refuses to boot the individual
    unless the habitat report says ENFORCED *and* the supervisor could place the runtime
    process under its resource limits. Without it a supervisor happily runs on a habitat
    reporting NOT_ENFORCED, which is right for development and wrong for anything else.

    Same deployment identity as the runtime (RC3-P1-01)
    ---------------------------------------------------
    This script used to resolve a bare `di-runtime` from the supervisor account's PATH,
    which decided the most trusted process's code from mutable environment state. It now
    takes the same pinned interpreter and attested installation as the runtime, and
    launches it as `<python.exe> -I -m di_runtime.cli`.

    The preflight below refuses to start when the interpreter reports it is not isolated,
    when the package it imports lies outside the installation root, when that installation
    is editable, or when its code identity does not verify.

    (An earlier revision pasted the body of the script into this help block, so the same
    code existed twice and only one copy was ever fixed. Removed.)

    Copyright (c) 2026 Ahmet Ase.
    Licensed under the MIT License (see LICENSE).
#>

[CmdletBinding()]
param(
    [string]$Root = 'D:\DigitalIndividual',
    [string]$RuntimeAccount = 'DI_Runtime',
    [switch]$Production,
    [string]$PythonExecutable,
    [switch]$RequireProtectedInstall
)

$ErrorActionPreference = 'Stop'
$stateDir = Join-Path $Root 'state'

# Full control for SYSTEM (SY), Administrators (BA) and the creator owner (CO). Remote
# clients are rejected by the pipe itself, in code, on both lanes.
$baseSddl = 'D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;CO)'

$account = Get-LocalUser -Name $RuntimeAccount -ErrorAction SilentlyContinue
if ($null -eq $account) {
    Write-Warning "Account '$RuntimeAccount' not found. Both pipes will grant SYSTEM, Administrators and the creator owner only, so the runtime account will not be able to connect at all. Run Setup-DiHabitat.ps1 first."
    $runtimeSddl  = $baseSddl
    $operatorSddl = $baseSddl
} else {
    # Runtime lane: the runtime account gets generic read/write, and nothing more.
    $runtimeSddl  = "$baseSddl(A;;GRGW;;;$($account.SID.Value))"
    # Operator lane: the runtime account is not mentioned. Not denied-then-granted, not
    # granted-with-fewer-rights -- absent. An endpoint an account cannot open cannot be
    # reached by a bug in the code behind it.
    $operatorSddl = $baseSddl
}

Write-Host "Starting the trusted supervisor for $stateDir" -ForegroundColor Cyan
Write-Host "  runtime  lane SDDL: $runtimeSddl"
Write-Host "  operator lane SDDL: $operatorSddl"
if ($account) {
    Write-Host "  $RuntimeAccount may reach the runtime lane and cannot reach the operator lane." -ForegroundColor Green
}
if ($Production) {
    Write-Host '  Production gate: the individual will not boot unless the habitat is ENFORCED' -ForegroundColor Yellow
    Write-Host '  and the runtime process could be placed under the resource limits.' -ForegroundColor Yellow
} else {
    Write-Host '  Development mode: an unenforced habitat will still boot. Use -Production for real use.' -ForegroundColor DarkYellow
}
Write-Host ''
Write-Host 'Press Ctrl+C for a safe shutdown: the open runtime epoch is finalized and the writer lease released.'
Write-Host ''

$arguments = @(
    '--state-dir', $stateDir,
    '--mode', 'supervised',
    'supervisor', 'serve',
    '--runtime-sddl', $runtimeSddl,
    '--operator-sddl', $operatorSddl
)
if ($Production) { $arguments += '--require-enforced-habitat' }

# ---------------------------------------------------------------------------
# Which interpreter, exactly
# ---------------------------------------------------------------------------

# A prefix comparison is not a containment test: 'D:\DI_Runtime_019_Evil\...' starts with
# 'D:\DI_Runtime_019'. RC5 audit -- the collector was fixed for this and the two launchers,
# which are the actual refusal point, were not. Compared with a trailing separator.
function Test-PathInside([string]$Child, [string]$Parent) {
    if (-not $Child -or -not $Parent) { return $false }
    $c = [System.IO.Path]::GetFullPath($Child)
    $p = [System.IO.Path]::GetFullPath($Parent)
    $sep = [System.IO.Path]::DirectorySeparatorChar
    if (-not $p.EndsWith($sep)) { $p = $p + $sep }
    if (-not $c.EndsWith($sep)) { $c = $c + $sep }
    return $c.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)
}

# An interpreter two directories below a drive root is not an installation root: for
# C:\Python312\python.exe this yields 'C:\', and every package on the drive is then
# "inside" it. Required to look like a virtual environment before it is treated as one.
function Get-InstallRoot([string]$Interpreter) {
    $root = Split-Path -Parent (Split-Path -Parent $Interpreter)
    if (-not $root) { return $null }
    if ([System.IO.Path]::GetPathRoot($root) -eq (Join-Path $root '')) { return $null }
    if (-not (Test-Path -LiteralPath (Join-Path $root 'pyvenv.cfg'))) { return $null }
    return $root
}

if ($PythonExecutable) {
    if (-not (Test-Path -LiteralPath $PythonExecutable -PathType Leaf)) {
        throw "No interpreter at '$PythonExecutable'."
    }
    # NOT Resolve-Path: it follows links, and the identity of an interpreter is the path
    # you invoke, not the inode you land on. A venv is recognised from the pyvenv.cfg
    # beside the executable as invoked.
    $interpreter = [System.IO.Path]::GetFullPath($PythonExecutable)
    $interpreterHash = (Get-FileHash -LiteralPath $interpreter -Algorithm SHA256).Hash

    $installRoot = Get-InstallRoot $interpreter
    if ($RequireProtectedInstall -and -not $installRoot) {
        throw "The interpreter at $interpreter is not inside a virtual environment, so there is no installation root to protect."
    }
    $attestation = if ($installRoot) { Join-Path $installRoot 'installation.json' } else { 'installation.json' }
    if (Test-Path -LiteralPath $attestation) {
        $installation = Get-Content -LiteralPath $attestation -Raw | ConvertFrom-Json
        if ($installation.interpreter.sha256 -and $installation.interpreter.sha256 -ne $interpreterHash) {
            throw "The interpreter at $interpreter does not match the hash in $attestation. The installation changed after it was attested."
        }
    } elseif ($RequireProtectedInstall) {
        throw "No installation.json beside $interpreter. Install with Install-DiRelease.ps1 so the supervisor's code has a release identity to be compared against."
    }

    # -I: the trusted process must not import whatever happens to be in its working
    # directory or on PYTHONPATH. A correct interpreter running shadowed code is exactly
    # as bad as the wrong interpreter, and harder to see.
    $prov = & $interpreter -I -m di_runtime.cli provenance 2>&1 | Out-String | ConvertFrom-Json
    if (-not $prov.isolation.isolated) {
        throw "The provenance preflight did not run isolated; it says nothing about what the supervisor will import."
    }
    if ($RequireProtectedInstall) {
        if ($prov.installation.editable) {
            throw "The supervisor would import di_runtime from an editable tree ($($prov.package.root)). The trusted process must not run code that can change between review and run."
        }
        if (-not (Test-PathInside $prov.package.root $installRoot)) {
            throw "The supervisor would import di_runtime from $($prov.package.root), outside the protected installation $installRoot."
        }
        if ($prov.code_identity.status -ne 'VERIFIED') {
            throw "The installation does not verify its own code identity ($($prov.code_identity.status))."
        }
    }

    Write-Host ''
    Write-Host "  interpreter    $interpreter" -ForegroundColor Cyan
    Write-Host "  sha256         $interpreterHash" -ForegroundColor DarkGray
    Write-Host "  package root   $($prov.package.root)" -ForegroundColor DarkGray
    Write-Host "  package digest $($prov.package.package_digest)" -ForegroundColor DarkGray
    Write-Host "  code identity  $($prov.code_identity.status)" -ForegroundColor DarkGray
    Write-Host "  isolated       $($prov.isolation.isolated)" -ForegroundColor DarkGray
    Write-Host ''

    & $interpreter -I -m di_runtime.cli @arguments
} else {
    if ($RequireProtectedInstall) {
        throw "-RequireProtectedInstall needs -PythonExecutable. A bare 'di-runtime' from PATH has no attested identity, and this is the most trusted process in the architecture."
    }
    Write-Host ''
    Write-Host '  NOTE: DEVELOPMENT launch. di-runtime is being resolved from this' -ForegroundColor Yellow
    Write-Host '        account PATH, so which code the trusted supervisor runs is decided' -ForegroundColor Yellow
    Write-Host '        by mutable environment state. For the workstation acceptance run,' -ForegroundColor Yellow
    Write-Host '        pass -PythonExecutable <install>\Scripts\python.exe.' -ForegroundColor Yellow
    Write-Host ''
    & di-runtime @arguments
}
