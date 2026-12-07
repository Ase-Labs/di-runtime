<#
.SYNOPSIS
    Starts the unprivileged DI runtime process under a separate account.

.DESCRIPTION
    Run this as an administrator; it launches the runtime AS the unprivileged account,
    which is what makes the habitat separation real. The runtime reaches protected state
    only through the supervisor's runtime-lane named pipe.

    The mode value is lower case
    ---------------------------
    0.1.7 changed the CLI to take `--mode supervised` and `--mode direct`. This script
    passed `--mode SUPERVISED`, which the parser rejects outright, so the shipped Windows
    starter could not start anything. The runtime now also accepts either case, but the
    correct spelling belongs here regardless: a script that only works because the parser
    is forgiving is a script nobody has read.

    Acceptance launches the interpreter directly (RC3-P0-01)
    --------------------------------------------------------
    On a normal pip installation `di-runtime.exe` is a console-script shim: it starts a
    child `python.exe`, and that child is what opens the named pipe. So the supervisor's
    peer pid resolves to python.exe while the launcher had hashed the shim, and comparing
    the two could only ever report a mismatch. RC3 recorded that mismatch as
    INCONCLUSIVE, which meant a correct machine-wide installation could never reach
    ALL_CHECKS_PASSED -- the check was structurally unable to pass.

    With -PythonExecutable the acceptance path starts `<python.exe> -I -m di_runtime.cli`
    directly. The process that opens the pipe is then the process that was launched, and
    requested and observed hashes can actually be equal. The shim remains available for
    development and is not release evidence.

    Isolated, and why that is not optional (RC4-P0-02)
    -------------------------------------------------
    A correctly attested interpreter still imports whatever `sys.path` finds first, and
    for `-m` that starts with the working directory. Reproduced:

        same protected interpreter, a fake di_runtime/ in the working directory
        python    -m di_runtime.cli   ->  the fake package
        python -I -m di_runtime.cli   ->  the protected installation

    RC4 set -WorkingDirectory to the habitat -- the one place the individual is expected
    to write. So the individual could drop a `di_runtime` folder there and the next launch
    would run it, with every hash in the evidence still correct. You do not modify the
    protected code to defeat it; you shadow it.

    `-I` drops the working directory and PYTHONPATH. The launched process reports
    `sys.flags.isolated` and its package root, and the collector requires both.

    The executable is pinned (W018-25)
    ----------------------------------
    This script used to pass the bare name `di-runtime` to Start-Process, which resolves
    it against the PATH of the account launching it -- the administrator -- not the
    account it runs as. On the 0.1.8 workstation that meant DI_Runtime executed an
    installation living under another user's profile. It worked, which is why nobody
    noticed, and it is the reason this is a real finding rather than a tidiness one:
    which bytes ran was decided by somebody's mutable environment, and the evidence file
    recorded nothing about it.

    So the path is resolved here, once, and reported with its SHA-256 before anything
    starts. `-ExecutablePath` overrides the search. If the resolved path sits under a
    user profile the script says so plainly, because that is a deployment nobody should
    reproduce, and `-RequirePinnedPath` turns that warning into a refusal.

    Copyright (c) 2026 Ahmet Ase.
    Licensed under the MIT License (see LICENSE).

.PARAMETER Root
    Root directory for the individual. Default D:\DigitalIndividual

.PARAMETER RuntimeAccount
    The unprivileged local account to run as.

.PARAMETER Command
    The di-runtime command to run. Defaults to `status`. Use `run` to hold a live
    embodiment open, which is what the supervisor's resource limits attach to.

.PARAMETER PythonExecutable
    ACCEPTANCE PATH. Absolute path to the interpreter of a protected installation, e.g.
    D:\DI_Runtime_019\Scripts\python.exe. Launches `<python> -m di_runtime.cli`, so the
    named-pipe peer pid is this interpreter and its hash can be compared directly.

.PARAMETER ExecutablePath
    DEVELOPMENT PATH. Full path to the di-runtime console script. Recorded and hashed, but
    the shim is not what opens the pipe, so it cannot serve as release provenance.

.PARAMETER RequirePinnedPath
    Refuse to start if the executable resolves to somewhere under a user profile.

.EXAMPLE
    .\Start-DiRuntime.ps1 -Command run

.EXAMPLE
    .\Start-DiRuntime.ps1 -Command run -ExecutablePath 'C:\Program Files\DI\di-runtime.exe' -RequirePinnedPath
#>

[CmdletBinding()]
param(
    [string]$Root = 'D:\DigitalIndividual',
    [string]$RuntimeAccount = 'DI_Runtime',
    [string]$Command = 'status',
    [string]$PythonExecutable,
    [string]$ExecutablePath,
    [switch]$RequirePinnedPath,
    [switch]$RequireProtectedInstall
)

$ErrorActionPreference = 'Stop'
$stateDir = Join-Path $Root 'state'

# ---------------------------------------------------------------------------
# Which executable, exactly
# ---------------------------------------------------------------------------

$launchMode = $null
$moduleLaunch = $false

if ($PythonExecutable) {
    # Acceptance. The interpreter IS the process that will open the named pipe.
    if (-not (Test-Path -LiteralPath $PythonExecutable -PathType Leaf)) {
        throw "No interpreter at '$PythonExecutable'."
    }
    # NOT Resolve-Path: it follows links, and the identity of an interpreter is the
    # path you invoke, not the inode you land on. Running a venv's target does not
    # activate the venv -- the installer had exactly this defect.
    $resolved = [System.IO.Path]::GetFullPath($PythonExecutable)
    $source = 'pinned interpreter, launched as -m di_runtime.cli'
    $launchMode = 'ACCEPTANCE_PINNED_INTERPRETER'
    $moduleLaunch = $true
} elseif ($ExecutablePath) {
    if (-not (Test-Path -LiteralPath $ExecutablePath -PathType Leaf)) {
        throw "No executable at '$ExecutablePath'. Pass -PythonExecutable for the acceptance path."
    }
    $resolved = (Resolve-Path -LiteralPath $ExecutablePath).Path
    $source = 'console script pinned by -ExecutablePath (development)'
    $launchMode = 'DEVELOPMENT_CONSOLE_SCRIPT'
} else {
    $command = Get-Command 'di-runtime' -ErrorAction SilentlyContinue
    if (-not $command) {
        throw "di-runtime is not on this account's PATH and no -PythonExecutable was given."
    }
    $resolved = $command.Source
    $source = 'console script resolved from the PATH of the account running this script (development)'
    $launchMode = 'DEVELOPMENT_PATH_RESOLVED'
}

$hash = (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash
$underUserProfile = $resolved -like "$env:SystemDrive\Users\*"

# The installation attestation written by Install-DiRelease.ps1, if this interpreter came
# from one. It is read from the installation root -- a location the runtime account cannot
# write -- rather than from anywhere the individual can reach.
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

$installation = $null
$packageDigest = $null
if ($moduleLaunch) {
    $installRoot = Get-InstallRoot $resolved
    if ($RequireProtectedInstall -and -not $installRoot) {
        throw "The interpreter at $resolved is not inside a virtual environment, so there is no installation root to protect. Use <install>\Scripts\python.exe from Install-DiRelease.ps1."
    }
    $attestation = if ($installRoot) { Join-Path $installRoot 'installation.json' } else { $null }
    if ($attestation -and (Test-Path -LiteralPath $attestation)) {
        $installation = Get-Content -LiteralPath $attestation -Raw | ConvertFrom-Json
        if ($installation.interpreter.sha256 -and $installation.interpreter.sha256 -ne $hash) {
            throw "The interpreter at $resolved does not match the hash recorded in $attestation. The installation has changed since it was attested."
        }
        $packageDigest = $installation.package.package_digest
    } elseif ($RequireProtectedInstall) {
        # RC5 audit: absent attestation read as a pass. Without it $packageDigest stays
        # $null, and both the interpreter-hash check and the digest comparison below are
        # skipped -- under the very switch that is supposed to require them.
        throw "No installation.json under $installRoot. -RequireProtectedInstall cannot be satisfied by an installation that was never attested: install with Install-DiRelease.ps1."
    }

    # What will this interpreter actually import? Asked before anything starts, because
    # hashing the interpreter says nothing about the code it loads.
    try {
        $prov = & $resolved -I -m di_runtime.cli provenance 2>&1 | Out-String | ConvertFrom-Json
        if (-not $prov.isolation.isolated) {
            throw "The provenance preflight did not run isolated, so it establishes nothing about what the launched process will import."
        }
        if ($RequireProtectedInstall) {
            if (-not (Test-PathInside $prov.package.root $installRoot)) {
                throw "The interpreter imports di_runtime from $($prov.package.root), which is outside the protected installation $installRoot."
            }
            if ($prov.code_identity.status -ne 'VERIFIED') {
                throw "The installation does not verify its own code identity ($($prov.code_identity.status)). It must not be used for an acceptance run."
            }
        }
        if ($prov.installation.editable -and $RequireProtectedInstall) {
            throw "The interpreter at $resolved imports di_runtime from an editable tree ($($prov.package.root)). An editable installation can be changed between review and run, so it cannot carry release provenance."
        }
        if ($packageDigest -and $prov.package.package_digest -ne $packageDigest) {
            throw "The package this interpreter imports ($($prov.package.package_digest)) is not the one attested in installation.json ($packageDigest)."
        }
        $packageDigest = $prov.package.package_digest
        $packageRoot = $prov.package.root
    } catch {
        if ($RequireProtectedInstall) { throw }
        Write-Host "  (could not read provenance from the interpreter: $($_.Exception.Message))" -ForegroundColor DarkGray
    }
}

if ($RequireProtectedInstall -and -not $moduleLaunch) {
    throw "-RequireProtectedInstall needs -PythonExecutable. A console-script launch cannot be attested: the process that opens the pipe is a child interpreter, not the shim."
}

Write-Host "Starting the runtime as $RuntimeAccount" -ForegroundColor Cyan
Write-Host "  launch mode $launchMode"
Write-Host "  executable  $resolved"
Write-Host "  sha256      $hash"
if ($packageDigest) { Write-Host "  package     $packageDigest" }
if ($packageRoot)   { Write-Host "  package root $packageRoot" }
Write-Host "  source      $source" -ForegroundColor DarkGray

if ($launchMode -ne 'ACCEPTANCE_PINNED_INTERPRETER') {
    Write-Host ''
    Write-Host '  NOTE: this is a DEVELOPMENT launch. The console script starts a child' -ForegroundColor Yellow
    Write-Host '        interpreter, so the named-pipe peer pid will not be this file and the' -ForegroundColor Yellow
    Write-Host '        evidence cannot match requested against observed. For the workstation' -ForegroundColor Yellow
    Write-Host '        acceptance run, install with Install-DiRelease.ps1 and pass' -ForegroundColor Yellow
    Write-Host '        -PythonExecutable <install>\Scripts\python.exe.' -ForegroundColor Yellow
}

if ($underUserProfile) {
    $message = "The executable lives under a user profile ($resolved). Which bytes run then depends on another account's mutable environment, and that is not a reproducible deployment (W018-25)."
    if ($RequirePinnedPath -or $RequireProtectedInstall) {
        throw "$message Install into a protected root with Install-DiRelease.ps1."
    }
    Write-Host ''
    Write-Host "  WARNING: $message" -ForegroundColor Yellow
}

$credential = Get-Credential -UserName "$env:COMPUTERNAME\$RuntimeAccount" `
    -Message "Password for $RuntimeAccount (the unprivileged runtime account)"

# --mode supervised: this process never opens the protected store. It talks to the
# supervisor over the runtime lane, and the supervisor places this process under the
# individual's resource limits when it boots.
# `-m di_runtime.cli` on the acceptance path, so the launched process is the one that
# connects. The console script would fork an interpreter and hand the pipe to a pid whose
# executable nobody attested.
if ($moduleLaunch) {
    # -I first. Without it the WorkingDirectory below -- the habitat, which the individual
    # writes to -- is the first entry on sys.path.
    $arguments = "-I -m di_runtime.cli --state-dir `"$stateDir`" --mode supervised $Command"
} else {
    $arguments = "--state-dir `"$stateDir`" --mode supervised $Command"
}

Write-Host ''
Write-Host "  di-runtime $arguments"
Write-Host ''
Write-Host 'The supervisor identifies this process through the kernel when it connects,' -ForegroundColor DarkGray
Write-Host 'and puts it in the DI Job Object at BOOT. Check with:' -ForegroundColor DarkGray
Write-Host "  di-runtime --state-dir `"$stateDir`" supervisor describe" -ForegroundColor DarkGray
Write-Host ''

# The provenance is written next to the state directory so the evidence collector and any
# later reader can see which binary this individual was actually embodied by.
$provenance = [ordered]@{
    schema          = 'di.runtime_executable_provenance/1'
    recorded_at_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    executable      = $resolved
    sha256          = $hash
    source          = $source
    launch_mode     = $launchMode
    module_launch   = $moduleLaunch
    package_digest  = $packageDigest
    package_root    = $packageRoot
    isolated        = $moduleLaunch
    install_root    = if ($installation) { $installation.install_root } else { $null }
    release_evidence_capable = $moduleLaunch
    under_user_profile = $underUserProfile
    launched_as     = "$env:COMPUTERNAME\$RuntimeAccount"
    command         = $Command
}
try {
    $provenancePath = Join-Path $Root 'runtime-executable.json'
    $provenance | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $provenancePath -Encoding UTF8
    Write-Host "  provenance written to $provenancePath" -ForegroundColor DarkGray
    Write-Host ''
} catch {
    Write-Host "  (could not write the provenance file: $($_.Exception.Message))" -ForegroundColor DarkGray
}

Start-Process -FilePath $resolved `
    -ArgumentList $arguments `
    -Credential $credential `
    -WorkingDirectory $Root `
    -NoNewWindow `
    -Wait
