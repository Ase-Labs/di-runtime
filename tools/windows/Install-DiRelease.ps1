<#
.SYNOPSIS
    Installs a DI-RUNTIME release into a protected root the individual cannot modify.

.DESCRIPTION
    This is the acceptance/production installation path, and it exists because of a gap
    the 0.1.9 RC3 preflight named:

      1. Hashing `di-runtime.exe`, or even `python.exe`, does not attest the DI-RUNTIME
         *code* that ran. The same interpreter imports whatever `sys.path` finds first.
         On the build machine, `python -c "import di_runtime"` loaded a **0.1.6** package
         from a stale directory while every executable hash in the evidence was correct.

      2. The recommended workstation install was `pip install -e .`, which imports from
         the project tree on purpose — and nothing put an ACL on that tree. So whether the
         unprivileged individual could rewrite the code the **trusted supervisor** runs on
         its next restart depended on an inherited directory ACL.

    An individual that can edit its supervisor's source does not have a boundary. It has a
    delay. Every other guarantee in this runtime sits downstream of that one.

    What this script does
    ---------------------
      1. Verifies the release MANIFEST.sha256 in the source package before anything else.
         A release that does not verify is not installed at all.
      2. Creates a dedicated virtual environment under -InstallRoot.
      3. Installs the wheel that SHIPS WITH THE RELEASE -- non-editably, no index, no
         cache, no byte-compilation. Nothing is built here, and the runtime environment
         therefore needs no build backend. Since CPython 3.12 a fresh venv has none, and
         RC5's build-from-source install failed on 3.12 and 3.13 for exactly that reason.
      4. Removes ACL inheritance and grants:
           SYSTEM          Full
           Administrators  Full
           DI_Runtime      ReadAndExecute  -- and nothing else
         Applied BEFORE anything is hashed.
      5. Requires the installed package digest to equal the digest computed from the
         verified source, and writes installed-package-manifest.json only if it does.
      6. Records installation.json: interpreter path and hash, package root, package
         digest, wheel name and hash, manifest digest. That file is what the evidence
         collector compares the live processes against.

    Two roots, deliberately
    -----------------------
      D:\DI019_Test        the individual's habitat: state, workspace, scratch
      D:\DI_Runtime_019    this installation

    They must not overlap. The habitat is where the individual writes; the installation is
    what it executes. Putting one inside the other is how the code becomes writable by the
    thing running it.

    Copyright (c) 2026 Ahmet Ase.
    Licensed under the MIT License (see LICENSE).

.PARAMETER SourceRoot
    The verified release tree (the directory holding pyproject.toml and MANIFEST.sha256).

.PARAMETER InstallRoot
    Where the protected installation goes. Must not be inside the habitat.

.PARAMETER RuntimeAccount
    The unprivileged runtime account, which gets read+execute and nothing more.

.PARAMETER HabitatRoot
    The individual's habitat, so this script can refuse an overlapping installation.

.PARAMETER BasePython
    The interpreter used to create the virtual environment. Defaults to `python`.

.EXAMPLE
    # elevated
    .\Install-DiRelease.ps1 -SourceRoot D:\packages\DI-RUNTIME_0_1_9_RC4 `
                            -InstallRoot D:\DI_Runtime_019 `
                            -HabitatRoot D:\DI019_Test
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SourceRoot,
    [string]$InstallRoot = 'D:\DI_Runtime_019',
    [string]$RuntimeAccount = 'DI_Runtime',
    [string]$HabitatRoot = 'D:\DI019_Test',
    [string]$BasePython = 'python'
)

$ErrorActionPreference = 'Stop'

function Write-Step([string]$Text) { Write-Host "  $Text" -ForegroundColor Cyan }
function Write-Detail([string]$Text) { Write-Host "      $Text" -ForegroundColor DarkGray }

Write-Host ''
Write-Host 'DI-RUNTIME - protected release installation' -ForegroundColor Cyan
Write-Host ('=' * 66)

# ---------------------------------------------------------------------------
# 0. the two roots must not overlap
# ---------------------------------------------------------------------------

$installFull = [System.IO.Path]::GetFullPath($InstallRoot)
$habitatFull = [System.IO.Path]::GetFullPath($HabitatRoot)
if ($installFull.TrimEnd('\') -eq $habitatFull.TrimEnd('\') -or
    $installFull.StartsWith($habitatFull.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or
    $habitatFull.StartsWith($installFull.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw "The installation root ($installFull) and the habitat ($habitatFull) overlap. The individual writes inside its habitat; if the installation lives there, it can rewrite the code it executes and the code the supervisor executes. Choose separate roots."
}

# ---------------------------------------------------------------------------
# 1. verify the release, and record what the installed code must hash to
# ---------------------------------------------------------------------------
#
# Done by tools/install_release.py rather than here, so the digest is computed by the
# same function the running runtime reports. Two implementations of one algorithm would
# eventually disagree, and the disagreement would look like a tampered installation.

Write-Step 'Verifying the release and computing the expected package digest'
$plan = Join-Path $env:TEMP ("di-install-plan-{0}.json" -f ([guid]::NewGuid()))
$helper = Join-Path $SourceRoot 'tools\install_release.py'
if (-not (Test-Path -LiteralPath $helper)) { throw "No installer helper at $helper." }

& $BasePython $helper plan --source $SourceRoot --out $plan
if ($LASTEXITCODE -ne 0) {
    throw "The release did not verify, so nothing was built. Refusing to install a tree that is not the reviewed release."
}
$planDocument = Get-Content -LiteralPath $plan -Raw | ConvertFrom-Json
$expectedDigest = $planDocument.expected_source_package_digest
if (-not $planDocument.wheel) {
    throw "This release contains no wheel under $SourceRoot\wheelhouse. Since CPython 3.12 a fresh virtual environment has no build backend, so the installation cannot be built here -- the wheel is built on the engineering machine by tools/build_package.py and ships inside the release. Obtain a complete release package."
}
Write-Detail "wheel $($planDocument.wheel.name)"
Write-Detail "wheel sha256 $($planDocument.wheel.sha256)"
Write-Detail "expected package digest $expectedDigest"

# ---------------------------------------------------------------------------
# 2. a dedicated environment, installed non-editably
# ---------------------------------------------------------------------------

Write-Step "Creating the protected installation at $installFull"
if (Test-Path -LiteralPath $installFull) {
    throw "$installFull already exists. Remove it, or choose another root: installing over an existing tree would leave files nobody has verified."
}
New-Item -ItemType Directory -Path $installFull -Force | Out-Null
& $BasePython -m venv $installFull
if ($LASTEXITCODE -ne 0) { throw "Creating the virtual environment failed with exit code $LASTEXITCODE." }

$pythonExe = Join-Path $installFull 'Scripts\python.exe'
if (-not (Test-Path -LiteralPath $pythonExe)) { throw "No interpreter at $pythonExe after venv creation." }
$interpreterHash = (Get-FileHash -LiteralPath $pythonExe -Algorithm SHA256).Hash

Write-Step 'Installing the release wheel (non-editable, no cache, no network, no toolchain)'
#
# The wheel ships INSIDE the release and its SHA-256 is one of the lines in
# MANIFEST.sha256 that `plan` just verified. Nothing is built here.
#
# RC5 built here, by pointing pip at the source directory with --no-build-isolation. That
# requires the build backend to be importable by the interpreter pip runs under -- which
# is the venv created two steps ago. Since CPython 3.12 a fresh venv seeds `pip` and
# nothing else, so on 3.12 and 3.13 this ended at:
#
#     BackendUnavailable: Cannot import 'setuptools.build_meta'
#
# Reproduced on 3.13 by the RC5 preflight and again here before this was rewritten. It was
# invisible on 3.11 because that version's ensurepip still seeds setuptools into every
# venv -- a green suite that said nothing about the interpreter the workstation uses.
#
# Installing a prebuilt wheel also removes the build toolchain from the runtime
# environment entirely, which is where it should never have been: that environment is
# meant to contain the release and nothing else.
& $BasePython $helper install --plan $plan --python $pythonExe
if ($LASTEXITCODE -ne 0) {
    throw "Installing the release wheel failed with exit code $LASTEXITCODE. Nothing has been installed."
}

# Recorded as a property of the installation, not as an intention: the environment that
# runs the release contains no build backend.
$backendProbe = & $pythonExe -c "import importlib.util, sys; sys.stdout.write('present' if importlib.util.find_spec('setuptools') else 'absent')" 2>&1 | Out-String
$backend = "build backend in the runtime environment: $($backendProbe.Trim())"
Write-Detail $backend

# ---------------------------------------------------------------------------
# 3. ACL: the individual may execute this, and may not change it
# ---------------------------------------------------------------------------
#
# Applied BEFORE anything is hashed. RC5 audit: the ACL used to come last, so between
# `pip install` and `Set-Acl` the tree carried whatever it inherited, the attestation
# was computed inside that window, and nothing re-hashed afterwards. Whatever was
# written during it would have been inside the protected installation and covered by
# no hash at all. Hashing a tree that is already read-only is the only order that
# means anything.
# ---------------------------------------------------------------------------

Write-Step 'Applying the installation ACL'
$account = Get-LocalUser -Name $RuntimeAccount -ErrorAction Stop
$runtimeSid = $account.SID

$acl = Get-Acl -LiteralPath $installFull
# Inheritance off, and every inherited entry dropped rather than copied. Copying them is
# what leaves a stray writable ACE from whatever the parent directory happened to have --
# which is precisely how the editable tree ended up unprotected.
$acl.SetAccessRuleProtection($true, $false)
foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRule($rule) }

$inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$none = [System.Security.AccessControl.PropagationFlags]::None
$allow = [System.Security.AccessControl.AccessControlType]::Allow

# Well-known SIDs, never localised display names.
$systemSid = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
$adminsSid = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'

foreach ($entry in @(
    @{ sid = $systemSid;  rights = 'FullControl' },
    @{ sid = $adminsSid;  rights = 'FullControl' },
    @{ sid = $runtimeSid; rights = 'ReadAndExecute' }
)) {
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $entry.sid,
        [System.Security.AccessControl.FileSystemRights]$entry.rights,
        $inherit, $none, $allow)))
}
Set-Acl -LiteralPath $installFull -AclObject $acl
Write-Detail "SYSTEM and Administrators: Full"
Write-Detail "$RuntimeAccount ($runtimeSid): ReadAndExecute only"


# ---------------------------------------------------------------------------
# 4. the installed code must equal the reviewed code -- hashed after the ACL
# ---------------------------------------------------------------------------

Write-Step 'Comparing the installed package against the reviewed source'
& $BasePython $helper attest --plan $plan --install-root $installFull --python $pythonExe `
    --runtime-version 'DI-RUNTIME 0.1.9' --package-version '0.1.9' `
    --build-backend "$backend"
# --wheel-name / --wheel-sha256 are deliberately absent: attest reads them from the plan,
# which read them from the release. RC5 declared those fields and passed them empty.
if ($LASTEXITCODE -ne 0) {
    throw "The installed package does not match the reviewed source. No attestation was written and this installation must not be used."
}

Write-Step 'Asking the installation to verify itself, isolated'
& $BasePython $helper verify --python $pythonExe --install-root $installFull --plan $plan
if ($LASTEXITCODE -ne 0) { throw "The installation does not verify its own code identity." }

$provenanceJson = & $pythonExe -I -m di_runtime.cli provenance 2>&1 | Out-String
$provenance = $provenanceJson | ConvertFrom-Json
if ($provenance.installation.editable) {
    throw "The installation at $installFull reports itself as editable, which cannot carry release provenance."
}
Write-Detail "package root   $($provenance.package.root)"
Write-Detail "package digest $($provenance.package.package_digest)"
Write-Detail "code identity  $($provenance.code_identity.status)"
if ($provenance.installed_manifest.unattested_bytecode_count -gt 0) {
    Write-Detail "note: $($provenance.installed_manifest.unattested_bytecode_count) compiled cache file(s) present; they are recorded, not attested"
}

# The base interpreter is outside InstallRoot and still supplies the standard library.
# Recorded so the collector can probe it (A22) rather than leaving the gap unnamed.
$basePrefix = $provenance.interpreter.base_prefix
Write-Detail "base interpreter prefix $basePrefix (outside this root; probed by the collector)"

# ---------------------------------------------------------------------------
# 5. the attestation the collector compares against
# ---------------------------------------------------------------------------

$installation = [ordered]@{
    schema              = 'di.installation/2'
    installed_at_utc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    install_root        = $installFull
    habitat_root        = $habitatFull
    runtime_account     = $RuntimeAccount
    runtime_account_sid = $runtimeSid.Value
    interpreter         = [ordered]@{
        path        = $pythonExe
        sha256      = $interpreterHash
        base_prefix = $basePrefix
    }
    package             = $provenance.package
    package_version     = $provenance.package_version
    runtime_version     = $provenance.runtime_version
    code_identity       = $provenance.code_identity
    expected_source_package_digest = $expectedDigest
    installed_package_manifest = Join-Path $installFull 'installed-package-manifest.json'
    build_backend       = "$backend"
    wheel               = $planDocument.wheel
    launch              = [ordered]@{
        supervisor = "$pythonExe -I -m di_runtime.cli --state-dir <habitat>\state --mode supervised supervisor serve ..."
        runtime    = "$pythonExe -I -m di_runtime.cli --state-dir <habitat>\state --mode supervised run"
        isolated   = $true
        note       = 'Both processes use this interpreter, isolated. -I is not optional: without it the working directory -- the habitat, which the individual writes to -- is the first entry on sys.path, so a fake di_runtime folder there would be imported with every hash in the evidence still correct. The console-script shim is a development convenience and is not the attested executable.'
    }
    note = 'Written by Install-DiRelease.ps1 after the installed package digest was required to equal the digest computed from the verified source. The evidence collector compares the live runtime and supervisor against this document.'
}
$installationPath = Join-Path $installFull 'installation.json'
$installation | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $installationPath -Encoding UTF8

Remove-Item -LiteralPath $plan -ErrorAction SilentlyContinue

Write-Host ''
Write-Host ('=' * 66)
Write-Host 'Installed.' -ForegroundColor Green
Write-Host ''
Write-Host '  Start both processes with this interpreter, not with di-runtime.exe:' -ForegroundColor Yellow
Write-Host "    .\Start-DiSupervisor.ps1 -Production -PythonExecutable '$pythonExe' -Root $habitatFull -RequireProtectedInstall"
Write-Host "    .\Start-DiRuntime.ps1 -Command run -PythonExecutable '$pythonExe' -Root $habitatFull -RequireProtectedInstall"
Write-Host ''
Write-Host "  Attestation: $installationPath" -ForegroundColor Cyan
Write-Host ''
