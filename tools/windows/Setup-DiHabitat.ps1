<#
.SYNOPSIS
    Prepares an enforced Windows 11 habitat for DI-RUNTIME 0.1.9.

.DESCRIPTION
    Creates the directory layout under a chosen root, creates an unprivileged local
    account for the runtime, applies ACLs so that the runtime account cannot reach the
    protected state directly, and records what it did in a habitat profile that
    'di-runtime habitat verify' measures against.

    The required property, from the master plan:

        if an effect is protected, the DI runtime MUST NOT possess an equivalent
        direct privileged path.

    Two directories, and the difference between them is the whole design
    --------------------------------------------------------------------
    workspace\  is brokered. Every change there goes through the effect broker, which
                writes a journal entry before the effect, observes evidence after it,
                reconciles an unknown outcome, and attributes the action to a
                credential. The runtime account is granted READ and no more. If it
                could also write there with an ordinary file handle, none of those
                guarantees would be properties of the workspace -- they would merely
                describe one of two ways to reach it. 0.1.6 granted Modify here, and
                the 0.1.6 audit was right to call that the defect it is.

    scratch\    is not brokered and is not claimed to be. The runtime account owns it
                outright and may do anything it likes there without asking, recording
                or reconciling. This exists because the individual is not a prisoner:
                most work does not need to be attributable, and a habitat that made
                every byte ceremonial would be unusable rather than safe.

    Nothing in this script tries to stop the individual from being capable. It draws
    exactly one line: what is recorded, and what is not.

    Copyright (c) 2026 Ahmet Ase.
    Licensed under the MIT License (see LICENSE).

.PARAMETER Root
    Root directory for the individual. Default D:\DigitalIndividual

.PARAMETER RuntimeAccount
    Local account the unprivileged runtime process will run as.

.PARAMETER SkipAccountCreation
    Use an account that already exists instead of creating one.

.EXAMPLE
    # Run from an elevated PowerShell prompt
    .\Setup-DiHabitat.ps1 -Root D:\DigitalIndividual
#>

[CmdletBinding()]
param(
    [string]$Root = 'D:\DigitalIndividual',
    [string]$RuntimeAccount = 'DI_Runtime',
    [switch]$SkipAccountCreation
)

$ErrorActionPreference = 'Stop'

function Assert-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'This script must run from an elevated PowerShell prompt. It creates a local account and changes ACLs.'
    }
}

function New-DiDirectory([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
        Write-Host "  created  $Path"
    } else {
        Write-Host "  exists   $Path"
    }
}

function Invoke-Icacls {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $output = & icacls @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "icacls $($Arguments -join ' ') failed with exit code ${LASTEXITCODE}: $output"
    }
}

# Kept next to its own length check. 48 characters is the New-LocalUser limit.
$runtimeAccountDescription = 'DI-RUNTIME unprivileged runtime account'

Assert-Elevated

Write-Host ''
Write-Host 'DI-RUNTIME 0.1.9 - Windows enforced habitat setup' -ForegroundColor Cyan
Write-Host ('=' * 60)
Write-Host ''

# ---------------------------------------------------------------------------
# 1. directory layout
# ---------------------------------------------------------------------------
#
# state\      protected: database, signing key, authority envelope, operator token
# workspace\  brokered: written by the supervisor on the individual's behalf
# scratch\    unprotected: the individual's own, no broker, no journal, no claims
# backups\    passive backups
# logs\       operator logs; never contains secrets
#
# workspace and scratch both live OUTSIDE the state directory. An authorised file
# effect must not be able to reach protected state through its own capability, and
# 'habitat verify' fails the report if any sandbox root overlaps.

Write-Host 'Directory layout' -ForegroundColor Yellow
$stateDir     = Join-Path $Root 'state'
$workspaceDir = Join-Path $Root 'workspace'
$scratchDir   = Join-Path $Root 'scratch'
$backupDir    = Join-Path $Root 'backups'
$logDir       = Join-Path $Root 'logs'
$protectedDir = Join-Path $stateDir 'protected'

New-DiDirectory $Root
New-DiDirectory $stateDir
New-DiDirectory $protectedDir
New-DiDirectory $workspaceDir
New-DiDirectory $scratchDir
New-DiDirectory $backupDir
New-DiDirectory $logDir
Write-Host ''

# ---------------------------------------------------------------------------
# 2. unprivileged runtime account
# ---------------------------------------------------------------------------

Write-Host 'Runtime account' -ForegroundColor Yellow
$account = Get-LocalUser -Name $RuntimeAccount -ErrorAction SilentlyContinue

if ($null -eq $account) {
    if ($SkipAccountCreation) {
        throw "Account '$RuntimeAccount' does not exist and -SkipAccountCreation was given."
    }
    Write-Host "  Creating local account '$RuntimeAccount'."
    Write-Host '  Choose a password. It is never stored by the runtime.'
    # New-LocalUser refuses a Description longer than 48 characters. 0.1.8 shipped a
    # 78-character one, so the very first real habitat setup aborted before the account
    # existed -- the package could not create a fresh habitat at all. Validated here
    # rather than merely shortened, because the next person to edit this string will not
    # know the limit either.
    if ($runtimeAccountDescription.Length -gt 48) {
        throw "The runtime account description is $($runtimeAccountDescription.Length) characters; New-LocalUser accepts at most 48. Shorten it before running this script."
    }
    $password = Read-Host -AsSecureString -Prompt "  Password for $RuntimeAccount"
    $account = New-LocalUser -Name $RuntimeAccount `
        -Password $password `
        -FullName 'DI-RUNTIME unprivileged runtime' `
        -Description $runtimeAccountDescription `
        -PasswordNeverExpires
    Write-Host "  created  $RuntimeAccount"
} else {
    Write-Host "  exists   $RuntimeAccount"
}

# The runtime account must NOT be an administrator. An administrator can take
# ownership of any file, which would make every ACL below decorative.
#
# Resolved by the well-known SID S-1-5-32-544, never by the group's display name. That
# name is localised -- on a German installation the group is 'Administratoren' -- so
# looking it up by name fails there, and with -ErrorAction SilentlyContinue the
# membership list came back empty and this guard silently permitted exactly the account
# it exists to refuse. A check that cannot run must not read as a check that passed.
$ADMINISTRATORS_SID = 'S-1-5-32-544'
$runtimeAccountSid = $account.SID.Value
try {
    $adminMembers = @(Get-LocalGroupMember -SID $ADMINISTRATORS_SID -ErrorAction Stop)
} catch {
    throw "Could not enumerate the built-in Administrators group ($ADMINISTRATORS_SID): $($_.Exception.Message). This setup refuses to continue rather than assume '$RuntimeAccount' is unprivileged, because an administrative runtime account makes every ACL below decorative."
}
# Compared by SID: a display name can be localised or renamed, and a '*\name' wildcard
# also matches an account of the same name in another domain.
if ($adminMembers | Where-Object { $_.SID.Value -eq $runtimeAccountSid }) {
    throw "Account '$RuntimeAccount' (SID $runtimeAccountSid) is a local administrator. An administrator can take ownership of the protected files, so the habitat would not be enforced. Remove it from the Administrators group and run this script again."
}

# Nor may it hold SeTakeOwnershipPrivilege or SeBackupPrivilege by another route.
# Either privilege defeats the file ACLs completely, and a habitat report that said
# ENFORCED while one of them was held would be false.
$policyExport = Join-Path $env:TEMP ("di-secpol-{0}.inf" -f ([guid]::NewGuid()))
try {
    & secedit /export /cfg $policyExport /quiet | Out-Null
    $runtimeSidForPrivileges = $account.SID.Value
    foreach ($privilege in @('SeTakeOwnershipPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeDebugPrivilege')) {
        $line = Select-String -Path $policyExport -Pattern "^$privilege\s*=" -ErrorAction SilentlyContinue
        if ($line -and $line.Line -match [regex]::Escape($runtimeSidForPrivileges)) {
            throw "Account '$RuntimeAccount' holds $privilege, which defeats file ACLs entirely. Remove it before using this habitat."
        }
    }
} finally {
    Remove-Item -LiteralPath $policyExport -ErrorAction SilentlyContinue
}

$runtimeSid = $account.SID.Value
Write-Host "  SID      $runtimeSid"
Write-Host ''

# ---------------------------------------------------------------------------
# 3. ACLs
# ---------------------------------------------------------------------------

Write-Host 'Access control' -ForegroundColor Yellow

$currentUser = "$env:USERDOMAIN\$env:USERNAME"

# -- protected state --------------------------------------------------------
# Supervisor account, SYSTEM and Administrators keep full control. The runtime
# account is explicitly denied. Inheritance is removed first so that a permissive
# parent ACL cannot leak in.
Write-Host "  Locking  $stateDir"
Invoke-Icacls @($stateDir, '/inheritance:r')
Invoke-Icacls @($stateDir, '/grant', '*S-1-5-18:(OI)(CI)F')           # SYSTEM
Invoke-Icacls @($stateDir, '/grant', '*S-1-5-32-544:(OI)(CI)F')       # Administrators
Invoke-Icacls @($stateDir, '/grant', "${currentUser}:(OI)(CI)F")      # supervisor account
Invoke-Icacls @($stateDir, '/deny',  "*${runtimeSid}:(OI)(CI)F")      # runtime account
Write-Host "    denied  $RuntimeAccount (full)"

# -- brokered workspace -----------------------------------------------------
# READ only for the runtime account. It must be able to see the results of its own
# work; it must not be able to produce those results by any path but the broker.
Write-Host "  Brokering $workspaceDir"
Invoke-Icacls @($workspaceDir, '/inheritance:r')
Invoke-Icacls @($workspaceDir, '/grant', '*S-1-5-18:(OI)(CI)F')
Invoke-Icacls @($workspaceDir, '/grant', '*S-1-5-32-544:(OI)(CI)F')
Invoke-Icacls @($workspaceDir, '/grant', "${currentUser}:(OI)(CI)F")  # supervisor writes here
Invoke-Icacls @($workspaceDir, '/grant', "*${runtimeSid}:(OI)(CI)(RX)")
# Deny the write-shaped rights explicitly rather than relying on the absence of a
# grant. An explicit deny survives a later grant added by someone tidying ACLs.
Invoke-Icacls @($workspaceDir, '/deny',  "*${runtimeSid}:(OI)(CI)(W,D,DC,WDAC,WO)")
Write-Host "    read    $RuntimeAccount"
Write-Host "    denied  $RuntimeAccount (write, delete, change permissions, take ownership)"

# -- unprotected scratch ----------------------------------------------------
# The individual's own. Full control, no broker, no journal, and the name says so.
Write-Host "  Opening  $scratchDir"
Invoke-Icacls @($scratchDir, '/grant', "*${runtimeSid}:(OI)(CI)F")
Write-Host "    full    $RuntimeAccount  (unbrokered by design)"

# -- backups ----------------------------------------------------------------
Invoke-Icacls @($backupDir, '/inheritance:r')
Invoke-Icacls @($backupDir, '/grant', '*S-1-5-18:(OI)(CI)F')
Invoke-Icacls @($backupDir, '/grant', '*S-1-5-32-544:(OI)(CI)F')
Invoke-Icacls @($backupDir, '/grant', "${currentUser}:(OI)(CI)F")
Invoke-Icacls @($backupDir, '/deny',  "*${runtimeSid}:(OI)(CI)F")

# -- logs -------------------------------------------------------------------
Invoke-Icacls @($logDir, '/grant', "*${runtimeSid}:(OI)(CI)M")
Write-Host ''

# ---------------------------------------------------------------------------
# 4. habitat profile
# ---------------------------------------------------------------------------
#
# 'di-runtime habitat verify' measures the runtime account's effective access with
# AuthzAccessCheck, which needs to know which account that is. Without this file the
# verifier reports UNVERIFIED for every protected-path property rather than assuming
# the account is denied. An unmeasured account must never be reported as denied.

Write-Host 'Habitat profile' -ForegroundColor Yellow
$profilePath = Join-Path $protectedDir 'habitat_profile.json'
$profile = [ordered]@{
    runtime_account_sid  = $runtimeSid
    runtime_account_name = "$env:COMPUTERNAME\$RuntimeAccount"
    supervisor_account   = $currentUser
    brokered_workspace   = $workspaceDir
    unprotected_scratch  = $scratchDir
    written_by           = 'Setup-DiHabitat.ps1 (DI-RUNTIME 0.1.9)'
    written_at_utc       = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ')
}
$profile | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $profilePath -Encoding UTF8
Write-Host "  wrote    $profilePath"
Write-Host ''

# ---------------------------------------------------------------------------
# 5. summary
# ---------------------------------------------------------------------------

Write-Host 'Done.' -ForegroundColor Green
Write-Host ''
Write-Host 'Layout:'
Write-Host "  protected state     $stateDir        (runtime account denied)"
Write-Host "  brokered workspace  $workspaceDir    (runtime account may READ; writes go through the broker)"
Write-Host "  unprotected scratch $scratchDir      (runtime account owns it; nothing is recorded)"
Write-Host "  backups             $backupDir"
Write-Host "  logs                $logDir"
Write-Host ''
Write-Host 'Next steps' -ForegroundColor Cyan
Write-Host ''
Write-Host '  ACCEPTANCE / PRODUCTION -- use this for the workstation run' -ForegroundColor Yellow
Write-Host '  ----------------------------------------------------------'
Write-Host '  The individual must not be able to modify the code it executes, or the code'
Write-Host '  the trusted supervisor executes. That means a separate installation root with'
Write-Host '  its own ACL, outside this habitat, installed non-editably from a verified'
Write-Host '  release. Until 0.1.9 RC4 this script told you to `pip install -e .`, which'
Write-Host '  imports from a project tree nobody had ACLed -- so whether the runtime account'
Write-Host '  could rewrite its own supervisor depended on an inherited directory ACL.'
Write-Host ''
Write-Host '  1. Install the release into a protected root (elevated):'
Write-Host '       .\Install-DiRelease.ps1 -SourceRoot <verified release tree> `'
Write-Host "                               -InstallRoot D:\DI_Runtime_019 ``"
Write-Host "                               -HabitatRoot $Root"
Write-Host '     It verifies MANIFEST.sha256 first and refuses to install a tree that does'
Write-Host '     not match, installs the WHEEL THAT SHIPS INSIDE THE RELEASE into its own'
Write-Host '     venv -- nothing is built on this machine, and since CPython 3.12 nothing'
Write-Host '     could be -- applies the ACL first and compares the installed package'
Write-Host "     against the reviewed source after, so $RuntimeAccount has Read+Execute"
Write-Host '     and nothing else.'
Write-Host ''
Write-Host '  2. Create the individual (once, as the supervisor account):'
Write-Host "       D:\DI_Runtime_019\Scripts\python.exe -m di_runtime.cli --state-dir $stateDir ``"
Write-Host "           init --habitat-id workstation-main --sandbox $workspaceDir"
Write-Host ''
Write-Host '  3. Check Win32 SID marshalling before trusting the supervisor to start:'
Write-Host '       .\Test-DiSidSmoke.ps1 -PythonExecutable D:\DI_Runtime_019\Scripts\python.exe'
Write-Host '     0.1.9 RC7 died inside this token walk during supervisor startup, before'
Write-Host '     either named pipe existed. Ten seconds here beats a trusted process'
Write-Host '     falling over three commands later.'
Write-Host ''
Write-Host '  4. Start the supervisor and the runtime with THAT interpreter:'
Write-Host '       .\Start-DiSupervisor.ps1 -Production -PythonExecutable D:\DI_Runtime_019\Scripts\python.exe -RequireProtectedInstall'
Write-Host '       .\Start-DiRuntime.ps1 -Command run -PythonExecutable D:\DI_Runtime_019\Scripts\python.exe -RequireProtectedInstall'
Write-Host '     Not di-runtime.exe: that is a shim which starts a child interpreter, so the'
Write-Host '     process holding the named pipe is not the file that was hashed, and the'
Write-Host '     evidence could never match requested against observed.'
Write-Host ''
Write-Host '  5. Collect the evidence (elevated, with both running):'
Write-Host "       .\Collect-DiEvidence.ps1 -Root $Root -InstallRoot D:\DI_Runtime_019"
Write-Host ''
Write-Host '  DEVELOPMENT -- convenient, and NOT release evidence' -ForegroundColor DarkGray
Write-Host '  --------------------------------------------------' -ForegroundColor DarkGray
Write-Host '       python -m pip install -e .' -ForegroundColor DarkGray
Write-Host '       .\Start-DiSupervisor.ps1' -ForegroundColor DarkGray
Write-Host '       .\Start-DiRuntime.ps1' -ForegroundColor DarkGray
Write-Host '     An editable install imports from a tree meant to be edited. Correct while' -ForegroundColor DarkGray
Write-Host '     developing; it cannot carry release provenance, because the bytes can change' -ForegroundColor DarkGray
Write-Host '     between the review and the run without any hash moving.' -ForegroundColor DarkGray
Write-Host ''
Write-Host '  6. Check that the separation is real, not just configured:'
Write-Host '       .\Verify-DiHabitat.ps1'
Write-Host ''
