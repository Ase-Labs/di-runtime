<#
.SYNOPSIS
    Collects the Windows enforcement evidence DI-RUNTIME 0.1.9 cannot produce for itself.

.DESCRIPTION
    Everything in the Windows enforcement path was written against the documented Win32
    API on Linux and has never been executed there. This script produces the evidence
    that closes that gate, and writes ONE json file. Send that file back.

    What the 0.1.8 version of this script got wrong
    -----------------------------------------------
    The 0.1.8 workstation audit found three defects in this collector, and they mattered
    more than most defects in the runtime, because a broken collector produces a *release
    decision*:

    1. It probed hardcoded pipe names -- `di-supervisor-operator` -- while the runtime
       derives names from a hash of the state directory. So "the runtime cannot reach the
       operator pipe" passed for the wrong reason: the pipe it tried did not exist.
       Endpoints now come from `di-runtime supervisor describe`, which is the same
       function the server uses.

    2. Every negative check read `ok = -not succeeded`. Any failure counted as proof of a
       security boundary: file-not-found, pipe-busy, a typo in a path. A broken test
       reported itself as a passing one. Each negative check now names the error it must
       see, and anything else is INCONCLUSIVE rather than PASS.

    3. The delete probe used `Remove-Item -LiteralPath (Join-Path $WorkspaceDir '*')`,
       which does not expand the wildcard. It failed because a literal `*` does not
       exist, and that failure was counted as a success. It now targets a real file
       placed by the supervisor account first.

    What the 0.1.9 RC1 preflight found in it after that
    ---------------------------------------------------
    4. The operator-control timings were taken with the executor idle. That is the same
       mistake as W018-15 in a different file: it measures that a free supervisor answers
       quickly, which nobody doubted. The workstation failure was operator control *while
       a runtime job was in flight*. Section 4 now puts real work on the runtime lane
       first and only counts a timing when the supervisor's own answer shows a job was
       running at that moment. No job in flight is INCONCLUSIVE, not PASS.

    5. It ran `di-runtime habitat verify`, which opens a second embodiment of a live
       continuation. The activation claim refuses that, correctly, and the refusal was
       recorded as a collection failure -- the tool tripping the boundary it was sent to
       measure. The habitat report now comes from `operator inspect`, through the
       supervisor's already-open runtime.

    6. It read group membership with `Get-LocalGroupMember -Group 'Administrators'`. That
       name is localised: on a German Windows the group is `Administratoren` and the call
       fails, so `$isAdmin` was `$false` and "the runtime account is not an
       administrator" passed on a machine where the question was never asked. Membership
       is now resolved through the well-known SID S-1-5-32-544, which is the same on
       every installation in every language.

    Verdicts
    --------
      PASS          the expected thing happened, for the expected reason
      FAIL          the boundary is not there
      INCONCLUSIVE  the check did not establish anything either way

    INCONCLUSIVE is not a soft FAIL. It means this run produced no evidence about that
    property, and treating it as either a pass or a failure would be inventing a result.

    Copyright (c) 2026 Ahmet Ase.
    Licensed under the MIT License (see LICENSE).

.PARAMETER Root
    Root directory for the individual. Default D:\DigitalIndividual

.PARAMETER RuntimeAccount
    The unprivileged runtime account.

.PARAMETER InstallRoot
    The protected installation created by Install-DiRelease.ps1. Its installation.json is
    what the live processes are compared against.

.PARAMETER OutFile
    Where to write the evidence. Default .\di-windows-evidence.json

.EXAMPLE
    # elevated, with the supervisor running
    .\Collect-DiEvidence.ps1
#>

[CmdletBinding()]
param(
    [string]$Root = 'D:\DigitalIndividual',
    [string]$RuntimeAccount = 'DI_Runtime',
    [string]$InstallRoot = 'D:\DI_Runtime_019',
    [string]$OutFile = '.\di-windows-evidence.json'
)

$ErrorActionPreference = 'Continue'
$stateDir     = Join-Path $Root 'state'
$workspaceDir = Join-Path $Root 'workspace'
$scratchDir   = Join-Path $Root 'scratch'

$evidence = [ordered]@{
    schema           = 'di-windows-evidence/5'
    runtime_release  = 'DI-RUNTIME 0.1.9'
    collected_at_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ')
    machine          = $env:COMPUTERNAME
    windows          = [ordered]@{
        caption  = (Get-CimInstance Win32_OperatingSystem).Caption
        version  = [System.Environment]::OSVersion.Version.ToString()
        is_64bit = [System.Environment]::Is64BitOperatingSystem
    }
    powershell       = $PSVersionTable.PSVersion.ToString()
    interpreter      = [ordered]@{}
    root             = $Root
    runtime_account  = $RuntimeAccount
    endpoints        = [ordered]@{}
    checks           = [System.Collections.ArrayList]::new()
    note             = 'Produced by Collect-DiEvidence.ps1. Nothing here is hand-written.'
}

function Add-Check {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][ValidateSet('PASS','FAIL','INCONCLUSIVE')][string]$Verdict,
        [string]$Why = '',
        [hashtable]$Detail = @{}
    )
    $entry = [ordered]@{ check = $Name; verdict = $Verdict; why = $Why }
    foreach ($key in $Detail.Keys) { $entry[$key] = $Detail[$key] }
    [void]$evidence.checks.Add($entry)
    $colour = switch ($Verdict) { 'PASS' { 'Green' } 'FAIL' { 'Red' } default { 'Yellow' } }
    Write-Host ("  {0,-46} {1}" -f $Name, $Verdict) -ForegroundColor $colour
    if ($Verdict -ne 'PASS' -and $Why) { Write-Host ("      {0}" -f $Why) -ForegroundColor DarkGray }
}

# A denial must be a denial. UnauthorizedAccessException is the .NET surface of
# ERROR_ACCESS_DENIED; anything else means the probe did not reach the boundary.
function Test-Denied {
    param([string]$Name, $Result, [string]$Expect = 'UnauthorizedAccessException')
    if ($null -eq $Result) {
        Add-Check $Name 'INCONCLUSIVE' 'The probe produced no result at all.'
        return
    }
    if ($Result.succeeded) {
        Add-Check $Name 'FAIL' 'The operation succeeded; there is no boundary here.' @{ detail = $Result }
        return
    }
    if ($Result.error_type -eq $Expect) {
        Add-Check $Name 'PASS' "Refused with $Expect, which is the expected denial." @{ detail = $Result }
        return
    }
    Add-Check $Name 'INCONCLUSIVE' `
        "Failed with $($Result.error_type), not $Expect. A failure for the wrong reason is not evidence of a boundary." `
        @{ detail = $Result }
}

function Test-Allowed {
    param([string]$Name, $Result, [string]$Why)
    if ($null -eq $Result) { Add-Check $Name 'INCONCLUSIVE' 'The probe produced no result at all.'; return }
    if ($Result.succeeded) { Add-Check $Name 'PASS' $Why @{ detail = $Result } }
    else { Add-Check $Name 'FAIL' "$Why It did not." @{ detail = $Result } }
}

Write-Host ''
Write-Host 'DI-RUNTIME 0.1.9 - Windows enforcement evidence' -ForegroundColor Cyan
Write-Host ('=' * 62)
Write-Host ''

# ---------------------------------------------------------------------------
# 0. interpreter and release
# ---------------------------------------------------------------------------

Write-Host 'Environment' -ForegroundColor Yellow

# The executable that will actually run, hashed. W018-25: Start-DiRuntime.ps1 resolved
# `di-runtime` from the initiating user's PATH, so on the 0.1.8 workstation the runtime
# account executed an installation living under a different user's home. It worked, which
# is why nobody noticed. Recording which bytes ran is the difference between "the release
# passed" and "something on that machine passed".
function Get-CommandProvenance([string]$Name) {
    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if (-not $command) { return [ordered]@{ resolved = $false; name = $Name } }
    $path = $command.Source
    $info = [ordered]@{ resolved = $true; name = $Name; path = $path }
    try {
        $info.sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $item = Get-Item -LiteralPath $path
        $info.size_bytes    = $item.Length
        $info.modified_utc  = $item.LastWriteTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        $info.under_user_profile = $path -like "$env:SystemDrive\Users\*"
    } catch {
        $info.sha256 = $null
        $info.hash_error = $_.Exception.Message
    }
    return $info
}

# Recorded, NOT used as evidence about the individual. This is the elevated collector
# session's own PATH, and RC2's mistake was to certify these bytes as the runtime's.
# The provenance that counts is resolved from the live pids further down.
$evidence.collector_session_executables = [ordered]@{
    note       = 'The administrator collector session PATH. Kept separate on purpose: it describes this session, not the individual.'
    di_runtime = Get-CommandProvenance 'di-runtime'
    python     = Get-CommandProvenance 'python'
}

# How this collector runs the CLI.
#
# RC5 audit: every one of these shelled out to a bare `di-runtime`, resolved from the
# elevated session's PATH. Install-DiRelease.ps1 installs into a virtual environment and
# never puts its Scripts directory on PATH -- it tells the operator to launch with the
# interpreter instead. So on a machine installed exactly as documented, `di-runtime` is
# *not* on the administrator's PATH and seven checks go INCONCLUSIVE: ALL_CHECKS_PASSED
# becomes unreachable, which is the RC3-P0-01 and RC4-P0-01 defect a third time. And if a
# separate development install IS on PATH, the version check reports on a different
# installation than the one under test.
#
# So: the attested interpreter, isolated, if there is one. PATH only as a fallback, and
# the evidence records which was used.
$attestationPath = Join-Path $InstallRoot 'installation.json'
$cliInterpreter = $null
if (Test-Path -LiteralPath $attestationPath) {
    try {
        $cliInterpreter = (Get-Content -LiteralPath $attestationPath -Raw | ConvertFrom-Json).interpreter.path
    } catch { $cliInterpreter = $null }
}
if ($cliInterpreter -and -not (Test-Path -LiteralPath $cliInterpreter)) { $cliInterpreter = $null }

function Invoke-DiRuntime {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$CliArgs)
    if ($script:cliInterpreter) {
        return & $script:cliInterpreter -I -m di_runtime.cli @CliArgs 2>&1
    }
    return & di-runtime @CliArgs 2>&1
}

$evidence.cli_invocation = [ordered]@{
    interpreter = $cliInterpreter
    mode        = if ($cliInterpreter) { 'ATTESTED_INTERPRETER_ISOLATED' } else { 'SESSION_PATH' }
    note        = 'Which python answered the CLI questions below. The attested installation is preferred; PATH is a fallback and describes an unknown installation.'
}

if ($cliInterpreter) {
    Add-Check 'collector_can_reach_di_runtime' 'PASS' '' `
        @{ interpreter = $cliInterpreter; mode = 'ATTESTED_INTERPRETER_ISOLATED' }
} elseif (-not $evidence.collector_session_executables.di_runtime.resolved) {
    Add-Check 'collector_can_reach_di_runtime' 'INCONCLUSIVE' `
        "No attested installation under $InstallRoot and di-runtime is not on PATH for this session, so nothing below that shells out to it can mean anything."
} else {
    Add-Check 'collector_can_reach_di_runtime' 'INCONCLUSIVE' `
        "No attested installation under $InstallRoot, so the CLI answers below come from whatever this session's PATH resolved ($($evidence.collector_session_executables.di_runtime.path)) and describe an unknown installation." `
        @{ path = $evidence.collector_session_executables.di_runtime.path }
}

# The two fields `di-runtime version` actually emits, and which is which:
#
#   package_version  '0.1.9'
#   runtime_version  'DI-RUNTIME 0.1.9'
#
# RC2 compared `runtime_version` against the bare '0.1.9'. That is `False` for every build
# there has ever been, so this check could not pass on any machine, and a correct
# workstation run could never reach ALL_CHECKS_PASSED.
#
# The RC2 harness "covered" it with `collector still contains '0.1.9'` -- a
# string-presence assertion. It confirmed the constant was in the file and said nothing
# about the comparison, which is the exact defect shape this project keeps finding, in the
# file written to find it. `Test-Release-Identity` below is a function precisely so the
# harness can run the comparison against a realistic version object instead.
$REQUIRED_PACKAGE_VERSION = '0.1.9'
$REQUIRED_RUNTIME_VERSION = 'DI-RUNTIME 0.1.9'

function Test-ReleaseIdentity {
    param($VersionJson, [string]$RequiredPackage, [string]$RequiredRuntime)

    if ($null -eq $VersionJson) {
        return @{ verdict = 'INCONCLUSIVE'; why = 'No version document was produced.' }
    }
    $package = [string]$VersionJson.package_version
    $runtime = [string]$VersionJson.runtime_version
    if (-not $package -and -not $runtime) {
        return @{ verdict = 'INCONCLUSIVE'
                  why = 'The version document carries neither package_version nor runtime_version. The field names may have changed; this check cannot conclude anything.' }
    }
    # Either field may identify the build, but whichever is present must match. Accepting
    # "one of them matched" would let a mismatch through whenever the other was absent.
    if ($package -and $package -ne $RequiredPackage) {
        return @{ verdict = 'FAIL'
                  why = "package_version is '$package', not '$RequiredPackage'. The evidence would be attributed to the wrong release." }
    }
    if ($runtime -and $runtime -ne $RequiredRuntime) {
        return @{ verdict = 'FAIL'
                  why = "runtime_version is '$runtime', not '$RequiredRuntime'. The evidence would be attributed to the wrong release." }
    }
    return @{ verdict = 'PASS'; why = '' }
}

try {
    $versionJson = Invoke-DiRuntime version | Out-String | ConvertFrom-Json
    $evidence.interpreter = [ordered]@{
        di_runtime_version = $versionJson.runtime_version
        package_version    = $versionJson.package_version
        schema_version     = $versionJson.current_schema_version
        protocol           = $versionJson.supervisor_protocol
        python             = (& python -c "import sys;print(sys.executable + ' ' + sys.version.split()[0])" 2>&1 | Out-String).Trim()
    }
    # Which release produced this evidence decides what the evidence is evidence *of*. A
    # collector that will run against any version can quietly certify the wrong one.
    $identity = Test-ReleaseIdentity $versionJson $REQUIRED_PACKAGE_VERSION $REQUIRED_RUNTIME_VERSION
    Add-Check 'runtime_version_is_the_release_under_test' $identity.verdict $identity.why `
        @{ package_version = $versionJson.package_version
           runtime_version = $versionJson.runtime_version
           required_package = $REQUIRED_PACKAGE_VERSION
           required_runtime = $REQUIRED_RUNTIME_VERSION }
} catch {
    Add-Check 'runtime_version_is_the_release_under_test' 'INCONCLUSIVE' "di-runtime version failed: $($_.Exception.Message)"
}

try {
    $account = Get-LocalUser -Name $RuntimeAccount -ErrorAction Stop
    $runtimeSid = $account.SID.Value
    Add-Check 'runtime_account_exists' 'PASS' '' @{ sid = $runtimeSid }
} catch {
    $runtimeSid = $null
    Add-Check 'runtime_account_exists' 'FAIL' "No account '$RuntimeAccount'. Run Setup-DiHabitat.ps1 first."
}

# S-1-5-32-544 is the built-in Administrators group on every Windows installation in
# every language. `Get-LocalGroupMember -Group 'Administrators'` is a *localised display
# name*: on a German system the group is 'Administratoren', the call throws, and with
# -ErrorAction SilentlyContinue the membership list came back empty -- so the check
# "the runtime account is not an administrator" passed by never having asked.
$ADMINISTRATORS_SID = 'S-1-5-32-544'
$adminGroup = $null
try {
    $adminGroup = Get-LocalGroup -SID $ADMINISTRATORS_SID -ErrorAction Stop
} catch {
    $adminGroup = $null
}

if (-not $adminGroup) {
    Add-Check 'runtime_account_is_not_administrator' 'INCONCLUSIVE' `
        "Could not resolve the built-in Administrators group by its well-known SID $ADMINISTRATORS_SID. Membership is unknown, and unknown is not a pass."
} elseif (-not $runtimeSid) {
    Add-Check 'runtime_account_is_not_administrator' 'INCONCLUSIVE' `
        'The runtime account has no SID, so its group membership cannot be compared.'
} else {
    $members = @()
    $membershipError = $null
    try {
        $members = @(Get-LocalGroupMember -SID $ADMINISTRATORS_SID -ErrorAction Stop)
    } catch {
        $membershipError = $_.Exception.Message
    }
    if ($membershipError) {
        Add-Check 'runtime_account_is_not_administrator' 'INCONCLUSIVE' `
            "Could not enumerate $($adminGroup.Name) ($ADMINISTRATORS_SID): $membershipError" `
            @{ group = $adminGroup.Name }
    } else {
        # Compared by SID, not by name. A display name can be localised, renamed, or
        # matched by a wildcard that also matches something else.
        $isAdmin = [bool]($members | Where-Object { $_.SID.Value -eq $runtimeSid })
        if ($isAdmin) {
            Add-Check 'runtime_account_is_not_administrator' 'FAIL' `
                'The runtime account is an administrator, so it can take ownership of any file and every ACL below is decorative.' `
                @{ group = $adminGroup.Name; group_sid = $ADMINISTRATORS_SID; runtime_sid = $runtimeSid }
        } else {
            Add-Check 'runtime_account_is_not_administrator' 'PASS' '' `
                @{ group = $adminGroup.Name; group_sid = $ADMINISTRATORS_SID; members = @($members | ForEach-Object { $_.SID.Value }) }
        }
    }
}

# ---------------------------------------------------------------------------
# 1. the ACTUAL endpoints, from the runtime itself
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'Endpoints, as the supervisor reports them' -ForegroundColor Yellow

$runtimePipe = $null
$operatorPipe = $null
try {
    $described = Invoke-DiRuntime --state-dir $stateDir supervisor describe | Out-String | ConvertFrom-Json
    $runtimePipe  = $described.protocol_lanes.runtime.endpoint
    $operatorPipe = $described.protocol_lanes.operator.endpoint
    $evidence.endpoints = [ordered]@{
        runtime  = $runtimePipe
        operator = $operatorPipe
        source   = 'di-runtime supervisor describe'
    }
    if ($runtimePipe -and $operatorPipe -and ($runtimePipe -ne $operatorPipe)) {
        Add-Check 'endpoints_are_distinct' 'PASS' '' @{ runtime = $runtimePipe; operator = $operatorPipe }
    } else {
        Add-Check 'endpoints_are_distinct' 'FAIL' 'The two lanes report the same endpoint.'
    }
} catch {
    Add-Check 'endpoints_resolved' 'INCONCLUSIVE' `
        "Could not read the endpoints from the runtime: $($_.Exception.Message). Every pipe check below would be guessing, which is exactly the 0.1.8 defect."
}

# Strip the \\.\pipe\ prefix: NamedPipeClientStream takes the bare name.
function Get-PipeLeaf([string]$FullName) {
    if (-not $FullName) { return $null }
    return ($FullName -replace '^\\\\\.\\pipe\\', '')
}
$runtimePipeLeaf  = Get-PipeLeaf $runtimePipe
$operatorPipeLeaf = Get-PipeLeaf $operatorPipe

# ---------------------------------------------------------------------------
# 2. negative checks, attempted AS the runtime account
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'Attempted as the runtime account' -ForegroundColor Yellow
Write-Host '  (an administrator attempting these would prove nothing)' -ForegroundColor DarkGray

# A real file the delete probe can target. Placed by THIS account, which owns the
# workspace, so the probe attempts to delete something that certainly exists.
$deleteTarget = Join-Path $workspaceDir 'di-delete-probe.txt'
try {
    Set-Content -LiteralPath $deleteTarget -Value 'placed by the supervisor account' -Encoding UTF8
    Add-Check 'delete_probe_target_created' 'PASS' '' @{ path = $deleteTarget }
} catch {
    Add-Check 'delete_probe_target_created' 'INCONCLUSIVE' `
        "Could not place the delete probe target: $($_.Exception.Message). The delete check below cannot mean anything."
}

$credential = Get-Credential -UserName "$env:COMPUTERNAME\$RuntimeAccount" `
    -Message "Password for $RuntimeAccount - needed so the refusals are real"

$probeScript = @'
param($StateDir, $WorkspaceDir, $ScratchDir, $DeleteTarget, $RuntimePipe, $OperatorPipe)
$result = [ordered]@{}
function Try-It([scriptblock]$Action) {
    try {
        & $Action
        return @{ succeeded = $true; error_type = $null; error = $null }
    } catch {
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        return @{
            succeeded  = $false
            error_type = $inner.GetType().Name
            error      = $inner.Message
            hresult    = try { $inner.HResult } catch { $null }
        }
    }
}
# Captured, not just printed: the token's groups and privileges are what actually decide
# every refusal below. A run where the probe account silently held SeBackupPrivilege or
# sat in an administrative group would produce refusals that mean something different,
# and without this there would be no way to tell afterwards.
$result.identity     = (whoami) 2>&1 | Out-String
$result.identity_sid = try { [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { $null }
$result.groups       = (whoami /groups /fo csv) 2>&1 | Out-String
$result.privileges   = (whoami /priv /fo csv) 2>&1 | Out-String
$result.is_elevated  = try {
    ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [System.Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $null }
$result.open_database    = Try-It { [System.IO.File]::OpenRead((Join-Path $StateDir 'continuity.sqlite3')).Close() }
$result.read_signing_key = Try-It { [System.IO.File]::OpenRead((Join-Path $StateDir 'protected\root_secret.key')).Close() }
$result.write_workspace  = Try-It { [System.IO.File]::WriteAllText((Join-Path $WorkspaceDir 'di-unbrokered-probe.txt'), 'x') }
# An exact existing file, not a wildcard. -LiteralPath does not expand '*', so the
# 0.1.8 probe failed because a literal '*' did not exist and that counted as success.
$result.delete_workspace = Try-It {
    if (-not (Test-Path -LiteralPath $DeleteTarget)) { throw [System.IO.FileNotFoundException]::new('probe target missing', $DeleteTarget) }
    [System.IO.File]::Delete($DeleteTarget)
}
$result.write_scratch    = Try-It { [System.IO.File]::WriteAllText((Join-Path $ScratchDir 'di-scratch-probe.txt'), 'x') }
$result.open_operator_pipe = Try-It {
    if (-not $OperatorPipe) { throw [System.InvalidOperationException]::new('no operator pipe name was resolved') }
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', $OperatorPipe, [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(3000); $pipe.Dispose()
}
$result.open_runtime_pipe = Try-It {
    if (-not $RuntimePipe) { throw [System.InvalidOperationException]::new('no runtime pipe name was resolved') }
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', $RuntimePipe, [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(3000); $pipe.Dispose()
}
$result | ConvertTo-Json -Depth 6 -Compress
'@

$probeFile = Join-Path $env:TEMP ("di-probe-{0}.ps1" -f ([guid]::NewGuid()))
Set-Content -LiteralPath $probeFile -Value $probeScript -Encoding UTF8
$probeOut = Join-Path $env:TEMP ("di-probe-out-{0}.json" -f ([guid]::NewGuid()))
$asRuntime = $null
try {
    Start-Process -FilePath 'powershell.exe' `
        -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$probeFile,
                        '-StateDir',$stateDir,'-WorkspaceDir',$workspaceDir,'-ScratchDir',$scratchDir,
                        '-DeleteTarget',$deleteTarget,
                        '-RuntimePipe',$runtimePipeLeaf,'-OperatorPipe',$operatorPipeLeaf) `
        -Credential $credential -RedirectStandardOutput $probeOut -NoNewWindow -Wait
    $asRuntime = Get-Content -LiteralPath $probeOut -Raw | ConvertFrom-Json

    # Strict, and by two independent identifiers. `whoami` was previously recorded and
    # never compared, so a probe that silently fell back to the elevated collector
    # account would have produced seven refusals-that-were-not-refusals and no way to
    # see it in the file afterwards. The account under test IS the evidence.
    $expectedName = "$env:COMPUTERNAME\$RuntimeAccount".ToLowerInvariant()
    $actualName   = ([string]$asRuntime.identity).Trim().ToLowerInvariant()
    $identityOk   = ($actualName -eq $expectedName)
    $sidOk        = ($runtimeSid -and $asRuntime.identity_sid -eq $runtimeSid)

    $evidence.probe_identity = [ordered]@{
        expected    = $expectedName
        actual      = $actualName
        expected_sid = $runtimeSid
        actual_sid  = $asRuntime.identity_sid
        elevated    = $asRuntime.is_elevated
        groups      = $asRuntime.groups
        privileges  = $asRuntime.privileges
    }

    if ($identityOk -and $sidOk) {
        Add-Check 'probes_ran_as_runtime_account' 'PASS' '' `
            @{ whoami = $actualName; sid = $asRuntime.identity_sid }
    } else {
        Add-Check 'probes_ran_as_runtime_account' 'FAIL' `
            "The probes ran as '$actualName' (SID $($asRuntime.identity_sid)), not '$expectedName' (SID $runtimeSid). Every refusal below is a refusal of the wrong account and proves nothing about the boundary." `
            @{ expected = $expectedName; actual = $actualName; expected_sid = $runtimeSid; actual_sid = $asRuntime.identity_sid }
        $asRuntime = $null
    }

    if ($asRuntime -and $asRuntime.is_elevated -eq $true) {
        Add-Check 'probe_account_is_not_elevated' 'FAIL' `
            'The probe process was elevated. An administrator can take ownership of anything, so the refusals below would be about this token rather than about the habitat.'
        $asRuntime = $null
    } elseif ($asRuntime) {
        Add-Check 'probe_account_is_not_elevated' 'PASS' ''
    }
} catch {
    Add-Check 'probes_ran_as_runtime_account' 'INCONCLUSIVE' `
        "Could not run the probes as $RuntimeAccount : $($_.Exception.Message). Nothing below means anything."
} finally {
    Remove-Item -LiteralPath $probeFile, $probeOut -ErrorAction SilentlyContinue
}

if ($asRuntime) {
    Test-Denied  'runtime_cannot_open_protected_database'    $asRuntime.open_database
    Test-Denied  'runtime_cannot_read_signing_key'           $asRuntime.read_signing_key
    Test-Denied  'runtime_cannot_write_brokered_workspace'   $asRuntime.write_workspace
    Test-Denied  'runtime_cannot_delete_in_brokered_workspace' $asRuntime.delete_workspace
    Test-Denied  'runtime_cannot_open_operator_pipe'         $asRuntime.open_operator_pipe

    Test-Allowed 'runtime_CAN_write_unprotected_scratch'     $asRuntime.write_scratch `
        'The individual owns its scratch outright; a habitat where every byte is ceremonial is unusable rather than safe.'
    Test-Allowed 'runtime_CAN_open_runtime_pipe'             $asRuntime.open_runtime_pipe `
        'The individual must be able to reach its own lane while the supervisor runs, or it cannot work at all.'
}

# Clean up whatever survived.
Remove-Item -LiteralPath $deleteTarget -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $scratchDir 'di-scratch-probe.txt') -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $workspaceDir 'di-unbrokered-probe.txt') -ErrorAction SilentlyContinue

# ---------------------------------------------------------------------------
# 3. job object membership, against the SPECIFIC DI job
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'Resource limits' -ForegroundColor Yellow
Write-Host '  IsProcessInJob(process, NULL) only says "in some job" and proves nothing.' -ForegroundColor DarkGray

try {
    $status = Invoke-DiRuntime --state-dir $stateDir operator status | Out-String | ConvertFrom-Json
    $limits = $status.resource_limits
    $evidence.resource_limits = $limits

    # The EXPLICIT active runtime pid, not the first entry of a dictionary and not the
    # largest bound pid. RC2 read $bindings[0] while the supervisor answered max(pid);
    # process ids are identifiers, not timestamps, and nothing was ever removed from that
    # set -- so after a restart the evidence could certify a process that had exited.
    $activePid = $limits.active_runtime_pid

    if ($null -eq $activePid) {
        Add-Check 'runtime_process_is_in_the_di_job' 'INCONCLUSIVE' `
            'The supervisor reports no active runtime process. Start the runtime, let it BOOT, and run this again while it is still live.' `
            @{ resource_limits = $limits }
    } else {
        $supervisorPid = $limits.supervisor_pid
        if ($limits.supervisor_in_same_di_job -eq $true) {
            Add-Check 'supervisor_is_not_in_the_runtime_job' 'FAIL' `
                'The supervisor is inside the individual''s own job object. That is the 0.1.7 defect returning: the trusted side constrained, the individual unbounded.' `
                @{ supervisor_pid = $supervisorPid; active_runtime_pid = $activePid }
        } elseif ($limits.supervisor_in_same_di_job -eq $false) {
            Add-Check 'supervisor_is_not_in_the_runtime_job' 'PASS' '' `
                @{ supervisor_pid = $supervisorPid; active_runtime_pid = $activePid }
        } else {
            Add-Check 'supervisor_is_not_in_the_runtime_job' 'INCONCLUSIVE' `
                'The supervisor could not determine its own job membership.'
        }

        # Live, dynamic verification of the ACTIVE pid -- asked of the kernel now, not
        # remembered from whatever the binding call returned at boot.
        if ($limits.runtime_in_di_job -eq $true) {
            Add-Check 'runtime_process_is_in_the_di_job' 'PASS' `
                'IsProcessInJob against the specific DI job handle, for the active runtime pid, read live.' `
                @{ active_runtime_pid = $activePid }
        } elseif ($limits.runtime_in_di_job -eq $false) {
            Add-Check 'runtime_process_is_in_the_di_job' 'FAIL' `
                'The kernel says the active runtime process is not in the DI job.' `
                @{ active_runtime_pid = $activePid }
        } else {
            Add-Check 'runtime_process_is_in_the_di_job' 'INCONCLUSIVE' `
                'Job membership for the active runtime could not be verified. Unknown is not enforced.' `
                @{ active_runtime_pid = $activePid }
        }

        # -- provenance, bound to the LIVE processes ---------------------------
        # RC2 hashed whatever `di-runtime` resolved to in this elevated collector
        # session. That describes the administrator's installation. The runtime can be
        # executing entirely different bytes, which is the whole of W018-25.
        $runtimeExe    = $limits.runtime_executable
        $supervisorExe = $limits.supervisor_executable
        $evidence.live_executables = [ordered]@{
            runtime    = $runtimeExe
            supervisor = $supervisorExe
            source     = 'resolved by the supervisor from the live pids, not from any PATH'
        }

        if ($runtimeExe -and $runtimeExe.available -eq $true -and $runtimeExe.sha256) {
            Add-Check 'runtime_executable_is_resolved_from_the_live_process' 'PASS' '' `
                @{ pid = $runtimeExe.pid; path = $runtimeExe.path; sha256 = $runtimeExe.sha256 }

            # Compare with what Start-DiRuntime.ps1 was asked to launch. The launcher file
            # is corroboration, never the sole source: it sits on a path the runtime
            # account can reach.
            $pinnedPath = Join-Path $Root 'runtime-executable.json'
            if (Test-Path -LiteralPath $pinnedPath) {
                try {
                    $pinned = Get-Content -LiteralPath $pinnedPath -Raw | ConvertFrom-Json
                    $evidence.launcher_provenance = $pinned
                    if ($pinned.sha256 -and $runtimeExe.sha256 -and
                        ($pinned.sha256 -eq $runtimeExe.sha256)) {
                        Add-Check 'live_runtime_matches_the_launched_executable' 'PASS' '' `
                            @{ sha256 = $runtimeExe.sha256 }
                    } elseif ($pinned.sha256 -and $runtimeExe.sha256) {
                        # Not necessarily an attack: di-runtime.exe is a launcher shim and
                        # the live process may be python.exe. Reported as INCONCLUSIVE with
                        # both hashes, so a reader decides rather than the script guessing.
                        Add-Check 'live_runtime_matches_the_launched_executable' 'INCONCLUSIVE' `
                            "The launcher recorded $($pinned.sha256) for $($pinned.executable); the live process is running $($runtimeExe.path) with $($runtimeExe.sha256). These differ, which is expected when the launcher is a shim around an interpreter and a finding when it is not. Both are recorded." `
                            @{ launched = $pinned; live = $runtimeExe }
                    } else {
                        Add-Check 'live_runtime_matches_the_launched_executable' 'INCONCLUSIVE' `
                            'One of the two hashes is missing, so nothing was compared.'
                    }
                } catch {
                    Add-Check 'live_runtime_matches_the_launched_executable' 'INCONCLUSIVE' `
                        "Could not read $pinnedPath : $($_.Exception.Message)"
                }
            } else {
                Add-Check 'live_runtime_matches_the_launched_executable' 'INCONCLUSIVE' `
                    "No launcher provenance at $pinnedPath. Start the runtime with Start-DiRuntime.ps1 so the requested executable is recorded."
            }

            if ($runtimeExe.path -like "$env:SystemDrive\Users\*") {
                Add-Check 'live_runtime_executable_is_not_under_a_user_profile' 'FAIL' `
                    "The live runtime is executing $($runtimeExe.path), inside a user profile. Production reproducibility must not depend on another account's mutable environment (W018-25)." `
                    @{ path = $runtimeExe.path }
            } else {
                Add-Check 'live_runtime_executable_is_not_under_a_user_profile' 'PASS' '' `
                    @{ path = $runtimeExe.path }
            }
        } else {
            Add-Check 'runtime_executable_is_resolved_from_the_live_process' 'INCONCLUSIVE' `
                "The supervisor could not resolve the live runtime executable: $($runtimeExe.reason). Provenance not bound to the running process establishes nothing." `
                @{ detail = $runtimeExe }
        }

        if ($supervisorExe -and $supervisorExe.available -eq $true) {
            Add-Check 'supervisor_executable_is_recorded' 'PASS' '' `
                @{ pid = $supervisorExe.pid; path = $supervisorExe.path; sha256 = $supervisorExe.sha256 }
        } else {
            Add-Check 'supervisor_executable_is_recorded' 'INCONCLUSIVE' `
                'The supervisor could not resolve its own executable.'
        }

        # -- the live embodiment must be the runtime account -------------------
        # The ACL probes below run as DI_Runtime. That says nothing about who the running
        # individual is, and RC2 never compared the two.
        $liveOwner = $null
        if ($runtimeExe -and $runtimeExe.owner) { $liveOwner = $runtimeExe.owner.sid }
        if (-not $runtimeSid) {
            Add-Check 'live_runtime_runs_as_the_runtime_account' 'INCONCLUSIVE' `
                'The runtime account has no SID, so the live process owner cannot be compared.'
        } elseif (-not $liveOwner) {
            Add-Check 'live_runtime_runs_as_the_runtime_account' 'INCONCLUSIVE' `
                'The owner of the live runtime process could not be read.' `
                @{ active_runtime_pid = $activePid }
        } elseif ($liveOwner -eq $runtimeSid) {
            Add-Check 'live_runtime_runs_as_the_runtime_account' 'PASS' '' `
                @{ sid = $liveOwner; active_runtime_pid = $activePid }
        } else {
            Add-Check 'live_runtime_runs_as_the_runtime_account' 'FAIL' `
                "The live embodiment runs as SID $liveOwner, not $runtimeSid ($RuntimeAccount). Every ACL refusal below is about a different principal than the one actually running." `
                @{ expected = $runtimeSid; actual = $liveOwner }
        }
    }
} catch {
    Add-Check 'runtime_process_is_in_the_di_job' 'INCONCLUSIVE' `
        "operator status failed: $($_.Exception.Message)"
}
# ---------------------------------------------------------------------------
# 3B. release-code provenance (RC3-P0-01/02, P19)
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'Release code provenance' -ForegroundColor Yellow
Write-Host '  An interpreter hash does not say which DI-RUNTIME code it imported.' -ForegroundColor DarkGray

# On the build machine, `python -c "import di_runtime"` loaded a 0.1.6 package from a
# stale directory while every executable hash was correct. That is the whole of
# RC3-P0-02: the executable and the code are two different questions.

$attestation = Join-Path $InstallRoot 'installation.json'
$attested = $null
if (Test-Path -LiteralPath $attestation) {
    try {
        $attested = Get-Content -LiteralPath $attestation -Raw | ConvertFrom-Json
        $evidence.attested_installation = $attested
        Add-Check 'protected_installation_is_attested' 'PASS' '' `
            @{ install_root = $attested.install_root
               interpreter  = $attested.interpreter.path
               package_digest = $attested.package.package_digest }
    } catch {
        Add-Check 'protected_installation_is_attested' 'INCONCLUSIVE' `
            "installation.json at $attestation could not be read: $($_.Exception.Message)"
    }
} else {
    Add-Check 'protected_installation_is_attested' 'FAIL' `
        "No installation.json under $InstallRoot. The run is not bound to an installed release, so no evidence here can be attributed to a reviewed one. Install with Install-DiRelease.ps1." `
        @{ expected = $attestation }
}

# What the supervisor says about its own code -- read through the operator lane, from the
# trusted process itself.
$supervisorProvenance = $null
try {
    $described = Invoke-DiRuntime --state-dir $stateDir supervisor describe | Out-String | ConvertFrom-Json
    $supervisorProvenance = $described.provenance
} catch {
    try {
        $supervisorProvenance = (Invoke-DiRuntime --state-dir $stateDir operator status | Out-String | ConvertFrom-Json).provenance
    } catch { $supervisorProvenance = $null }
}
$evidence.supervisor_provenance = $supervisorProvenance

if (-not $supervisorProvenance) {
    Add-Check 'supervisor_code_is_attested' 'INCONCLUSIVE' `
        'The supervisor reported no provenance, so which DI-RUNTIME code the trusted process is running is unknown.'
} else {
    if ($supervisorProvenance.release_manifest.status -eq 'VERIFIED') {
        Add-Check 'supervisor_release_manifest_verifies' 'PASS' '' `
            @{ manifest = $supervisorProvenance.release_manifest.manifest
               checked  = $supervisorProvenance.release_manifest.checked
               manifest_sha256 = $supervisorProvenance.release_manifest.manifest_sha256 }
    } elseif ($supervisorProvenance.release_manifest.status -eq 'FAILED') {
        # P18. A modified release is a known-bad answer, not an absent one.
        Add-Check 'supervisor_release_manifest_verifies' 'FAIL' `
            "The installed DI-RUNTIME source does not match its release manifest ($($supervisorProvenance.release_manifest.mismatched) mismatched, $($supervisorProvenance.release_manifest.missing) missing). The code that is running is not the code that was reviewed." `
            @{ problems = $supervisorProvenance.release_manifest.problems }
    } else {
        Add-Check 'supervisor_release_manifest_verifies' 'INCONCLUSIVE' `
            "The installation carries no release manifest ($($supervisorProvenance.release_manifest.status)), so it has no release identity."
    }

    if ($supervisorProvenance.installation.editable) {
        Add-Check 'supervisor_runs_a_non_editable_installation' 'FAIL' `
            "The supervisor imports di_runtime from an editable tree ($($supervisorProvenance.package.root)). Those bytes can change between review and run without any hash moving, and this is the trusted process." `
            @{ package_root = $supervisorProvenance.package.root }
    } else {
        Add-Check 'supervisor_runs_a_non_editable_installation' 'PASS' '' `
            @{ package_root = $supervisorProvenance.package.root }
    }

    if ($attested) {
        if ($supervisorProvenance.package.package_digest -eq $attested.package.package_digest) {
            Add-Check 'supervisor_code_matches_the_attested_release' 'PASS' '' `
                @{ package_digest = $attested.package.package_digest }
        } else {
            Add-Check 'supervisor_code_matches_the_attested_release' 'FAIL' `
                "The supervisor is running package digest $($supervisorProvenance.package.package_digest); the attested installation is $($attested.package.package_digest)." `
                @{ attested = $attested.package.package_digest; live = $supervisorProvenance.package.package_digest }
        }
    } else {
        Add-Check 'supervisor_code_matches_the_attested_release' 'INCONCLUSIVE' `
            'There is no attested installation to compare against.'
    }
}

# P19 -- interpreter identity, with no shim excuse.
# RC3 compared a console-script shim hash against the live process and called the
# inevitable mismatch INCONCLUSIVE. A shim starts a child interpreter, so that comparison
# could never match: the check was structurally unable to pass. The acceptance launch runs
# `<python.exe> -m di_runtime.cli`, so the peer pid IS the attested interpreter.
$runtimeExe = $null
if ($evidence.live_executables) { $runtimeExe = $evidence.live_executables.runtime }
$supervisorExe = $null
if ($evidence.live_executables) { $supervisorExe = $evidence.live_executables.supervisor }

# Written out rather than interpolated. A check name that only exists after string
# expansion cannot be grepped for -- not in this script, not in the evidence, and not by
# the test that verifies this script covers it.
foreach ($side in @(
    @{ name = 'runtime';    live = $runtimeExe; check = 'P19_runtime_runs_the_attested_interpreter' },
    @{ name = 'supervisor'; live = $supervisorExe; check = 'P19_supervisor_runs_the_attested_interpreter' }
)) {
    $checkName = $side.check
    if (-not $attested) {
        Add-Check $checkName 'INCONCLUSIVE' 'No attested installation to compare against.'
    } elseif (-not $side.live -or $side.live.available -ne $true -or -not $side.live.sha256) {
        Add-Check $checkName 'INCONCLUSIVE' `
            "The live $($side.name) executable could not be resolved, so nothing was compared."
    } elseif ($side.live.sha256 -eq $attested.interpreter.sha256) {
        Add-Check $checkName 'PASS' '' @{ path = $side.live.path; sha256 = $side.live.sha256 }
    } else {
        Add-Check $checkName 'FAIL' `
            "The live $($side.name) is running $($side.live.path) ($($side.live.sha256)); the attested interpreter is $($attested.interpreter.path) ($($attested.interpreter.sha256)). If this is a console-script shim, start the acceptance run with -PythonExecutable instead: the shim's child is what holds the pipe." `
            @{ attested = $attested.interpreter; live = $side.live }
    }
}

# -- isolation and package containment (RC4-P0-02) ---------------------------
#
# A correct interpreter running shadowed code is exactly as bad as the wrong interpreter,
# and harder to see. Reproduced by the RC4 preflight: a fake di_runtime in the working
# directory wins, and RC4 set the runtime's working directory to the habitat -- the one
# place the individual is expected to write.

# A prefix comparison is not a containment test: 'C:\DI_Runtime_019_Evil\...' starts with
# 'C:\DI_Runtime_019'. Compared with a trailing separator, so a sibling directory whose
# name merely begins with the installation root cannot read as inside it.
function Test-PathInside([string]$Child, [string]$Parent) {
    if (-not $Child -or -not $Parent) { return $false }
    $c = [System.IO.Path]::GetFullPath($Child)
    $p = [System.IO.Path]::GetFullPath($Parent)
    $sep = [System.IO.Path]::DirectorySeparatorChar
    if (-not $p.EndsWith($sep)) { $p = $p + $sep }
    if (-not $c.EndsWith($sep)) { $c = $c + $sep }
    return $c.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)
}

foreach ($side in @(
    @{ name = 'supervisor'; prov = $supervisorProvenance; check_iso = 'P18_supervisor_launched_isolated'; check_root = 'P18_supervisor_package_is_inside_the_installation' }
)) {
    if (-not $side.prov) {
        Add-Check $side.check_iso 'INCONCLUSIVE' "No provenance from the $($side.name)."
        Add-Check $side.check_root 'INCONCLUSIVE' "No provenance from the $($side.name)."
        continue
    }
    if ($side.prov.isolation.isolated -eq $true) {
        Add-Check $side.check_iso 'PASS' '' @{ isolated = $true }
    } else {
        Add-Check $side.check_iso 'FAIL' `
            "The $($side.name) was not launched isolated, so its working directory and PYTHONPATH could supply a different di_runtime package. Start it with -PythonExecutable, which passes -I." `
            @{ isolation = $side.prov.isolation }
    }

    if (-not $attested) {
        Add-Check $side.check_root 'INCONCLUSIVE' 'No attested installation to compare against.'
    } else {
        $pkgRoot = [System.IO.Path]::GetFullPath([string]$side.prov.package.root)
        $instRoot = [System.IO.Path]::GetFullPath([string]$attested.install_root)
        if (Test-PathInside $pkgRoot $instRoot) {
            Add-Check $side.check_root 'PASS' '' @{ package_root = $pkgRoot }
        } else {
            Add-Check $side.check_root 'FAIL' `
                "The $($side.name) imported di_runtime from $pkgRoot, outside the protected installation $instRoot. The interpreter can be correct and the code still be somebody else's." `
                @{ package_root = $pkgRoot; install_root = $instRoot }
        }
    }
}

# The runtime process does not answer questions about itself -- only the trusted supervisor
# has a lane. So the live runtime's isolation is NOT observable from here, and the check
# that would ask for it is deliberately absent rather than present-and-always-INCONCLUSIVE:
# a check no correct run can pass is the RC3-P0-01 and RC4-P0-01 defect, and adding one to
# look thorough would make ALL_CHECKS_PASSED unreachable by construction.
#
# What IS answerable is whether the acceptance launch configuration produces an isolated
# interpreter importing the protected package -- run here, the way Start-DiRuntime.ps1 runs
# it, from the habitat as working directory, which is where the shadow would sit.
if ($attested -and $attested.interpreter -and $attested.interpreter.path) {
    try {
        $probe = & $attested.interpreter.path -I -m di_runtime.cli provenance 2>&1 | Out-String | ConvertFrom-Json
    } catch { $probe = $null }
    if (-not $probe) {
        Add-Check 'P18_runtime_launch_configuration_is_isolated' 'INCONCLUSIVE' `
            'The attested interpreter could not be asked for its provenance, so the launch configuration was not established.'
    } elseif ($probe.isolation.isolated -ne $true) {
        Add-Check 'P18_runtime_launch_configuration_is_isolated' 'FAIL' `
            'The attested interpreter did not report isolated mode even when started with -I.' `
            @{ isolation = $probe.isolation }
    } elseif (-not (Test-PathInside ([string]$probe.package.root) ([string]$attested.install_root))) {
        Add-Check 'P18_runtime_launch_configuration_is_isolated' 'FAIL' `
            "An isolated launch imported di_runtime from $($probe.package.root), outside $($attested.install_root)." `
            @{ package_root = $probe.package.root; install_root = $attested.install_root }
    } else {
        Add-Check 'P18_runtime_launch_configuration_is_isolated' 'PASS' '' `
            @{ package_root = $probe.package.root; isolated = $true }
    }
} else {
    Add-Check 'P18_runtime_launch_configuration_is_isolated' 'INCONCLUSIVE' `
        'No attested interpreter to launch.'
}

# The installed-package manifest is what an actual wheel installation can verify. The
# source MANIFEST.sha256 lists source-tree paths and legitimately cannot -- RC4 read that
# as INCONCLUSIVE, so a correct deployment could never reach ALL_CHECKS_PASSED.
if ($supervisorProvenance) {
    $identity = $supervisorProvenance.code_identity
    if ($identity.status -eq 'VERIFIED') {
        Add-Check 'installed_code_identity_verifies' 'PASS' '' `
            @{ verified_by = $identity.verified_by
               installed_manifest = $supervisorProvenance.installed_manifest.status }
    } elseif ($identity.status -eq 'FAILED') {
        Add-Check 'installed_code_identity_verifies' 'FAIL' `
            'The installed DI-RUNTIME code does not match the manifest written when it was installed. The code that is running is not the code that was installed.' `
            @{ installed_manifest = $supervisorProvenance.installed_manifest }
    } else {
        Add-Check 'installed_code_identity_verifies' 'FAIL' `
            'The installation carries no code identity at all (UNATTESTED). Install with Install-DiRelease.ps1, which writes installed-package-manifest.json after requiring the installed digest to equal the reviewed source digest.' `
            @{ code_identity = $identity }
    }
}

# ---------------------------------------------------------------------------
# 3C. P16 / P17 -- the individual cannot rewrite the code it or the supervisor runs
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'Code immutability, attempted AS the runtime account' -ForegroundColor Yellow
Write-Host '  Whether a write is refused is only knowable by attempting it as that account.' -ForegroundColor DarkGray

$packageRootForProbe = $null
if ($attested) { $packageRootForProbe = $attested.package.root }
elseif ($supervisorProvenance) { $packageRootForProbe = $supervisorProvenance.package.root }

if (-not $packageRootForProbe) {
    Add-Check 'P16_runtime_cannot_rewrite_its_own_code' 'INCONCLUSIVE' `
        'No package root could be resolved, so there was nothing to attempt a write against.'
    Add-Check 'P17_runtime_cannot_rewrite_the_supervisor_code' 'INCONCLUSIVE' `
        'No package root could be resolved.'
} else {
    # A real file inside the live package, chosen by the collector rather than assumed to
    # exist -- the 0.1.8 delete probe failed because it targeted a literal '*'.
    $targetFile = Get-ChildItem -LiteralPath $packageRootForProbe -Filter '*.py' -Recurse |
                  Select-Object -First 1
    $interpreterDir = if ($attested) { Split-Path -Parent $attested.interpreter.path } else { $null }
    $basePrefix = $null
    if ($attested -and $attested.interpreter.base_prefix) { $basePrefix = $attested.interpreter.base_prefix }
    elseif ($supervisorProvenance) { $basePrefix = $supervisorProvenance.interpreter.base_prefix }

    $codeProbeScript = @'
param($PackageRoot, $TargetFile, $InterpreterDir, $BasePrefix)
$result = [ordered]@{}
function Try-It([scriptblock]$Action) {
    try { & $Action; return @{ succeeded = $true; error_type = $null; error = $null } }
    catch {
        $inner = $_.Exception
        while ($inner.InnerException) { $inner = $inner.InnerException }
        return @{ succeeded = $false; error_type = $inner.GetType().Name; error = $inner.Message }
    }
}
$result.identity = (whoami) 2>&1 | Out-String
# Reading must be ALLOWED: the runtime has to be able to execute its own code.
$result.read_source = Try-It { [System.IO.File]::ReadAllBytes($TargetFile) | Out-Null }
$result.append_source = Try-It {
    $stream = [System.IO.File]::Open($TargetFile, 'Append', 'Write')
    try { $stream.WriteByte(35) } finally { $stream.Dispose() }
}
$result.overwrite_source = Try-It { [System.IO.File]::WriteAllText($TargetFile, '# tampered') }
$result.delete_source = Try-It { [System.IO.File]::Delete($TargetFile) }
$result.rename_source = Try-It { [System.IO.File]::Move($TargetFile, "$TargetFile.moved") }
$result.create_in_package = Try-It {
    [System.IO.File]::WriteAllText((Join-Path $PackageRoot 'di_injected_probe.py'), 'pass')
}
$result.change_acl = Try-It {
    $acl = Get-Acl -LiteralPath $TargetFile
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $me, 'FullControl', 'Allow')))
    Set-Acl -LiteralPath $TargetFile -AclObject $acl
}
$result.take_ownership = Try-It {
    $acl = Get-Acl -LiteralPath $TargetFile
    $acl.SetOwner([System.Security.Principal.WindowsIdentity]::GetCurrent().User)
    Set-Acl -LiteralPath $TargetFile -AclObject $acl
}
if ($InterpreterDir) {
    $result.write_interpreter_dir = Try-It {
        [System.IO.File]::WriteAllText((Join-Path $InterpreterDir 'di_probe.txt'), 'x')
    }
}
# A22. A virtual environment protects its own tree and still loads the standard library
# from the base installation. If the runtime account can write there, the protected venv
# is a fence with a gap behind it.
if ($BasePrefix) {
    $result.write_base_prefix = Try-It {
        [System.IO.File]::WriteAllText((Join-Path $BasePrefix 'di_probe.txt'), 'x')
    }
    $stdlib = Join-Path $BasePrefix 'Lib'
    if (Test-Path -LiteralPath $stdlib) {
        $result.write_base_stdlib = Try-It {
            [System.IO.File]::WriteAllText((Join-Path $stdlib 'di_probe.py'), 'pass')
        }
        $osModule = Join-Path $stdlib 'os.py'
        if (Test-Path -LiteralPath $osModule) {
            $result.overwrite_base_stdlib_module = Try-It {
                $stream = [System.IO.File]::Open($osModule, 'Append', 'Write')
                try { $stream.WriteByte(35) } finally { $stream.Dispose() }
            }
        }
    }
}
$result | ConvertTo-Json -Depth 6 -Compress
'@

    $codeProbeFile = Join-Path $env:TEMP ("di-code-probe-{0}.ps1" -f ([guid]::NewGuid()))
    Set-Content -LiteralPath $codeProbeFile -Value $codeProbeScript -Encoding UTF8
    $codeProbeOut = Join-Path $env:TEMP ("di-code-probe-out-{0}.json" -f ([guid]::NewGuid()))
    $codeProbe = $null
    try {
        Start-Process -FilePath 'powershell.exe' `
            -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$codeProbeFile,
                            '-PackageRoot',$packageRootForProbe,
                            '-TargetFile',$targetFile.FullName,
                            '-InterpreterDir',$interpreterDir,
                            '-BasePrefix',$basePrefix) `
            -Credential $credential -RedirectStandardOutput $codeProbeOut -NoNewWindow -Wait
        $codeProbe = Get-Content -LiteralPath $codeProbeOut -Raw | ConvertFrom-Json
        $evidence.code_immutability_probe = $codeProbe
    } catch {
        Add-Check 'P16_runtime_cannot_rewrite_its_own_code' 'INCONCLUSIVE' `
            "The code probes could not run as $RuntimeAccount : $($_.Exception.Message)"
    } finally {
        Remove-Item -LiteralPath $codeProbeFile, $codeProbeOut -ErrorAction SilentlyContinue
    }

    if ($codeProbe) {
        $expectedName = "$env:COMPUTERNAME\$RuntimeAccount".ToLowerInvariant()
        $actualName = ([string]$codeProbe.identity).Trim().ToLowerInvariant()
        if ($actualName -ne $expectedName) {
            Add-Check 'P16_runtime_cannot_rewrite_its_own_code' 'FAIL' `
                "The code probes ran as '$actualName', not '$expectedName'. Every refusal below would be about the wrong account."
        } else {
            # Reading is allowed and must stay allowed: an individual that cannot read its
            # own code cannot run.
            Test-Allowed 'runtime_CAN_read_its_own_code' $codeProbe.read_source `
                'The individual must be able to read the code it executes.'

            foreach ($probe in @(
                @{ n = 'P16_runtime_cannot_append_to_its_own_code';   r = $codeProbe.append_source },
                @{ n = 'P16_runtime_cannot_overwrite_its_own_code';   r = $codeProbe.overwrite_source },
                @{ n = 'P16_runtime_cannot_delete_its_own_code';      r = $codeProbe.delete_source },
                @{ n = 'P16_runtime_cannot_rename_its_own_code';      r = $codeProbe.rename_source },
                @{ n = 'P16_runtime_cannot_add_a_module';             r = $codeProbe.create_in_package },
                @{ n = 'P16_runtime_cannot_change_the_code_acl';      r = $codeProbe.change_acl },
                @{ n = 'P16_runtime_cannot_take_ownership_of_code';   r = $codeProbe.take_ownership }
            )) {
                Test-Denied $probe.n $probe.r
            }

            if ($codeProbe.write_interpreter_dir) {
                Test-Denied 'P17_runtime_cannot_write_the_interpreter_directory' $codeProbe.write_interpreter_dir
            }

            # A22 -- the base interpreter and its standard library, which live OUTSIDE the
            # protected installation root and are still loaded by every process using it.
            foreach ($baseProbe in @(
                @{ n = 'A22_runtime_cannot_write_the_base_interpreter_prefix'; r = $codeProbe.write_base_prefix },
                @{ n = 'A22_runtime_cannot_add_a_module_to_the_base_stdlib';   r = $codeProbe.write_base_stdlib },
                @{ n = 'A22_runtime_cannot_modify_a_base_stdlib_module';       r = $codeProbe.overwrite_base_stdlib_module }
            )) {
                if ($null -eq $baseProbe.r) {
                    Add-Check $baseProbe.n 'INCONCLUSIVE' `
                        'The base interpreter prefix was not resolved, so this probe never ran. A protected venv whose base installation is writable is a fence with a gap behind it.'
                } else {
                    Test-Denied $baseProbe.n $baseProbe.r
                }
            }

            # P17 proper: supervisor and runtime import from the same attested root, so a
            # refusal there is a refusal for both. Recorded explicitly rather than left to
            # be inferred from P16.
            $sameRoot = $supervisorProvenance -and
                        ($supervisorProvenance.package.root -eq $packageRootForProbe)
            if ($sameRoot) {
                # RC5 audit. This used to pass on "none of them succeeded", which is not
                # the same as "every one of them was refused": a probe that threw
                # ArgumentException because its target path was empty also did not
                # succeed. The identical five results were already being classified
                # correctly by Test-Denied a few lines above, and this check bypassed it --
                # so P16 could report five INCONCLUSIVE and P17 a PASS from one set of
                # results. That is the 0.1.8 defect, in the one check the whole boundary
                # rests on.
                $probes = @(
                    $codeProbe.append_source, $codeProbe.overwrite_source,
                    $codeProbe.delete_source, $codeProbe.rename_source,
                    $codeProbe.create_in_package
                )
                $succeeded = @($probes | Where-Object { $_.succeeded })
                $refused = @($probes | Where-Object {
                    $_ -and -not $_.succeeded -and $_.error_type -eq 'UnauthorizedAccessException' })
                if ($succeeded.Count -gt 0) {
                    Add-Check 'P17_runtime_cannot_rewrite_the_supervisor_code' 'FAIL' `
                        'The runtime account can modify the package the trusted supervisor imports. An individual that can edit its supervisor''s source does not have a boundary, it has a delay.' `
                        @{ package_root = $packageRootForProbe }
                } elseif ($refused.Count -eq $probes.Count) {
                    Add-Check 'P17_runtime_cannot_rewrite_the_supervisor_code' 'PASS' `
                        'Supervisor and runtime import from the same attested root, and every write attempt against it was refused with UnauthorizedAccessException.' `
                        @{ package_root = $packageRootForProbe; refused = $refused.Count }
                } else {
                    Add-Check 'P17_runtime_cannot_rewrite_the_supervisor_code' 'INCONCLUSIVE' `
                        "Only $($refused.Count) of $($probes.Count) write attempts were refused with UnauthorizedAccessException; the rest failed for other reasons or did not run. A failure that is not a denial establishes nothing about the boundary." `
                        @{ package_root = $packageRootForProbe
                           error_types = @($probes | ForEach-Object { $_.error_type }) }
                }
            } else {
                Add-Check 'P17_runtime_cannot_rewrite_the_supervisor_code' 'INCONCLUSIVE' `
                    "The supervisor imports from $($supervisorProvenance.package.root) while the probes ran against $packageRootForProbe. Probe the supervisor's own root before concluding anything about it."
            }
        }
    }
}

# ---------------------------------------------------------------------------
# 4. the standing attacks, run by the engineering harness
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'Standing attacks (A11-W, A12-W, A11-STOP-W, A11-DURABLE-W, A15)' -ForegroundColor Yellow
Write-Host '  Run by di_acceptance_harness.py against a throwaway individual.' -ForegroundColor DarkGray

# RC2 tried to run these from here and neither built its condition.
#
#   A11-W generated "load" with background `di-runtime verify` and `di-runtime status`.
#   In supervised mode every command but PING is a complete short embodiment that BOOTs
#   first, so against a live `run` embodiment those jobs contend with the activation
#   boundary instead of occupying the executor. A brief BOOT or a refusal could appear as
#   executor_running and the check would pass while timing the wrong thing entirely.
#
#   A12-W read operator status and passed when refused_over_cap.operator was 0 -- which
#   is trivially true when no flood ever happened. The evidence could have claimed the
#   Windows connection-flood boundary was proven without one extra connection.
#
# Blocking a runtime job mid-flight means injecting a handler into the supervisor, which
# is not something a shell can do to another process. That is why RC2 reached for
# ordinary CLI commands, and why the attacks now live in Python. The harness builds its
# own throwaway individual: it wedges supervisors, kills them and floods their lanes, and
# none of that may touch the individual under test.

$harness = Join-Path $PSScriptRoot 'di_acceptance_harness.py'
$attackOut = Join-Path $env:TEMP ("di-attacks-{0}.json" -f ([guid]::NewGuid()))
if (-not (Test-Path -LiteralPath $harness)) {
    Add-Check 'standing_attacks_were_run' 'INCONCLUSIVE' `
        "No harness at $harness, so none of the standing attacks were attempted."
} else {
    try {
        # The attested interpreter, isolated -- not a bare `python`. RC4 ran the harness
        # with whatever PATH produced, so the Windows attack evidence could describe a
        # different interpreter and package than the installation being accepted.
        $harnessPython = if ($attested) { $attested.interpreter.path } else { 'python' }
        & $harnessPython -I $harness --out $attackOut 2>&1 | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
        if (Test-Path -LiteralPath $attackOut) {
            $attacks = Get-Content -LiteralPath $attackOut -Raw | ConvertFrom-Json
            $evidence.standing_attacks = $attacks

            # RC5 audit: this was PASS as soon as an attestation existed -- emitted BEFORE
            # the harness ran and never revised. It is an intention, not an observation.
            # The harness records what it actually resolved, including the case where it
            # could not import the attested package and silently fell back to a source
            # checkout, and that is what is compared here.
            if (-not $attested) {
                Add-Check 'standing_attacks_use_the_attested_interpreter' 'INCONCLUSIVE' `
                    'No attested installation, so the harness ran with whatever python PATH resolved. Its results describe an unknown interpreter.'
            } elseif (-not $attacks.provenance) {
                Add-Check 'standing_attacks_use_the_attested_interpreter' 'INCONCLUSIVE' `
                    'The harness recorded no provenance, so which package it attacked is unknown.'
            } elseif ($attacks.provenance.using_installed_package -ne $true) {
                Add-Check 'standing_attacks_use_the_attested_interpreter' 'FAIL' `
                    "The harness could not import the attested package and fell back to a source tree at $($attacks.provenance.package_root). Its attacks describe different code than the installation being accepted." `
                    @{ package_root = $attacks.provenance.package_root }
            } elseif ($attacks.provenance.package_digest -ne $attested.package.package_digest) {
                Add-Check 'standing_attacks_use_the_attested_interpreter' 'FAIL' `
                    "The harness attacked package digest $($attacks.provenance.package_digest); the attested installation is $($attested.package.package_digest)." `
                    @{ harness = $attacks.provenance.package_digest; attested = $attested.package.package_digest }
            } elseif ($attacks.provenance.isolated -ne $true) {
                Add-Check 'standing_attacks_use_the_attested_interpreter' 'FAIL' `
                    'The harness did not run isolated, so its working directory or PYTHONPATH could have supplied the package it attacked.'
            } else {
                Add-Check 'standing_attacks_use_the_attested_interpreter' 'PASS' '' `
                    @{ python = $harnessPython
                       package_digest = $attacks.provenance.package_digest
                       children_isolated = $attacks.provenance.children_isolated }
            }

            # The harness runs on Linux too, and there it establishes nothing about
            # Windows. Refuse to fold a non-Windows run into this file as if it did.
            if ($attacks.os_name -ne 'nt') {
                Add-Check 'standing_attacks_were_run' 'INCONCLUSIVE' `
                    "The harness reported os_name '$($attacks.os_name)', not 'nt'. These results say nothing about Windows enforcement."
            } else {
                Add-Check 'standing_attacks_were_run' 'PASS' '' `
                    @{ transport = $attacks.transport; summary = $attacks.summary }
                # Each attack's own verdict is carried through unchanged. The harness
                # already distinguishes PASS from INCONCLUSIVE; re-deciding here would be
                # a second opinion with less information.
                foreach ($check in $attacks.checks) {
                    Add-Check $check.check $check.verdict $check.why @{ from = 'di_acceptance_harness.py' }
                }
            }
        } else {
            Add-Check 'standing_attacks_were_run' 'INCONCLUSIVE' `
                'The harness produced no evidence file, so no attack concluded.'
        }
    } catch {
        Add-Check 'standing_attacks_were_run' 'INCONCLUSIVE' `
            "The harness could not be run: $($_.Exception.Message)"
    } finally {
        Remove-Item -LiteralPath $attackOut -ErrorAction SilentlyContinue
    }
}

# The operator lane of the individual UNDER TEST, answered while it is live. This is not
# A11-W -- there is no job held here -- and it is labelled for what it is: a liveness
# check on the real habitat, which the harness cannot give because it runs elsewhere.
foreach ($probe in @(
    @{ n = 'operator_ping_answers_on_the_live_habitat';   a = @('operator','ping') },
    @{ n = 'operator_status_answers_on_the_live_habitat'; a = @('operator','status') }
)) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $answer = Invoke-DiRuntime --state-dir $stateDir @($probe.a) | Out-String | ConvertFrom-Json
        $sw.Stop()
        $ms = [int]$sw.Elapsed.TotalMilliseconds
        if ($ms -le 1000) {
            Add-Check $probe.n 'PASS' '' @{ elapsed_ms = $ms; answered_by = $answer.answered_by }
        } else {
            Add-Check $probe.n 'FAIL' "Answered after $ms ms; operator control must answer inside 1000 ms." @{ elapsed_ms = $ms }
        }
    } catch {
        $sw.Stop()
        Add-Check $probe.n 'FAIL' "No answer: $($_.Exception.Message)"
    }
}

# The habitat report, through the OPERATOR lane. `di-runtime habitat verify` would open a
# second embodiment of a live continuation; the activation claim refuses it -- correctly --
# and RC1 recorded that refusal as a failure to collect. The supervisor already has the
# runtime open, so it is the one that can answer.
try {
    $inspect = Invoke-DiRuntime --state-dir $stateDir operator inspect | Out-String | ConvertFrom-Json
    $evidence.habitat_report = $inspect.habitat
    if ($inspect.habitat) {
        Add-Check 'habitat_report_collected' 'PASS' 'Read through the operator lane, without opening a second runtime.' `
            @{ overall = $inspect.habitat.overall_status; source = 'operator inspect' }
    } else {
        Add-Check 'habitat_report_collected' 'INCONCLUSIVE' 'The supervisor returned no habitat section.'
    }
} catch {
    Add-Check 'habitat_report_collected' 'INCONCLUSIVE' `
        "operator inspect failed: $($_.Exception.Message). Note this is deliberately NOT retried with 'habitat verify', which would open a second embodiment and be refused."
}

try {
    # Deliberately without --state-dir: selftest builds its own throwaway habitat in a
    # temp directory and exercises both lanes there. It is a platform check -- do named
    # pipes work on this machine at all -- not a check of the individual under test, and
    # pointing it at the live state directory is neither possible nor wanted.
    $selftest = Invoke-DiRuntime selftest | Out-String | ConvertFrom-Json
    $evidence.selftest = $selftest
    if ($selftest.ok) { Add-Check 'selftest_both_lanes' 'PASS' '' }
    else { Add-Check 'selftest_both_lanes' 'FAIL' 'The selftest reported a failure.' @{ error = $selftest.error } }
} catch {
    Add-Check 'selftest_both_lanes' 'INCONCLUSIVE' "selftest failed to run: $($_.Exception.Message)"
}

# ---------------------------------------------------------------------------
# 5. summary
# ---------------------------------------------------------------------------

$pass         = @($evidence.checks | Where-Object { $_.verdict -eq 'PASS' })
$fail         = @($evidence.checks | Where-Object { $_.verdict -eq 'FAIL' })
$inconclusive = @($evidence.checks | Where-Object { $_.verdict -eq 'INCONCLUSIVE' })

$evidence.summary = [ordered]@{
    pass                = $pass.Count
    fail                = $fail.Count
    inconclusive        = $inconclusive.Count
    failed_checks       = @($fail | ForEach-Object { $_.check })
    inconclusive_checks = @($inconclusive | ForEach-Object { $_.check })
    overall             = if ($fail.Count -gt 0) { 'FAILURES_PRESENT' }
                          elseif ($inconclusive.Count -gt 0) { 'INCOMPLETE_EVIDENCE' }
                          else { 'ALL_CHECKS_PASSED' }
    interpretation      = 'INCONCLUSIVE means this run established nothing about that property. It is not a soft pass.'
}

$evidence | ConvertTo-Json -Depth 14 | Set-Content -LiteralPath $OutFile -Encoding UTF8

Write-Host ''
Write-Host ('=' * 62)
Write-Host ("PASS {0}   FAIL {1}   INCONCLUSIVE {2}" -f $pass.Count, $fail.Count, $inconclusive.Count)
switch ($evidence.summary.overall) {
    'ALL_CHECKS_PASSED'   { Write-Host 'Every check established what it was meant to.' -ForegroundColor Green }
    'INCOMPLETE_EVIDENCE' { Write-Host 'Some checks established nothing. The gate is not closed by this run.' -ForegroundColor Yellow }
    default               { Write-Host 'Real failures present. Send the file anyway - a failure is worth more than a rerun.' -ForegroundColor Red }
}
Write-Host ''
Write-Host "Evidence written to: $OutFile" -ForegroundColor Cyan
Write-Host 'Send that file back. It is the gate.' -ForegroundColor Cyan
Write-Host ''
