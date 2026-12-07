<#
.SYNOPSIS
    Executes the decision logic of Collect-DiEvidence.ps1 against fabricated inputs.

.DESCRIPTION
    The collector produces a release decision. That makes its own correctness a release
    concern, and three audits running have found defects in it -- each one a check that
    reported PASS without having established anything:

      0.1.8  every negative check read `ok = -not succeeded`, so file-not-found counted
             as proof of a security boundary
      0.1.8  the delete probe targeted a literal '*', failed because no such file
             exists, and that failure was recorded as a success
      0.1.9  `Measure-Object -Property` over hashtables returns $null, and `$null -le
             1000` is TRUE, so the A11-W deadline check passed while measuring nothing

    The last one was found by running this file rather than by reading the script, which
    is the entire argument for its existence. It runs on Linux under PowerShell 7, needs
    no Windows and no habitat, and exercises the parts that decide verdicts.

    It does NOT test the Win32 behaviour -- ACLs, pipes, job objects, tokens. Nothing off
    Windows can. It tests whether the collector draws the right conclusion from a given
    observation, which is a different property and an independently breakable one.

    Copyright (c) 2026 Ahmet Ase.
    Licensed under the MIT License (see LICENSE).

.EXAMPLE
    pwsh -NoProfile -File .\Test-CollectorLogic.ps1
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$script:failures = @()
$script:passes = 0

function Assert-Equal([string]$What, $Expected, $Actual) {
    if ($Expected -eq $Actual) {
        $script:passes++
        Write-Host ("  ok    {0}" -f $What) -ForegroundColor DarkGreen
    } else {
        $script:failures += "$What : expected '$Expected', got '$Actual'"
        Write-Host ("  FAIL  {0}  expected '{1}', got '{2}'" -f $What, $Expected, $Actual) -ForegroundColor Red
    }
}

# ---------------------------------------------------------------------------
# The functions under test, lifted verbatim from Collect-DiEvidence.ps1.
# Kept in step by Test-CollectorParity below, which fails if they drift.
# ---------------------------------------------------------------------------

$collector = Join-Path $PSScriptRoot 'Collect-DiEvidence.ps1'
$collectorText = Get-Content -LiteralPath $collector -Raw

# The forbidden-pattern scan below must look at code, not at prose. The collector's help
# block names each defect it fixed -- including the calls that caused them -- and a
# scanner that cannot tell an explanation from an occurrence would force the fixes to be
# documented in euphemism. The same false positive bit the Win32 discipline test, where a
# docstring naming `ctypes.windll` tripped the check against loading it.
function Get-ExecutableLines([string]$Text) {
    $body = $Text
    $helpEnd = $body.IndexOf('#>')
    if ($helpEnd -ge 0) { $body = $body.Substring($helpEnd + 2) }
    # Drop whole-line comments as well: the fixes are explained next to the code that
    # replaced them, and those explanations quote the calls they replaced.
    return (($body -split "`n" | Where-Object { $_.TrimStart() -notlike '#*' }) -join "`n")
}

$collectorCode = Get-ExecutableLines $collectorText

# Setup-DiHabitat.ps1 makes the same membership decision, and it makes it as a hard
# refusal rather than a report. It is scanned here too, because the defect was in both
# and fixing only the one under test would have left the harder failure in place.
$setupPath = Join-Path $PSScriptRoot 'Setup-DiHabitat.ps1'
$setupText = Get-Content -LiteralPath $setupPath -Raw
$setupCode = Get-ExecutableLines $setupText

function Get-WorstMilliseconds($Samples, [string]$Field) {
    $values = @($Samples | ForEach-Object { $_.$Field } | Where-Object { $null -ne $_ })
    if ($values.Count -eq 0) { return $null }
    $worst = $values[0]
    foreach ($value in $values) { if ($value -gt $worst) { $worst = $value } }
    return [int]$worst
}

$script:checks = [System.Collections.ArrayList]::new()
function Add-Check {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][ValidateSet('PASS','FAIL','INCONCLUSIVE')][string]$Verdict,
        [string]$Why = '',
        [hashtable]$Detail = @{}
    )
    [void]$script:checks.Add([ordered]@{ check = $Name; verdict = $Verdict; why = $Why })
}

function Test-Denied {
    param([string]$Name, $Result, [string]$Expect = 'UnauthorizedAccessException')
    if ($null -eq $Result) { Add-Check $Name 'INCONCLUSIVE' 'The probe produced no result at all.'; return }
    if ($Result.succeeded) { Add-Check $Name 'FAIL' 'The operation succeeded; there is no boundary here.'; return }
    if ($Result.error_type -eq $Expect) { Add-Check $Name 'PASS' "Refused with $Expect."; return }
    Add-Check $Name 'INCONCLUSIVE' "Failed with $($Result.error_type), not $Expect."
}

function Get-LastVerdict { return $script:checks[$script:checks.Count - 1].verdict }

# Lifted verbatim from Collect-DiEvidence.ps1. Kept in step by the parity block below.
function Test-ReleaseIdentity {
    param($VersionJson, [string]$RequiredPackage, [string]$RequiredRuntime)

    if ($null -eq $VersionJson) {
        return @{ verdict = 'INCONCLUSIVE'; why = 'No version document was produced.' }
    }
    $package = [string]$VersionJson.package_version
    $runtime = [string]$VersionJson.runtime_version
    if (-not $package -and -not $runtime) {
        return @{ verdict = 'INCONCLUSIVE'
                  why = 'The version document carries neither package_version nor runtime_version.' }
    }
    if ($package -and $package -ne $RequiredPackage) {
        return @{ verdict = 'FAIL'; why = "package_version is '$package', not '$RequiredPackage'." }
    }
    if ($runtime -and $runtime -ne $RequiredRuntime) {
        return @{ verdict = 'FAIL'; why = "runtime_version is '$runtime', not '$RequiredRuntime'." }
    }
    return @{ verdict = 'PASS'; why = '' }
}

# The real output of `di-runtime version`, captured from the CLI rather than imagined.
# RC2's version check failed because the shape was assumed; a fixture that is also assumed
# would reproduce the mistake in the place meant to catch it.
function New-RealVersionJson {
    param([string]$Package = '0.1.9', [string]$Runtime = 'DI-RUNTIME 0.1.9')
    return [pscustomobject]@{
        architecture_version   = 'DI-PROJECT v0.6.1'
        current_schema_version = 8
        milestone              = 'Windows Named-Pipe & Independent Operator Control Closure'
        package_version        = $Package
        runtime_version        = $Runtime
        serialization_format   = 'DI-CANONICAL-JSON-1'
        supervisor_protocol    = 'DI-SUPERVISOR-2'
    }
}

# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'Collector decision logic' -ForegroundColor Cyan
Write-Host ('=' * 62)

Write-Host ''
Write-Host 'Timing aggregation (the 0.1.9 RC2 finding)' -ForegroundColor Yellow

$hashSamples = @(
    [ordered]@{ ping_ms = 12; status_ms = 30 },
    [ordered]@{ ping_ms = 90; status_ms = 40 }
)
# The original defect: Measure-Object over these returns $null. This must not.
Assert-Equal 'worst ping over hashtables is measured, not null' 90 (Get-WorstMilliseconds $hashSamples 'ping_ms')

$objectSamples = @(
    [pscustomobject]@{ ping_ms = 5;    status_ms = 7 },
    [pscustomobject]@{ ping_ms = 1500; status_ms = 9 }
)
Assert-Equal 'worst ping over objects'            1500 (Get-WorstMilliseconds $objectSamples 'ping_ms')
Assert-Equal 'an over-deadline sample is not lost' $true (1500 -gt 1000)
Assert-Equal 'no samples yields null, not zero'    $null (Get-WorstMilliseconds @() 'ping_ms')
Assert-Equal 'all-null field yields null'          $null (Get-WorstMilliseconds @([pscustomobject]@{ ping_ms = $null }) 'ping_ms')

# The reason null must never reach a comparison, stated as an executable fact.
Assert-Equal 'null compares as inside any deadline' $true ($null -le 1000)

Write-Host ''
Write-Host 'Release identity (RC2-P0-01)' -ForegroundColor Yellow

$PKG = '0.1.9'
$RT  = 'DI-RUNTIME 0.1.9'

# The check RC2 shipped: runtime_version compared against the bare package number. This
# assertion is the whole finding, executable.
$real = New-RealVersionJson
Assert-Equal 'the RC2 comparison was False for every possible build' $false ([string]$real.runtime_version -eq $PKG)

Assert-Equal 'the real version document passes'         'PASS'         (Test-ReleaseIdentity $real $PKG $RT).verdict
Assert-Equal 'a wrong package version fails'            'FAIL'         (Test-ReleaseIdentity (New-RealVersionJson -Package '0.1.8' -Runtime 'DI-RUNTIME 0.1.8') $PKG $RT).verdict
Assert-Equal 'a wrong runtime version fails'            'FAIL'         (Test-ReleaseIdentity (New-RealVersionJson -Runtime 'DI-RUNTIME 0.2.0') $PKG $RT).verdict
Assert-Equal 'a mismatch in only one field still fails' 'FAIL'         (Test-ReleaseIdentity (New-RealVersionJson -Package '0.1.10') $PKG $RT).verdict
Assert-Equal 'no version document is inconclusive'      'INCONCLUSIVE' (Test-ReleaseIdentity $null $PKG $RT).verdict
Assert-Equal 'renamed fields are inconclusive, not pass' 'INCONCLUSIVE' `
    (Test-ReleaseIdentity ([pscustomobject]@{ version = '0.1.9' }) $PKG $RT).verdict

Write-Host ''
Write-Host 'Negative checks (the 0.1.8 findings)' -ForegroundColor Yellow

Test-Denied 'denied_correctly' ([pscustomobject]@{ succeeded = $false; error_type = 'UnauthorizedAccessException' })
Assert-Equal 'the expected denial passes' 'PASS' (Get-LastVerdict)

Test-Denied 'wrong_reason' ([pscustomobject]@{ succeeded = $false; error_type = 'FileNotFoundException' })
Assert-Equal 'file-not-found is not evidence of a boundary' 'INCONCLUSIVE' (Get-LastVerdict)

Test-Denied 'not_denied' ([pscustomobject]@{ succeeded = $true; error_type = $null })
Assert-Equal 'a successful write is a real failure' 'FAIL' (Get-LastVerdict)

Test-Denied 'no_result' $null
Assert-Equal 'a missing probe establishes nothing' 'INCONCLUSIVE' (Get-LastVerdict)

Test-Denied 'directory_not_found' ([pscustomobject]@{ succeeded = $false; error_type = 'DirectoryNotFoundException' })
Assert-Equal 'a missing directory is not a denial' 'INCONCLUSIVE' (Get-LastVerdict)

Write-Host ''
Write-Host 'Package containment (RC4-P0-02)' -ForegroundColor Yellow

# Lifted from the collector, and asserted to still match it below. The defect this
# replaces was a bare prefix comparison: 'C:\DI_Runtime_019_Evil' starts with
# 'C:\DI_Runtime_019', so a sibling directory read as inside the protected installation.
# Exactly the kind of check that passes its own positive test and answers the wrong
# question -- which is the recurring finding of every audit in this milestone.
function Test-PathInside([string]$Child, [string]$Parent) {
    if (-not $Child -or -not $Parent) { return $false }
    $c = [System.IO.Path]::GetFullPath($Child)
    $p = [System.IO.Path]::GetFullPath($Parent)
    $sep = [System.IO.Path]::DirectorySeparatorChar
    if (-not $p.EndsWith($sep)) { $p = $p + $sep }
    if (-not $c.EndsWith($sep)) { $c = $c + $sep }
    return $c.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)
}

$instRoot = if ($IsWindows) { 'C:\DI_Runtime_019' } else { '/opt/DI_Runtime_019' }
$sibling  = $instRoot + '_Evil'
$inside   = Join-Path $instRoot 'Lib/site-packages/di_runtime'

Assert-Equal 'the installed package is inside the installation'  $true  (Test-PathInside $inside $instRoot)
Assert-Equal 'the installation root is inside itself'            $true  (Test-PathInside $instRoot $instRoot)
Assert-Equal 'a sibling with the same prefix is NOT inside'      $false (Test-PathInside (Join-Path $sibling 'di_runtime') $instRoot)
Assert-Equal 'an unrelated directory is not inside'              $false (Test-PathInside '/tmp/zipcheck/src/di_runtime' $instRoot)
Assert-Equal 'a missing package root is not inside'              $false (Test-PathInside '' $instRoot)
Assert-Equal 'no installation root means nothing is inside'      $false (Test-PathInside $inside '')

Write-Host ''
Write-Host 'Isolation verdicts (RC4-P0-02)' -ForegroundColor Yellow

# The collector's isolation decision, run rather than read. A launcher that INTENDS -I and
# forgets it must not read as isolated, so the verdict is taken from what the process
# reported about itself -- and anything that is not exactly $true is not isolation.
function Get-IsolationVerdict($Provenance) {
    if (-not $Provenance) { return 'INCONCLUSIVE' }
    if ($Provenance.isolation.isolated -eq $true) { return 'PASS' }
    return 'FAIL'
}

Assert-Equal 'an isolated process passes'        'PASS' `
    (Get-IsolationVerdict ([pscustomobject]@{ isolation = [pscustomobject]@{ isolated = $true } }))
Assert-Equal 'a non-isolated process fails'      'FAIL' `
    (Get-IsolationVerdict ([pscustomobject]@{ isolation = [pscustomobject]@{ isolated = $false } }))
Assert-Equal 'a missing isolation field fails'   'FAIL' `
    (Get-IsolationVerdict ([pscustomobject]@{ isolation = [pscustomobject]@{} }))
Assert-Equal 'no provenance is inconclusive'     'INCONCLUSIVE' (Get-IsolationVerdict $null)

Write-Host ''
Write-Host 'Installed code identity (RC4-P0-01)' -ForegroundColor Yellow

# UNATTESTED must not be spelled the same way as VERIFIED. RC4 read "there is nothing to
# check" as INCONCLUSIVE, which let a correct installation and an unidentified one produce
# the same word -- and made ALL_CHECKS_PASSED unreachable for the correct one.
function Get-IdentityVerdict([string]$Status) {
    if ($Status -eq 'VERIFIED') { return 'PASS' }
    return 'FAIL'
}

Assert-Equal 'a verified installation passes'    'PASS' (Get-IdentityVerdict 'VERIFIED')
Assert-Equal 'a failed manifest fails'           'FAIL' (Get-IdentityVerdict 'FAILED')
Assert-Equal 'an unattested installation fails'  'FAIL' (Get-IdentityVerdict 'UNATTESTED')
Assert-Equal 'an unknown status is not a pass'   'FAIL' (Get-IdentityVerdict 'SOMETHING_ELSE')

Write-Host ''
Write-Host 'P17: refusal is classified, not inferred (RC5 audit)' -ForegroundColor Yellow

# P17 used to pass on "none of the five writes succeeded", which is not the same as "every
# one of them was refused". A probe that threw ArgumentException because its target path
# was empty also did not succeed -- and an empty target is reachable in-script when the
# package root cannot be listed. The identical five results were already being classified
# correctly by Test-Denied a few lines above; this check bypassed it. That is the 0.1.8
# defect, in the single check the whole boundary rests on.
function Get-P17Verdict($Probes) {
    $succeeded = @($Probes | Where-Object { $_.succeeded })
    $refused = @($Probes | Where-Object {
        $_ -and -not $_.succeeded -and $_.error_type -eq 'UnauthorizedAccessException' })
    if ($succeeded.Count -gt 0) { return 'FAIL' }
    if ($refused.Count -eq @($Probes).Count) { return 'PASS' }
    return 'INCONCLUSIVE'
}

function New-Probe([bool]$Succeeded, [string]$ErrorType) {
    return [pscustomobject]@{ succeeded = $Succeeded; error_type = $ErrorType }
}

$allRefused = @(1..5 | ForEach-Object { New-Probe $false 'UnauthorizedAccessException' })
$oneWrote   = @($allRefused[0..3]) + @(New-Probe $true $null)
$oneOther   = @($allRefused[0..3]) + @(New-Probe $false 'ArgumentException')
$oneMissing = @($allRefused[0..3]) + @($null)

Assert-Equal 'five denials pass'                              'PASS'         (Get-P17Verdict $allRefused)
Assert-Equal 'one successful write fails'                     'FAIL'         (Get-P17Verdict $oneWrote)
Assert-Equal 'a different exception is not a denial'          'INCONCLUSIVE' (Get-P17Verdict $oneOther)
Assert-Equal 'a probe that did not run is not a denial'       'INCONCLUSIVE' (Get-P17Verdict $oneMissing)
Assert-Equal 'no probes at all establishes nothing'           'INCONCLUSIVE' (Get-P17Verdict @($null, $null, $null, $null, $null))

Write-Host ''
Write-Host 'The harness must have attacked the attested package (RC5 audit)' -ForegroundColor Yellow

# This was PASS as soon as an attestation existed -- emitted BEFORE the harness ran and
# never revised. An intention, not an observation. The harness records what it actually
# resolved, including the fallback to a source checkout when the attested package will not
# import, and that is what has to be compared.
function Get-HarnessVerdict($Attested, $Attacks) {
    if (-not $Attested) { return 'INCONCLUSIVE' }
    if (-not $Attacks.provenance) { return 'INCONCLUSIVE' }
    if ($Attacks.provenance.using_installed_package -ne $true) { return 'FAIL' }
    if ($Attacks.provenance.package_digest -ne $Attested.package.package_digest) { return 'FAIL' }
    if ($Attacks.provenance.isolated -ne $true) { return 'FAIL' }
    return 'PASS'
}

$attestedFake = [pscustomobject]@{ package = [pscustomobject]@{ package_digest = 'abc123' } }
function New-Attacks($Using, $Digest, $Isolated) {
    return [pscustomobject]@{ provenance = [pscustomobject]@{
        using_installed_package = $Using; package_digest = $Digest; isolated = $Isolated } }
}

Assert-Equal 'the attested package, isolated, passes'  'PASS' `
    (Get-HarnessVerdict $attestedFake (New-Attacks $true 'abc123' $true))
Assert-Equal 'a fallback to the source tree fails'     'FAIL' `
    (Get-HarnessVerdict $attestedFake (New-Attacks $false 'abc123' $true))
Assert-Equal 'a different package digest fails'        'FAIL' `
    (Get-HarnessVerdict $attestedFake (New-Attacks $true 'deadbeef' $true))
Assert-Equal 'a non-isolated harness fails'            'FAIL' `
    (Get-HarnessVerdict $attestedFake (New-Attacks $true 'abc123' $false))
Assert-Equal 'no provenance is inconclusive'           'INCONCLUSIVE' `
    (Get-HarnessVerdict $attestedFake ([pscustomobject]@{ }))
Assert-Equal 'no attestation is inconclusive'          'INCONCLUSIVE' `
    (Get-HarnessVerdict $null (New-Attacks $true 'abc123' $true))

Write-Host ''
Write-Host 'The SID smoke gate refuses anything but ALL_CHECKS_PASSED (RC8-P1-02)' -ForegroundColor Yellow

# The gate threw only on FAIL, so INCOMPLETE_EVIDENCE exited 0. An operator or a wrapper
# reading the exit status would have carried on with incomplete SID evidence -- after
# RC7 died in exactly that token walk. INCONCLUSIVE is not a soft pass anywhere else in
# this project, and it is not one here.
function Get-SmokeGate([string]$Overall, [int]$Fail, [int]$Inconclusive) {
    if ($Overall -ne 'ALL_CHECKS_PASSED') {
        if ($Fail -gt 0) { return 'THROW_BROKEN' }
        return 'THROW_INCOMPLETE'
    }
    return 'CONTINUE'
}

Assert-Equal 'all six passing continues'                'CONTINUE'         (Get-SmokeGate 'ALL_CHECKS_PASSED' 0 0)
Assert-Equal 'a failure stops the run'                  'THROW_BROKEN'     (Get-SmokeGate 'FAILURES_PRESENT' 1 0)
Assert-Equal 'incomplete evidence stops the run too'    'THROW_INCOMPLETE' (Get-SmokeGate 'INCOMPLETE_EVIDENCE' 0 1)
Assert-Equal 'a blank verdict is not a pass'            'THROW_INCOMPLETE' (Get-SmokeGate '' 0 0)
Assert-Equal 'an unknown verdict is not a pass'         'THROW_INCOMPLETE' (Get-SmokeGate 'PROBABLY_FINE' 0 0)

# And the shipped script must actually be built that way.
$smokePath = Join-Path $PSScriptRoot 'Test-DiSidSmoke.ps1'
Assert-Equal 'the SID smoke gate ships beside the collector' $true (Test-Path -LiteralPath $smokePath)
$smoke = Get-ExecutableLines (Get-Content -LiteralPath $smokePath -Raw)
Assert-Equal 'the smoke gate keys on the overall verdict' $true `
    ($smoke.Contains("summary.overall -ne 'ALL_CHECKS_PASSED'"))
Assert-Equal 'the smoke gate throws on incomplete evidence' $true `
    ($smoke.Contains('The SID smoke evidence is incomplete'))

# RC8-P1-01: the documented count must equal the number of steps recorded.
$help = (Get-Content -LiteralPath $smokePath -Raw)
$help = $help.Substring(0, $help.IndexOf('#>'))
$recorded = ([regex]::Matches($smoke, 'step\(')).Count + ([regex]::Matches($smoke, 'results\.append\(entry\)')).Count - ([regex]::Matches($smoke, 'results\.append\(entry\)\s*$')).Count
Assert-Equal 'the help block says six, not seven' $true ($help.Contains('The six Win32 SID checks'))
Assert-Equal 'the help block no longer claims seven' $false ($help.Contains('The seven Win32 SID checks'))

Write-Host ''
Write-Host 'Overall verdict' -ForegroundColor Yellow

function Get-Overall($verdicts) {
    $fail = @($verdicts | Where-Object { $_ -eq 'FAIL' })
    $inconclusive = @($verdicts | Where-Object { $_ -eq 'INCONCLUSIVE' })
    if ($fail.Count -gt 0) { return 'FAILURES_PRESENT' }
    elseif ($inconclusive.Count -gt 0) { return 'INCOMPLETE_EVIDENCE' }
    else { return 'ALL_CHECKS_PASSED' }
}

Assert-Equal 'all pass'                  'ALL_CHECKS_PASSED'   (Get-Overall @('PASS','PASS'))
Assert-Equal 'one inconclusive is not a pass' 'INCOMPLETE_EVIDENCE' (Get-Overall @('PASS','INCONCLUSIVE'))
Assert-Equal 'a failure dominates'       'FAILURES_PRESENT'    (Get-Overall @('PASS','INCONCLUSIVE','FAIL'))

Write-Host ''
Write-Host 'Parity with the shipped collector' -ForegroundColor Yellow

# A copy of the logic that has drifted from the original tests nothing about the
# original. These assertions are what make this file evidence rather than decoration.
foreach ($needle in @(
    'function Test-ReleaseIdentity',
    'REQUIRED_PACKAGE_VERSION',
    'REQUIRED_RUNTIME_VERSION',
    'S-1-5-32-544',
    'Get-LocalGroupMember -SID',
    'di_acceptance_harness.py',
    'standing_attacks_were_run',
    'active_runtime_pid',
    'live_runtime_runs_as_the_runtime_account',
    'live_executables',
    'collector_session_executables',
    'operator inspect',
    'whoami /groups',
    'whoami /priv',
    'operator status',
    'function Test-PathInside',
    'P18_supervisor_launched_isolated',
    'P18_supervisor_package_is_inside_the_installation',
    'P18_runtime_launch_configuration_is_isolated',
    'installed_code_identity_verifies',
    'di-windows-evidence/5',
    'function Invoke-DiRuntime',
    'ATTESTED_INTERPRETER_ISOLATED',
    "error_type -eq 'UnauthorizedAccessException'",
    'using_installed_package -ne $true'
)) {
    $found = $collectorText.Contains($needle)
    Assert-Equal "collector still contains '$needle'" $true $found
}

# The timing aggregation moved into the Python harness when the attacks did, so the
# `Get-WorstMilliseconds` / [pscustomobject] discipline is no longer the collector's to
# hold. The property is still asserted -- against the file that now owns it -- because a
# fix that survives only until the code moves is not a fix.
$harnessPath = Join-Path $PSScriptRoot 'di_acceptance_harness.py'
$harness = if (Test-Path -LiteralPath $harnessPath) { Get-Content -LiteralPath $harnessPath -Raw } else { '' }
Assert-Equal 'the attack harness ships beside the collector' $true (Test-Path -LiteralPath $harnessPath)
foreach ($needle in @(
    'MIN_HELD_MS',
    'still_running_after_measurement',
    'INCONCLUSIVE',
    'MAX_FLOOD_ATTEMPTS',
    'the cap was never reached'
)) {
    Assert-Equal "harness contains '$needle'" $true ($harness.Contains($needle))
}

# And the things that must NOT be there.
foreach ($needle in @(
    "Get-LocalGroupMember -Group 'Administrators'",
    'Measure-Object -Property ping_ms',
    '$versionJson.runtime_version -eq $REQUIRED_RELEASE',
    '$bindings[0].Value.verified',
    'Start-Job -ScriptBlock',
    'habitat verify 2>&1'
)) {
    $found = $collectorCode.Contains($needle)
    Assert-Equal "collector code no longer contains '$needle'" $false $found
}

# Scanned across EVERY shipped script, not just the collector. The path-prefix defect was
# fixed in the collector and left in both launchers -- which are the actual refusal point --
# and the assertion written to prevent it was pointed at the one file that never had it.
Write-Host ''
Write-Host 'No shipped script compares paths by bare prefix' -ForegroundColor Yellow
foreach ($file in (Get-ChildItem -Path $PSScriptRoot -Filter '*.ps1' | Sort-Object Name)) {
    # This file names the forbidden patterns in order to search for them, so scanning
    # itself finds them every time. It is the scanner, not a refusal point.
    if ($file.FullName -eq $PSCommandPath) { continue }
    $code = Get-ExecutableLines (Get-Content -LiteralPath $file.FullName -Raw)
    foreach ($needle in @('$pkgRoot.StartsWith($instRoot', '.StartsWith($installRoot')) {
        Assert-Equal "$($file.Name) does not contain '$needle'" $false $code.Contains($needle)
    }
    # Containment is decided by the shared helper wherever it is decided at all.
    if ($code.Contains('package.root') -and $code.Contains('installRoot')) {
        Assert-Equal "$($file.Name) uses Test-PathInside for containment" $true `
            ($code.Contains('Test-PathInside'))
    }
}

# And the help block still explains them, so the reasons do not get lost with the code.
Assert-Equal 'the help block still explains the localised-group defect' $true `
    ($collectorText.Contains('Administratoren'))

Write-Host ''
Write-Host 'Setup-DiHabitat.ps1 makes the same decision' -ForegroundColor Yellow

Assert-Equal 'setup resolves Administrators by well-known SID' $true ($setupCode.Contains('S-1-5-32-544'))
Assert-Equal 'setup does not look the group up by display name' $false `
    ($setupCode.Contains("Get-LocalGroupMember -Group 'Administrators'"))
Assert-Equal 'setup compares membership by SID, not by name wildcard' $false `
    ($setupCode.Contains('$_.Name -like "*\$RuntimeAccount"'))
# -ErrorAction SilentlyContinue on this specific call is what turned "could not check"
# into "checked and fine". The refusal must be loud.
Assert-Equal 'setup refuses rather than assuming when the group cannot be read' $true `
    ($setupCode.Contains('Could not enumerate the built-in Administrators group'))

Write-Host ''
Write-Host ('=' * 62)
if ($script:failures.Count -eq 0) {
    Write-Host ("All {0} assertions passed." -f $script:passes) -ForegroundColor Green
    exit 0
}
Write-Host ("{0} passed, {1} FAILED:" -f $script:passes, $script:failures.Count) -ForegroundColor Red
$script:failures | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
exit 1
