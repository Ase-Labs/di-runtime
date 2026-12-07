<#
.SYNOPSIS
    Checks whether the Windows habitat separation is actually enforced.

.DESCRIPTION
    Runs 'di-runtime habitat verify' and prints the per-property result. The decisive
    check tries to open the protected database from the runtime process: the property
    is reported ENFORCED only when the operating system refuses.

    A report of NOT_ENFORCED is a real answer, not a script failure. It means the
    architecture is in place but the operating system is not backing it, usually
    because the runtime and the supervisor are running as the same account.

    Since 0.1.8 the protected-path properties are measured against the RUNTIME account
    with AuthzAccessCheck, not against whichever account happens to run this script, and
    an undeclared runtime account reports NOT_ENFORCED rather than UNVERIFIED -- "no
    separate account was declared" is an answer, not an open question.

    For the full evidence set, including the negative checks attempted as the runtime
    account, use Collect-DiEvidence.ps1 instead. This script is the quick look.

    Copyright (c) 2026 Ahmet Ase.
    Licensed under the MIT License (see LICENSE).
#>

[CmdletBinding()]
param(
    [string]$Root = 'D:\DigitalIndividual',
    [string]$RuntimeAccount = 'DI_Runtime',
    [switch]$AsRuntimeAccount
)

$ErrorActionPreference = 'Stop'
$stateDir = Join-Path $Root 'state'

Write-Host 'DI-RUNTIME habitat enforcement check' -ForegroundColor Cyan
Write-Host ('=' * 60)

if ($AsRuntimeAccount) {
    # The only account whose answer matters for the "no direct privileged path"
    # property is the runtime account itself.
    $credential = Get-Credential -UserName "$env:COMPUTERNAME\$RuntimeAccount" `
        -Message "Password for $RuntimeAccount"
    Start-Process -FilePath 'di-runtime' `
        -ArgumentList "--state-dir `"$stateDir`" --mode supervised habitat verify" `
        -Credential $credential -NoNewWindow -Wait
    return
}

$report = di-runtime --state-dir $stateDir habitat verify | ConvertFrom-Json

Write-Host ''
Write-Host ("Overall: {0}" -f $report.overall_status) -ForegroundColor `
    $(if ($report.overall_status -eq 'ENFORCED') { 'Green' } else { 'Yellow' })
Write-Host ("Mode:    {0}" -f $report.habitat_mode)
Write-Host ''

foreach ($property in $report.properties) {
    $colour = switch ($property.status) {
        'ENFORCED'       { 'Green' }
        'NOT_ENFORCED'   { 'Red' }
        'NOT_APPLICABLE' { 'DarkGray' }
        default          { 'Yellow' }
    }
    Write-Host ("  {0,-14} {1}" -f $property.status, $property.name) -ForegroundColor $colour
    Write-Host ("                 {0}" -f $property.detail) -ForegroundColor DarkGray
}

Write-Host ''
if ($report.overall_status -ne 'ENFORCED') {
    Write-Host 'Not fully enforced. Most often this means the runtime and the supervisor' -ForegroundColor Yellow
    Write-Host 'are running as the same account. Run Setup-DiHabitat.ps1, then start the'  -ForegroundColor Yellow
    Write-Host 'supervisor and the runtime as different accounts, then check again with'   -ForegroundColor Yellow
    Write-Host '  .\Verify-DiHabitat.ps1 -AsRuntimeAccount'                                -ForegroundColor Yellow
}
