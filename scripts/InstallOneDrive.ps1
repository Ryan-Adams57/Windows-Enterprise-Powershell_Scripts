<#
.SYNOPSIS
    Re-enables the Microsoft OneDrive sync client by clearing the machine policy that blocks it.

.DESCRIPTION
    Removes the DisableFileSyncNGSC policy value under
    HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive, which allows an already
    installed OneDrive client to start and sync normally. If the value is not
    present, the script reports that and exits successfully (idempotent).

    Despite the historical file name, this script does not install OneDrive; it
    only clears the sync-blocking policy. Designed for unattended execution via
    Intune, SCCM, or a GPO startup script, and runnable from an elevated prompt.

.EXAMPLE
    .\InstallOneDrive.ps1

.EXAMPLE
    .\InstallOneDrive.ps1 -WhatIf
    Previews the change without modifying the registry.

.NOTES
    SCRIPT HIGHLIGHTS
      - Clears the DisableFileSyncNGSC OneDrive block policy.
      - Idempotent: no error if the policy value is already absent.
      - -WhatIf aware.

    REQUIREMENTS
      - Windows PowerShell 5.1 or later.
      - Administrator (SYSTEM for deployment, or an elevated prompt).

    DISCLAIMER
      Provided as-is with no warranty. Clearing this policy reverses a
      deliberate block; confirm OneDrive use is permitted in your environment
      before deploying.

    Last Updated: 2026-10-08
#>

#Requires -Version 5.1

[CmdletBinding(SupportsShouldProcess = $true)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Administrator)) {
    Write-Host 'This script requires administrative privileges. Run as Administrator or deploy as SYSTEM.' -ForegroundColor Red
    exit 1
}

$policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive'
$policyName = 'DisableFileSyncNGSC'

try {
    if (-not (Test-Path -LiteralPath $policyPath)) {
        Write-Host "Policy key not present ($policyPath); OneDrive is not blocked by machine policy. Nothing to do." -ForegroundColor Green
        exit 0
    }

    $existing = Get-ItemProperty -LiteralPath $policyPath -Name $policyName -ErrorAction SilentlyContinue
    if ($null -eq $existing) {
        Write-Host "Policy value '$policyName' is already absent. Nothing to do." -ForegroundColor Green
        exit 0
    }

    if ($PSCmdlet.ShouldProcess("$policyPath\$policyName", 'Remove OneDrive block policy value')) {
        Remove-ItemProperty -LiteralPath $policyPath -Name $policyName -Force -ErrorAction Stop
        Write-Host "Removed '$policyName'. OneDrive sync is no longer blocked by machine policy." -ForegroundColor Green
    } else {
        Write-Host "WhatIf: would remove '$policyName' from $policyPath"
    }

    exit 0
} catch {
    Write-Host "Failed to clear OneDrive policy: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
