<#
.SYNOPSIS
    Disables the Microsoft Store and automatic Store app downloads on a managed Windows endpoint.

.DESCRIPTION
    Creates the WindowsStore policy key if needed and sets two machine policies:
      - AutoDownload = 4  (turns off automatic background app updates)
      - RemoveWindowsStore = 1  (denies access to the Microsoft Store app)

    Designed for unattended execution via Intune, SCCM, or a GPO startup script,
    and runnable from an elevated prompt. Supports -WhatIf.

    NOTE: This is a corporate / managed-fleet policy. Do not run it on a personal
    device where the Store is wanted. The RemoveWindowsStore policy is honored on
    Windows Enterprise and Education editions; on Pro it may be ignored.

.EXAMPLE
    .\DisableWinStore.ps1

.EXAMPLE
    .\DisableWinStore.ps1 -WhatIf
    Previews the policy changes without writing the registry.

.NOTES
    SCRIPT HIGHLIGHTS
      - Creates the policy key if absent, then sets both DWORD values.
      - Verifies each value after writing it.
      - -WhatIf aware.

    REQUIREMENTS
      - Windows PowerShell 5.1 or later.
      - Administrator (SYSTEM for deployment, or an elevated prompt).
      - Windows Enterprise or Education edition for RemoveWindowsStore to apply.

    DISCLAIMER
      Provided as-is with no warranty. This is a disruptive, policy-enforcing
      change for managed fleets only. Test on a pilot device first.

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

$storePolicyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore'

$policyValues = @(
    [PSCustomObject]@{ Name = 'AutoDownload';       Value = 4; Description = 'Disable automatic Store app downloads' },
    [PSCustomObject]@{ Name = 'RemoveWindowsStore'; Value = 1; Description = 'Deny access to the Microsoft Store app' }
)

try {
    if (-not (Test-Path -LiteralPath $storePolicyPath)) {
        if ($PSCmdlet.ShouldProcess($storePolicyPath, 'Create policy key')) {
            New-Item -Path $storePolicyPath -Force | Out-Null
            Write-Host "Created policy key: $storePolicyPath" -ForegroundColor Green
        } else {
            Write-Host "WhatIf: would create policy key $storePolicyPath"
        }
    }

    foreach ($policy in $policyValues) {
        if ($PSCmdlet.ShouldProcess("$storePolicyPath\$($policy.Name)", "Set to $($policy.Value) ($($policy.Description))")) {
            New-ItemProperty -LiteralPath $storePolicyPath -Name $policy.Name -PropertyType DWord -Value $policy.Value -Force | Out-Null

            $written = (Get-ItemProperty -LiteralPath $storePolicyPath -Name $policy.Name -ErrorAction Stop).$($policy.Name)
            if ([int]$written -eq $policy.Value) {
                Write-Host "Set $($policy.Name) = $($policy.Value)  [$($policy.Description)]" -ForegroundColor Green
            } else {
                Write-Host "Value mismatch for $($policy.Name): expected $($policy.Value), found $written" -ForegroundColor Red
                exit 1
            }
        } else {
            Write-Host "WhatIf: would set $($policy.Name) = $($policy.Value)"
        }
    }

    Write-Host 'Microsoft Store policy configuration completed.' -ForegroundColor Green
    exit 0
} catch {
    Write-Host "Failed to apply Microsoft Store policy: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
