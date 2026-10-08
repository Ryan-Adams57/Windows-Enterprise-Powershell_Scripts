<#
.SYNOPSIS
    Removes Lenovo OEM software, bundled services, and provisioned AppX packages from a Windows endpoint.

.DESCRIPTION
    Scans for and removes Lenovo Vantage, Lenovo System Update, Lenovo Welcome,
    Lenovo Solution Center, Lenovo App Explorer, their associated background
    services, and matching AppX / provisioned packages across all users.

    Designed for unattended execution via Microsoft Intune, SCCM, or a GPO
    startup script (runs as SYSTEM), and also runnable from an elevated
    interactive PowerShell prompt. It does not self-elevate, because interactive
    elevation prompts break unattended deployment; instead it fails cleanly if
    not run with administrative rights.

.PARAMETER LogPath
    Full path to the log file. Defaults to C:\ProgramData\LenovoUninstall.log.

.PARAMETER NoLog
    Suppresses file logging; output still goes to the console.

.EXAMPLE
    .\LenovoUninstall.ps1

.EXAMPLE
    .\LenovoUninstall.ps1 -WhatIf
    Previews every removal without changing the system.

.NOTES
    SCRIPT HIGHLIGHTS
      - Removes Lenovo AppX, provisioned packages, Win32 apps, and services.
      - Honest -WhatIf preview: logs "WhatIf: would remove ..." and changes nothing.
      - Per-item logging (removed / failed / not present) with timestamps.

    REQUIREMENTS
      - Windows PowerShell 5.1 or later.
      - Administrator (SYSTEM for deployment, or an elevated prompt).

    DISCLAIMER
      Provided as-is with no warranty. Removing OEM software is generally safe,
      but test on a pilot device before fleet-wide deployment. The author is not
      responsible for unintended removal on non-Lenovo hardware.

    Last Updated: 2026-10-08
#>

#Requires -Version 5.1

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $false)]
    [string]$LogPath = 'C:\ProgramData\LenovoUninstall.log',

    [Parameter(Mandatory = $false)]
    [switch]$NoLog
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Log {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [Parameter(Mandatory = $false)]
        [ValidateSet('INFO', 'SUCCESS', 'WARN', 'ERROR')]
        [string]$Level = 'INFO'
    )

    $timeStamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "[$timeStamp] [$Level] $Message"

    switch ($Level) {
        'SUCCESS' { Write-Host $line -ForegroundColor Green }
        'WARN'    { Write-Host $line -ForegroundColor Yellow }
        'ERROR'   { Write-Host $line -ForegroundColor Red }
        default   { Write-Host $line }
    }

    if (-not $NoLog) {
        try {
            Add-Content -Path $LogPath -Value $line -ErrorAction Stop
        } catch {
            Write-Host "[$timeStamp] [WARN] Could not write to log file '$LogPath': $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# --- Entry point ------------------------------------------------------------

if (-not (Test-Administrator)) {
    Write-Log 'This script requires administrative privileges. Run as Administrator or deploy as SYSTEM.' -Level 'ERROR'
    exit 1
}

Write-Log 'Starting Lenovo software removal process...'

# Package name patterns to match against AppX and provisioned packages.
$appxTargets = @(
    '*LenovoVantage*',
    '*LenovoCompanion*',
    '*LenovoWelcome*',
    '*LenovoSystemUpdate*',
    '*LenovoNow*'
)

# 1. UWP / AppX packages (per-user and provisioned).
Write-Log 'Scanning for Lenovo AppX packages...'
foreach ($target in $appxTargets) {

    $packages = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { $_.Name -like $target })
    foreach ($pkg in $packages) {
        if ($PSCmdlet.ShouldProcess($pkg.Name, 'Remove AppX package')) {
            try {
                Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop
                Write-Log "Removed AppX package: $($pkg.Name)" -Level 'SUCCESS'
            } catch {
                Write-Log "Failed to remove AppX package $($pkg.Name): $($_.Exception.Message)" -Level 'ERROR'
            }
        } else {
            Write-Log "WhatIf: would remove AppX package $($pkg.Name)"
        }
    }

    $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like $target })
    foreach ($provPkg in $provisioned) {
        if ($PSCmdlet.ShouldProcess($provPkg.DisplayName, 'Remove provisioned package')) {
            try {
                Remove-AppxProvisionedPackage -Online -PackageName $provPkg.PackageName -ErrorAction Stop | Out-Null
                Write-Log "Removed provisioned package: $($provPkg.DisplayName)" -Level 'SUCCESS'
            } catch {
                Write-Log "Failed to remove provisioned package $($provPkg.DisplayName): $($_.Exception.Message)" -Level 'ERROR'
            }
        } else {
            Write-Log "WhatIf: would remove provisioned package $($provPkg.DisplayName)"
        }
    }
}

# 2. Win32 applications via their registry uninstall strings.
$uninstallKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)

$win32Keywords = @(
    'Lenovo System Update',
    'Lenovo Vantage Service',
    'Lenovo Welcome',
    'Lenovo Solution Center',
    'Lenovo App Explorer'
)

Write-Log 'Scanning Win32 registry uninstall entries...'
foreach ($keyPath in $uninstallKeys) {

    if (-not (Test-Path -LiteralPath $keyPath)) {
        continue
    }

    foreach ($entry in Get-ChildItem -LiteralPath $keyPath -ErrorAction SilentlyContinue) {

        $props = Get-ItemProperty -LiteralPath $entry.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $props) { continue }

        $displayName = $props.PSObject.Properties['DisplayName'] | ForEach-Object { $_.Value }
        $uninstallString = $props.PSObject.Properties['UninstallString'] | ForEach-Object { $_.Value }

        if ([string]::IsNullOrWhiteSpace($displayName)) { continue }

        $isMatch = $false
        foreach ($keyword in $win32Keywords) {
            if ($displayName -like "*$keyword*") { $isMatch = $true; break }
        }
        if (-not $isMatch) { continue }

        if ([string]::IsNullOrWhiteSpace($uninstallString)) {
            Write-Log "Found '$displayName' but it has no uninstall string; skipping." -Level 'WARN'
            continue
        }

        if ($PSCmdlet.ShouldProcess($displayName, 'Uninstall Win32 application')) {
            Write-Log "Uninstalling: $displayName"
            try {
                if ($uninstallString -match 'msiexec') {
                    $guid = [regex]::Match($uninstallString, '\{[A-Fa-f0-9\-]+\}').Value
                    if ($guid) {
                        Start-Process -FilePath 'msiexec.exe' -ArgumentList "/x $guid /qn /norestart" -Wait -NoNewWindow
                        Write-Log "Triggered MSI removal for $displayName" -Level 'SUCCESS'
                    } else {
                        Write-Log "Could not parse MSI product code from uninstall string for $displayName" -Level 'WARN'
                    }
                } else {
                    Start-Process -FilePath 'cmd.exe' -ArgumentList "/c `"$uninstallString`" /silent /qn" -Wait -NoNewWindow
                    Write-Log "Triggered removal for $displayName" -Level 'SUCCESS'
                }
            } catch {
                Write-Log "Error uninstalling ${displayName}: $($_.Exception.Message)" -Level 'ERROR'
            }
        } else {
            Write-Log "WhatIf: would uninstall $displayName"
        }
    }
}

# 3. Terminate and remove Lenovo background services.
$lenovoServices = @(
    'LenovoVantageService',
    'SystemUpdateService',
    'LSystemTask'
)

foreach ($svcName in $lenovoServices) {

    $service = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($null -eq $service) {
        Write-Log "Service not present: $svcName"
        continue
    }

    if ($PSCmdlet.ShouldProcess($svcName, 'Stop and delete service')) {
        try {
            Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
            $result = & sc.exe delete $svcName 2>&1
            Write-Log "Removed service $svcName ($result)" -Level 'SUCCESS'
        } catch {
            Write-Log "Failed to remove service ${svcName}: $($_.Exception.Message)" -Level 'ERROR'
        }
    } else {
        Write-Log "WhatIf: would stop and delete service $svcName"
    }
}

Write-Log 'Lenovo software removal process completed.' -Level 'SUCCESS'
exit 0
