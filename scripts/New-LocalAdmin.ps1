<#
.SYNOPSIS
    Creates (or verifies) a local administrator account on a Windows endpoint.

.DESCRIPTION
    Creates a local user account and adds it to the built-in Administrators group
    (resolved by well-known SID S-1-5-32-544, so it works on non-English Windows).

    No password is ever hardcoded. If you do not supply one, the script generates
    a 20-character cryptographically random password, displays it ONCE to the
    operator, and never writes it to a log. Supply your own with -Password
    (a SecureString) to integrate with a vault or LAPS-style workflow.

    Idempotent: if the account already exists the script leaves its password
    alone (unless -ResetPassword is given) and simply ensures Administrators
    membership. Designed to run elevated, interactively or via deployment.

.PARAMETER Username
    The local account name to create or verify. Default: 'LocalAdmin'.

.PARAMETER Password
    Optional SecureString password. If omitted, a strong random password is generated.

.PARAMETER Description
    The account description. Default: 'Local administrator account'.

.PARAMETER ResetPassword
    If the account already exists, reset its password to the supplied or generated value.

.EXAMPLE
    .\New-LocalAdmin.ps1
    Creates 'LocalAdmin' with a generated password shown once on screen.

.EXAMPLE
    $p = Read-Host -AsSecureString 'New password'
    .\New-LocalAdmin.ps1 -Username svc-admin -Password $p

.NOTES
    SCRIPT HIGHLIGHTS
      - No hardcoded credentials; strong random password generated if none supplied.
      - Administrators group resolved by SID (language independent).
      - Idempotent, with optional -ResetPassword, and -WhatIf aware.

    REQUIREMENTS
      - Windows PowerShell 5.1 or later.
      - Administrator (SYSTEM for deployment, or an elevated prompt).

    DISCLAIMER
      Provided as-is with no warranty. A generated password is shown only once
      and is not logged; capture it in your password manager immediately.

    Last Updated: 2026-10-08
#>

#Requires -Version 5.1

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$Username = 'LocalAdmin',

    [Parameter(Mandatory = $false)]
    [securestring]$Password,

    [Parameter(Mandatory = $false)]
    [string]$Description = 'Local administrator account',

    [Parameter(Mandatory = $false)]
    [switch]$ResetPassword
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-RandomPassword {
    # Generates a 20-character password with at least one of each required class.
    param([int]$Length = 20)

    $lower  = 'abcdefghijkmnopqrstuvwxyz'
    $upper  = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
    $digits = '23456789'
    $symbol = '!@#$%^&*()-_=+'
    $all    = $lower + $upper + $digits + $symbol

    $bytes = [byte[]]::new($Length)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    } finally {
        $rng.Dispose()
    }

    $chars = for ($i = 0; $i -lt $Length; $i++) { $all[$bytes[$i] % $all.Length] }
    $password = -join $chars

    # Guarantee complexity by overwriting the first four positions deterministically.
    $password = $lower[$bytes[0] % $lower.Length] +
                $upper[$bytes[1] % $upper.Length] +
                $digits[$bytes[2] % $digits.Length] +
                $symbol[$bytes[3] % $symbol.Length] +
                $password.Substring(4)

    return $password
}

# --- Entry point ------------------------------------------------------------

if (-not (Test-Administrator)) {
    Write-Host 'This script requires administrative privileges. Run as Administrator or deploy as SYSTEM.' -ForegroundColor Red
    exit 1
}

try {
    $generated = $false
    if ($null -eq $Password) {
        $plain = New-RandomPassword
        $Password = ConvertTo-SecureString $plain -AsPlainText -Force
        $generated = $true
    }

    $adminGroup = Get-LocalGroup -SID ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    $existing = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue

    if ($null -eq $existing) {
        if ($PSCmdlet.ShouldProcess($Username, 'Create local user')) {
            New-LocalUser -Name $Username -Password $Password -Description $Description `
                -PasswordNeverExpires -UserMayNotChangePassword -ErrorAction Stop | Out-Null
            Write-Host "Created local account: $Username" -ForegroundColor Green
        }
    } else {
        Write-Host "Local account already exists: $Username" -ForegroundColor Yellow
        if ($ResetPassword) {
            if ($PSCmdlet.ShouldProcess($Username, 'Reset password')) {
                Set-LocalUser -Name $Username -Password $Password -ErrorAction Stop
                Write-Host "Reset password for existing account: $Username" -ForegroundColor Green
            }
        } else {
            $generated = $false   # do not display a password we did not apply
        }
    }

    # Ensure Administrators membership (idempotent).
    $user = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue
    if ($null -eq $user) {
        if ($WhatIfPreference) {
            Write-Host "WhatIf: would ensure '$Username' is a member of the local Administrators group."
            exit 0
        }
        throw "Account '$Username' was expected to exist but was not found."
    }
    $isMember = @(
        Get-LocalGroupMember -Group $adminGroup.Name -ErrorAction SilentlyContinue |
        Where-Object { $null -ne $_.SID -and $_.SID.Value -eq $user.SID.Value }
    ).Count -gt 0

    if (-not $isMember) {
        if ($PSCmdlet.ShouldProcess($Username, "Add to $($adminGroup.Name)")) {
            Add-LocalGroupMember -Group $adminGroup.Name -Member $user -ErrorAction Stop
            Write-Host "Added '$Username' to the local Administrators group." -ForegroundColor Green
        }
    } else {
        Write-Host "'$Username' is already a member of the local Administrators group." -ForegroundColor Yellow
    }

    if ($generated -and -not $WhatIfPreference) {
        Write-Host ''
        Write-Host '================ GENERATED PASSWORD (shown once) ================' -ForegroundColor Cyan
        Write-Host "  Account : $Username"
        Write-Host "  Password: $plain"
        Write-Host '  Store this in your password manager now. It is not logged.' -ForegroundColor Yellow
        Write-Host '=================================================================' -ForegroundColor Cyan
    }

    exit 0
} catch {
    Write-Host "Failed to provision local administrator '$Username': $($_.Exception.Message)" -ForegroundColor Red
    exit 1
} finally {
    if (Get-Variable -Name plain -Scope Local -ErrorAction SilentlyContinue) {
        Remove-Variable -Name plain -Scope Local -ErrorAction SilentlyContinue
    }
}
