<#
.SYNOPSIS
    Creates (or verifies) a shared standard-user local account on a Windows endpoint.

.DESCRIPTION
    Creates a non-administrative local account for shared workstation use and
    adds it to the built-in Users group (resolved by well-known SID S-1-5-32-545,
    so it works on non-English Windows).

    No password is ever hardcoded. If you do not supply one, the script generates
    a 20-character cryptographically random password, displays it ONCE to the
    operator, and never writes it to a log. Supply your own with -Password
    (a SecureString). The account is created with a non-expiring password and the
    user is not permitted to change it, matching the original shared-account intent.

    Idempotent: an existing account is left in place (password unchanged unless
    -ResetPassword is given) and Users membership is ensured.

.PARAMETER Username
    The local account name. Default: 'Staff'.

.PARAMETER Password
    Optional SecureString password. If omitted, a strong random password is generated.

.PARAMETER Description
    The account description. Default: 'Shared staff account'.

.PARAMETER ResetPassword
    If the account already exists, reset its password to the supplied or generated value.

.EXAMPLE
    .\SharedStaff.ps1

.EXAMPLE
    $p = Read-Host -AsSecureString 'Shared account password'
    .\SharedStaff.ps1 -Username FrontDesk -Password $p

.NOTES
    SCRIPT HIGHLIGHTS
      - No hardcoded credentials; strong random password generated if none supplied.
      - Standard Users group only (no administrative rights), resolved by SID.
      - Idempotent, with optional -ResetPassword, and -WhatIf aware.

    REQUIREMENTS
      - Windows PowerShell 5.1 or later.
      - Administrator (SYSTEM for deployment, or an elevated prompt).

    DISCLAIMER
      Provided as-is with no warranty. Shared accounts weaken auditability; use
      only where individual accounts are not feasible. A generated password is
      shown once and not logged.

    Last Updated: 2026-10-08
#>

#Requires -Version 5.1

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [string]$Username = 'Staff',

    [Parameter(Mandatory = $false)]
    [securestring]$Password,

    [Parameter(Mandatory = $false)]
    [string]$Description = 'Shared staff account',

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

    $usersGroup = Get-LocalGroup -SID ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-545')
    $existing = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue

    if ($null -eq $existing) {
        if ($PSCmdlet.ShouldProcess($Username, 'Create local user')) {
            New-LocalUser -Name $Username -Password $Password -Description $Description `
                -PasswordNeverExpires -UserMayNotChangePassword -ErrorAction Stop | Out-Null
            Write-Host "Created shared staff account: $Username" -ForegroundColor Green
        }
    } else {
        Write-Host "Local account already exists: $Username" -ForegroundColor Yellow
        if ($ResetPassword) {
            if ($PSCmdlet.ShouldProcess($Username, 'Reset password')) {
                Set-LocalUser -Name $Username -Password $Password -ErrorAction Stop
                Write-Host "Reset password for existing account: $Username" -ForegroundColor Green
            }
        } else {
            $generated = $false
        }
    }

    $user = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue
    if ($null -eq $user) {
        if ($WhatIfPreference) {
            Write-Host "WhatIf: would ensure '$Username' is a member of the local Users group."
            exit 0
        }
        throw "Account '$Username' was expected to exist but was not found."
    }
    $isMember = @(
        Get-LocalGroupMember -Group $usersGroup.Name -ErrorAction SilentlyContinue |
        Where-Object { $null -ne $_.SID -and $_.SID.Value -eq $user.SID.Value }
    ).Count -gt 0

    if (-not $isMember) {
        if ($PSCmdlet.ShouldProcess($Username, "Add to $($usersGroup.Name)")) {
            Add-LocalGroupMember -Group $usersGroup.Name -Member $user -ErrorAction Stop
            Write-Host "Added '$Username' to the local Users group." -ForegroundColor Green
        }
    } else {
        Write-Host "'$Username' is already a member of the local Users group." -ForegroundColor Yellow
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
    Write-Host "Failed to provision shared staff account '$Username': $($_.Exception.Message)" -ForegroundColor Red
    exit 1
} finally {
    if (Get-Variable -Name plain -Scope Local -ErrorAction SilentlyContinue) {
        Remove-Variable -Name plain -Scope Local -ErrorAction SilentlyContinue
    }
}
