<#
.SYNOPSIS
    Configures Google Credential Provider for Windows (GCPW) policies and provisions
    local support-administrator accounts on a deployed endpoint.

.DESCRIPTION
    Sets machine-wide GCPW registry policies (allowed login domain, multi-user
    login, shorter account names), then creates each named local support account
    with a unique cryptographically random password, adds it to the local
    Administrators group (by well-known SID S-1-5-32-544), and hides each account
    from the Windows logon UI until it completes its first GCPW logon via a
    one-time scheduled task.

    Run this AFTER deployment on a real endpoint, never while building a golden
    image (the accounts and SIDs would be captured into the image).

    No organization-specific values are hardcoded. The allowed domain and the
    support account list are mandatory parameters; the registry and scheduled-task
    naming is driven by -CompanyKey so nothing ties the script to one tenant.

.PARAMETER CompanyDomain
    Mandatory. Google Workspace domain allowed to log in via GCPW (for example 'yourcompany.com').

.PARAMETER SupportAccountNames
    Mandatory. One or more local support-admin account names to create or verify.

.PARAMETER CompanyKey
    Short alphanumeric token used in the state registry path and task names.
    Default: 'Enterprise'. Produces HKLM:\SOFTWARE\<CompanyKey>\GCPWSupportAccounts
    and task prefix <CompanyKey>-GCPW-Unhide-.

.EXAMPLE
    .\Configure-GCPWAdmin.ps1 -CompanyDomain 'yourcompany.com' `
        -SupportAccountNames 'a-helpdesk01','a-helpdesk02'

.EXAMPLE
    .\Configure-GCPWAdmin.ps1 -CompanyDomain 'yourcompany.com' `
        -SupportAccountNames 'a-admin01' -CompanyKey 'Contoso'

.NOTES
    SCRIPT HIGHLIGHTS
      - Sets GCPW machine policies and provisions support admins in one pass.
      - Unique random password per account; accounts hidden until first GCPW logon.
      - Scheduled-task and registry naming parameterized via -CompanyKey.
      - Creates a SYSTEM-run, highest-privilege scheduled task per account. The
        task self-unregisters after the first logon. See REQUIREMENTS about
        hardening the folder this script is deployed from.

    REQUIREMENTS
      - Windows PowerShell 5.1 or later, 64-bit.
      - Administrator (SYSTEM for deployment, or an elevated prompt).
      - GCPW installed on the endpoint.
      - Harden the deployment folder so Users cannot modify what SYSTEM will run, e.g.:
          icacls C:\Scripts /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Users:(OI)(CI)RX"

    DISCLAIMER
      Provided as-is with no warranty. Creates privileged local accounts and a
      SYSTEM scheduled task. Review and test on a pilot device before fleet use.

    Last Updated: 2026-10-08
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$CompanyDomain,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string[]]$SupportAccountNames,

    [Parameter(Mandatory = $false)]
    [ValidatePattern('^[A-Za-z0-9]{1,32}$')]
    [string]$CompanyKey = 'Enterprise'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --- Derived configuration --------------------------------------------------
$GcpwPath                 = 'HKLM:\SOFTWARE\Google\GCPW'
$HiddenUsersPath          = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
$SupportAccountStateRoot  = "HKLM:\SOFTWARE\$CompanyKey\GCPWSupportAccounts"
$SupportAccountDescription = "$CompanyKey GCPW support admin account"
$UnhideTaskPrefix         = "$CompanyKey-GCPW-Unhide-"
$WindowsPowerShellPath    = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

# --- Helpers ----------------------------------------------------------------
function Set-RegistryDword {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][int]$Value
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType DWord -Value $Value -Force | Out-Null
}

function Set-RegistryString {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Value
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType String -Value $Value -Force | Out-Null
}

function Get-RegistryValueIfPresent {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return $null
    }
    return (Get-Item -LiteralPath $Path -ErrorAction Stop).GetValue($Name, $null)
}

function Remove-HiddenSpecialAccount {
    param([Parameter(Mandatory = $true)][string]$Username)
    if (Test-Path -LiteralPath $HiddenUsersPath -PathType Container) {
        Remove-ItemProperty -LiteralPath $HiddenUsersPath -Name $Username -Force -ErrorAction SilentlyContinue
    }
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
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }

    $chars = for ($i = 0; $i -lt $Length; $i++) { $all[$bytes[$i] % $all.Length] }
    $password = -join $chars
    $password = $lower[$bytes[0] % $lower.Length] +
                $upper[$bytes[1] % $upper.Length] +
                $digits[$bytes[2] % $digits.Length] +
                $symbol[$bytes[3] % $symbol.Length] +
                $password.Substring(4)
    return $password
}

function Register-OneTimeUnhideTask {
    param(
        [Parameter(Mandatory = $true)][string]$Username,
        [Parameter(Mandatory = $true)][string]$StatePath
    )

    $taskName = "$UnhideTaskPrefix$Username"
    $triggerUser = "$env:COMPUTERNAME\$Username"
    $escapedHiddenUsersPath = $HiddenUsersPath.Replace("'", "''")
    $escapedStatePath = $StatePath.Replace("'", "''")
    $escapedUsername = $Username.Replace("'", "''")
    $escapedTaskName = $taskName.Replace("'", "''")

    $taskCommand = @'
$ErrorActionPreference = 'Stop'

$hiddenUsersPath = '__HIDDEN_USERS_PATH__'
$statePath = '__STATE_PATH__'
$username = '__USERNAME__'
$taskName = '__TASK_NAME__'

if (Test-Path -LiteralPath $hiddenUsersPath -PathType Container) {
    Remove-ItemProperty -LiteralPath $hiddenUsersPath -Name $username -Force -ErrorAction SilentlyContinue
    $remainingValues = @((Get-Item -LiteralPath $hiddenUsersPath).GetValueNames())
    if ($remainingValues -contains $username) {
        throw "The SpecialAccounts value for '$username' could not be removed."
    }
}

if (-not (Test-Path -LiteralPath $statePath -PathType Container)) {
    New-Item -Path $statePath -Force | Out-Null
}

New-ItemProperty -LiteralPath $statePath -Name 'FirstGcpwLogonComplete' -PropertyType DWord -Value 1 -Force | Out-Null
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
'@

    $taskCommand = $taskCommand.Replace('__HIDDEN_USERS_PATH__', $escapedHiddenUsersPath)
    $taskCommand = $taskCommand.Replace('__STATE_PATH__', $escapedStatePath)
    $taskCommand = $taskCommand.Replace('__USERNAME__', $escapedUsername)
    $taskCommand = $taskCommand.Replace('__TASK_NAME__', $escapedTaskName)

    $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($taskCommand))
    $action = New-ScheduledTaskAction -Execute $WindowsPowerShellPath -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encodedCommand"
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $triggerUser
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)

    Register-ScheduledTask -TaskName $taskName -Description "Unhide $Username after its first successful GCPW logon." -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

    if ($null -eq (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) {
        throw "The one-time unhide task for '$Username' could not be created."
    }
}

# --- Entry point ------------------------------------------------------------

if (-not [Environment]::Is64BitProcess) {
    throw 'Configure-GCPWAdmin.ps1 requires 64-bit Windows PowerShell.'
}

Write-Host 'Configuring GCPW policies and support accounts...'

Set-RegistryString -Path $GcpwPath -Name 'domains_allowed_to_login' -Value $CompanyDomain
Set-RegistryDword  -Path $GcpwPath -Name 'enable_dm_enrollment'      -Value 0
Set-RegistryDword  -Path $GcpwPath -Name 'enable_multi_user_login'   -Value 1
Set-RegistryDword  -Path $GcpwPath -Name 'use_shorter_account_name'  -Value 1
Set-RegistryDword  -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LimitBlankPasswordUse' -Value 1

$administratorsGroup = Get-LocalGroup -SID ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544')

$administratorSids = @{}
foreach ($member in @(Get-LocalGroupMember -Group $administratorsGroup.Name -ErrorAction SilentlyContinue)) {
    if ($null -ne $member.SID) {
        $administratorSids[$member.SID.Value] = $true
    }
}

foreach ($localUsername in $SupportAccountNames) {

    Write-Host ''
    Write-Host "Processing support account: $localUsername"

    $localUser = Get-LocalUser -Name $localUsername -ErrorAction SilentlyContinue

    if ($null -eq $localUser) {
        $plainPassword = New-RandomPassword
        $securePassword = ConvertTo-SecureString $plainPassword -AsPlainText -Force
        try {
            $localUser = New-LocalUser -Name $localUsername -Password $securePassword -Description $SupportAccountDescription -PasswordNeverExpires -UserMayNotChangePassword -ErrorAction Stop
        } finally {
            $plainPassword = $null
            if ($null -ne $securePassword) { $securePassword.Dispose() }
        }
        Write-Host "Created local GCPW support account: $localUsername" -ForegroundColor Green
    } else {
        Set-LocalUser -Name $localUsername -Description $SupportAccountDescription -PasswordNeverExpires $true -UserMayChangePassword $false -ErrorAction Stop
        Write-Host "Found existing local GCPW support account: $localUsername" -ForegroundColor Yellow
    }

    $localUser = Get-LocalUser -Name $localUsername -ErrorAction Stop
    if (-not $localUser.Enabled) {
        throw "Support account '$localUsername' is disabled."
    }

    if (-not $administratorSids.ContainsKey($localUser.SID.Value)) {
        Add-LocalGroupMember -Group $administratorsGroup.Name -Member $localUser -ErrorAction Stop
        $administratorSids[$localUser.SID.Value] = $true
        Write-Host "Added '$localUsername' to the local Administrators group." -ForegroundColor Green
    }

    $statePath = Join-Path $SupportAccountStateRoot $localUsername
    $firstLogonComplete = Get-RegistryValueIfPresent -Path $statePath -Name 'FirstGcpwLogonComplete'
    $taskName = "$UnhideTaskPrefix$localUsername"

    if ($null -ne $firstLogonComplete -and [int]$firstLogonComplete -eq 1) {
        Remove-HiddenSpecialAccount -Username $localUsername
        if ($null -ne (Get-RegistryValueIfPresent -Path $HiddenUsersPath -Name $localUsername)) {
            throw "The completed support account '$localUsername' is still listed under SpecialAccounts."
        }
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "'$localUsername' is already synchronized and visible."
    } else {
        Register-OneTimeUnhideTask -Username $localUsername -StatePath $statePath
        Set-RegistryDword -Path $HiddenUsersPath -Name $localUsername -Value 0
        $hiddenValue = Get-RegistryValueIfPresent -Path $HiddenUsersPath -Name $localUsername
        if ($null -eq $hiddenValue -or [int]$hiddenValue -ne 0) {
            throw "Support account '$localUsername' was not configured as a hidden SpecialAccounts user."
        }
        Write-Host "'$localUsername' is hidden until its first successful GCPW logon."
    }
}

Write-Host ''
Write-Host "[SUCCESS] GCPW support accounts and one-time unhide tasks are configured." -ForegroundColor Green
exit 0
