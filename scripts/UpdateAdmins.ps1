<#
.SYNOPSIS
    Adds or removes a single GCPW local support-administrator account on an endpoint.

.DESCRIPTION
    Companion to Configure-GCPWAdmin.ps1 for day-to-day changes. In -Add mode it
    creates (or reconfigures) one local support account with a unique random
    password, adds it to the local Administrators group (by SID S-1-5-32-544),
    and hides it from the logon UI until its first GCPW logon via a one-time
    scheduled task. In -Remove mode it safely removes the account, its GCPW user
    registry entry, the hidden-account marker, and any pending unhide task.

    No organization-specific values are hardcoded. Registry and task naming is
    driven by -CompanyKey. The username pattern is intentionally broad; tighten
    it to your own convention if desired.

.PARAMETER Add
    Account name to create or reconfigure and grant local admin.

.PARAMETER Remove
    Account name to remove.

.PARAMETER CompanyKey
    Short alphanumeric token used in the state registry path and task names.
    Default: 'Enterprise'. Must match the value used by Configure-GCPWAdmin.ps1.

.EXAMPLE
    .\UpdateAdmins.ps1 -Add a-helpdesk03

.EXAMPLE
    .\UpdateAdmins.ps1 -Remove a-helpdesk03 -CompanyKey Contoso

.NOTES
    SCRIPT HIGHLIGHTS
      - Single-account add/remove with safety checks (no built-in or self removal).
      - Unique random password on add; account hidden until first GCPW logon.
      - Registry and task naming parameterized via -CompanyKey.

    REQUIREMENTS
      - Windows PowerShell 5.1 or later, 64-bit.
      - Administrator (elevated prompt).
      - GCPW installed on the endpoint.

    DISCLAIMER
      Provided as-is with no warranty. Creates or deletes privileged local
      accounts. Review and test before use.

    Last Updated: 2026-10-08
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding(DefaultParameterSetName = 'Add')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Add')]
    [ValidatePattern('^[A-Za-z0-9._-]{1,20}$')]
    [string]$Add,

    [Parameter(Mandatory = $true, ParameterSetName = 'Remove')]
    [ValidatePattern('^[A-Za-z0-9._-]{1,20}$')]
    [string]$Remove,

    [Parameter(Mandatory = $false)]
    [ValidatePattern('^[A-Za-z0-9]{1,32}$')]
    [string]$CompanyKey = 'Enterprise'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --- Derived configuration --------------------------------------------------
$HiddenUsersPath           = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
$SupportAccountStateRoot   = "HKLM:\SOFTWARE\$CompanyKey\GCPWSupportAccounts"
$GcpwUsersPath             = 'HKLM:\SOFTWARE\Google\GCPW\Users'
$SupportAccountDescription = "$CompanyKey GCPW support admin account"
$UnhideTaskPrefix          = "$CompanyKey-GCPW-Unhide-"
$WindowsPowerShellPath     = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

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
}

function Add-GcpwAdministrator {
    param([Parameter(Mandatory = $true)][string]$Username)

    $administratorsGroup = Get-LocalGroup -SID ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    $localUser = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue

    if ($null -eq $localUser) {
        $plainPassword = New-RandomPassword
        $securePassword = ConvertTo-SecureString $plainPassword -AsPlainText -Force
        try {
            $localUser = New-LocalUser -Name $Username -Password $securePassword -Description $SupportAccountDescription -PasswordNeverExpires -UserMayNotChangePassword
        } finally {
            $plainPassword = $null
            if ($null -ne $securePassword) { $securePassword.Dispose() }
        }
        Write-Host "Created local GCPW support account: $Username" -ForegroundColor Green
    } else {
        Set-LocalUser -Name $Username -Description $SupportAccountDescription -PasswordNeverExpires $true -UserMayChangePassword $false
        Write-Host "Found existing local account: $Username" -ForegroundColor Yellow
    }

    $localUser = Get-LocalUser -Name $Username
    if (-not $localUser.Enabled) {
        throw "Local account '$Username' is disabled."
    }

    $isAdministrator = @(
        Get-LocalGroupMember -Group $administratorsGroup.Name -ErrorAction SilentlyContinue |
        Where-Object { $null -ne $_.SID -and $_.SID.Value -eq $localUser.SID.Value }
    ).Count -gt 0

    if (-not $isAdministrator) {
        Add-LocalGroupMember -Group $administratorsGroup.Name -Member $localUser
        Write-Host "Added '$Username' to the local Administrators group." -ForegroundColor Green
    }

    $statePath = Join-Path $SupportAccountStateRoot $Username
    Set-RegistryString -Path $statePath -Name 'AccountSid' -Value $localUser.SID.Value

    if ($null -eq (Get-RegistryValueIfPresent -Path $statePath -Name 'ConfiguredAtUtc')) {
        Set-RegistryString -Path $statePath -Name 'ConfiguredAtUtc' -Value ([DateTime]::UtcNow.ToString('o'))
    }

    $firstLogonComplete = Get-RegistryValueIfPresent -Path $statePath -Name 'FirstGcpwLogonComplete'
    $taskName = "$UnhideTaskPrefix$Username"

    if ($null -ne $firstLogonComplete -and [int]$firstLogonComplete -eq 1) {
        Remove-ItemProperty -LiteralPath $HiddenUsersPath -Name $Username -Force -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "'$Username' was already synchronized and remains visible."
    } else {
        Set-RegistryDword -Path $HiddenUsersPath -Name $Username -Value 0
        Register-OneTimeUnhideTask -Username $Username -StatePath $statePath
        Write-Host "'$Username' is hidden until its first successful GCPW logon."
    }

    Write-Host "[SUCCESS] Added GCPW administrator: $Username" -ForegroundColor Green
}

function Remove-GcpwAdministrator {
    param([Parameter(Mandatory = $true)][string]$Username)

    $statePath = Join-Path $SupportAccountStateRoot $Username
    $localUser = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue
    $accountSid = Get-RegistryValueIfPresent -Path $statePath -Name 'AccountSid'

    if ($null -ne $localUser) {
        $accountSid = $localUser.SID.Value
        $ridText = ($accountSid -split '-')[-1]
        $rid = [int]$ridText

        if ($rid -in @(500, 501, 503, 504)) {
            throw "Built-in Windows account '$Username' cannot be removed by this script."
        }

        $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ($currentSid -eq $accountSid) {
            throw "The currently signed-in account '$Username' cannot remove itself."
        }

        Remove-LocalUser -Name $Username

        if ($null -ne (Get-LocalUser -Name $Username -ErrorAction SilentlyContinue)) {
            throw "Local account '$Username' could not be removed."
        }
        Write-Host "Removed local account: $Username" -ForegroundColor Green
    } else {
        Write-Host "Local account '$Username' was not present; cleaning any remaining configuration." -ForegroundColor Yellow
    }

    Unregister-ScheduledTask -TaskName "$UnhideTaskPrefix$Username" -Confirm:$false -ErrorAction SilentlyContinue
    Remove-ItemProperty -LiteralPath $HiddenUsersPath -Name $Username -Force -ErrorAction SilentlyContinue

    if (-not [string]::IsNullOrWhiteSpace([string]$accountSid)) {
        Remove-Item -LiteralPath (Join-Path $GcpwUsersPath $accountSid) -Recurse -Force -ErrorAction SilentlyContinue
    }

    Remove-Item -LiteralPath $statePath -Recurse -Force -ErrorAction SilentlyContinue

    Write-Host "Any existing Windows profile folder for '$Username' was retained."
    Write-Host "[SUCCESS] Removed GCPW administrator: $Username" -ForegroundColor Green
}

# --- Entry point ------------------------------------------------------------

if (-not [Environment]::Is64BitProcess) {
    throw 'UpdateAdmins.ps1 requires 64-bit Windows PowerShell.'
}

if ($PSCmdlet.ParameterSetName -eq 'Add') {
    Add-GcpwAdministrator -Username $Add
} else {
    Remove-GcpwAdministrator -Username $Remove
}

exit 0
