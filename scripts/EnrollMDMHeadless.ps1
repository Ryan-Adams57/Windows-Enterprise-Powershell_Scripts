<#
.SYNOPSIS
    Headless (no email) ManageEngine MDM enrollment for a Windows endpoint.

.DESCRIPTION
    Variant of EnrollMDM.ps1 for unattended deployment where no user email is
    associated with the device. It checks current enrollment status and, if the
    device is not enrolled, runs mdmregistrationhandler_64.exe with an empty
    email field. Exit codes from the handler are passed back to the calling
    deployment agent (Intune / SCCM).

    No tenant secrets are hardcoded. The enrollment key, token, and customer ID
    are mandatory parameters so this template can be committed to source control
    safely. The handler binary is expected in the script root directory.

    SECURITY NOTE: the handler receives the key and token as command-line
    arguments, which can be visible to other processes and some logging. Treat
    them as secrets, rotate them if exposed, and prefer a protected deployment
    variable over a file.

.PARAMETER EnrollmentKey
    Mandatory. ManageEngine enrollment authentication key.

.PARAMETER EnrollmentToken
    Mandatory. ManageEngine encoded enrollment token.

.PARAMETER CustomerId
    Mandatory. ManageEngine tenant customer ID.

.PARAMETER MdmServer
    MDM server hostname. Default: 'mdm.manageengine.com'.

.PARAMETER MdmPort
    HTTPS port. Default: '443'.

.EXAMPLE
    .\EnrollMDMHeadless.ps1 -EnrollmentKey $k -EnrollmentToken $t -CustomerId $c

.NOTES
    SCRIPT HIGHLIGHTS
      - No hardcoded tenant secrets; key/token/customer ID are required parameters.
      - Enrolls with an empty email field for device-only onboarding.
      - Passes handler exit codes back to the deployment agent.

    REQUIREMENTS
      - Windows PowerShell 5.1 or later.
      - Administrator (SYSTEM for deployment, or an elevated prompt).
      - mdmregistrationhandler_64.exe present in the script root directory.

    DISCLAIMER
      Provided as-is with no warranty. Enrollment changes device management state.
      Test on a pilot device before fleet deployment.

    Last Updated: 2026-10-08
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$EnrollmentKey,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$EnrollmentToken,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$CustomerId,

    [Parameter(Mandatory = $false)]
    [string]$MdmServer = 'mdm.manageengine.com',

    [Parameter(Mandatory = $false)]
    [string]$MdmPort = '443'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# --- Entry point ------------------------------------------------------------

if (-not (Test-Administrator)) {
    Write-Host 'This script requires administrative privileges. Run as Administrator or deploy as SYSTEM.' -ForegroundColor Red
    exit 1
}

$workingDirectory = $PSScriptRoot
$packagePath = Join-Path $workingDirectory 'mdmregistrationhandler_64.exe'

if (-not (Test-Path -LiteralPath $packagePath -PathType Leaf)) {
    Write-Host "ManageEngine MDM registration handler not found: $packagePath" -ForegroundColor Red
    exit 1
}

# 1. Check current enrollment status (0 = enrolled, 1 = not enrolled).
$checkProcess = Start-Process -FilePath $packagePath -ArgumentList '--check' `
    -WorkingDirectory $workingDirectory -Wait -PassThru -NoNewWindow

if ($checkProcess.ExitCode -eq 0) {
    Write-Host 'Device is already enrolled in ManageEngine MDM.' -ForegroundColor Green
    exit 0
}

if ($checkProcess.ExitCode -ne 1) {
    Write-Host "ManageEngine enrollment check returned unexpected exit code $($checkProcess.ExitCode)." -ForegroundColor Red
    exit $checkProcess.ExitCode
}

# 2. Enroll with an empty email field. Argument order:
#    email(empty), key, token, server, port, customerId.
$arguments = @(
    '-a'
    ('"{0}"' -f '')
    ('"{0}"' -f $EnrollmentKey)
    ('"{0}"' -f $EnrollmentToken)
    ('"{0}"' -f $MdmServer)
    ('"{0}"' -f $MdmPort)
    ('"{0}"' -f $CustomerId)
) -join ' '

$enrollmentProcess = Start-Process -FilePath $packagePath -ArgumentList $arguments `
    -WorkingDirectory $workingDirectory -Wait -PassThru -NoNewWindow

if ($enrollmentProcess.ExitCode -ne 0) {
    Write-Host "ManageEngine MDM enrollment failed with exit code $($enrollmentProcess.ExitCode)." -ForegroundColor Red
    exit $enrollmentProcess.ExitCode
}

Write-Host 'ManageEngine MDM headless enrollment completed successfully.' -ForegroundColor Green
exit 0
