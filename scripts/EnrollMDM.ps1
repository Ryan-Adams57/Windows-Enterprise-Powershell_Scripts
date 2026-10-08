<#
.SYNOPSIS
    Enrolls a Windows endpoint into ManageEngine MDM using the registration handler binary.

.DESCRIPTION
    Validates prerequisites, checks whether the device is already enrolled, and
    if not, runs the ManageEngine mdmregistrationhandler_64.exe to onboard the
    endpoint. An optional user email can be associated with the enrollment; when
    supplied it is validated against an allowed domain you pass in.

    No tenant secrets are hardcoded. The enrollment key, token, and customer ID
    are mandatory parameters so this template can be committed to source control
    safely. Supply them at run time (for example from an Intune/SCCM variable or
    a secrets store).

    SECURITY NOTE: the ManageEngine handler receives the key and token as
    command-line arguments. Command lines can be visible to other processes and
    some logging. Treat these values as secrets, rotate them if exposed, and
    prefer passing them from a protected deployment variable rather than a file.

.PARAMETER Email
    Optional user email to associate with the enrollment.

.PARAMETER AllowedDomain
    Mandatory. Email domain that the -Email value must belong to (for example 'yourcompany.com').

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

.PARAMETER InstallerSubPath
    Path, relative to the script root, holding the handler binary and logger.conf.
    Default: 'Installers\MDMEnrollment'.

.EXAMPLE
    .\EnrollMDM.ps1 -AllowedDomain 'yourcompany.com' -EnrollmentKey $k -EnrollmentToken $t -CustomerId $c

.EXAMPLE
    .\EnrollMDM.ps1 -Email 'user@yourcompany.com' -AllowedDomain 'yourcompany.com' `
        -EnrollmentKey $k -EnrollmentToken $t -CustomerId $c

.NOTES
    SCRIPT HIGHLIGHTS
      - No hardcoded tenant secrets; key/token/customer ID are required parameters.
      - Skips enrollment cleanly if the device is already enrolled (exit 0).
      - Validates the handler binary and logger.conf before acting.

    REQUIREMENTS
      - Windows PowerShell 5.1 or later.
      - Administrator (SYSTEM for deployment, or an elevated prompt).
      - mdmregistrationhandler_64.exe and logger.conf present under -InstallerSubPath.

    DISCLAIMER
      Provided as-is with no warranty. Enrollment changes device management state.
      Test on a pilot device before fleet deployment.

    Last Updated: 2026-10-08
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [AllowEmptyString()]
    [string]$Email = '',

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$AllowedDomain,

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
    [string]$MdmPort = '443',

    [Parameter(Mandatory = $false)]
    [string]$InstallerSubPath = 'Installers\MDMEnrollment'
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

# Validate and normalize the optional email against the allowed domain.
if (-not [string]::IsNullOrWhiteSpace($Email)) {
    $Email = $Email.Trim().ToLowerInvariant()
    $domainPattern = '^[^@\s]+@' + [regex]::Escape($AllowedDomain.ToLowerInvariant()) + '$'
    if ($Email -notmatch $domainPattern) {
        Write-Host "Invalid email address for domain '$AllowedDomain': $Email" -ForegroundColor Red
        exit 1
    }
}

$workingDirectory = Join-Path $PSScriptRoot $InstallerSubPath
$packagePath = Join-Path $workingDirectory 'mdmregistrationhandler_64.exe'
$loggerPath = Join-Path $workingDirectory 'logger.conf'

if (-not (Test-Path -LiteralPath $packagePath -PathType Leaf)) {
    Write-Host "ManageEngine MDM registration handler not found: $packagePath" -ForegroundColor Red
    exit 1
}
if (-not (Test-Path -LiteralPath $loggerPath -PathType Leaf)) {
    Write-Host "ManageEngine MDM logger configuration not found: $loggerPath" -ForegroundColor Red
    exit 1
}

# 1. Check current enrollment status. Handler convention: 0 = enrolled, 1 = not enrolled.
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

# 2. Build the enrollment argument list and run the handler.
#    Order matches the handler's -a (add/enroll) signature:
#    email, key, token, server, port, customerId.
$arguments = @(
    '-a'
    ('"{0}"' -f $Email)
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

Write-Host 'ManageEngine MDM enrollment completed successfully.' -ForegroundColor Green
exit 0
