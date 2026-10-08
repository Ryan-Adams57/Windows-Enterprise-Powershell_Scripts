# Windows Enterprise PowerShell Scripts

A set of nine Windows 11 endpoint-management PowerShell scripts for enterprise
deployment (Microsoft Intune, SCCM, or GPO startup scripts) and for elevated
interactive use. Every script is organization-neutral: tenant domains, account
lists, and secrets are parameters, not hardcoded values.

## Target environment

Built for a Google Workspace managed Windows fleet on Lenovo hardware (Windows 10 and 11). Sign-in is through Google Credential Provider for Windows (GCPW), which is why account provisioning here is GCPW-based rather than Entra ID or Active Directory. The Lenovo cleanup script reflects the fleet's OEM; everything else is hardware-neutral.

## Conventions

All scripts follow a consistent standard:

- `#Requires -Version 5.1` floor (runs on Windows PowerShell 5.1; no PS7-only syntax)
- `[CmdletBinding()]`, `Set-StrictMode -Version Latest`, `$ErrorActionPreference = 'Stop'`
- Comment-based help with a SCRIPT HIGHLIGHTS / REQUIREMENTS / DISCLAIMER / Last Updated block
- An explicit administrator check that fails cleanly (scripts do not pop interactive
  elevation prompts, so unattended deployment is not broken)
- `-WhatIf` support on scripts that change system state
- `exit 0` on success, `exit 1` (or the underlying tool's code) on failure
- No hardcoded credentials or tenant identifiers; ASCII-only source

> These are managed-fleet / corporate tools. Several enforce policy or create
> privileged accounts. Test on a pilot device before any fleet-wide rollout.

## Scripts

| Script | Purpose | Key parameters |
|---|---|---|
| `LenovoUninstall.ps1` | Removes Lenovo OEM apps, provisioned packages, and services | `-WhatIf`, `-LogPath`, `-NoLog` |
| `InstallOneDrive.ps1` | Clears the `DisableFileSyncNGSC` policy that blocks the OneDrive client | `-WhatIf` |
| `DisableWinStore.ps1` | Disables the Microsoft Store and auto app downloads (Enterprise/Education) | `-WhatIf` |
| `New-LocalAdmin.ps1` | Creates/verifies a local administrator account | `-Username`, `-Password`, `-ResetPassword`, `-WhatIf` |
| `SharedStaff.ps1` | Creates/verifies a shared standard-user account | `-Username`, `-Password`, `-ResetPassword`, `-WhatIf` |
| `EnrollMDM.ps1` | Enrolls an endpoint into ManageEngine MDM (optional user email) | `-AllowedDomain`, `-EnrollmentKey`, `-EnrollmentToken`, `-CustomerId`, `-Email` |
| `EnrollMDMHeadless.ps1` | Headless (device-only) ManageEngine MDM enrollment | `-EnrollmentKey`, `-EnrollmentToken`, `-CustomerId` |
| `Configure-GCPWAdmin.ps1` | Sets GCPW policies and provisions local support admins, hidden until first logon | `-CompanyDomain`, `-SupportAccountNames`, `-CompanyKey` |
| `UpdateAdmins.ps1` | Adds or removes a single GCPW local support admin | `-Add`, `-Remove`, `-CompanyKey` |

## Usage examples

```powershell
# Preview the Lenovo removal without changing anything
.\LenovoUninstall.ps1 -WhatIf

# Create a local admin with a generated password (shown once, not logged)
.\New-LocalAdmin.ps1 -Username svc-admin

# Enroll a device into ManageEngine MDM (pass secrets at run time)
.\EnrollMDM.ps1 -AllowedDomain 'yourcompany.com' `
    -EnrollmentKey $key -EnrollmentToken $token -CustomerId $customerId

# Provision GCPW support admins on a freshly deployed endpoint
.\Configure-GCPWAdmin.ps1 -CompanyDomain 'yourcompany.com' `
    -SupportAccountNames 'a-helpdesk01','a-helpdesk02'

# Add one GCPW admin later
.\UpdateAdmins.ps1 -Add a-helpdesk03
```

## Security notes

- **No secrets in source.** The ManageEngine enrollment key, token, and customer
  ID are mandatory parameters. Supply them from a protected deployment variable or
  secrets store, not a committed file. The ManageEngine handler receives the key
  and token as command-line arguments, which can be visible to other processes;
  treat them as secrets and rotate if exposed.
- **Generated passwords are shown once.** `New-LocalAdmin.ps1` and `SharedStaff.ps1`
  print a generated password a single time and never write it to a log. Capture it
  in your password manager immediately, or pass your own `-Password` (SecureString).
- **SYSTEM scheduled tasks.** The GCPW scripts register a per-account SYSTEM task
  that unhides the account after its first logon and then self-unregisters. Harden
  the folder you deploy these from so standard users cannot modify what SYSTEM runs:

  ```powershell
  icacls C:\Scripts /inheritance:r /grant:r "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Users:(OI)(CI)RX"
  ```

## Compatibility

Windows 10 / Windows 11, Windows PowerShell 5.1 (64-bit required for the GCPW
scripts). The GCPW scripts assume Google Credential Provider for Windows is
installed; the MDM scripts assume the ManageEngine `mdmregistrationhandler_64.exe`
binary is staged alongside the script.

## License

MIT. See [LICENSE](LICENSE).
