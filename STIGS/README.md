# Windows Security Hardening: DISA STIG

This folder contains fourteen PowerShell remediation scripts. Each script applies one selected requirement from the Windows 10 Security Technical Implementation Guide (STIG). The Defense Information Systems Agency (DISA) publishes the STIG.

These scripts are lab examples from February 2025. I did not record test results for them, so their verification status is unknown.

## Scripts

| STIG ID | Security control | What the script changes |
| --- | --- | --- |
| [WN10-00-000160](./WN10-00-000160.ps1) | Disable the SMBv1 protocol | Windows feature `SMB1Protocol`; registry values `SMB1` and `mrxsmb10\Start` |
| [WN10-AU-000500](./WN10-AU-000500.ps1) | Set the Application event log size | `MaxSize` = 32768 KB |
| [WN10-AU-000515](./WN10-AU-000515.ps1) | Limit access to the Application event log | File permissions on `Application.evtx` |
| [WN10-CC-000005](./WN10-CC-000005.ps1) | Disable the camera on the lock screen | `NoLockScreenCamera` = 1 (only if the script finds a camera) |
| [WN10-CC-000066](./WN10-CC-000066.ps1) | Include the command line in process creation events | `ProcessCreationIncludeCmdLine_Enabled` = 1 |
| [WN10-CC-000190](./WN10-CC-000190.ps1) | Disable AutoRun for all drive types | `NoDriveTypeAutoRun` = 255 |
| [WN10-CC-000205](./WN10-CC-000205.ps1) | Limit Windows telemetry | `AllowTelemetry` = 0, 1 or 2 (the script asks for the value) |
| [WN10-CC-000270](./WN10-CC-000270.ps1) | Prevent saved passwords in Remote Desktop | `DisablePasswordSaving` = 1 |
| [WN10-CC-000320](./WN10-CC-000320.ps1) | Keep the prompt for web-based software installation | Removes `SafeForScripting` if its value is 1 |
| [WN10-CC-000370](./WN10-CC-000370.ps1) | Disable PIN sign-in for domain users | `AllowDomainPINLogon` = 0 |
| [WN10-RG-000005](./WN10-RG-000005.ps1) | Limit permissions on registry hives | Permissions on `HKLM:\SECURITY`, `HKLM:\SOFTWARE` and `HKLM:\SYSTEM` |
| [WN10-SO-000035](./WN10-SO-000035.ps1) | Sign or encrypt Netlogon secure channel traffic | `RequireSignOrSeal` = 1 |
| [WN10-SO-000150](./WN10-SO-000150.ps1) | Limit anonymous access | `RestrictAnonymous` = 1 |
| [WN10-SO-000255](./WN10-SO-000255.ps1) | Deny elevation requests from standard users | `ConsentPromptBehaviorUser` = 0 |

## Before you use a script

**Caution:** Do not run these scripts on a production system. They do not save the previous values, so you cannot undo a change automatically.

1. Compare the script with the current STIG revision and with your organization's requirements.
2. Make a VM snapshot, or export the applicable registry keys and permissions.
3. Open PowerShell as an administrator.
4. Run the script.
5. Read the setting again to make sure that it is correct.

`WN10-00-000160` needs a restart, and it asks before it restarts the computer. The other scripts do not check if a restart is necessary.

## Known limitations

A code review on 21 December 2026 found these problems. They are not corrected yet.

- **`WN10-AU-000500`** always writes 32768 KB. If the log size is already larger, the script makes it smaller.
- **`WN10-00-000160`** uses `New-Item -Force` on registry keys that already exist. This command can replace a key and remove its other values. Do not run this script before you correct this.
- **`WN10-RG-000005`** reads `FileSystemRights`, but registry access rules use `RegistryRights`. Thus, the script does not correctly identify which permissions to remove.
- **`WN10-CC-000320`** uses `Test-Path` on a registry value, but this command checks keys. Thus, the final check always reports success.
