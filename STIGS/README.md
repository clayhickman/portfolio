# Windows Security Hardening — DISA STIG

A collection of fourteen PowerShell remediation scripts for selected Windows 10 Defense Information Systems Agency (DISA) Security Technical Implementation Guide (STIG) requirements.

The collection covers Windows security configuration, legacy protocol restrictions, event-log settings and system policies.

## Testing and validation

I developed and tested the original scripts on Windows endpoints in a laboratory environment. I used Tenable scans to identify security configuration findings, applied the corresponding PowerShell remediation, and rescanned the endpoints to verify that the previously flagged findings were resolved.

Four archived Tenable Vulnerability Management reports from 7 February 2025 are now available in the [Windows vulnerability management case study](../vulnerability-management/). The reports document an 82.8% reduction in non-informational findings on one Windows lab asset (29 to 5) and a reduction in critical and high-severity findings from 11 to zero. They do not identify the remediation action for each finding or establish compliance with individual STIG controls. The script-testing description above records my firsthand validation, not independent verification of every control.

The December 2026 revisions described below have a separate validation status.

These scripts are laboratory remediation examples. Review each script against the applicable STIG revision, existing system configuration and organizational requirements before deployment.

## Scripts

| STIG ID | Security control | What the script changes |
| --- | --- | --- |
| [WN10-00-000160](./WN10-00-000160.ps1) | Disable the SMBv1 protocol | Windows feature `SMB1Protocol`; registry values `SMB1` and `mrxsmb10\Start` |
| [WN10-AU-000500](./WN10-AU-000500.ps1) | Set the Application event log size | `MaxSize` = 32768 KB, if the current value is smaller or missing |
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

## Corrections on 21 December 2026

A code review found defects in six scripts. Version 1.1 of these scripts corrects them.

| Script | Defect | Correction |
| --- | --- | --- |
| `WN10-00-000160` | It could replace two service registry keys and delete their other values. It also ran the change when SMBv1 was already disabled | It creates a key only if the key is missing, and it stops if SMBv1 is disabled |
| `WN10-AU-000500` | It made a larger log smaller | It keeps a size that already meets the minimum |
| `WN10-AU-000515` | It did not remove inherited permissions | It stops inheritance before it sets the permissions |
| `WN10-CC-000005` | It changed the registry even if it found no camera | It makes the change only if it finds a camera |
| `WN10-CC-000320` | The final check always reported success | The final check reads the value |
| `WN10-RG-000005` | It read the wrong permission property and used a permission name that is not valid. It also tried to give standard users Read access to `HKLM:\SECURITY`, which holds secrets | It uses the correct property and names, and it gives non-privileged groups no access to `HKLM:\SECURITY`. It reports each hive that it cannot update |

The corrected version 1.1 logic was tested with simulated Windows commands in PowerShell 7.4. The commands that write permissions were not tested as part of that review. Windows regression testing and Tenable rescans are not documented for these revised versions. This limitation applies to the December 2026 changes, not to the original scripts, which were tested on Windows and validated through Tenable rescans. Test `WN10-AU-000515` and `WN10-RG-000005` on a VM snapshot first, because they change permissions.
