# Threat Event (Credential Dumping with Mimikatz)
**Simulated credential-access investigation plan**

## Laboratory scenario and expected evidence

This authorized cyber-range exercise models suspicious credential-access activity involving Mimikatz, a renamed executable, a potential credential-dump artifact, an attempted file transfer, and possible log or shell-history removal.

The investigative objectives are to identify relevant file and process activity, correlate network telemetry with the suspected transfer, and distinguish observed events from inferred intent. Execution, successful credential extraction, successful transfer and successful log clearing are separate findings requiring separate evidence.

The related queries are original exploratory examples, not validated production detection rules.
---

## Tables Used to Detect IoCs:
| **Parameter**       | **Description**                                                              |
|---------------------|------------------------------------------------------------------------------|
| **Name**| DeviceFileEvents|
| **Info**|https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table|
| **Purpose**| Used for detecting the download of the Mimikatz ZIP or EXE file, as well as any credential dump files created.|

| **Parameter**       | **Description**                                                              |
|---------------------|------------------------------------------------------------------------------|
| **Name**| DeviceProcessEvents|
| **Info**|https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table|
| **Purpose**| Used to detect the Mimikatz process creation (mimi64.exe), command-line arguments, and any subsequent processes launched.|

| **Parameter**       | **Description**                                                              |
|---------------------|------------------------------------------------------------------------------|
| **Name**| DeviceNetworkEvents|
| **Info**|https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table|
| **Purpose**| If Mimikatz or a related script attempts to exfiltrate the credential dump file, these logs can detect unusual outbound traffic.|

---

## Related queries (exploratory)

The network query contains an environment-specific placeholder, not a working internal-IP exclusion. Filename and command-line matches are investigative leads that require contextual validation.
```kql
// 1. Detect known Mimikatz file downloads or suspicious file name patterns
DeviceFileEvents
| where FileName has_any ("mimikatz", "mimi", "katz", "mk")
| project Timestamp, DeviceName, FileName, FolderPath, ActionType, InitiatingProcessAccountName

// 2. Identify Mimikatz execution via typical file names or rename attempts
DeviceProcessEvents
| where FileName in ("mimikatz", "mimi", "katz", "mk")
    or ProcessCommandLine has_any ("mimikatz", "mimi", "katz", "sekurlsa::logonpasswords", "privilege::debug")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, ActionType

// 3. Detect creation of the credential dump file (e.g. creddump.txt)
DeviceFileEvents
| where FileName has_any("creddump.txt", "creds.txt", "dump.txt", "lsass.txt")
| project Timestamp, DeviceName, FileName, ActionType, FolderPath, InitiatingProcessCommandLine

// 4. Look for unusual outbound connections that might indicate data exfiltration
DeviceNetworkEvents
| where InitiatingProcessFileName in ("mimikatz.exe", "mimi64.exe", "mimi.exe", "powershell.exe")
| where RemoteIP != "InternalIPs"  // Adjust for your environment's internal IP ranges
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl
| order by Timestamp desc

// 5. Check for event log clearing after Mimikatz usage
DeviceProcessEvents
| where ProcessCommandLine has_any ("wevtutil", "Clear-EventLog")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, ActionType
```

---

## Created By:
- **Author Name**: Clay Hickman
- **Author Contact**: https://www.linkedin.com/in/clay-hickman
- **Date**: February 26, 2025

## Review status

Original laboratory telemetry has not been independently validated during this editorial revision.

---

## Related report

[Investigation report](./threat-report%28mimikatz%29.md)

---

## Revision History:
| **Version** | **Changes**                   | **Date**         | **Modified By**   |
|-------------|-------------------------------|------------------|-------------------|
| 1.0         | Initial draft                  | `February 26, 2025`  | `Clay Hickman`

*Editorial revision (November 27, 2026): AI-assisted clarification of scope, evidence and presentation. Original lab work and query examples remain attributable to the author; no queries were re-run.*
