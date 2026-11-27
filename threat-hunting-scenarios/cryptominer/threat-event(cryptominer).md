# Threat Event (Unauthorized Cryptominer Installation)
**Simulated cryptominer behavior and persistence**

This authorized laboratory exercise uses the repository's `fake-miner` test program. The [source](./fake-miner.c) states that no actual mining occurs; it generates network and registry activity for investigation. Use only in an isolated, authorized lab.

---

## Laboratory scenario and expected evidence

The scenario models download and renaming of a test executable, process execution, possible scheduled-task or registry-based persistence, outbound connections to a simulated mining destination, and possible cleanup or log-clearing activity.

Investigators should correlate file, process, network and registry telemetry, distinguish attempted actions from completed actions, and avoid treating a port number, filename or resource usage alone as proof of cryptomining.

The original queries below are exploratory examples, not validated production detection rules.
---

## Tables Used to Detect IoCs:

| **Parameter**       | **Description**                                                                                       |
|---------------------|-------------------------------------------------------------------------------------------------------|
| **Name**            | DeviceFileEvents                                                                                      |
| **Info**            | [DeviceFileEvents Table Docs](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) |
| **Purpose**         | Tracks downloading, renaming, moving, and deleting of cryptominer files.                              |

| **Parameter**       | **Description**                                                                                       |
|---------------------|-------------------------------------------------------------------------------------------------------|
| **Name**            | DeviceProcessEvents                                                                                   |
| **Info**            | [DeviceProcessEvents Table Docs](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| **Purpose**         | Logs execution of the cryptominer and utilities used to set persistence (e.g., `schtasks.exe`).       |

| **Parameter**       | **Description**                                                                                       |
|---------------------|-------------------------------------------------------------------------------------------------------|
| **Name**            | DeviceNetworkEvents                                                                                   |
| **Info**            | [DeviceNetworkEvents Table Docs](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) |
| **Purpose**         | Identifies network activity associated with the test executable (`systemupdate.exe`).                            |

| **Parameter**       | **Description**                                                                                       |
|---------------------|-------------------------------------------------------------------------------------------------------|
| **Name**            | DeviceRegistryEvents                                                                                  |
| **Info**            | [DeviceRegistryEvents Table Docs](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table) |
| **Purpose**         | Monitors for Run key modifications if the attacker uses registry-based persistence.                   |

---

## Related Queries

```kql
// 1) Detect cryptominer file download with bitsadmin or suspicious renaming
DeviceFileEvents
| where InitiatingProcessFileName == "bitsadmin.exe"
  or (FileName endswith ".exe" and FileName contains "miner")
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, InitiatingProcessAccountName

// 2) Detect suspicious process execution (renamed cryptominer)
DeviceProcessEvents
| where FileName endswith ".exe"
| where ProcessCommandLine has_any ("miner", "systemupdate", "temp\\systemupdate.exe")
| project Timestamp, DeviceName, AccountName, ActionType, ProcessCommandLine

// 3) Identify new scheduled tasks referencing suspicious files
DeviceProcessEvents
| where FileName == "schtasks.exe"
| where ProcessCommandLine has_any ("systemupdate.exe", "miner.exe")
| project Timestamp, DeviceName, AccountName, ActionType, ProcessCommandLine

// 4) Check for cryptominer-related or unusual outbound connections
DeviceNetworkEvents
| where InitiatingProcessFileName endswith ".exe"
| where InitiatingProcessCommandLine has_any ("miner", "systemupdate")
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl

// 5) Detect registry-based persistence attempts
DeviceRegistryEvents
| where RegistryKey endswith "Run" 
  or RegistryKey endswith "RunOnce"
| where RegistryValueData has_any ("miner.exe", "systemupdate.exe")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessAccountName
```

---

## Created By:
- **Author Name**: Clay Hickman  
- **Author Contact**: https://www.linkedin.com/in/clay-hickman
- **Date**: March 09, 2025

## Review status

Original laboratory telemetry has not been independently validated during this editorial revision.

---

## Additional Notes:
- Cryptominers often trigger high CPU usage. Monitoring resource utilization alongside security logs can help identify anomalies.  
- Defender for Endpoint can block or quarantine known miner executables automatically, but stealthy or custom builds may slip through.

---

## Related report

[Investigation report](./threat-report%28cryptominer%29.md)

## Revision History:
| **Version** | **Changes**                            | **Date**         | **Modified By** |
|-------------|----------------------------------------|------------------|-----------------|
| 1.0         | Initial draft                          | `March 09, 2025` | `Clay Hickman`  |

*Editorial revision (November 27, 2026): AI-assisted clarification of scope, evidence and presentation. Original lab work and query examples remain attributable to the author; no new telemetry was collected or queries re-run.*
