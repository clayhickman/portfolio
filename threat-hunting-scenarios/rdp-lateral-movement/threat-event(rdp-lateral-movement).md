# Threat Event: Suspected RDP Lateral Movement, Persistence and Defense Evasion

**Investigation plan — not a completed threat hunt**

---

## Reason for the hunt

This authorized laboratory scenario proposes a hunt for activity associated with suspected unauthorized remote desktop access, persistence and defense evasion. The scenario is hypothetical; this repository does not contain a completed report or supporting event records for it.

## Planned behaviors and investigative objectives

- Identify evidence of event-log clearing and possible security-tool tampering.
- Review firewall changes and remote-access configuration for unexpected exposure.
- Investigate suspicious use of legitimate Windows utilities and service creation.
- Look for indications of credential-access attempts and artifact deletion.
- Correlate endpoint activity with authentication and network telemetry before concluding that RDP lateral movement occurred.

The original scenario emphasizes defense evasion rather than establishing an RDP session. A completed investigation would need to examine relevant logon, session and network records, identify source and destination systems, establish a timeline, and distinguish successful actions from attempted ones. A local process creation event alone cannot establish remote execution or lateral movement.
---

## **Tables Used to Detect Evasion Techniques**  

### **DeviceEvents**  
| **Parameter** | **Description** |
|--------------|----------------|
| **Name** | DeviceEvents |
| **Info** | [Microsoft Documentation](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table) |
| **Purpose** | Used to detect event log clearing, security tool tampering, and Defender disabling. |

---

### **DeviceRegistryEvents**  
| **Parameter** | **Description** |
|--------------|----------------|
| **Name** | DeviceRegistryEvents |
| **Info** | [Microsoft Documentation](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table) |
| **Purpose** | Used to detect registry modifications related to security feature tampering. |

---

### **DeviceProcessEvents**  
| **Parameter** | **Description** |
|--------------|----------------|
| **Name** | DeviceProcessEvents |
| **Info** | [Microsoft Documentation](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| **Purpose** | Identifies process activity requiring further context; legitimacy and remote execution must be established separately. |

---

### **DeviceFileEvents**  
| **Parameter** | **Description** |
|--------------|----------------|
| **Name** | DeviceFileEvents |
| **Info** | [Microsoft Documentation](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) |
| **Purpose** | Used to detect deletion of forensic artifacts and malicious payloads. |

---

## Related queries (exploratory)

These are the original hunt hypotheses, not executed or validated production detections. Corroboration using event action types, authentication records and endpoint context is necessary.  

### **Detect Clearing of Windows Event Logs**  
```kql
DeviceProcessEvents
| where ProcessCommandLine has_any ("wevtutil cl System", "wevtutil cl Security", "wevtutil cl Application")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

---

### **Investigate possible Defender configuration changes**  
```kql
DeviceProcessEvents
| where ProcessCommandLine has "Set-MpPreference -DisableRealtimeMonitoring"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

---

### **Detect Firewall Rule Modification for RDP Access**  
```kql
DeviceProcessEvents
| where ProcessCommandLine has "netsh advfirewall firewall add rule"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

---

### **Detect Execution of LOLBins (Living-Off-the-Land Binaries)**  
```kql
DeviceProcessEvents
| where ProcessCommandLine has_any ("rundll32.exe", "wmic process call create")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

---

### **Investigate possible service-based persistence**  
```kql
DeviceProcessEvents
| where ProcessCommandLine has "sc create"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

---

### **Investigate possible LSASS access via ProcDump**  
```kql
DeviceProcessEvents
| where ProcessCommandLine has "procdump.exe -ma lsass.exe"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

---

### **Detect Deletion of Artifacts (Evidence Removal)**  
```kql
DeviceFileEvents
| where FileName has_any ("lsass.dmp", "malicious.dll")
| where ActionType == "FileDeleted"
| project Timestamp, DeviceName, FileName, FolderPath
```

---

## **Mitigation Recommendations**  

### **Prevent Evasion Techniques**  
- **Enable Windows Defender Tamper Protection** to help protect security settings from unauthorized changes.  
- **Monitor for event log clearing** (`Event ID 1102` – Security log cleared).  
- **Restrict execution of LOLBins** using **Windows Defender Application Control (WDAC)**.  
- Apply least privilege and appropriate application-control or scripting restrictions based on operational requirements.  

### **Enhance RDP Security**  
- **Disable RDP if not required**.  
- **Configure RDP session timeouts** to limit idle sessions; this is not a substitute for removing persistence.  
- **Enforce strong authentication** through a supported remote-access architecture, such as an MFA-protected gateway, where applicable.  

### **Improve Logging and Detection**  
- **Enable PowerShell logging** (`Module Logging` and `Script Block Logging`).  
- **Monitor for unauthorized firewall rule modifications**.  
- Review and restrict unauthorized outbound traffic based on validated indicators and organizational policy.  

---

## **Created By:**  
- **Author Name**: Clay Hickman
- **Author Contact**: https://www.linkedin.com/in/clay-hickman  
- **Date**: March 16, 2025  

---

## **Revision History**  
| **Version** | **Changes** | **Date** | **Modified By** |
|------------|------------|----------|----------------|
| 1.0 | Initial draft | March 16, 2025 | Clay Hickman |

*Editorial revision (November 27, 2026): AI-assisted clarification of scope, evidence and presentation. Original lab work and query examples remain attributable to the author; no new telemetry was collected or queries re-run.*
