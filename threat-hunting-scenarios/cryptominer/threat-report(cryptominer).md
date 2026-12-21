# Threat Hunt Report (Unauthorized Cryptominer Usage)
**Simulated cryptominer behavior | Microsoft Defender for Endpoint**

> Scope: authorized cyber-range exercise. The [test program source](./fake-miner.c) explicitly states that no actual mining occurs. This report documents mining-like telemetry rather than an actual cryptomining compromise.

---

## Executive Summary

This investigation examined simulated cryptomining on a Windows endpoint in an authorized cyber range. The executable was a test program. It did not mine cryptocurrency.

I used KQL to correlate file, process, registry and network telemetry. The telemetry shows these events:

- The user downloaded the test program and renamed it to `systemupdate.exe`.
- A Run registry value pointed to the renamed program, which is a persistence method.
- The user ran a command to create a scheduled task that starts at logon.
- The endpoint recorded an outbound connection from the program to the private address in its configuration.
- The user ran commands to clear three event logs.

The evidence does not show that the scheduled task was registered or that the logs were cleared. This report shows how to investigate mining-like telemetry. It does not confirm a cryptomining compromise.

---

## Environment and Tools
- Windows 10 Virtual Machines (Microsoft Azure)
- EDR Platform: Microsoft Defender for Endpoint
- Kusto Query Language (KQL)

---

## Scenario
The exercise scenario begins with a reported spike in CPU and memory usage on a Windows 10 Azure endpoint. The investigative objective is to examine mining-like files, processes, persistence and network activity. The report does not include independent resource-utilization measurements.

---

## Investigation Plan
1. Check **DeviceFileEvents** for cryptominer related files (or suspicious renames) and any stealthy utilities (e.g., `bitsadmin.exe`).
2. Check **DeviceProcessEvents** for cryptominer execution or processes configuring persistence (e.g., `schtasks.exe`).
3. Check **DeviceNetworkEvents** for connections to known mining pools or suspicious outbound ports.
4. Review **DeviceRegistryEvents** for unauthorized Run/RunOnce entries referencing miner executables.

---

## Investigation Findings

### 1. Searched the `DeviceFileEvents` table for downloaded files

Searched for any instances of cryptomining related files being downloaded onto the `cmh-cyber-vm` device and discovered that at `2025-03-09T17:34:20.1108818Z`, the user `cmh-cyber` had initiated the download of `fake-miner.exe` to `C:\Users\cmh-cyber\AppData\Local\Temp`. At `2025-03-09T17:41:05.7333922Z`, file telemetry records the rename of `fake-miner.exe` to `systemupdate.exe`, consistent with possible filename-based masquerading.

**Queries used to locate event:**

```kql
DeviceFileEvents
| where DeviceName == "cmh-cyber-vm"
| where FileName endswith ".exe" and FileName contains "miner"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, InitiatingProcessAccountName
```

<img width="1270" alt="CleanShot 2025-03-09 at 16 38 06@2x" src="https://github.com/user-attachments/assets/571ed0ff-28ad-4119-be3b-7fae76c4d7dd" />

<img width="1270" alt="CleanShot 2025-03-09 at 16 38 56@2x" src="https://github.com/user-attachments/assets/69c23b3c-f045-4ea5-9d72-9a30b2ec7b0e" />

```kql
DeviceFileEvents
| where DeviceName == "cmh-cyber-vm"
| where Timestamp >= datetime('2025-03-09T17:41:05.7333922Z')
| where FileName endswith ".exe"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, InitiatingProcessAccountName
```

<img width="1270" alt="CleanShot 2025-03-09 at 16 43 49@2x" src="https://github.com/user-attachments/assets/a04fb267-eebe-4a49-9e53-2097d4084125" />

---

### 2. Searched the `DeviceProcessEvents` table for cryptomining activity

Process telemetry shows that the user `cmh-cyber` ran `bitsadmin.exe` to download the file. This does not establish that a security restriction was bypassed. At `2025-03-09T19:27:55.2679055Z`, the user `cmh-cyber` had initiated the test executable by starting the `systemupdate.exe` process. The user `cmh-cyber` then issued a scheduled-task command consistent with logon persistence. Successful task registration and subsequent execution require separate confirmation.

**Queries used to locate events:**

```kql
DeviceProcessEvents
| where DeviceName == "cmh-cyber-vm"
| where ProcessCommandLine contains "fake-miner.exe"
| project Timestamp, DeviceName, AccountName, ActionType, ProcessCommandLine
```

<img width="1270" alt="CleanShot 2025-03-09 at 17 12 15@2x" src="https://github.com/user-attachments/assets/d704de81-90d6-4aca-9d9f-59af9faa62cf" />

```kql
DeviceProcessEvents
| where DeviceName == "cmh-cyber-vm"
| where ProcessCommandLine contains "systemupdate.exe"
| project Timestamp, DeviceName, AccountName, ActionType, FileName, ProcessCommandLine, InitiatingProcessFileName
```

<img width="1270" alt="CleanShot 2025-03-09 at 17 13 23@2x" src="https://github.com/user-attachments/assets/49591e6b-b1e0-4120-b71d-ec85ce610e59" />

<img width="1270" alt="CleanShot 2025-03-09 at 17 14 40@2x" src="https://github.com/user-attachments/assets/e0e07445-1563-480c-9571-658aff7f753b" />

---

### 3. Searched the `DeviceNetworkEvents` for outbound connections related to the cryptominer.

At `2025-03-10T02:11:48.1390195Z`, an outbound connection was recorded to `192.168.1.100` on port `3333`. This connection was initiated by `systemupdate.exe` The destination is a private-network address configured in the test program; this is not evidence of contact with a real mining pool.

**Query used to locate event:**

```kql
DeviceNetworkEvents
| where DeviceName == "cmh-cyber-vm"
| where InitiatingProcessFileName endswith ".exe"
| where InitiatingProcessCommandLine has_any ("miner", "systemupdate")
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort
```

<img width="1270" alt="CleanShot 2025-03-09 at 21 17 30@2x" src="https://github.com/user-attachments/assets/4860f781-905a-443e-9509-55cb9d575d01" />

---

### 4. Searched the `DeviceRegistryEvents` to check if the cryptominer had created a registry Run key or similar.

Registry telemetry recorded a modification on the device `cmh-cyber-vm` at `2025-03-10T02:11:27.0935942Z`. The `FakeMiner` registry value was recorded under `HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`. The registry value persistence mechanism points to the executable `systemupdate.exe`.

**Query used to locate event:**

```kql
DeviceRegistryEvents
| where DeviceName == "cmh-cyber-vm"
| where RegistryKey endswith "Run" or RegistryKey endswith "RunOnce"
| where RegistryValueData has_any ("miner.exe", "systemupdate.exe")
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessAccountName
```

<img width="1270" alt="CleanShot 2025-03-09 at 21 19 04@2x" src="https://github.com/user-attachments/assets/f1b53f63-a188-4cc8-b7c8-b55a3211e6a4" />

---

### 5. Searched the `DeviceProcessEvents` to find any anti-forensics activity

Searching for High `ProcessIntegrityLevel` events after the registry modification event at `2025-03-10T02:11:27.0935942Z` reveals three `wevtutil` commands initiated by the user `cmh-cyber` at `2025-03-10T02:14:24.1643258Z`, `2025-03-10T02:14:32.2637847Z` and `2025-03-10T02:14:09.8833781Z` respectively, referencing the Application, Security and System event logs. These process records establish attempted clearing, not successful clearing of each log. This behavior is associated with anti-forensic techniques used to cover tracks after unauthorized activities, such as malware execution or persistence setup.

**Query used to locate event:**

```kql
DeviceProcessEvents
| where DeviceName == "cmh-cyber-vm"
| where Timestamp >= datetime('2025-03-10T02:11:27.0935942Z')
| where ProcessIntegrityLevel == "High"
| project Timestamp, DeviceName, FileName, ProcessCommandLine, AccountName, ProcessIntegrityLevel
```

<img width="1261" alt="CleanShot 2025-03-09 at 21 48 29@2x" src="https://github.com/user-attachments/assets/acf1032a-0a4f-4533-b193-158ffef3f2ac" />

---

## Recorded events (UTC)

### 1. File Download - Cryptominer via bitsadmin 
   - Timestamp: `2025-03-09T17:34:20.1108818Z`
   - Event:  File `fake-miner.exe` downloaded from a GitHub URL to the temporary directory indicated by the recorded download command
   - Action: File download detected.
   - Destination indicated by the command: `C:\Users\cmh-cyber\AppData\Local\Temp\fake-miner.exe`
   - Command: `bitsadmin  /transfer "Download" /priority normal https://github.com/clayhickman/portfolio/raw/refs/heads/main/threat-hunting-scenarios/cryptominer/fake-miner.exe "C:\Users\cmh-cyber\AppData\Local\Temp\fake-miner.exe"`


### 2. File Creation - File Renamed
   - Timestamp: `2025-03-09T17:41:05.7333922Z`
   - Event: `fake-miner.exe` renamed to `systemupdate.exe`
   - Action: File rename detected.
   - Exact rename destination: verify against the original file-event telemetry; the original narrative and timeline list different directories.

### 3. Process Execution - Cryptominer Execution and Scheduled-task command 
   - Timestamps:
      - `2025-03-09T19:27:55.2679055Z` - `systemupdate.exe` executed.
      - `2025-03-09T19:36:39.3797145Z` - `schtasks.exe` command recorded.
   - Event: `systemupdate.exe` was executed, followed by a scheduled-task command consistent with logon persistence.
   - Action: Process execution detected.
   - Command:  `schtasks /create /tn SystemUpdate /tr C:\Users\cmh-cyber\AppData\Local\Temp\systemupdate.exe /sc onlogon`


### 4. Persistence - Registry Value Modification 
   - Timestamp: `2025-03-10T02:11:27.0935942Z`
   - Event: A `FakeMiner` Run registry value was recorded pointing to the test executable.
   - Action: Registry modification recorded. 

### 5. Network Activity - Outbound Connection 
   - Timestamp: `2025-03-10T02:11:48.1390195Z`
   - Event: An outbound connection was recorded to the simulated destination at `192.168.1.100:3333`.
   - Action: Originally reported as successful; verify the source event's action type.

### 6. Anti-Forensics - Removal of Logs
   - Timestamps:
      - `2025-03-10T02:14:09.8833781Z` - `System`
      - `2025-03-10T02:14:24.1643258Z` - `Application`
      - `2025-03-10T02:14:32.2637847Z` - `Security`
   - Event: Event-log clearing commands recorded.
   - Action: Command execution recorded; log-clearing success unverified.
   - Commands:
     - `wevtutil cl Application`
     - `wevtutil cl Security`
     - `wevtutil cl System`

---

## Summary

The recorded lab telemetry supports execution of a renamed cryptominer simulator on `cmh-cyber-vm`, a scheduled-task command, a Run registry value modification, an outbound connection to a private lab destination, and commands consistent with event-log clearing.

This demonstrates how file, process, network and registry telemetry can be correlated to investigate mining-like behavior and persistence. It does not establish actual mining, contact with a real mining pool, successful log clearing, or a causal link to increased CPU utilization. The test program's source explicitly excludes real mining.

## Response

The original exercise records endpoint isolation, quarantine/removal of the test executable, additional blocking rules and management notification. The documentation does not independently verify which actions were executed versus simulated.

Recommended follow-up: verify task registration and removal, validate the registry value's final state, confirm the network event outcome, check whether logs were successfully cleared, and review other endpoints for related activity. These are recommendations, not additional investigative work already performed.
---

## Created By:
- **Author Name**: Clay Hickman  
- **Author Contact**: [LinkedIn](https://www.linkedin.com/in/clay-hickman)  
- **Date**: March 09, 2025 (original report date; recorded events extend into March 10 UTC)

---

## Related scenario

[Threat event and investigative plan](./threat-event%28cryptominer%29.md)

## Revision History:
| **Version** | **Changes**                    | **Date**         | **Modified By**   |
|-------------|--------------------------------|------------------|-------------------|
| 1.0         | Initial draft                  | `March 09, 2025` | `Clay Hickman`    |

*Editorial revision (November 27, 2026): AI-assisted clarification of scope, evidence and presentation. Original lab work and query examples remain attributable to the author; no new telemetry was collected or queries re-run.*
