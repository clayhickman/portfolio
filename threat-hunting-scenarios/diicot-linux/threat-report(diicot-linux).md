# Threat Hunt Report (Diicot-Linked Linux Compromise)

**Unscripted intrusion into a simulated enterprise environment | Microsoft Defender for Endpoint**

## Executive Summary

I investigated an unauthorized intrusion on a Linux virtual machine in an Azure-based enterprise cyber range. Unlike a predefined attack exercise, this was an unplanned security incident within the range environment.

The investigation identified payload delivery through SSH/SCP, execution of multiple malware components, creation of a root crontab, and subsequent cron-triggered execution. I reconstructed these activities by correlating network, file and process telemetry in Microsoft Defender for Endpoint (MDE).

During a later review of the investigation, I identified an exact SHA-1 match between the recovered `.b` artifact and a malware component documented in [Wiz Research's December 2024 Diicot campaign analysis](https://www.wiz.io/blog/diicot-threat-group-malware-campaign). This match, together with the observed file names, watchdog behavior, SSH-related activity and attempted HTTP reporting, provides strong evidence of an association with Diicot-family malware. A separate cyber-range incident report dated March 23, 2025, corroborates multiple indicators and documents a wider incident involving additional Linux VMs and an Azure abuse notification.

**Assessment:** Malicious compromise and privileged persistence are confirmed. Cryptomining is a probable objective, but successful mining, credential theft, lateral movement and data exfiltration remain unconfirmed.

| Investigation field | Detail |
| --- | --- |
| Investigation type | Threat hunt / incident reconstruction |
| Affected asset | One Linux VM |
| Environment | Azure-hosted simulated enterprise cyber range |
| Observed activity | March 14–17, 2025 (UTC) |
| Primary finding | Unauthorized malware execution and root-level persistence |
| Malware association | Diicot family — high confidence |
| Mining activity | Probable objective; mining not verified |
| Response status | Range-wide containment and abuse-case closure reported by a separate investigator; host-specific response not independently verified |

## Environment and Tools

- **Microsoft Defender for Endpoint:** Advanced Hunting and endpoint process trees.
- **Kusto Query Language (KQL):** Network, file and process event analysis.
- **VirusTotal:** Reputation and file classification enrichment captured at the time of the investigation.
- **Threat intelligence:** Published Diicot malware research and MITRE ATT&CK, reviewed retrospectively.
- **Corroborating incident report:** A separate cyber-range analyst's report dated March 23, 2025, used retrospectively to establish wider incident context. It is a secondary source, not part of my original evidence collection.

The available evidence consists of contemporaneous investigation notes, transcribed process command lines and screenshots. The original telemetry exports, authentication logs, malware samples and resource utilization records were not available for this revision. The affected device identifier is omitted from the published report.

## Scenario

During an investigation in an enterprise cyber range, I identified suspicious SSH activity and an unfamiliar chain of file and process events on a Linux VM. I began with a hypothesis of unauthorized cryptomining and examined the activity to establish how the malware entered the system, which components executed, and whether the attacker established persistence.

The incident was not a cryptomining scenario that I deployed or intentionally triggered. External SSH connections and malware infrastructure were observed. A separate incident report describes possible unauthorized activity originating from within the range, but the available records do not establish the initial access path or identify the operator with certainty.

## Investigation Plan

1. Examine `DeviceNetworkEvents` for suspicious inbound and outbound connections.
2. Examine `DeviceFileEvents` for suspicious files, delivery mechanisms and staging locations.
3. Correlate `DeviceProcessEvents` with process trees and file creation events.
4. Examine command lines for payload execution, persistence, host modification and defense evasion.
5. Enrich relevant hashes and network indicators, then assess the evidence against the original cryptomining hypothesis.

## Investigation Findings

### 1. Suspicious inbound SSH activity

I began by reviewing network events and identified repeated SSH activity. Filtering for accepted inbound connections revealed several external IP addresses communicating with local port 22.

**Query used (sanitized):**

```kql
DeviceNetworkEvents
| where DeviceId == "<affected-device-id>"
| where Timestamp <= datetime(2025-03-17)
| where ActionType == "InboundConnectionAccepted"
```

| Timestamp (UTC) | Remote IP | Remote port | Local port |
| --- | --- | ---: | ---: |
| 2025-03-14 16:41:29 | 8.219.145[.]111 | 43280 | 22 |
| 2025-03-14 19:32:26 | 193.32.162[.]139 | 54918 | 22 |
| 2025-03-16 05:48:40 | 45.88.222[.]169 | 62576 | 22 |

![Accepted inbound SSH connection](evidence/p03.png)

The first connection occurred approximately 65 minutes before the observed SCP payload delivery. VirusTotal identified the three remote IP addresses as suspicious or malicious by one or more vendors at the time of the investigation.

**Assessment:** The accepted connections establish network-level SSH activity but do not establish successful user authentication or identify the session responsible for payload delivery. The other connections cannot be attributed to the same attacker without additional session evidence. The local address `0.0.0.0` is a wildcard address, not a remote host.

Additional evidence: [March 14 connection](evidence/p05.png), [March 16 connection](evidence/p07.png).

### 2. Payload delivery and execution

I pivoted from network activity to file creation events. At 17:46:49 UTC on March 14, an SSH-associated SCP process created a file named `UpzBUBnv` in `/var/tmp`.

**Query used (sanitized):**

```kql
DeviceFileEvents
| where DeviceId == "<affected-device-id>"
| where ActionType == "FileCreated"
| where Timestamp <= datetime(2025-03-16)
```

The process tree shows `sshd` spawning `scp`, with the destination file created by the SCP process. The payload executed in the same second. A subsequent file event shows creation of `/dev/shm/retea` by the payload.

![SSH-associated SCP process creates the payload](evidence/p10.png)

![Payload creates retea in shared-memory storage](evidence/p12.png)

This evidence establishes SSH-mediated payload delivery and subsequent execution. It does not establish the authentication method, the exact source IP of the SCP session or whether the attacker obtained access through credential guessing.

The use of `/dev/shm`, normally a temporary filesystem backed by memory, is consistent with temporary staging. It is not evidence of process injection or fileless execution.

Additional evidence: [initial payload execution](evidence/p30.png).

### 3. Malware staging and secondary components

Within seconds of execution, the original payload created or initiated several additional components. I examined the process trees and transcribed command lines to establish the probable purpose of these files.

| Component | Observed location | Observed or inferred function |
| --- | --- | --- |
| `UpzBUBnv` | `/var/tmp` | Initial observed payload; creates additional components |
| `retea` | `/dev/shm` | Shell-based staging and host modification |
| `network` | `/dev/shm/.x` | Executes shell commands supplied as arguments; associated with secondary file creation |
| `kuak` | `/tmp` | Malware candidate; historical VirusTotal classifications include mining-related detections |
| `diicot` | `/tmp` | Malware component; command line references a renamed copy in a separate staging directory |
| `History`, `Update` | `/var/tmp/.update-logs` | Persistent execution and watchdog-related components |
| `.b` | `/var/tmp/.update-logs` | Watchdog monitoring a process named `cache`; exact published Diicot hash match |
| `.bisis` | `/var/tmp/.update-logs` | SSH-oriented scanning or probing component |
| `cache` | `/tmp` | Executed secondary payload; precise function not verified |

The `network` process tree shows creation of `kuak` and `diicot`. Historical VirusTotal results for `kuak` show 31 of 64 engines flagging the file.

![Network process creates kuak](evidence/p15.png)

![Historical VirusTotal results for kuak](evidence/p16.png)

The captured command lines associated with `retea` and `network` contain logic to:

- Create staging directories and move or rename files.
- Stop processes with names associated with competing miners and other software.
- Generate candidate credentials from local account names in `/etc/passwd`.
- Change file permissions and attributes.
- Remove shell history and replace scheduled tasks.
- Retrieve additional payloads from remote infrastructure and attempt to execute them.

The command lines include conditional branches. Their presence is evidence of intended behavior, not proof that every command ran successfully. In particular, the report does not establish successful downloads from every referenced endpoint, credential theft or deletion of system logs. The full malware script and credential candidates are excluded from this public report.

Additional evidence: [creation of diicot](evidence/p17.png), [creation of Update](evidence/p19.png), [creation of History](evidence/p20.png).

### 4. Privileged persistence and watchdog activity

I reviewed process events beginning at the time of the first observed payload delivery.

**Query used (sanitized):**

```kql
DeviceProcessEvents
| where DeviceId == "<affected-device-id>"
| where Timestamp between (
    datetime(2025-03-14T17:46:49.680029Z) ..
    datetime(2025-03-17)
)
| where ProcessCommandLine has_any (
    "retea", "x", "kuak", "diicot", "Update", "History",
    "waagent", ".b", ".bisis", ".balu", "cache",
    "script.sh", "run-command-extension", "run-command-shim"
)
| order by Timestamp asc
```

The initial query was a broad search. Short search terms and Azure management utilities can introduce unrelated events. The findings below rely on the associated process trees and file events, not only on keyword matches.

At approximately 17:48:10 UTC, `History` checked for the presence of an `Update` process. The associated process events show a permission-change command and subsequent execution of `Update`. This sequence is consistent with watchdog behavior intended to restart a missing component.

The process events and file creation records associate this activity with the creation of `.b`, `.bisis` and `cache`. A process tree shows `crontab` creating the root crontab at `/var/spool/cron/crontabs/root`.

![Root crontab creation](evidence/p27.png)

The captured crontab installation command contains entries for:

| Component | Schedule |
| --- | --- |
| `History` | Every minute and daily |
| `Update` | At reboot and monthly |
| `.b` | Every minute |

At approximately 17:50:01 UTC, cron launched `History` and the `.b` component. The latter invoked `pgrep` to check for a process named `cache`.

![Cron initiates execution of the .b component](evidence/p56.png)

![The .b component checks for the cache process](evidence/p60.png)

This establishes persistence beyond the initial payload execution. A root-owned cron configuration and subsequent cron-triggered processes provide evidence that the malware established privileged persistence. The record does not show how the attacker obtained those privileges or whether persistence survived a reboot.

I also observed a `systemctl enable myservices` command. It represents an attempted service-enablement operation, but the available evidence does not establish the contents of the service unit, successful enablement or execution.

Other SSH daemon events included `sshd: [rexeced]` and `sshd: root [priv]`. These labels are not sufficient to establish successful authentication, privilege escalation or creation of a rogue SSH service.

Additional evidence: [process check for Update](evidence/p43.png), [Update execution](evidence/p45.png), [shell history removal command](evidence/p47.png), [cron launches History](evidence/p58.png), [systemctl command](evidence/p39.png).

### 5. Retrospective malware identification

The original investigation identified several suspicious files but did not establish a malware family. During the retrospective review, the SHA-1 of `.b` recovered from the MDE file event matched a component in [Wiz Research's analysis of the Diicot threat group's malware campaign](https://www.wiz.io/blog/diicot-threat-group-malware-campaign), published December 17, 2024.

| Source | SHA-1 |
| --- | --- |
| Observed `.b` file | `a8a5d0223519590bb48e0b52102786623ec45511` |
| Published Diicot `.b` sample | `a8a5d0223519590bb48e0b52102786623ec45511` |

![File creation event and SHA-1 for .b](evidence/p21.png)

Wiz documented `.b` as a watchdog for a reverse SSH component named `cache`, `History` as a watchdog for `Update`, and `.bisis` as part of the campaign's SSH scanning activity. The observed watchdog behavior and unusual component names are consistent with that research.

[Akamai's earlier analysis of Diicot (also known as Mexals)](https://www.akamai.com/blog/security-research/mexals-cryptojacking-malware-resurgence) also documents SSH targeting, chained malware payloads and cryptocurrency mining as part of this broader malware activity.

**Assessment:** The exact hash match and behavioral similarities support a high-confidence association with Diicot-family malware. They do not identify the operator of this intrusion. The observed `cache` and `.bisis` hashes differ from samples in the Wiz report. The function of each local binary cannot be established solely from its name or its resemblance to published samples.

### 6. SSH probing and suspected external reporting

At approximately 17:48:10 UTC, the `.bisis` component executed with arguments associated with SSH probing. The captured command includes an SSH authentication-method probe and references input and output files. A separate VirusTotal result contains scanner-related classifications.

![Execution of the .bisis component](evidence/p51.png)

At approximately 17:49:01 UTC, a process event records execution of `cache`. Its exact purpose is not established by the local evidence. Published Diicot research suggests that a component of this name can provide reverse SSH access, rather than perform mining.

At 18:23:31 UTC, a process event records a `curl` command targeting an HTTP endpoint on port 47 at `196.251.73[.]38`, with a path of `/save-data` and an IP query parameter. The recorded browser-like request headers and unusual destination port are consistent with the Diicot reporting behavior documented by Wiz. The original notes include the `--insecure` option; the request uses plain HTTP, so TLS certificate validation does not apply.

![HTTP reporting command](evidence/p62.png)

**Assessment:** The local event confirms execution of a command intended to make an HTTP request. The evidence does not establish whether the remote server was reached, what it received or whether the command established an active command-and-control channel.

Additional evidence: [creation of .bisis](evidence/p23.png), [historical VirusTotal classifications for .bisis](evidence/p24.png), [creation of cache](evidence/p25.png), [cache execution](evidence/p54.png).

### 7. Subsequent outbound SSH activity and investigation limitations

The original notes record outbound events to remote port 22 on March 16 and March 17. One query filtered out `ConnectionRequest` events:

```kql
DeviceNetworkEvents
| where DeviceId == "<affected-device-id>"
| where RemotePort == 22
| where ActionType != "ConnectionRequest"
```

| Timestamp (UTC) | Remote IP | Remote port |
| --- | --- | ---: |
| 2025-03-16 05:57:41 | 42.121.86[.]211 | 22 |
| 2025-03-17 15:49:09 | 213.217.173[.]134 | 22 |

The query does not explicitly restrict results to successful connections. These events are therefore retained as investigation leads, not proof of successful exploitation of other systems. WHOIS registration information is not evidence that a registrant or contact participated in the incident.

The original notes also describe a search for Hugging Face cache directories and an ambiguous port-8080 event. No process ancestry or corroborating telemetry links these events to the malware. I excluded them from the confirmed intrusion findings.

### 8. Corroboration and wider incident context (retrospective)

A separate cyber-range investigation, *Azure Abuse / Crypto-Mining / Brute-Force Incident* (March 23, 2025), documents a broader set of Linux compromises and an Azure abuse notification dated March 18. I reviewed it after completing my original endpoint investigation.

| Correlated indicator | Finding in the separate report | Reference page |
| --- | --- | --- |
| Inbound SSH event | Same remote IP and source port, `8.219.145[.]111:43280` | 6 |
| Payload execution | `UpzBUBnv` on March 14; same external infrastructure | 17, 50 |
| `cache` SHA-256 | Exact match with the hash captured in my investigation; reported on multiple VMs | 30 |
| Staging and delivery | `retea`, `diicot`, `kuak`, `.balu`, `/dev/shm/.x` and `85.31.47[.]99` | 11–16 |
| HTTP reporting | `196.251.73[.]38:47`, associated with a reporting command containing an IP parameter | 36–38, 50 |

These matches strongly associate the investigated activity with the wider incident. The two reports record different MDE device identifiers. I cannot determine whether these identifiers refer to the same logical VM, a re-onboarded device, or different assets without the original device inventory and event records.

The separate report also records:

- Earlier related activity on other Linux VMs, beginning in February 2025.
- 244,560 network event records with remote port 22 on the identified VM, when filtering out IP addresses beginning with 10. or 192.168. (p. 7).
- 256 port-22 network event records to addresses in those two internal address ranges (p. 8).
- An Azure abuse notification, indicating that the incident extended beyond the intended lab environment.

The event counts support the assessment of large-scale SSH scanning or attempted propagation. The query does not select a particular network action, establish the exact number of authentication attempts, or demonstrate successful compromise of remote systems. Its exclusion filter also does not cover all private IPv4 ranges. The wider report interprets the activity as brute force and lateral movement; those outcomes are not independently verified by the source available for this report.

The wider report's identification of a suspected internal origin and its identification of the earliest observed miner-infected VM do not establish a complete causal chain. The presence of similar artifacts on multiple hosts supports related infection activity, but does not prove which system infected another. Its reporting-command query also counts process events, not successful HTTP transfers. Mining remains a probable objective; successful mining on the endpoint in my original investigation is not verified.

The broader findings are attributed to the separate investigator. I have not claimed to have conducted that cross-environment investigation, and I have not included its screenshots, asset names, credentials or identifying details.

## Recorded Events (UTC)

Timestamps below are from the contemporaneous investigation notes, rounded to seconds. The original MDE screenshots display local time. The table distinguishes observed activity from its interpretation.

| Date / time (UTC) | Recorded event |
| --- | --- |
| Mar 14 16:41:29 | Inbound SSH connection accepted; relationship to the later SCP transfer not established |
| Mar 14 17:46:49 | SSH-associated SCP process creates `UpzBUBnv`; payload executes |
| Mar 14 17:46:50 | Initial payload creates `/dev/shm/retea` |
| Mar 14 17:46:51–52 | Shell and `network` activity; secondary components created |
| Mar 14 17:46:54 | `systemctl enable myservices` command observed |
| Mar 14 17:47:55 | `History` created in `/var/tmp/.update-logs` |
| Mar 14 17:48:10 | `History` checks for and launches `Update`; `.b`, `.bisis` and `cache` created; privileged cron persistence established |
| Mar 14 17:48:10 | `.bisis` invocation with SSH-related arguments observed |
| Mar 14 17:49:01 | `cache` execution observed |
| Mar 14 17:50:01 | Cron launches `History` and `.b`; `.b` checks for `cache` |
| Mar 14 18:23:31 | `curl` HTTP reporting command observed |
| Mar 14 19:32:26 | Additional inbound SSH connection accepted |
| Mar 16 05:48:40 | Additional inbound SSH connection accepted |
| Mar 16 05:57:41 | Outbound port-22 event recorded |
| Mar 17 15:49:09 | Outbound port-22 event recorded |

The original inbound and process queries used midnight at the **start** of March 17 as their upper time bound, and the file query used midnight at the start of March 16. The last outbound event came from a separate query. The investigation does not establish complete visibility across the full period.

## Observed Attack Flow

The diagram summarizes the correlated evidence. Dashed edges indicate relationships or behavior that remain unverified.

```mermaid
flowchart TD
    S["SSH-associated SCP"] --> U["UpzBUBnv"]
    U --> R["retea"]
    R --> N["network"]
    N --> K["kuak / diicot"]
    U --> UP["Update"]
    H["History"] --> UP
    UP --> B[".b"]
    UP --> BS[".bisis"]
    UP --> C["cache"]
    UP -.-> CR["Root crontab"]
    CR --> H
    CR --> B
    B --> P["Checks for cache process"]
    K -.-> M["Possible mining activity"]
    BS -.-> SC["SSH probing / potential propagation"]
    C -.-> BA["Possible reverse SSH capability"]
    UP --> Q["curl reporting command"]
    Q -.-> EXT["Remote HTTP endpoint"]
```

The diagram is an investigative reconstruction, not a literal process tree. It combines correlated file and process events with the captured command-line behavior.

## MITRE ATT&CK Mapping

| Technique | Evidence | Assessment |
| --- | --- | --- |
| [T1059.004 — Unix Shell](https://attack.mitre.org/techniques/T1059/004/) | Shell and Bash execution associated with malware | Observed |
| [T1053.003 — Cron](https://attack.mitre.org/techniques/T1053/003/) | Root crontab creation and cron-triggered execution | Confirmed |
| [T1543.002 — Systemd Service](https://attack.mitre.org/techniques/T1543/002/) | Service-enablement command | Attempted; success unverified |
| [T1105 — Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | SCP delivery of the payload | Observed |
| [T1070.003 — Clear Command History](https://attack.mitre.org/techniques/T1070/003/) | Shell-history removal commands | Attempted; outcome unverified |
| [T1046 — Network Service Discovery](https://attack.mitre.org/techniques/T1046/) | SSH probing component and invocation | Suspected |
| [T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | HTTP reporting command | Suspected application-layer communication; success unverified |
| [T1496.001 — Compute Hijacking](https://attack.mitre.org/techniques/T1496/001/) | Miner-related file detections and campaign context | Suspected; actual mining unverified |

SSH brute force, credential access, lateral movement, privilege escalation and exfiltration are not mapped as confirmed techniques because the available records do not establish those outcomes.

## Indicators of Compromise

### File hashes

SHA-1 and SHA-256 values were transcribed from the captured file and process events. The published `.b` match provides the strongest individual indicator.

| File | SHA-1 | SHA-256 |
| --- | --- | --- |
| `UpzBUBnv` | `e3d4d62da209f86f345ee98351dd4062b65ab635` | `81d9ef2342cb1d7329a6b53297678c925b0b5380b2add63a140db83fa046a83d` |
| `retea` | `f526845ab3f02f3bcd6152c40c7241c0dc278c39` | `94c7c6ca6042201ba200a267a5e0aa4b2d467445bda35a234c1c23dc14359eb7` |
| `network` | `31ebe2c5052914dbe56257c6f9cc805be7bd2f33` | `cbd686aa89749264552a9c11c3cf6a091991a123359ef2e5cafff3a0b05ef255` |
| `kuak` | `cb572cf065558e37bc8085a326435d5c44e52f8a` | `11d43b9ef1678a889cfbca33ca13314d07824753965cafb28d4030644a2c5ccd` |
| `diicot` | `260e06a28aaec61638f06af485744b806cba625b` | `9462261543bfaf008f4748c76a7a2aec95d67f73315d1adea1833d51f9ec29f6` |
| `Update` | `9f1bbb9be5024d24c64b597abe7ede2c8feaccd7` | `5078b85ae87a55d0299682e3123d5c7a804df03266eba49fd404a9cec98470ba` |
| `History` | `534b8cf16e974fd3cb2ac685179ec475598b6cd2` | `d915702b236eb69b9e3c518913580e65d4be0b3d320d28152549ef7bed93a23b` |
| `.b` | `a8a5d0223519590bb48e0b52102786623ec45511` | `a9a4f021f91d1f35888c4e2fe7d2af2d458de8c8aba4f5815f1ed3125650c28f` |
| `.bisis` | `7f65f650fb8bbc48e803af72b236ebd2f03095a6` | `2828ca39e2a5b0fd3b0968bc75b67b4c587a49c13929a6cb050b0989ee01cd22` |
| `cache` | `032055444508c4a38a591e6caceb4e54fa29b9ed` | `8c2a00409bad8033fec13fc6ffe4aa4732d80400072043b71ceb57db37244129` |

### Network indicators

| Indicator | Context | Confidence |
| --- | --- | --- |
| `dinpasiune[.]com` | Payload retrieval reference in captured script | Observed reference; connection unverified |
| `85.31.47[.]99` | Payload retrieval reference in captured script | Observed reference; connection unverified |
| `196.251.73[.]38:47` | Destination of HTTP reporting command | Observed command; communication unverified |

The inbound and outbound SSH addresses listed in Findings 1 and 7 are leads for additional investigation, not confirmed campaign infrastructure. Historical VirusTotal detections reflect the date of the original investigation and may have changed.

## Summary

The initial cryptomining hypothesis led to an investigation of a broader malware compromise. The strongest evidence establishes SSH-mediated payload delivery, malware execution, secondary payload creation, and recurring privileged persistence through cron.

The retrospective hash match supports association with the Diicot malware family. The malware components and command lines suggest an objective that may include unauthorized mining and remote access. I could not confirm successful mining or determine the full extent of the compromise with the available evidence.

The investigation is conclusive regarding malware execution and privileged persistence. A separate incident report corroborates the malware indicators and records a broader Linux compromise and external abuse. The initial authentication method, successful mining on the investigated endpoint, communication outcomes and exact propagation chain remain unresolved.

## Response

### Documented status

My original notes describe device isolation, quarantine of identified files, removal of cron and service persistence, EDR review, management notification and a wider hunt. They do not include action receipts or post-remediation verification. I cannot confirm that I personally completed these actions.

The separate cyber-range incident report (pp. 54–56) documents the following as actions and outcomes at the range level:

- Range administrators deleted compromised student VMs in the affected resource group.
- Sentinel and Defender monitoring remained operational.
- Administrators reviewed outbound network security group rules to restrict egress.
- The Azure abuse case was acknowledged and closed after remediation.

These are reported administrative outcomes, not actions I claim to have performed or independently verified. The available records do not establish the exact remediation history of the MDE device ID used in my original hunt.

### Recommended response

1. Isolate the affected VM and notify the range administrators. Preserve relevant endpoint telemetry, authentication records and volatile evidence before altering the host, when feasible.
2. Identify the affected accounts and SSH authentication method. Review SSH logs, authorized keys, root access and Azure management activity.
3. Hunt for the confirmed file hashes, suspicious staging paths and equivalent cron entries across the environment.
4. Investigate external communication and outbound SSH activity, including associated processes and connection outcomes.
5. Collect the suspicious binaries for controlled analysis. Review resource utilization and verified mining-pool communication to determine whether mining occurred.
6. Given the evidence of root-level compromise, rebuild the affected VM from a trusted image rather than rely solely on removing known malware files. Rotate potentially exposed credentials and keys.
7. Restrict inbound SSH and unnecessary outbound connectivity. Monitor for repeat payload delivery and unauthorized cron or service changes.
8. Validate recovery through a follow-up hunt and review of relevant logs before closing the incident.

### Example follow-up hunt (not executed)

This proposed cross-device query searches for the strongest published hash match. It is not part of the original investigation.

```kql
let DiicotWatchdogSHA1 = "a8a5d0223519590bb48e0b52102786623ec45511";
union DeviceFileEvents, DeviceProcessEvents
| where SHA1 == DiicotWatchdogSHA1
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA1
| order by Timestamp asc
```

## Lessons Learned

- Separate observed actions, inferred intent and verified outcomes. A command line does not prove that every operation in it succeeded.
- Correlate process ancestry, file creation and network events before attributing a connection to an intrusion.
- Use published malware hashes and documented behavior to test hypotheses. A file name or antivirus classification alone does not establish its function.
- Record query boundaries, preserve raw event exports and distinguish event time from screenshot display time.
- Document containment and recovery with verifiable action records.

## References

- [Wiz Research — Diicot Threat Group Malware Campaign](https://www.wiz.io/blog/diicot-threat-group-malware-campaign), December 17, 2024.
- [Akamai — The Resurgence of Diicot/Mexals Cryptojacking Malware](https://www.akamai.com/blog/security-research/mexals-cryptojacking-malware-resurgence).
- Microsoft Learn: [DeviceNetworkEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table), [DeviceFileEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table), [DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table), [KQL has_any operator](https://learn.microsoft.com/en-us/kusto/query/has-any-operator).
- *Azure Abuse / Crypto-Mining / Brute-Force Incident*, separate cyber-range analyst report, March 23, 2025, pp. 6–8, 11–17, 30, 36–38, 50 and 54–56. Privately supplied for retrospective corroboration; not publicly distributed with this report.
- [MITRE ATT&CK — Enterprise Techniques](https://attack.mitre.org/techniques/enterprise/).

## Created By

Clay Hickman

## Revision History

| Version | Description |
| --- | --- |
| 1.0 | Original investigation and evidence collection, March 2025. |
| 2.0 | Retrospective editorial revision, December 2026. AI-assisted restructuring, evidence correlation, published threat-intelligence research and technical fact-checking. Original telemetry was not re-queried. Unverified findings were qualified rather than completed by assumption. |
| 2.1 | Added corroboration and incident-wide response context from a separate March 2025 cyber-range report. Distinguished reported outcomes and discrepancies from my original endpoint evidence. |
