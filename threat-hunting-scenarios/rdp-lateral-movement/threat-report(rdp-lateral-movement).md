# Threat Hunt Report: Suspected RDP Lateral Movement

**Status: Investigation worksheet — awaiting laboratory execution and evidence**

> This is an AI-assisted reconstruction of the report structure for the March 2025 RDP threat-event plan. It is not a record of an observed incident. No queries have been executed for this report, and no findings, timestamps, screenshots or response actions have been fabricated. Complete the evidence fields from an authorized lab before treating this as a finished investigation.

## Platforms and Languages

- Windows virtual machines in Microsoft Azure (planned environment)
- Microsoft Defender for Endpoint / Defender XDR Advanced Hunting
- Kusto Query Language (KQL)
- Windows Security and Remote Desktop Services event logs, where available

## Scenario

The original [threat event](./threat-event%28rdp-lateral-movement%29.md) describes suspected unauthorized Remote Desktop Protocol (RDP) activity followed by possible persistence and defense evasion. The goal is to establish whether a remote interactive session occurred, identify the source and destination systems and account, and evaluate subsequent endpoint activity. Authorization must be assessed separately from the existence of a session.

## High-Level Investigation Plan

1. Identify remote interactive logons and failed authentication attempts.
2. Correlate authentication events with network telemetry and session records.
3. Review subsequent endpoint process and configuration activity.
4. Investigate possible persistence, security-tool tampering and evidence removal using the original threat-event hypotheses.
5. Construct a UTC timeline and assess scope, authorization, impact and response requirements.

## Investigation Steps

All queries below are proposed exploratory queries, not executed detections. Set the Advanced Hunting time range to cover the authorized exercise. Replace the example destination placeholder with the actual lab device name. Confirm field availability and action types in the lab's telemetry.

### 1. Identify RDP authentication activity

Question: Was a remote interactive logon recorded on the destination endpoint? Were there preceding failures? Review account identity, source address, event outcome and time.

```kql
DeviceLogonEvents
| where DeviceName =~ "LAB-DESTINATION"
| where LogonType contains "RemoteInteractive"
| project Timestamp, DeviceName, AccountDomain, AccountName,
          LogonType, ActionType, RemoteIP
| order by Timestamp asc
```

Corroborate using Windows Security event 4624 (successful logon, type 10) and 4625 (failed logon, where applicable), or Remote Desktop Services session logs if available. A successful authentication is not by itself proof of an unauthorized session or lateral movement.

**Evidence:** Pending — record the relevant event rows, account, source, destination, outcome and timestamps.

### 2. Correlate network activity

Question: Does available network telemetry support the observed session? Port 3389 is a useful lead, but not proof of RDP or unauthorized activity; gateway and nonstandard port configurations may require different evidence.

```kql
DeviceNetworkEvents
| where DeviceName =~ "LAB-DESTINATION"
| where LocalPort == 3389 or RemotePort == 3389
| project Timestamp, DeviceName, ActionType, LocalIP, LocalPort,
          RemoteIP, RemotePort, InitiatingProcessFileName
| order by Timestamp asc
```

Compare the endpoints and time window with the authentication records. A single connection event does not establish that a session succeeded.

**Evidence:** Pending — attach network and session records or note telemetry limitations.

### 3. Review activity following the session

Question: What endpoint processes occurred during the relevant session window? Do the records support a relationship to the account or session, or merely temporal proximity?

```kql
DeviceProcessEvents
| where DeviceName =~ "LAB-DESTINATION"
| project Timestamp, DeviceName, AccountDomain, AccountName,
          FileName, ProcessCommandLine, InitiatingProcessFileName,
          ActionType
| order by Timestamp asc
```

Narrow the time range and account after examining step 1. Compare relevant process events with available session identifiers and parent-process context. Do not attribute unrelated system activity to the remote user solely because it occurred afterward.

**Evidence:** Pending — record relevant process events and the basis for any association.

### 4. Investigate persistence and defense-evasion hypotheses

Review the original [threat-event query set](./threat-event%28rdp-lateral-movement%29.md) for potential service creation, firewall changes, security-tool configuration changes, log-clearing activity and file deletion. These are hypotheses, not observed behaviors. For the initial lab, only benign, authorized remote administration is necessary; do not disable protections or remove logs to populate the report.

Cross-check suspicious process activity with applicable DeviceEvents, DeviceRegistryEvents and DeviceFileEvents records and relevant Windows event logs. Determine whether configuration changes actually occurred; a command or process record alone is insufficient.

**Evidence:** Pending — document corroborated events, or state that no relevant events were found in the reviewed scope. An absence of evidence does not establish an absence of activity.

## Chronological Events (UTC)

| Timestamp (UTC) | Source / destination | Event | Evidence reference | Assessment |
|---|---|---|---|---|
| Pending | Pending | Authentication activity | Pending | Not assessed |
| Pending | Pending | Network/session correlation | Pending | Not assessed |
| Pending | Pending | Subsequent endpoint activity | Pending | Not assessed |
| Pending | Pending | Persistence/evasion review | Pending | Not assessed |

Replace these worksheet rows with actual recorded events. Include only events supported by the lab evidence and distinguish observed facts from inferred relationships.

## Summary

- RDP authentication and session status: not yet assessed.
- Source, destination and account attribution: not yet assessed.
- Authorization and lateral movement: not yet assessed.
- Persistence, defense evasion and impact: not yet assessed.
- Evidence gaps and alternative explanations: to be documented after execution.

A legitimate, authorized RDP session may be the correct outcome of an initial lab. Do not label it malicious simply because it appears in security telemetry. In a real investigation, the account's authorization, host role, expected administration patterns and corroborating activity would inform the verdict.

## Response Recommendations (Conditional)

If evidence supports unauthorized remote access, follow the applicable incident-response process: preserve evidence, assess affected accounts and hosts, coordinate containment with the system owner, review access configuration, and verify remediation. Consider restricting unnecessary RDP exposure and requiring strong authentication through a supported remote-access architecture.

No containment, account changes, endpoint isolation or remediation actions have been performed for this reconstructed report.

## Completion Checklist

- [ ] Perform an authorized RDP session between lab systems.
- [ ] Retrieve and review actual authentication and available session/network records.
- [ ] Correlate subsequent benign endpoint activity and document attribution limits.
- [ ] Record the observed UTC timeline, evidence screenshots and actual query results.
- [ ] Document the final assessment and any remaining visibility gaps.
- [ ] Review the report for accuracy and redact sensitive data before marking it complete.

## References

- [Original threat-event plan](./threat-event%28rdp-lateral-movement%29.md)
- [Microsoft Defender XDR DeviceLogonEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table)
- [DeviceNetworkEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
- [DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- [MITRE ATT&CK: Remote Desktop Protocol (T1021.001)](https://attack.mitre.org/techniques/T1021/001/)

## Revision History

| Version | Changes | Date |
|---|---|---|
| 0.1 | AI-assisted reconstruction from the original scenario; evidence pending | November 27, 2026 |
