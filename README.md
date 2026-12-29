# Clay Hickman | Cybersecurity Portfolio

Independent cybersecurity projects focused on security operations, incident investigation, detection engineering and secure AI automation.

## Featured project: Agentic SecOps Lab

A self-built security operations environment designed to evaluate AI-assisted incident investigation against real endpoint telemetry.

The lab combines LimaCharlie EDR with Claude Code to automate alert triage and investigate security events under platform-enforced, read-only permissions. I design and conduct controlled adversary simulations, evaluate the results against a private answer key, and use each investigation to improve the system.

### Engineering highlights

- **Detection-as-code:** Ten custom rules, including one telemetry health-check rule, with 65 test cases, MITRE ATT&CK mappings, Sigma translations and GitHub Actions CI. The pipeline generates Splunk SPL and Elastic ES|QL queries.
- **Agent security:** A dedicated least-privilege identity, restricted MCP tool access, credential isolation and verified permission boundaries.
- **Automated triage:** A Python-based runner performs unattended case investigations with structured output, execution limits, audit transcripts and human adjudication.
- **Reproducible infrastructure:** KVM/libvirt, segmented networks, VPN-restricted egress and scripted Windows endpoint recovery using Btrfs reflinks.
- **Investigation methodology:** Controlled purple-team exercises, evidence-based reporting, ground-truth scoring and systematic analysis of detection failures.

### Results

| Measurement | Result |
| --- | ---: |
| Custom rules | 10 |
| Detection test cases | 65 |
| Development exercises | 4 |
| Exercise steps that generated alerts | 17 of 28 |
| Exercise steps identified during interactive AI investigations | 25 of 28 |
| Steps identified in the two most recent exercises | 14 of 14 |

These results measure development progress, not independently validated detection or investigation accuracy. The automated triage system is running, but its live performance has not yet been evaluated against a blind exercise.

### Selected engineering findings

- **Agent permission enforcement:** The AI agent refused the first isolation request in a controlled boundary test. I then approved a second request to test the platform, and it exposed an overprivileged AI identity. I corrected the permissions and verified that LimaCharlie rejected the same request on a retest.
- **Multi-source detection:** Registry telemetry detected a short-lived security configuration change that was absent from the Defender event log.
- **Telemetry reliability:** An investigation identified a silent Defender event-log collection failure. The AI agent and I compared endpoint records with EDR telemetry, confirmed delayed delivery and developed a health-check rule.

### Project documentation

- [Lab overview and architecture](./labs/agentic-secops-lab/)
- [Technical case study](./labs/agentic-secops-lab/CASE-STUDY.md)
- [Detection rules, tests and coverage](./labs/agentic-secops-lab/detections/)
- [Automated SOC triage](./labs/agentic-secops-lab/triage/)
- [Exercise 04 investigation report](./labs/agentic-secops-lab/investigations/2026-12-18-exercise-04-investigation.md)
- [Infrastructure build and operations runbook](./labs/agentic-secops-lab/RUNBOOK.md)

## Threat hunting and incident investigation

Authorized cyber-range investigations using Microsoft Defender for Endpoint and Kusto Query Language (KQL).

- [Diicot-linked Linux compromise](./threat-hunting-scenarios/diicot-linux/threat-report%28diicot-linux%29.md): Investigation of an unplanned cyber-range intrusion using endpoint telemetry, including SSH payload delivery, multi-stage malware execution, root cron persistence and a retrospective hash match to the Diicot malware family.
- [Credential access investigation](./threat-hunting-scenarios/mimikatz/threat-report%28mimikatz%29.md): Analysis of suspicious executable activity, attempted data transfer and possible anti-forensic activity.
- [Simulated cryptomining investigation](./threat-hunting-scenarios/cryptominer/threat-report%28cryptominer%29.md): Correlation of file, process, registry and network telemetry to investigate mining-like behavior and persistence.

## Endpoint forensics and detection validation

- **[Windows endpoint forensic case study](./endpoint-forensics/):** Retrospective analysis of two MDE investigation packages collected during my Log(N) Pacific internship. Compared 19,100 Windows Security event records, identified 147 failed network logons and verified four recorded EICAR quarantine actions. Includes sanitized evidence, reproducible Python extraction and a clear distinction between suspicious activity, test responses and unverified compromise. Analysis and documentation were developed with AI assistance.

## Vulnerability management and Windows security hardening

- **[Windows vulnerability management case study](./vulnerability-management/):** Four Tenable reports document an 82.8% reduction in non-informational findings on a Windows lab asset (29 to 5), with critical and high-severity findings reduced from 11 to zero. Includes the redacted reports, plugin-level comparison and remaining findings.
- **[DISA STIG remediation scripts](./STIGS/):** Fourteen PowerShell scripts for selected Windows 10 STIG requirements, including legacy protocol restrictions, event-log configuration and execution controls. Tested the original scripts on Windows and used Tenable rescans to verify remediation of previously flagged findings. The recovered vulnerability reports document assessment and remediation results, but do not provide per-script STIG compliance evidence.

## Technical competencies

| Domain | Technologies |
| --- | --- |
| Security operations | LimaCharlie EDR, Microsoft Defender for Endpoint, KQL, Windows event logs, MITRE ATT&CK |
| Detection engineering | Sigma, pySigma, LimaCharlie D&R, GitHub Actions, generated SPL and ES\|QL |
| Agentic security | Claude Code, MCP, tool-access restrictions, least-privilege identities, automated triage |
| Endpoint forensics | MDE investigation packages, EVTX, Windows artifact analysis, Python |
| Vulnerability management and compliance | Tenable, DISA STIG, PowerShell remediation, vulnerability rescans |
| Infrastructure | Linux, KVM/QEMU, libvirt, Btrfs, systemd, nftables, UFW, WireGuard, Azure |
| Automation | Python, PowerShell, Bash, Git |

---

All security testing occurs in controlled laboratory environments or authorized cyber ranges. Investigation reports distinguish observed evidence, inference and unverified conclusions.
