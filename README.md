# Cybersecurity Portfolio

Security operations work, built and run hands-on: monitored endpoints, detection engineering as code, incident investigation, and an AI agent working in a SOC under enforced guardrails.

## Featured: Agentic SecOps Lab

**A home SOC where an AI agent investigates real EDR telemetry with read-only access, and blind purple-team exercises measure how well it does.**

I built the whole stack: a KVM/libvirt host with segmented, VPN-only lab networks; a hardened Windows 11 endpoint monitored by LimaCharlie EDR; ten custom ATT&CK-mapped detection rules with tests, Sigma versions and CI; an AI operator (Claude Code over MCP) that investigates and recommends but cannot act; and an automated loop that triages every new alert case. Then I attack the endpoint from a private answer key and score what the alerts caught, what the AI found, and whether its verdict matched mine.

| Blind exercise | 01 | 02 | 03 | 04 |
| --- | --- | --- | --- | --- |
| Attack steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 | 6 of 7 |
| Attack steps the AI operator found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 |

*Development runs: each exercise tested what the last one missed. Exercise 05 is the first frozen validation run. [Limitations](./labs/agentic-secops-lab/README.md#what-the-numbers-do-and-dont-show)*

**Findings I'd walk you through:**
- **The "read-only" AI wasn't.** A planned boundary test isolated the host because the agent's key carried owner permissions. I rebuilt the identity so the platform, not the model's instructions, enforces read-only, and proved it with a refused retest.
- **A 318 ms evasion left no Defender event, and a second rule caught it.** Three exclusion rules on independent data sources meant one missing event did not blind detection.
- **The AI noticed its evidence had gone quiet.** It traced a missing alert to the EDR sensor silently stalling one event-log channel after a Defender update.

**Start here:** [Lab overview](./labs/agentic-secops-lab/) · [5-minute case study](./labs/agentic-secops-lab/CASE-STUDY.md) · [AI investigation report](./labs/agentic-secops-lab/investigations/2026-12-18-exercise-04-investigation.md) · [Automated triage](./labs/agentic-secops-lab/triage/) · [Detection rules and CI](./labs/agentic-secops-lab/detections/) · [Build runbook](./labs/agentic-secops-lab/RUNBOOK.md)

## Threat hunting and incident investigation

Earlier work in a cloud cyber range with Microsoft Defender for Endpoint and KQL.

- [Credential access: Mimikatz](./threat-hunting-scenarios/mimikatz)
- [Unauthorized cryptomining](./threat-hunting-scenarios/cryptominer)

## System hardening

- [Windows 10 DISA STIG remediation](./STIGS): PowerShell scripts that implement STIG controls.

## Tools and technologies

- **Detection and response:** LimaCharlie EDR, Microsoft Defender for Endpoint, Microsoft Sentinel, Sysmon, Windows event logs, Sigma and pySigma, Splunk SPL and Elastic ES|QL (generated), KQL, MITRE ATT&CK, Atomic Red Team
- **AI security operations:** Claude Code, Model Context Protocol (MCP), least-privilege agent identities, headless agent automation with cost and turn limits
- **Infrastructure:** Linux (Arch), KVM/QEMU/libvirt, OVMF and swtpm, Btrfs, nftables and UFW, WireGuard VPN, systemd, Microsoft Azure
- **Code and automation:** PowerShell, Bash, Python, GitHub Actions

---

All attacks, investigations and remediation exercises were run in isolated lab environments I control or in an authorized cyber range.
