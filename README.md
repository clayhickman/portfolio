# Cybersecurity Portfolio

This portfolio shows security operations work that I built and operated myself. It includes monitored endpoints, detection engineering as code, incident investigation, and an AI agent that works in a SOC with guardrails that the platform enforces.

## Featured: Agentic SecOps Lab

**This lab is a home SOC. In it, an AI agent investigates real EDR telemetry with read-only access. Blind purple-team exercises measure the quality of its work.**

I built all of the lab. It has these parts:

- A KVM/libvirt host with segmented lab networks that connect to the internet only through a VPN.
- A hardened Windows 11 endpoint that LimaCharlie EDR monitors.
- Ten custom detection rules. Each rule has an ATT&CK mapping, tests, a Sigma version and CI.
- An AI operator (Claude Code over MCP). It investigates and recommends, but it cannot change the endpoint or the platform.
- An automated loop that does a first triage of each new alert case.

Then I attack the endpoint from a private answer key. I score three things: which steps the alerts detected, which steps the AI found, and if its verdict agreed with my verdict.

| Blind exercise | 01 | 02 | 03 | 04 |
| --- | --- | --- | --- | --- |
| Attack steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 | 6 of 7 |
| Attack steps the AI operator found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 |

*These were development runs: each exercise tested the gaps from the exercise before it. Exercise 05 is the first frozen validation run. [Limitations](./labs/agentic-secops-lab/README.md#what-the-numbers-do-and-dont-show)*

**Findings that I can explain to you:**
- **The "read-only" AI was not read-only.** In a planned boundary test, the agent isolated the host, because its key had owner permissions. I made a new identity for the agent. Now the platform enforces read-only access, not the instructions to the model. A retest showed this: the platform rejected the request.
- **A 318 ms evasion left no Defender event, but a second rule detected it.** Three exclusion rules use independent data sources. Thus one missing event did not stop the detection.
- **The AI saw that its evidence had stopped.** It found the cause of a missing alert: after a Defender update, the EDR sensor stopped the delivery of one event-log channel and gave no warning.

**Start here:** [Lab overview](./labs/agentic-secops-lab/) · [5-minute case study](./labs/agentic-secops-lab/CASE-STUDY.md) · [AI investigation report](./labs/agentic-secops-lab/investigations/2026-12-18-exercise-04-investigation.md) · [Automated triage](./labs/agentic-secops-lab/triage/) · [Detection rules and CI](./labs/agentic-secops-lab/detections/) · [Build runbook](./labs/agentic-secops-lab/RUNBOOK.md)

## Threat hunting and incident investigation

I did this work before the lab, in a cloud cyber range with Microsoft Defender for Endpoint and KQL.

- [Credential access: Mimikatz](./threat-hunting-scenarios/mimikatz)
- [Unauthorized cryptomining](./threat-hunting-scenarios/cryptominer)

## System hardening

- [Windows 10 DISA STIG remediation](./STIGS): PowerShell scripts that apply STIG controls.

## Tools and technologies

- **Detection and response:** LimaCharlie EDR, Microsoft Defender for Endpoint, Microsoft Sentinel, Sysmon, Windows event logs, Sigma and pySigma, Splunk SPL and Elastic ES|QL (generated), KQL, MITRE ATT&CK, Atomic Red Team
- **AI security operations:** Claude Code, Model Context Protocol (MCP), least-privilege agent identities, headless agent automation with cost and turn limits
- **Infrastructure:** Linux (Arch), KVM/QEMU/libvirt, OVMF and swtpm, Btrfs, nftables and UFW, WireGuard VPN, systemd, Microsoft Azure
- **Code and automation:** PowerShell, Bash, Python, GitHub Actions

---

I did all attacks, investigations and remediation exercises in isolated lab environments that I control, or in an approved cyber range.
