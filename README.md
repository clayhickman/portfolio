# Cybersecurity Portfolio

Security operations work that I built and ran myself: monitored endpoints, detection engineering as code, incident investigation, and an AI agent that works in a SOC under guardrails the platform enforces.

## Featured: Agentic SecOps Lab

**A home SOC where an AI agent investigates real EDR telemetry with read-only access. Blind purple-team exercises measure how well it does.**

In four development exercises, the alerts caught 17 of 28 attack steps and the AI operator found 25. In the last two, the operator found every step.

I built the whole stack:

- A KVM/libvirt host with segmented lab networks that reach the internet only through a VPN.
- A hardened Windows 11 endpoint that LimaCharlie EDR monitors.
- Ten custom detection rules mapped to MITRE ATT&CK, with tests, Sigma versions and CI.
- An AI operator (Claude Code over MCP) that investigates and recommends but cannot act.
- An automated loop that triages every new alert case.

Then I attack the endpoint from a private answer key. I score what the alerts caught, what the AI found, and whether its verdict matched mine.

| Blind exercise | 01 | 02 | 03 | 04 |
| --- | --- | --- | --- | --- |
| Attack steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 | 6 of 7 |
| Attack steps the AI operator found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 |

*These are development runs: each exercise tested what the last one missed. Exercise 05 is the first frozen validation run. [Limitations](./labs/agentic-secops-lab/README.md#what-the-numbers-do-and-dont-show)*

**Three findings I can walk you through:**
- **The "read-only" AI wasn't.** In a planned boundary test, the agent isolated the host, because its key carried owner permissions. I rebuilt the identity so that the platform enforces read-only access, not the model's instructions. A retest proved it: the platform refused the call.
- **A 318 ms evasion left no Defender event, but a second rule caught it.** I had built three exclusion rules on independent data sources, so one missing event did not blind detection.
- **The AI noticed that its evidence had gone quiet.** It traced a missing alert to the EDR sensor, which silently held back one event-log channel after a Defender update and delivered it hours later.

**Start here:** [Lab overview](./labs/agentic-secops-lab/) · [5-minute case study](./labs/agentic-secops-lab/CASE-STUDY.md) · [AI investigation report](./labs/agentic-secops-lab/investigations/2026-12-18-exercise-04-investigation.md) · [Automated triage](./labs/agentic-secops-lab/triage/) · [Detection rules and CI](./labs/agentic-secops-lab/detections/) · [Build runbook](./labs/agentic-secops-lab/RUNBOOK.md)

## Threat hunting and incident investigation

Earlier work, done in a cloud cyber range with Microsoft Defender for Endpoint and KQL.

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

I ran all attacks, investigations and remediation exercises in isolated lab environments that I control, or in an authorized cyber range.
