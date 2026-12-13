# Cybersecurity Portfolio

Hands-on security operations work: building and monitoring endpoints, writing and testing detections, investigating incidents, and putting an AI agent to work in a SOC under strict guardrails.

## Featured: Agentic SecOps Lab

A home SOC on KVM/libvirt with LimaCharlie EDR, a monitored Windows 11 endpoint, and a read-only AI operator (Claude Code) that investigates alongside me. I run blind purple-team exercises against it and score detection coverage, the AI's findings and our verdict agreement. Between exercises 01 and 02, alerting rose from 2 of 7 attack steps to 5 of 7.

- [Case study](./labs/agentic-secops-lab/CASE-STUDY.md): five-minute overview, results and what I learned
- [Exercise 02 investigation](./labs/agentic-secops-lab/investigations/2026-12-09-exercise-02-investigation.md): a full investigation report (work sample)
- [Detection rules](./labs/agentic-secops-lab/detections/): ATT&CK-mapped rules as code, with unit tests, Sigma versions and CI
- [Build runbook](./labs/agentic-secops-lab/README.md): architecture, guardrails, and fifteen problems diagnosed and fixed

## Threat Hunting & Incident Investigation

- [Credential Access — Mimikatz](./threat-hunting-scenarios/mimikatz)
- [Unauthorized Cryptomining](./threat-hunting-scenarios/cryptominer)

## Lab Engineering

- [Agentic SecOps Lab](./labs/agentic-secops-lab) — KVM/libvirt lab on Linux for AI-assisted security operations with LimaCharlie: segmented networks, a hardened and monitored Windows 11 endpoint, a read-only AI operator (Claude Code) behind three guardrail layers, custom ATT&CK-mapped detections, scored blind purple-team exercises, and incident-style write-ups of the problems found along the way. *(In progress)*

## System Hardening

- [Windows 10 DISA STIG Remediation](./STIGS) — PowerShell scripts for implementing system security controls.

## Tools & Technologies

Microsoft Azure, Microsoft Defender for Endpoint, Microsoft Sentinel, KQL, PowerShell, Windows Security, LimaCharlie, Sysmon, Sigma, MITRE ATT&CK, Atomic Red Team, Claude Code (MCP), Linux (Arch), KVM/QEMU/libvirt, Btrfs, nftables/UFW, Bash, Python, GitHub Actions.

---

All investigations and remediation exercises were conducted within controlled laboratory environments.
