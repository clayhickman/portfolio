# Cybersecurity Portfolio

Security operations work that I built and ran myself: monitoring computers for attacks, writing and testing detection rules, investigating incidents, and running an AI agent that can investigate but cannot change anything.

## Featured: Agentic SecOps Lab

**A home security operations center (SOC) where an AI agent investigates attacks that I run against my own Windows computer. I don't tell the AI what I did, then I score what it found.**

Across four exercises, automatic alerts caught 17 of 28 attack steps, and the AI found 25. In the last two exercises, the AI found every step.

I built the whole stack:

- A Linux host (KVM/libvirt) that runs the lab's virtual machines on separate networks. They reach the internet only through a VPN.
- A Windows 11 virtual machine, the "endpoint". LimaCharlie, an endpoint detection and response (EDR) tool, records what happens on it and raises alerts.
- Ten custom detection rules mapped to MITRE ATT&CK, the standard catalog of attack techniques. Every change to a rule is tested automatically, and each rule also has a version in Sigma, a format that converts to other security tools.
- An AI operator (Claude Code) that investigates and recommends but cannot act.
- An automated first check of every new group of alerts, done by the same AI with the same read-only access.

For each exercise, I write a private list of attack steps and run them on the endpoint. The AI investigates without seeing the list. Then I compare the list with what the alerts caught, what the AI found, and whether we reached the same conclusion.

| Exercise | 01 | 02 | 03 | 04 |
| --- | --- | --- | --- | --- |
| Attack steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 | 6 of 7 |
| Attack steps the AI found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 |

*I improved the lab after each exercise and designed the next one around what was missed, so these scores show progress, not proof. For exercise 05, I will freeze the rules and the AI's instructions, then use attack techniques the lab has not seen. [Limitations](./labs/agentic-secops-lab/README.md#what-the-numbers-do-and-dont-show)*

**Three findings I can walk you through:**

- **My "read-only" AI was able to cut a computer off the network.** The AI had instructions never to change anything, and it refused when I asked it to disconnect the endpoint from the network. To check that there was a second barrier, I then approved the request myself and expected LimaCharlie to block it. It didn't, and the endpoint went offline. The cause was my mistake: I had created the AI's API key under my own owner account, so it had full permissions. I gave the AI its own account with read-only permissions and repeated the test, and LimaCharlie refused the request. The lesson: instructions tell an AI what it should do, but only permissions limit what it can do.
- **One of my alerts missed an attack step that lasted a third of a second. Another caught it.** Attackers sometimes tell Microsoft Defender, the antivirus built into Windows, to ignore a folder so that they can hide files there. In one exercise, my script added a setting like that and removed it 318 milliseconds later, too fast for Defender to log it. The alert that reads Defender's log saw nothing. But I had written three rules for this technique, each using a different source of evidence, and the one that watches the Windows registry caught it. The lesson: don't rely on one source of evidence for an important alert.
- **An alert didn't fire, and the AI spotted that evidence was missing.** I made a Defender change that should have raised an alert, and one of my rules stayed silent. The AI noticed that no Defender logs at all had arrived since Defender updated itself three minutes earlier, and it asked for the endpoint's own copy of the log. That copy showed that Defender had recorded everything. The LimaCharlie software on the endpoint was holding the records back, with no warning, and delivered them hours later. I added a rule that tells me when this kind of update happens, so I can check that logs still arrive. The lesson: no alert can mean no attack, or it can mean no data.

**Start here:** [Lab overview](./labs/agentic-secops-lab/) · [5-minute case study](./labs/agentic-secops-lab/CASE-STUDY.md) · [AI investigation report](./labs/agentic-secops-lab/investigations/2026-12-18-exercise-04-investigation.md) · [Automated triage](./labs/agentic-secops-lab/triage/) · [Detection rules and CI](./labs/agentic-secops-lab/detections/) · [Build runbook](./labs/agentic-secops-lab/RUNBOOK.md)

## Threat hunting and incident investigation

Earlier work, done in a shared cloud training environment (a cyber range). I searched Microsoft Defender for Endpoint data with KQL, Microsoft's query language.

- [Credential access: Mimikatz](./threat-hunting-scenarios/mimikatz)
- [Unauthorized cryptomining](./threat-hunting-scenarios/cryptominer)

## System hardening

- [Windows 10 DISA STIG remediation](./STIGS): PowerShell scripts that apply security settings from the STIG, the U.S. Department of Defense configuration standard.

## Tools and technologies

- **Detection and response:** LimaCharlie EDR, Microsoft Defender for Endpoint, Microsoft Sentinel, Sysmon, Windows event logs, Sigma and pySigma, Splunk SPL and Elastic ES|QL (generated), KQL, MITRE ATT&CK, Atomic Red Team
- **AI security operations:** Claude Code, Model Context Protocol (MCP), least-privilege agent identities, headless agent automation with cost and turn limits
- **Infrastructure:** Linux (Arch), KVM/QEMU/libvirt, OVMF and swtpm, Btrfs, nftables and UFW, WireGuard VPN, systemd, Microsoft Azure
- **Code and automation:** PowerShell, Bash, Python, GitHub Actions

---

I ran all attacks, investigations and remediation exercises in isolated lab environments that I control, or in an authorized cyber range.
