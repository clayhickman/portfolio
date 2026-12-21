# Clay Hickman | Cybersecurity Portfolio

Independent security projects in security operations, incident investigation, detection engineering and secure AI automation.

<!-- TODO (Clay): add one line here with the role you want and one contact link. -->

## Featured project: Agentic SecOps Lab

A security operations environment that I built and run to test how well an AI agent investigates real endpoint telemetry.

The lab combines LimaCharlie EDR with Claude Code. The agent investigates security events and triages alert cases, and the platform enforces its read-only access. I run controlled attacks on a Windows 11 endpoint, score the alerts and the agent against a private answer key, and fix what they missed.

### Engineering highlights

- **Detection as code:** Ten custom LimaCharlie rules (nine attack detections and one telemetry health check) with 65 test cases, MITRE ATT&CK mappings and Sigma versions. GitHub Actions tests every change and generates Splunk SPL and Elastic ES|QL queries.
- **AI agent security:** A dedicated least-privilege identity, a restricted set of tools, and credentials kept out of the agent's reach. I tested the permission boundary live.
- **Automated alert triage:** A Python runner investigates new alert cases unattended. It checks permissions first, returns structured results, caps cost and run time, and keeps a transcript of each run. I review every verdict and close every case.
- **Reproducible infrastructure:** KVM/libvirt with segmented networks, VPN-only internet access, and scripts that restore the endpoint's disk, UEFI variables and virtual TPM together.
- **Measured investigations:** Blind purple-team exercises scored against known ground truth, with evidence-based reports that separate what was observed from what was inferred.

### Results

| Exercise | 01 | 02 | 03 | 04 | Total |
| --- | --- | --- | --- | --- | --- |
| Attack steps that raised an alert | 2 of 7 | 5 of 7 | 4 of 7 | 6 of 7 | **17 of 28** |
| Attack steps the AI agent found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 | **25 of 28** |

Exercise 03 used new attack steps, and two of its seven had no detection rule on purpose, to test whether the agent would find them without an alert. It did.

These are development results: I designed each exercise around what the previous one missed. Exercise 05 will be the first validation run, with the rules and the agent frozen beforehand. The agent's results come from interactive investigations. I have not yet measured automated triage in a blind exercise. [Full limitations](./labs/agentic-secops-lab/README.md#what-the-numbers-do-and-dont-show)

### Selected findings

- **The agent had more access than I intended.** It followed its instructions and refused my first request to isolate the endpoint. I then approved a second request to test the platform's own block, and the isolation went through: I had created the agent's API key under my owner account. I gave the agent a read-only identity and repeated the test, and LimaCharlie rejected the request. Instructions guide an agent, but permissions limit it.
- **A second data source caught what the first one missed.** A script added a Microsoft Defender exclusion and removed it 318 ms later. Defender logged no event, but my rule on registry telemetry detected the change.
- **A missing alert was a telemetry failure, not a rule failure.** The agent noticed that no Defender events had arrived since a Defender update. Comparing the endpoint's own log with the EDR data showed that the sensor was holding the events back. It delivered them about 3.5 hours later, after a reboot. I added a health-check rule that flags this kind of update.

### Where to look

**Start with the [five-minute case study](./labs/agentic-secops-lab/CASE-STUDY.md).** Then go deeper:

- [Lab overview and architecture](./labs/agentic-secops-lab/)
- [Detection rules, tests and coverage](./labs/agentic-secops-lab/detections/)
- [Automated alert triage](./labs/agentic-secops-lab/triage/)
- [Exercise 04 investigation report, written by the agent](./labs/agentic-secops-lab/investigations/2026-12-18-exercise-04-investigation.md)
- [Build and operations runbook](./labs/agentic-secops-lab/RUNBOOK.md)

## Threat hunting and incident investigation

Investigations in an authorized cyber range, using Microsoft Defender for Endpoint and Kusto Query Language (KQL).

- [Credential access with Mimikatz](./threat-hunting-scenarios/mimikatz/threat-report%28mimikatz%29.md): I traced a renamed Mimikatz executable, a failed attempt to copy a suspected credential dump to another host, commands to clear event logs, and deleted PowerShell history.
- [Simulated cryptomining](./threat-hunting-scenarios/cryptominer/threat-report%28cryptominer%29.md): I correlated file, process, registry and network telemetry to find a renamed test program, its Run key persistence and a recorded outbound connection.

## Windows security hardening

- [DISA STIG remediation scripts](./STIGS/): Fourteen PowerShell scripts that apply selected Windows 10 STIG settings, including disabling SMBv1, command-line auditing and event log configuration.

## Technical skills

| Area | Tools and technologies |
| --- | --- |
| Security operations | LimaCharlie EDR, Microsoft Defender for Endpoint, Microsoft Sentinel, KQL, Windows event logs, MITRE ATT&CK, Atomic Red Team |
| Detection engineering | LimaCharlie D&R rules, Sigma, pySigma, GitHub Actions, generated Splunk SPL and Elastic ES\|QL |
| AI agent security | Claude Code, Model Context Protocol (MCP), least-privilege identities, tool restrictions, unattended runs with cost limits |
| Infrastructure | Linux (Arch), KVM/QEMU, libvirt, Btrfs, systemd, nftables, UFW, WireGuard, Microsoft Azure |
| Automation | Python, PowerShell, Bash, Git |

---

I ran all attacks, investigations and remediation work in lab environments that I control or in an authorized cyber range.
