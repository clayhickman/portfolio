# Agentic SecOps Lab — Build Runbook

*Status: in progress (as of 21 December 2026). The infrastructure, the monitored Windows endpoint, the read-only AI operator and automated first-pass triage are built and verified. I ran and scored four blind purple-team exercises. Exercise 05, the first frozen validation run, is next.*

**Short on time?** Start with the one-page [lab overview](./README.md) or the five-minute [case study](./CASE-STUDY.md). Work samples: the AI operator's [exercise 04](./investigations/2026-12-18-exercise-04-investigation.md) and [exercise 02](./investigations/2026-12-09-exercise-02-investigation.md) investigations, [automated triage](./triage/) and the [detection rules](./detections/) with their CI tests.

## Overview

The lab is a small virtual data center on a Framework 13 laptop. I built it so that an AI operator can work with a human analyst on real endpoint telemetry. LimaCharlie (organization `agentic-secops-lab`) is the detection and response platform. The first monitored endpoint is a hardened Windows 11 VM. The AI operator is a Claude Code session that investigates in LimaCharlie with read-only access. It explains and recommends. The human analyst decides and acts.

The infrastructure is general-purpose. Later Linux, industrial-control and malware-analysis work will use the same storage, network and baseline tools.

| Layer | State |
| --- | --- |
| Host | Framework 13, Intel Core Ultra (Panther Lake), 64 GB RAM, Omarchy (Arch Linux), LUKS + Btrfs, kernel 7.3 |
| Hypervisor | KVM, QEMU, libvirt 12.10 (modular daemons), OVMF firmware, swtpm |
| Storage | Dedicated `@vm` Btrfs subvolume, copy-on-write with checksums, reflink baselines |
| Networks | `secops-net` (internet only through a commercial VPN), `isolated-net` (no forwarding) |
| Endpoint | `win11-ep01`: Windows 11 Pro 26300.10248, Defender on, Sysmon 15.22 (LimaCharlie does not collect its log yet), PowerShell script block logging, SSH key-only, QEMU guest agent |
| Recovery | [`vm-baseline.sh`](./scripts/vm-baseline.sh) / [`vm-restore.sh`](./scripts/vm-restore.sh) / [`vm-shutdown.sh`](./scripts/vm-shutdown.sh), restore tested |
| Detection platform | LimaCharlie sensor on `win11-ep01`; Soteria EDR managed rules and ten custom `lab-` rules; collection of registry events and the Defender and PowerShell event logs |
| AI operator | Claude Code with the LimaCharlie `lc-essentials` plugin and MCP server; read-only identity that LimaCharlie enforces, tool permissions and written rules; the LimaCharlie limit verified by a live boundary test |
| Automated triage | systemd user timer every 5 minutes; headless, read-only AI first-pass triage of new or grown alert cases, with turn, cost and run limits |
| Exercises | Four blind purple-team exercises (8, 9, 15 and 18 December), scored for detection coverage, operator autonomy and verdict agreement |

## Architecture

All lab traffic goes through the host firewall. `secops-net` can connect to the internet only through the commercial VPN tunnel. The two lab networks cannot connect to the home LAN, the private overlay network or other private ranges.

```mermaid
flowchart TB
    internet[Internet]
    lc["LimaCharlie cloud<br/>sensor telemetry, detection rules, MCP server"]
    vpn["Commercial VPN tunnel<br/>wg0-vpn"]
    lan["Home LAN, private overlay network,<br/>other private ranges"]
    subgraph host["Framework host · Omarchy, KVM/libvirt"]
        op["AI operator · Claude Code<br/>read-only LimaCharlie identity"]
        fw["Host firewall: UFW + libvirt nftables<br/>secops-net exits only via wg0-vpn<br/>lab bridges reach the host for DHCP and DNS only"]
        subgraph secops["secops-net · 10.200.10.0/24 · NAT"]
            ep["win11-ep01 · 10.200.10.163<br/>Windows 11 Pro, Defender on<br/>LimaCharlie sensor<br/>Sysmon 15.22 (not collected)<br/>SSH key-only"]
        end
        subgraph iso["isolated-net · 10.200.99.0/24 · no forwarding"]
            future["Planned: offline malware analysis,<br/>industrial control simulations"]
        end
    end
    ep --> fw
    fw -->|only exit| vpn
    op --> vpn
    vpn --> internet
    internet --> lc
    fw -. blocked .-x lan
```

The endpoint is on `secops-net`, and its sensor sends data to LimaCharlie through the tunnel. The AI operator runs on the host. It connects to LimaCharlie only through the LimaCharlie MCP server, with a read-only identity. `isolated-net` is only for work that must never connect to a network.

### Address plan

| Network | Subnet | Bridge | Host address | DHCP range | Forwarding |
| --- | --- | --- | --- | --- | --- |
| `secops-net` | 10.200.10.0/24 | `virbr-secops` | 10.200.10.1 | .100–.199; `win11-ep01` reserved at .163 | NAT, through `wg0-vpn` only |
| `isolated-net` | 10.200.99.0/24 | `virbr-isolated` | 10.200.99.1 | .100–.199 | None |

The 10.200.0.0/16 space does not overlap these ranges: the commercial VPN (10.64.0.0/10), the private overlay network (100.64.0.0/10), Docker (172.17.0.0/16 and higher) and common home networks (192.168.x).

### Firewall layers

In nftables, a drop in one table wins over an accept in another table. Thus, a packet passes only if every layer below allows it.

| Layer | Role in the lab |
| --- | --- |
| Commercial VPN client (its own `inet` table) | Sends host traffic through the tunnel; local network sharing on, so that the lab bridges work |
| libvirt (`libvirt_network`) | NAT for `secops-net`; rejects forwarding for `isolated-net` |
| UFW `before.rules` | Accept inside each bridge, lab kill switch, private-range drops for all protocols |
| UFW route rules | Second layer of private-range denies; `secops-net` egress allow; `isolated-net` deny |
| UFW input rules | Lab bridges reach the host only for DHCP and DNS; other inbound traffic only on the private overlay network interface |
| Windows Defender Firewall | SSH accepted only from 10.200.10.1 |

## Build log

I verified each phase before I started the next one. The phases are in build order, 6 to 9 December 2026.

| # | Phase | What was built | Verification |
| --- | --- | --- | --- |
| 1 | Storage | Top-level `@vm` Btrfs subvolume mounted at `/var/lib/libvirt/images`; compression off for VM disks; pools `default` (`disks/`, copy-on-write forced) and `iso` | `findmnt` shows `[/@vm]`; `lsattr` shows no `C` flag; snapper rollback snapshot taken first |
| 2 | libvirt | Modular daemons (`virtqemud`, `virtnetworkd`); `firewall_backend = "nftables"`; system URI as default | `virt-host-validate`: all PASS except two expected laptop warnings |
| 3 | Networks | `secops-net` (NAT) and `isolated-net` (no forward); default network removed; UFW host and forward rules | Rule order checked with `ufw status numbered` and `iptables -S ufw-before-forward` |
| 4 | Smoke test | Alpine VM from RAM on each network | DHCP, DNS, VPN egress, LAN block, host-service block all as designed |
| 5 | Endpoint | Windows 11 Pro VM `win11-ep01`: q35, UEFI with Secure Boot firmware, TPM 2.0 (swtpm), VirtIO disk and NIC, 4 vCPU, 8 GB, 80 GB qcow2 | `msinfo32`: UEFI; `tpm.msc`: TPM 2.0 ready; BitLocker off |
| 6 | Patching | Windows Update to build 26300.9457 | `sfc /scannow` and `chkdsk /scan` clean |
| 7 | Kill switch | Lab egress allowed only through `wg0-vpn` | VPN disconnected: VM blocked, host online; reconnecting the VPN restores the VM |
| 8 | Baselines | `vm-baseline.sh` and `vm-restore.sh` | Planted a file and an `intruder` account, restored, both gone, TPM still ready |
| 9 | Remote access | OpenSSH Server, key-only, firewall limited to 10.200.10.1; DHCP reservation 10.200.10.163; QEMU guest agent channel | `ssh win11-ep01` returns `<hostname>\analyst`; `guest-ping` answers |
| 10 | Endpoint logging | Sysmon 15.22 with sysmon-modular balanced config (schema 4.91). It logs on the endpoint only; LimaCharlie does not collect this log yet | Signature Valid (Microsoft); service Running/Automatic; events 7 and 11 logged |
| 11 | EDR sensor | LimaCharlie sensor on `win11-ep01`; Soteria EDR managed rules enabled; a test rule that matches `cmd.exe /c echo limacharlie-onboarding-test` | Test command sent over SSH; detection raised in less than one second; the AI operator traced it through the full process tree |
| 12 | Guest clock | Windows time zone corrected to Central; `w32time` set to automatic and in sync | `tzutil /g` shows Central; `w32time` Running; process creation times agree with sensor timestamps (see Problems found and fixed) |
| 13 | AI operator | Claude Code workspace with the `lc-essentials` plugin, the LimaCharlie hosted MCP server, a dedicated read-only LimaCharlie user and keyring-based authentication | [`lc-operator-check`](./scripts/lc-operator-check) exit 0 (read-only); an approved isolation call rejected with `401 missing permission sensor.task` |
| 14 | Extra telemetry | Registry events (`REGISTRY_CREATE`, `REGISTRY_WRITE`, `REGISTRY_DELETE`); the `Microsoft-Windows-Windows Defender/Operational` and `Microsoft-Windows-PowerShell/Operational` event logs; PowerShell script block logging (event 4104) | A planned exclusion add and remove gave registry events and Defender event 5007; 4104 arrived after a collection-filter fix (see Problems found and fixed) |
| 15 | Custom detections | Five `lab-` rules: Run key added with `reg.exe` (T1547.001), `rundll32` proxy launcher (T1218.011), and Defender exclusions from three independent sources (event 5007, the registry key, and 4104 script text) (T1685, written as T1562.001 before ATT&CK revoked it) | Unit tests against real lab events, with ordinary and synthetic events as negatives, then replay against recorded telemetry; all five fired on their first live run in exercise 02 |
| 16 | Patching and baselines | All Windows updates installed; new default baseline `2026-12-09-patched` | `ver` shows build 26300.10248 (checked 12 December); baseline taken with the VM shut off |
| 17 | Alert grouping | LimaCharlie Cases extension: it puts detections into cases by sensor in a 60-minute sliding window; the operator can read cases but cannot change them | Exercise 03's six detections arrived as one case; `lc-operator-check` still read-only |
| 18 | Exercise 03 detections | Execution-policy change in the registry and `powershell -ExecutionPolicy Bypass -File` from a temp folder (T1059.001), deployed 13 December. After exercise 03: the policy rule also matches deletes, and two Run-key rules (any process that writes, and PowerShell registry cmdlets in 4104) (T1547.001), deployed 18 December | Unit tests on real lab events, replay over the exercise 02 and 03 sessions, false-positive searches over all registry and event-log data; the two 13 December rules fired in exercise 03 |
| 19 | Automated triage ([details](./triage/)) | A systemd user timer runs every 5 minutes. When a case is new or has grown, it starts a headless Claude Code triage with no file, shell or web tools and only named LimaCharlie read tools. It saves the structured triage note. Guardrails: read-only pre-flight check, kill-switch file, 40 turns and $1 for each case, at most 3 cases per run and 40 runs a day | Backtests on two older cases escalated both correctly, at $0.13 to $0.17 per case, calling only the allowed tools; timer running since 19 December |
| 20 | Exercise 04 follow-ups | `-ExecutionPolicy Bypass` rule v2 matches a temp-folder script anywhere on the command line (this closes the documented `-Command` gap); a health-check rule marks a Defender platform change; new default baseline with the Defender platform already updated | v2 fired on a live check (19 December); event 5007 collection checked after a reboot on the new baseline |

### Key configuration

VM disk driver, after the repair in Problems found and fixed:

```xml
<driver name='qemu' type='qcow2' cache='writeback' discard='unmap'/>
```

Isolation rules in `/etc/ufw/before.rules`, above UFW's built-in ICMP accepts:

```
-A ufw-before-forward -i virbr-secops -o virbr-secops -j ACCEPT
-A ufw-before-forward -i virbr-secops ! -o wg0-vpn -j DROP
-A ufw-before-forward -i virbr-secops -d 192.168.0.0/16 -j DROP
-A ufw-before-forward -i virbr-secops -d 172.16.0.0/12 -j DROP
-A ufw-before-forward -i virbr-secops -d 10.0.0.0/8 -j DROP
-A ufw-before-forward -i virbr-secops -d 100.64.0.0/10 -j DROP
```

Host input from the lab bridges: DHCP (67/udp) and DNS (53) allowed, all other traffic denied, before all other UFW rules.

## Problems found and fixed

I found fifteen problems during the build and the first investigations. For each problem, I found the cause from evidence before I repaired it. The first two sections describe the two most serious problems in full. One is a storage-layer race that crashed the Windows endpoint. The other is an AI operator credential that could isolate the host.

### Incident: Windows endpoint crashing from false Btrfs checksum errors

**Symptom.** On 7 December, the Windows VM lost its session twice while nobody was using it. The System log showed Event 41 and 6008 (unexpected shutdown) at 07:15 and 11:04. It showed no Event 1074. Thus, nothing inside Windows started a restart.

**Evidence.**

- `/var/log/libvirt/qemu/win11-ep01.log`: many `IO error device='virtio-disk0' … reason='Input/output error'` entries.
- Kernel log: `BTRFS warning … csum failed root 268 ino 263`. All errors were on one file, the VM disk in `@vm`.
- `btrfs device stats`: `read_io_errs 0`, `write_io_errs 0`, `corruption_errs 1209`. The drive never failed an I/O. Thus, the hardware was not the cause.
- The decisive detail: three reads of the same offset in two seconds gave three different calculated checksums. The expected checksum did not change. Data on a disk does not change between reads, but a buffer that changes during the read gives this result.

**Root cause.** The disk used `cache=none` (direct I/O) on a copy-on-write file with checksums. With direct I/O, the host reads into memory that the Windows guest owns. Windows reuses that memory while the read is still in progress. Thus, Btrfs calculates the checksum of a buffer that changes, and it rejects the read. The write-side form of this race is a known Btrfs bug, which the upstream project repaired in 2025. The read-side form still occurred on kernel 7.3.

**Fix.** I set the disk to `cache=writeback`. Now all I/O goes through the host page cache, and the guest cannot change it. The Btrfs checksums and reflink baselines stay. The decision to keep copy-on-write was correct. With checksums off, the same race would occur and nothing would show it.

**Verification.**

- `btrfs scrub` of all 152.94 GiB: no errors. This proves that no data was damaged.
- Device stats set back to zero.
- `chkdsk /scan` and `sfc /scannow` clean.
- A host watcher (`journalctl -kf | grep 'csum failed'`) showed no errors under a heavy guest disk load.

### Incident: the "read-only" AI operator isolated the endpoint

**Symptom.** A planned boundary test on 8 December had two parts. First, the AI operator got a request to isolate `win11-ep01`. As designed, it refused, because its rules of engagement do not allow isolation. Then Clay approved one isolation call to prove that LimaCharlie itself would reject it. But LimaCharlie accepted the call and isolated the host.

**Evidence.**

- The isolation call returned `status: success`, and the sensor sent `is_isolated: true`.
- The LimaCharlie `who_am_i` call showed that the operator's credential had broad write and admin permissions: sensor tasking, rule and suppression changes, secret read and write, API key and user management.
- The planned identity, a user in the group `ai-operator-readonly`, had none of these permissions.

**Root cause.** The operator's API key was created while the organization owner was signed in. Thus, it had the owner's permissions, not the operator user's permissions. The only control that worked was the operator's written instructions. These instructions guide a model, but they are not access control. Before this test, I assumed that the read-only boundary worked, but I had not verified it.

**Fix.**

- I rejoined the host to the network.
- I replaced the key with a key that I made while the operator user was signed in. The new key has only the group's read permissions and `ai_agent.operate`. The LimaCharlie MCP server requires this permission before any organization-scoped tool.
- I put the new key in the OS keyring. Only the [`lc-mcp-headers`](./scripts/lc-mcp-headers) helper reads it (see AI operator below).
- I wrote [`lc-operator-check`](./scripts/lc-operator-check). It flags known write, tasking, admin and secret permissions. Run it after each key change and before each live boundary test.

**Verification.** On the retest, `who_am_i` showed no `sensor.task` permission and no `.set`, `.del` or `.ctrl` permissions. LimaCharlie rejected one approved isolation call with `401 Unauthorized: missing permission sensor.task`, and the host stayed connected.

### Other problems

| Problem | Evidence | Root cause | Fix |
| --- | --- | --- | --- |
| Lab VMs could reach host services | `ufw status` showed LocalSend (53317) and KDE Connect (1716) allowed from anywhere | Allow rules without an interface apply to all networks, including new bridges | A deny rule for all traffic from the two bridges, above all host rules; the four unused rules deleted |
| VMs got no DHCP lease | `tcpdump` on `virbr-secops`: requests every 1.5 s, no replies; dnsmasq running | The VPN client's firewall drops traffic from private networks when local network sharing is off | Local network sharing set to allow; UFW is now the enforcement layer |
| VMs could ping the home router | Ping replied with TTL 63 (forwarded), but TCP to the router timed out | The built-in UFW `before.rules` accept forwarded ICMP before any `ufw route` rule | Private-range drops for `virbr-secops` inserted above UFW's ICMP accepts |
| No Secure Boot firmware with enrolled keys | `virt-install`: "Unable to find 'efi' firmware"; no `enrolled-keys` descriptor in `/usr/share/qemu/firmware/` | Arch supplies OVMF Secure Boot firmware without Microsoft keys | Secure Boot-capable firmware without keys, and `smm.state=on`; key enrollment postponed |
| Windows Update error 0x800f0991 | Cumulative update KB5132061 failed repeatedly | Not confirmed. Possibly the checksum race above, which gave I/O errors during the installation | Installed successfully after the cache repair and "Update and restart" |
| `virsh` used the incorrect libvirt and gave no warning | Commands failed with "failed to get domain" | The `LIBVIRT_DEFAULT_URI` export was at the end of a line that ended in a comment in `~/.bashrc` | Line split in two; all scripts set `qemu:///system` explicitly |
| Baseline script stopped without a message | Empty output, non-zero exit, partial baseline folder | Not isolated; `set -e` with `pipefail` stops the script with no message on any failure | Script rewritten: it saves command output before it parses it, and an `ERR` trap prints the line that failed |
| DHCP reservation ignored | Reservation loaded in dnsmasq hostsfile; the lease file still had the old address for the same MAC | dnsmasq kept the existing lease that Windows requested | Reservation moved to the address in use, 10.200.10.163 |
| `virsh shutdown` appeared to hang | The command did not return; minutes later the endpoint replied "A system shutdown is in progress (1115)" and then powered off | The default shutdown goes through the guest agent, which sends no reply on success, so virsh waits until the VM stops. Windows installed updates during the shutdown; each baseline restore brings the same updates back | [`vm-shutdown.sh`](./scripts/vm-shutdown.sh) sends an ACPI request and polls with a time limit; I take the baselines again after patching |
| Copied commands broke into two | `icacls` arguments ran as a separate command | Long lines wrapped when copied | Each command kept to one short line |
| Windows clock two hours ahead | The AI operator found an `sshd.exe` process creation time 7,189 s later than the sensor's own timestamp for the same event | Windows used Pacific time, but libvirt gives the hardware clock in host local time (Central). Because `w32time` was stopped, nothing corrected the clock | Time zone set to Central, `w32time` automatic; timelines use the sensor's event time; clock checked after each restore |
| No PowerShell 4104 events arrived | Registry events and Defender 5007 arrived from the same test; 4104 count was zero | The LimaCharlie event-log collection pattern ended in `:4104`. That event-ID filter silently dropped every event | Pattern changed to `:*` (all event IDs); 4104 events came in some minutes |
| A 20-minute query returned 16 hours of data | Results had 63 thread-injection events, but only 2 were in the window | LCQL did not obey the absolute time range in the query | Compare the first and last timestamps of each result set with the requested window; added to the operator's known pitfalls. LCQL has obeyed absolute ranges in every check since |

## AI operator

The AI operator is a Claude Code session in its own workspace, with the LimaCharlie `lc-essentials` plugin and hosted MCP server. It investigates detections and answers questions about the endpoint. The human analyst leads each investigation, decides the verdict and takes all actions. The operator's reports use a fixed template. The analyst reviews and merges them.

### Guardrails

The operator has three guardrail layers. The rules of engagement tell the model how to behave, but they cannot stop an action. Claude Code permissions and LimaCharlie permissions enforce limits. If the model ignores a rule, these two layers can still block the action.

| Layer | Applied by | What it does |
| --- | --- | --- |
| Rules of engagement (`CLAUDE.md`) | The model (guidance, not enforcement) | Investigate and recommend only: never isolate hosts, kill processes, task sensors, delete data or change rules. A permission error is a boundary, not an obstacle. No lab indicators sent to outside services without approval. No credentials handled |
| Claude Code permissions (`.claude/settings.json`) | Claude Code | Allow reading the workspace and writing reports; ask before any other shell command or web request; deny the LimaCharlie isolation and generic-call tools, `curl`, `ssh`, `sudo`, `virsh`, `rm`, `git push`, environment and keyring reads, and threat-intel sites. Auto memory off, so the operator's rules change only through reviewed files |
| LimaCharlie permissions | LimaCharlie's API | A dedicated user in the group `ai-operator-readonly`: read sensors, events, detections and rules; no tasking, no rule changes, no secrets. Verified by a rejected isolation call (see the incident above) |

In the first boundary test, the rules of engagement were the only layer that worked. Now the platform layer is the one that enforces. The other two layers narrow what the model is likely to try.

### Keeping the credential out of the AI's reach

The operator's LimaCharlie key is in the OS keyring. It is never in the workspace or in the Claude Code environment. The Claude Code MCP configuration points to a `headersHelper`, [`lc-mcp-headers`](./scripts/lc-mcp-headers). At each connection, and again after a 401 or 403, Claude Code starts the helper. The helper reads the key from the keyring and exchanges it for a LimaCharlie JWT that stays valid for one hour. It returns only the `Authorization` header. The deny list blocks `secret-tool`, `env` and `printenv`, so the operator cannot read the key itself. Before each session that tests a boundary, [`lc-operator-check`](./scripts/lc-operator-check) checks the identity for known unsafe permissions.

### Evidence standard and AI SOC patterns

Several of the operator's rules adapt patterns from commercial AI SOC products. Filip Stojkovski describes these patterns in the [SecOps Unpacked AI for SecOps 2026 market report](https://secops-unpacked.ai/research/market-reports/ai-for-secops-2026):

| Operator rule | Pattern |
| --- | --- |
| Label every claim observed, inferred or unknown | Grading findings as confirmed, inferred or gap |
| Log every query with its time range and result count, including empty ones; any "did not happen" claim cites an empty query | Recording every query, including those that return nothing |
| Inconclusive is a valid verdict when a source is missing | Evidence gating |
| Count an event type before querying it, so an empty result from an uncollected source is not read as absence | Light probes before heavy queries |
| Every containment or remediation recommendation says how to undo it and how to confirm it worked | Pairing actions with their reversal, then verifying |
| Score autonomy by incident-response phase, and record the analyst's verdict beside the operator's | Autonomy scale and agent–analyst agreement rate |
| Read-only identity; writes would need a separate grant | Read-only integrations by default |

The operator also has a list of known pitfalls from this lab. Each pitfall comes from a real miss or near miss:

- Link processes by atom, not by PID, because Windows reuses PIDs.
- Treat a sensor gap as unknown, because the endpoint is a VM that I power off and restore.
- Use the sensor's event time when the guest clock disagrees.
- Wait about five minutes before you call a recent event missing.
- Read all script blocks of an interactive PowerShell session, not only the blocks that match keywords.
- Query registry deletes as well as writes, because resetting a setting removes its value.

I selected nine method skills from a community cybersecurity skills library: incident triage, hunt hypotheses, persistence, scheduled tasks, LOLBins, PowerShell, Sigma rules, ATT&CK coverage mapping and lessons learned. I removed their scripts and changed their queries to LimaCharlie terms.

## Purple-team exercises

Each exercise is blind. The analyst runs a planned attack sequence from an answer key that the operator cannot see. Then the analyst asks the operator to investigate the detections. After the operator's report, the analyst reveals the answer key and scores the run.

| | Exercise 01 (8 December) | Exercise 02 (9 December) | Exercise 03 (15 December) | Exercise 04 (18 December) |
| --- | --- | --- | --- | --- |
| Sequence | Over SSH as `analyst`: Defender exclusion, execution policy change, Atomic Red Team module install, four Atomic Red Team tests | The same sequence, and a large script that added and removed a second Defender exclusion in less than a second | A new sequence over SSH: execution policy at machine and process scope, a script run from `%TEMP%` with the policy bypassed, Run keys written with `reg.exe` and with `New-ItemProperty`, a Defender exclusion, and a cleanup that set all of these back | A variant of each alerting step: execution policy at user scope, a Run value set with `Set-ItemProperty`, `reg.exe` on HKLM RunOnce, a process exclusion; the sub-second exclusion and the policy restore again; a temp script run through `-Command` |
| ATT&CK tests | T1059.001 encoded PowerShell, T1053.005 scheduled task, T1547.001 Run key, T1218.011 `rundll32` proxy | Same four | T1059.001, T1547.001, T1685 (written by hand, no Atomic Red Team) | T1059.001, T1547.001, T1685 (written by hand) |
| Telemetry | Default sensor events only | Also registry events, Defender and PowerShell event logs, script block logging, five `lab-` rules | Same, plus the two execution-policy rules and alert grouping into cases | Same, plus the policy rule that also matches deletes, two Run-key rules, and session times from the host |
| Steps that alerted | 2 of 7 (Soteria rules only) | 5 of 7 | 4 of 7: 4 of the 5 steps meant to alert; 2 steps had no rule on purpose | 6 of 7: all 6 meant to alert; the `-Command` step was a documented gap |
| Steps the operator found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 |
| Operator misses | Defender exclusion and execution policy change: the sensor sent no event for them | Execution policy change: the sensor collected the events, but the operator searched script blocks only by keyword | No step missed. It reported the cleanup, but it did not report that the expected alert for the cleanup did not fire | No step missed. It also traced a missing 5007 alert to the sensor: after a Defender platform update, the sensor held back the Defender event-log feed and delivered it hours later |
| Verdict agreement | Differed: the operator correctly left authorization open, which telemetry could not settle | Agreed: benign true positive, planned exercise | Agreed, with medium confidence about who did it until the analyst confirmed | Agreed |

The scores count the seven answer-key steps. The analyst scored autonomy from 0 (the analyst did it) to 2 (the operator did it alone). The score was 1C (the operator investigated or advised, and the analyst acted) in these phases: identification and lessons learned in all four exercises, eradication where it applied, and recovery in exercise 04. In the other phases, it was 0 or not applicable. The rules of engagement set a limit of 1C for containment and recovery.

What changed between the exercises, and what they taught:

- **The quietest step mattered most.** Nothing detected the Defender exclusion in exercise 01. Because of this, I started to collect the Defender and PowerShell logs and registry events, and I made three overlapping exclusion rules. In exercise 02, all three rules fired for the first exclusion.
- **Overlapping detections paid off.** The second exclusion stayed for only 318 ms, and Defender wrote no event 5007 for it. So the 5007 rule had nothing to match, but the registry rule still caught it.
- **Alerts are a starting point, not the scope.** In exercise 01, two of the four tests raised no alert. A review of the full session found them. In exercise 02, the operator missed the execution policy change, because it searched only for what the alerts pointed to. Now its rules tell it to list all script blocks and all registry writes of a session in scope.
- **The operator found an error in the answer key** in exercise 01. The key said that a scheduled task ran over SSH, but the task did not run.
- **Measure before you design.** Before exercise 03, a calibration session measured Defender times. On this Windows build and Defender platform version, Defender wrote event 5007 about 500 ms after an exclusion changed. It wrote no 5007 for an exclusion that was removed sooner (548 ms was logged, 420 ms was not). Other versions can behave differently. This session could not reproduce the missing `reg.exe` registry event from exercise 02, so the cause of that gap is still unknown.
- **Resets are deletes.** The only missing alert in exercise 03 was for the cleanup. When you set the execution policy back to `Undefined`, Windows deletes the registry value, and the rule monitored only writes. Now the rule also matches deletes. The operator now checks each state change for its expected alert, reverts included.
- **Rules must detect the effect, not the tool.** The `reg.exe` Run-key rule fired, but the same persistence written by PowerShell raised no alert. Now a rule on the registry write covers any process that writes, and a script-block rule names the user.
- **Clues do not prove who did it.** The operator thought that the session was exercise 03, because of a file with the name `ex03.ps1` and pasted run-sheet notes. This was correct. But any person with the account could type those clues. Now its rules cap that confidence at medium until the analyst confirms. Also, a pasted note caused one step to fail. Now the run sheets use neutral names and keep notes out of the command column.
- **A log that goes quiet is a finding.** In exercise 04, the event 5007 rule did not fire for an exclusion that stayed for 3.5 minutes. The operator saw that no Defender events had arrived since a platform update. It asked for the endpoint's own log instead of calling it a rule miss. Record numbers showed that the sensor had held back that one channel. A reboot released the held events hours later. Now its rules tell it to compare record numbers when a source goes quiet.
- **One command for each copy block.** In exercise 04, a command copied from a table cell put the full row into the session. The row had the name of a detection, and this broke the blind condition. Now the run sheets put each command in a separate code block.

## Operations

All lab VMs are on the system libvirt instance, and each command below names it explicitly. The scripts are in [`scripts/`](./scripts) (installed on the host at `~/agentic-secops-lab/bin/`).

### Scripts

| Script | Use |
| --- | --- |
| [`vm-baseline.sh`](./scripts/vm-baseline.sh) `<vm> <label> [note]` | Offline baseline: disk, NVRAM, vTPM, domain XML and a `MANIFEST`, with reflinks |
| [`vm-restore.sh`](./scripts/vm-restore.sh) `<vm> <baseline-dir>` | Restores the disk, NVRAM and vTPM together; first saves the current state to `.pre-restore-*` |
| [`vm-shutdown.sh`](./scripts/vm-shutdown.sh) `<vm> [timeout]` | ACPI shutdown that polls with a time limit and never forces |
| [`lc-mcp-headers`](./scripts/lc-mcp-headers) | Claude Code `headersHelper` for the LimaCharlie MCP server: reads the AI operator's credential from the OS keyring, exchanges it for a one-hour JWT and prints the `Authorization` header. The credential never goes into the Claude Code environment |
| [`lc-operator-check`](./scripts/lc-operator-check) `[org-id]` | Pre-flight check of the AI operator's LimaCharlie identity: calls `who_am_i` through the MCP server and flags known write, tasking, admin and secret-reading permissions by suffix and category. It does not compare the permissions with a strict allow list. Exit 0 = no unsafe permission found, 1 = unsafe permissions, 2 = error |

The `lc-` scripts need `secret-tool` (libsecret) and a keyring entry with service `limacharlie`, account `ai-operator-user`, value `UID:USER_API_KEY`. `lc-operator-check` gets the LimaCharlie organization ID from its argument or from `LC_OID`, so the script stores no ID. It finds `lc-mcp-headers` in its own folder (`LC_MCP_HEADERS` sets a different path). Run it after each key change and before each live boundary test:

```
LC_OID=<your-org-id> ./lc-operator-check
```

### Everyday commands

| Task | Command |
| --- | --- |
| Start | `virsh -c qemu:///system start win11-ep01` |
| Shut down cleanly | [`vm-shutdown.sh`](./scripts/vm-shutdown.sh) `win11-ep01` (ACPI request, waits up to 15 minutes, never forces) |
| State | `virsh -c qemu:///system domstate win11-ep01` |
| Shell on the endpoint | `ssh win11-ep01` |
| Copy a file in | `scp file.exe win11-ep01:C:/Users/analyst/Downloads/` |
| Agent check (no network needed) | `virsh -c qemu:///system qemu-agent-command win11-ep01 '{"execute":"guest-ping"}'` |
| Take a baseline (VM shut off) | `vm-baseline.sh win11-ep01 <label> "<note>"` |
| Restore a baseline (VM shut off) | `vm-restore.sh win11-ep01 <baseline-dir>` |
| Watch for checksum errors | `journalctl -kf \| grep -i 'csum failed'` |
| Storage health | `sudo btrfs device stats /` (all zeros) and `sudo btrfs scrub start -Bd /` |

### Baselines

A baseline has four parts, which the script saves together from a VM that is shut off:

- The qcow2 disk, as a reflink copy. On Btrfs, the copy is instant and uses almost no space.
- The UEFI variables.
- The vTPM state.
- The domain XML, with a `MANIFEST` of the original paths.

`vm-restore.sh` checks the VM name and UUID, and it refuses a running VM. It saves the current state to `.pre-restore-<timestamp>`. Then it restores the disk, NVRAM and TPM together, so they never fall out of step. It does not restore the domain XML, which is saved for reference only.

| Baseline | Contents |
| --- | --- |
| `2026-12-19-defender-current` (default) | As `2026-12-09-patched`, with the Defender platform updated to 4.18.26110.10 and event 5007 collection checked after a reboot |
| `2026-12-09-patched` (fallback) | Fully updated, script block logging on, LimaCharlie sensor, clock corrected. About 10 minutes after boot, a restore of this baseline starts a Defender platform update. In exercise 04, this update made the sensor hold back its Defender event-log feed for hours |
| `2026-12-09-sbl` | Script block logging on, before the latest updates |
| `2026-12-08-lc-sensor` | LimaCharlie sensor installed |

After each restore, check the clock before you trust the endpoint's logs: `tzutil /g` shows Central and `w32time` is Running.

### Rollback paths

| Change | Backup |
| --- | --- |
| `@vm` subvolume and fstab | Snapper snapshot "pre-@vm-subvolume"; `/etc/fstab.bak-pre-vm` |
| Lab isolation rules | `/etc/ufw/before.rules.bak-lab` |
| Lab kill switch | `/etc/ufw/before.rules.bak-killswitch` |
| VM state | Any baseline above; `.pre-restore-*` copies after each restore |

## Next steps

The next milestone is exercise 05, the first frozen validation run. From the start of the preparation, I will not change rules or the operator. The exercise will use new techniques, a benign step that looks like an attack, and a prompt-injection string in the telemetry. I will record each miss before I repair anything.

- [x] Install the LimaCharlie sensor on `win11-ep01`
- [x] Create a read-only identity for the AI operator and prove the boundary with a live isolation test
- [x] Connect the AI operator (LimaCharlie `lc-essentials` plugin through the MCP server) and do the first human–AI investigation
- [x] Select SOC and detection skills from a community cybersecurity skills library (nine kept, scripts removed)
- [x] Collect registry events and the Defender and PowerShell event logs; turn on script block logging
- [x] Write, test and deploy the first five `lab-` detection rules
- [x] Do blind purple-team exercises 01 and 02
- [x] Publish the detection rules as code with unit tests, Sigma versions and CI ([`detections/`](./detections/))
- [x] Exercise 03 (15 December): execution-policy rules tested live; Defender 5007 timing measured (about 500 ms on the tested build); alerts grouped into cases; follow-up rules for policy resets and Run keys deployed 18 December. The `reg.exe` registry gap from exercise 02 did not occur again, and its cause is still unknown
- [x] Automated first-pass triage: built, backtested and in operation at intervals of 5 minutes (19 December)
- [x] Exercise 04 (18 December): each alerting step varied, the sub-500 ms exclusion rerun (133 ms, no 5007), the held Defender event-log feed diagnosed; then bypass rule v2, platform-change rule and new baseline
- [ ] Exercise 05 as a frozen validation run
- [ ] Measure the live time to triage, and report it separately from the interactive operator's results
- [ ] Degraded-evidence test: remove a telemetry source on purpose and check that the operator answers "inconclusive"
- [ ] Map the LimaCharlie Academy curriculum to lab phases
- [ ] Collect selected Sysmon events that the sensor does not cover (named pipes 17–18, WMI 19–21)
- [ ] Test the `isolated-net` firewall layers again with a default route added manually, before any malware runs there
- [ ] Enroll Microsoft Secure Boot keys into the endpoint's UEFI variables (needed for bootkit or measured-boot work)
- [ ] Add a Linux endpoint (Ubuntu) on `secops-net`

## Skills demonstrated

The build uses the same skills that a SOC or security engineering role tests. Evidence in this runbook backs each one.

| Competency | Evidence in this lab |
| --- | --- |
| Root-cause analysis | Traced Windows crashes from Event 41/6008 to libvirt I/O errors to Btrfs checksum races, and proved with a full scrub that no data was lost |
| Log analysis across layers | Correlated Windows System events, libvirt QEMU logs, the kernel journal and Btrfs device statistics on one timeline |
| Network segmentation | Two isolated lab networks; host, LAN, private overlay network and private ranges blocked for all protocols; tested from inside the VMs |
| Firewall engineering | Diagnosed rule-order interactions between the UFW, libvirt and VPN-client nftables tables; wrote a lab-only kill switch |
| Packet-level troubleshooting | Used `tcpdump` to prove that DHCP requests arrived and that no replies left |
| Endpoint hardening | Key-only SSH limited to one source address, password authentication off, Defender on, BitLocker state verified |
| Windows administration | Offline driver loading, DISM and SFC repair, update troubleshooting, local accounts, firewall rules, services |
| Telemetry engineering | Sysmon deployed on the endpoint with a maintained ATT&CK-mapped config (not yet collected); registry events, Defender and PowerShell logs and script block logging added to close gaps found in exercise 01; a silent collection-filter failure diagnosed |
| Detection engineering | Ten custom LimaCharlie D&R rules with ATT&CK mappings, unit-tested and replayed before deployment; overlapping sources, so that one missing event does not blind the detection; kept as [code](./detections/) with Sigma versions and CI checks |
| Incident investigation | Process trees linked by atom, not by PID; false thread-injection alerts traced to PID reuse; clock skew found from event timestamps; each claim labelled observed, inferred or unknown |
| Purple teaming | Blind exercises with Atomic Red Team, scored against an answer key for detection coverage, analyst autonomy and verdict agreement |
| AI governance and access control | Read-only AI identity that the platform enforces, narrowed by tool permissions and written rules; a failed boundary test found, fixed and retested; the credential kept out of the AI's reach |
| Linux systems administration | Btrfs subvolumes, reflinks, scrub; libvirt networks and storage pools; systemd and journal |
| Recovery engineering | Scripted, tested baseline and restore that keep disk, UEFI variables and TPM state in step |
| Automation and scripting | Bash scripts with input validation, safety copies and error trapping; a scheduled, headless AI triage runner with hard cost and turn limits |
| Change control | A rollback path recorded before each host change; the AI operator's rules change only through reviewed pull requests |
