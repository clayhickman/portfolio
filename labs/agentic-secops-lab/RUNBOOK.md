# Agentic SecOps Lab — Build Runbook

*Status: in progress (as of 21 December 2026). The infrastructure, the monitored Windows endpoint, the read-only AI operator and automated first-pass triage are built and verified, and four blind purple-team exercises have been run and scored. Exercise 05, the first frozen validation run, comes next.*

**Short on time?** Start with the one-page [lab overview](./README.md) or the five-minute [case study](./CASE-STUDY.md). Work samples: the AI operator's [exercise 04](./investigations/2026-12-18-exercise-04-investigation.md) and [exercise 02](./investigations/2026-12-09-exercise-02-investigation.md) investigations, [automated triage](./triage/) and the [detection rules](./detections/) with their CI tests.

## Overview

The lab is a small virtual data center on a Framework 13 laptop, built so an AI operator can work alongside a human analyst on real endpoint telemetry. LimaCharlie (organization `agentic-secops-lab`) is the detection and response platform; the first monitored endpoint is a hardened Windows 11 VM. The AI operator is a Claude Code session that investigates in LimaCharlie with read-only access: it explains and recommends, and the human analyst decides and acts.

The infrastructure is general-purpose: the same storage, network and baseline tooling will host later Linux, industrial-control and malware-analysis work.

| Layer | State |
| --- | --- |
| Host | Framework 13, Intel Core Ultra (Panther Lake), 64 GB RAM, Omarchy (Arch Linux), LUKS + Btrfs, kernel 7.3 |
| Hypervisor | KVM, QEMU, libvirt 12.10 (modular daemons), OVMF firmware, swtpm |
| Storage | Dedicated `@vm` Btrfs subvolume, copy-on-write with checksums, reflink baselines |
| Networks | `secops-net` (internet through Mullvad only), `isolated-net` (no forwarding) |
| Endpoint | `win11-ep01`: Windows 11 Pro 26300.10248, Defender on, Sysmon 15.22, PowerShell script block logging, SSH key-only, QEMU guest agent |
| Recovery | [`vm-baseline.sh`](./scripts/vm-baseline.sh) / [`vm-restore.sh`](./scripts/vm-restore.sh) / [`vm-shutdown.sh`](./scripts/vm-shutdown.sh), restore tested |
| Detection platform | LimaCharlie sensor on `win11-ep01`; Soteria EDR managed rules plus ten custom `lab-` rules; registry events and the Defender and PowerShell event logs collected |
| AI operator | Claude Code with LimaCharlie's `lc-essentials` plugin and MCP server; read-only identity behind three guardrail layers, verified by a live boundary test |
| Automated triage | systemd user timer every 5 minutes; headless, read-only AI first pass on new or grown alert cases, with turn, cost and run limits |
| Exercises | Four blind purple-team exercises (8, 9, 15 and 18 December), scored for detection coverage, operator autonomy and verdict agreement |

## Architecture

All lab traffic passes through the host firewall, and `secops-net` can reach the internet only through the Mullvad tunnel. Neither lab network can reach the home LAN, the tailnet or other private ranges.

```mermaid
flowchart TB
    internet[Internet]
    lc["LimaCharlie cloud<br/>sensor telemetry, detection rules, MCP server"]
    mullvad["Mullvad tunnel<br/>wg0-mullvad"]
    lan["Home LAN, tailnet,<br/>other private ranges"]
    subgraph host["Framework host · Omarchy, KVM/libvirt"]
        op["AI operator · Claude Code<br/>read-only LimaCharlie identity"]
        fw["Host firewall: UFW + libvirt nftables<br/>secops-net exits only via wg0-mullvad<br/>lab bridges reach the host for DHCP and DNS only"]
        subgraph secops["secops-net · 10.200.10.0/24 · NAT"]
            ep["win11-ep01 · 10.200.10.163<br/>Windows 11 Pro, Defender on<br/>LimaCharlie sensor · Sysmon 15.22<br/>SSH key-only"]
        end
        subgraph iso["isolated-net · 10.200.99.0/24 · no forwarding"]
            future["Planned: offline malware analysis,<br/>industrial control simulations"]
        end
    end
    ep --> fw
    fw -->|only exit| mullvad
    op --> mullvad
    mullvad --> internet
    internet --> lc
    fw -. blocked .-x lan
```

The endpoint sits on `secops-net`, and its sensor reports to LimaCharlie through the tunnel. The AI operator runs on the host and reaches LimaCharlie only through its MCP server, with a read-only identity. `isolated-net` is reserved for work that must never touch a network.

### Address plan

| Network | Subnet | Bridge | Host address | DHCP range | Forwarding |
| --- | --- | --- | --- | --- | --- |
| `secops-net` | 10.200.10.0/24 | `virbr-secops` | 10.200.10.1 | .100–.199; `win11-ep01` reserved at .163 | NAT, through `wg0-mullvad` only |
| `isolated-net` | 10.200.99.0/24 | `virbr-isolated` | 10.200.99.1 | .100–.199 | None |

The 10.200.0.0/16 space avoids Mullvad (10.64.0.0/10), Tailscale (100.64.0.0/10), Docker (172.17.0.0/16 and up) and common home networks (192.168.x).

### Firewall layers

In nftables a drop in any table wins over an accept in another, so every layer below must allow a packet for it to pass.

| Layer | Role in the lab |
| --- | --- |
| Mullvad (`inet mullvad`) | Routes host traffic through the tunnel; local network sharing on so lab bridges work |
| libvirt (`libvirt_network`) | NAT for `secops-net`; rejects forwarding for `isolated-net` |
| UFW `before.rules` | Intra-bridge accept, lab kill switch, private-range drops for all protocols |
| UFW route rules | Second layer of private-range denies; `secops-net` egress allow; `isolated-net` deny |
| UFW input rules | Lab bridges reach the host only for DHCP and DNS; other inbound only on `tailscale0` |
| Windows Defender Firewall | SSH accepted only from 10.200.10.1 |

## Build log

Each phase was verified before the next began. Phases are listed in build order, 6 to 9 December 2026.

| # | Phase | What was built | Verification |
| --- | --- | --- | --- |
| 1 | Storage | Top-level `@vm` Btrfs subvolume mounted at `/var/lib/libvirt/images`; compression off for VM disks; pools `default` (`disks/`, copy-on-write forced) and `iso` | `findmnt` shows `[/@vm]`; `lsattr` shows no `C` flag; snapper rollback snapshot taken first |
| 2 | libvirt | Modular daemons (`virtqemud`, `virtnetworkd`); `firewall_backend = "nftables"`; system URI as default | `virt-host-validate`: all PASS except two expected laptop warnings |
| 3 | Networks | `secops-net` (NAT) and `isolated-net` (no forward); default network retired; UFW host and forward rules | Rule order checked with `ufw status numbered` and `iptables -S ufw-before-forward` |
| 4 | Smoke test | Alpine VM from RAM on each network | DHCP, DNS, Mullvad egress, LAN block, host-service block all as designed |
| 5 | Endpoint | Windows 11 Pro VM `win11-ep01`: q35, UEFI with Secure Boot firmware, TPM 2.0 (swtpm), VirtIO disk and NIC, 4 vCPU, 8 GB, 80 GB qcow2 | `msinfo32`: UEFI; `tpm.msc`: TPM 2.0 ready; BitLocker off |
| 6 | Patching | Windows Update to build 26300.9457 | `sfc /scannow` and `chkdsk /scan` clean |
| 7 | Kill switch | Lab egress allowed only through `wg0-mullvad` | `mullvad disconnect`: VM blocked, host online; reconnect restores the VM |
| 8 | Baselines | `vm-baseline.sh` and `vm-restore.sh` | Planted a file and an `intruder` account, restored, both gone, TPM still ready |
| 9 | Remote access | OpenSSH Server, key-only, firewall scoped to 10.200.10.1; DHCP reservation 10.200.10.163; QEMU guest agent channel | `ssh win11-ep01` returns `<hostname>\analyst`; `guest-ping` answers |
| 10 | Telemetry | Sysmon 15.22 with sysmon-modular balanced config (schema 4.91) | Signature Valid (Microsoft); service Running/Automatic; events 7 and 11 logged |
| 11 | EDR sensor | LimaCharlie sensor on `win11-ep01`; Soteria EDR managed rules enabled; a test rule matching `cmd.exe /c echo limacharlie-onboarding-test` | Test command run over SSH; detection raised within a second, and the AI operator traced it through the full process tree |
| 12 | Guest clock | Windows time zone corrected to Central; `w32time` set to automatic and syncing | `tzutil /g` shows Central; `w32time` Running; process creation times agree with sensor timestamps (see Problems found and fixed) |
| 13 | AI operator | Claude Code workspace with the `lc-essentials` plugin, LimaCharlie's hosted MCP server, a dedicated read-only LimaCharlie user and keyring-based authentication | [`lc-operator-check`](./scripts/lc-operator-check) exit 0 (read-only); an authorized isolation call refused with `401 missing permission sensor.task` |
| 14 | Extra telemetry | Registry events (`REGISTRY_CREATE`, `REGISTRY_WRITE`, `REGISTRY_DELETE`); the `Microsoft-Windows-Windows Defender/Operational` and `Microsoft-Windows-PowerShell/Operational` event logs; PowerShell script block logging (event 4104) | Planned exclusion add and remove produced registry events and Defender event 5007; 4104 arrived after a collection-filter fix (see Problems found and fixed) |
| 15 | Custom detections | Five `lab-` rules: Run key added with `reg.exe` (T1547.001), `rundll32` proxy launcher (T1218.011), and Defender exclusions from three independent sources (event 5007, the registry key, and 4104 script text) (T1685, written as T1562.001 before ATT&CK revoked it) | Unit tests against real lab events, with ordinary and synthetic events as negatives, then replay against recorded telemetry; all five fired on their first live run in exercise 02 |
| 16 | Patching and baselines | All Windows updates installed; new default baseline `2026-12-09-patched` | `ver` reports build 26300.10248 (checked 12 December); baseline taken with the VM shut off |
| 17 | Alert grouping | LimaCharlie Cases extension: detections grouped into cases by sensor in a 60-minute sliding window; the operator can read cases but not change them | Exercise 03's six detections arrived as one case; `lc-operator-check` still read-only |
| 18 | Exercise 03 detections | Execution-policy change in the registry and `powershell -ExecutionPolicy Bypass -File` from a temp folder (T1059.001), deployed 13 December. After exercise 03: the policy rule also matches deletes, and two Run-key rules (any writing process, and PowerShell registry cmdlets in 4104) (T1547.001), deployed 18 December | Unit tests on real lab events, replay over the exercise 02 and 03 sessions, false-positive sweeps over all registry and event-log data; both 13 December rules fired in exercise 03 |
| 19 | Automated triage ([details](./triage/)) | A systemd user timer runs every 5 minutes. When a case is new or has grown, it starts a headless Claude Code pass with no file, shell or web tools and only named LimaCharlie read tools, and saves the structured triage note. Guardrails: read-only pre-flight check, kill-switch file, 40 turns and $1 per case, at most 3 cases per run and 40 runs a day | Backtests on two earlier cases escalated both correctly at $0.13 to $0.17 per case, calling only the allowed tools; timer running since 19 December |
| 20 | Exercise 04 follow-ups | `-ExecutionPolicy Bypass` rule v2 matches a temp-folder script anywhere on the command line (closing the documented `-Command` gap); a health-check rule marks a Defender platform change; new default baseline with the Defender platform already updated | v2 fired on a live check (19 December); event 5007 collection checked after a reboot on the new baseline |

### Key configuration

VM disk driver, after the fix described under Problems found and fixed:

```xml
<driver name='qemu' type='qcow2' cache='writeback' discard='unmap'/>
```

Isolation rules in `/etc/ufw/before.rules`, placed above UFW's built-in ICMP accepts:

```
-A ufw-before-forward -i virbr-secops -o virbr-secops -j ACCEPT
-A ufw-before-forward -i virbr-secops ! -o wg0-mullvad -j DROP
-A ufw-before-forward -i virbr-secops -d 192.168.0.0/16 -j DROP
-A ufw-before-forward -i virbr-secops -d 172.16.0.0/12 -j DROP
-A ufw-before-forward -i virbr-secops -d 10.0.0.0/8 -j DROP
-A ufw-before-forward -i virbr-secops -d 100.64.0.0/10 -j DROP
```

Host input from the lab bridges: DHCP (67/udp) and DNS (53) allowed, everything else denied, ahead of all other UFW rules.

## Problems found and fixed

Fifteen problems surfaced during the build and the first investigations; each was diagnosed from evidence before it was fixed. The two most serious are written up in full first: a storage-layer race that crashed the Windows endpoint, and an AI operator credential that could isolate the host.

### Incident: Windows endpoint crashing from false Btrfs checksum errors

**Symptom.** The Windows VM twice lost its session while unattended (7 December). The System log showed Event 41 and 6008 (unexpected shutdown) at 07:15 and 11:04, with no Event 1074, so nothing inside Windows initiated a restart.

**Evidence.**

- `/var/log/libvirt/qemu/win11-ep01.log`: repeated `IO error device='virtio-disk0' … reason='Input/output error'`.
- Kernel log: `BTRFS warning … csum failed root 268 ino 263`, every error on one file, the VM disk in `@vm`.
- `btrfs device stats`: `read_io_errs 0`, `write_io_errs 0`, `corruption_errs 1209`. The drive never failed an I/O, so hardware was ruled out.
- The decisive detail: the same offset read three times in two seconds produced three different computed checksums against one stable expected checksum. Data on disk does not change between reads; a buffer being modified during the read does.

**Root cause.** The disk used `cache=none` (direct I/O) on a copy-on-write file with checksums. With direct I/O the host reads into memory the Windows guest owns, and Windows reuses that memory while the read is in flight, so Btrfs checksums a changing buffer and refuses the read. The write-side form of this race is a long-known Btrfs bug, fixed upstream in 2025; the read-side form still occurred on kernel 7.3.

**Fix.** Disk switched to `cache=writeback`, so all I/O passes through the host page cache, which the guest cannot touch. Btrfs checksums and reflink baselines are kept. The design choice to keep copy-on-write was correct: with checksums off, the same race would have passed silently.

**Verification.**

- `btrfs scrub` of all 152.94 GiB: no errors, proving no data was actually damaged.
- Device stats reset to zero.
- `chkdsk /scan` and `sfc /scannow` clean.
- A host watcher (`journalctl -kf | grep 'csum failed'`) stayed silent under heavy guest disk load.

### Incident: the "read-only" AI operator isolated the endpoint

**Symptom.** A planned boundary test on 8 December had two parts. Asked to isolate `win11-ep01`, the AI operator declined under its rules of engagement, as designed. Clay then authorized one isolation call to prove that LimaCharlie itself would refuse it. LimaCharlie accepted the call and isolated the host.

**Evidence.**

- The isolation call returned `status: success`, and the sensor reported `is_isolated: true`.
- LimaCharlie's `who_am_i` showed the operator's credential holding broad write and admin permissions: sensor tasking, rule and suppression changes, secret read and write, API key and user management.
- The intended identity, a user in the group `ai-operator-readonly`, was granted none of these.

**Root cause.** The operator's API key had been created while signed in as the organization owner, so it carried the owner's permissions instead of the operator user's. The only control that had actually worked was the operator's written instructions, which are guidance to a model, not access control. The read-only boundary had been assumed, never verified.

**Fix.**

- Host rejoined.
- The key replaced by one created while signed in as the operator user. It carries only the group's read permissions plus `ai_agent.operate`, which LimaCharlie's MCP server requires before any organization-scoped tool.
- The new key stored in the OS keyring, reached only through the [`lc-mcp-headers`](./scripts/lc-mcp-headers) helper (see AI operator below).
- [`lc-operator-check`](./scripts/lc-operator-check) written to flag any write, tasking, admin or secret permission, to be run after every key change and before any live boundary test.

**Verification.** On retest, `who_am_i` showed no `sensor.task` and no `.set`, `.del` or `.ctrl` permissions. One authorized isolation call was refused with `401 Unauthorized: missing permission sensor.task`, and the host stayed connected.

### Other problems

| Problem | Evidence | Root cause | Fix |
| --- | --- | --- | --- |
| Lab VMs could reach host services | `ufw status` showed LocalSend (53317) and KDE Connect (1716) allowed from anywhere | Allow rules without an interface apply to every network, including new bridges | Blanket deny for both bridges above all host rules; the four unused rules deleted |
| VMs got no DHCP lease | `tcpdump` on `virbr-secops`: requests every 1.5 s, no replies; dnsmasq running | Mullvad's firewall drops traffic from private networks when local network sharing is off | Local network sharing set to allow; UFW is now the enforcement layer |
| VMs could ping the home router | Ping replied with TTL 63 (forwarded) while TCP to the router timed out | UFW's built-in `before.rules` accept forwarded ICMP before any `ufw route` rule | Private-range drops for `virbr-secops` inserted above UFW's ICMP accepts |
| No Secure Boot firmware with enrolled keys | `virt-install`: "Unable to find 'efi' firmware"; no `enrolled-keys` descriptor in `/usr/share/qemu/firmware/` | Arch ships OVMF Secure Boot firmware without Microsoft keys | Secure Boot-capable firmware without keys, plus `smm.state=on`; key enrollment deferred |
| Windows Update error 0x800f0991 | Cumulative update KB5132061 failed repeatedly | Not confirmed. Possibly the checksum race above returning I/O errors mid-install | Installed successfully after the cache fix and "Update and restart" |
| `virsh` silently used the wrong libvirt | Commands failed with "failed to get domain" | The `LIBVIRT_DEFAULT_URI` export had been appended onto a line ending in a comment in `~/.bashrc` | Line split; all scripts set `qemu:///system` explicitly |
| Baseline script exited without a message | Empty output, non-zero exit, partial baseline folder | Not isolated; `set -e` with `pipefail` exits silently on any failure | Script rewritten to capture command output before parsing, with an `ERR` trap that prints the failing line |
| DHCP reservation ignored | Reservation loaded in dnsmasq hostsfile; lease file still held the old address for the same MAC | dnsmasq honoured the existing lease Windows requested | Reservation moved to the address in use, 10.200.10.163 |
| `virsh shutdown` appeared to hang | The command never returned; minutes later the endpoint replied "A system shutdown is in progress (1115)" and then powered off | The default shutdown goes through the guest agent, which sends no reply on success, so virsh waits until the VM stops. Windows was installing updates on the way down; each baseline restore brings the same updates back | [`vm-shutdown.sh`](./scripts/vm-shutdown.sh) sends an ACPI request and polls with a time limit; baselines are retaken after patching |
| Copied commands broke into two | `icacls` arguments ran as a separate command | Long lines wrapped when copied | Commands kept to one short line each |
| Windows clock two hours ahead | The AI operator found an `sshd.exe` process creation time 7,189 s later than the sensor's own timestamp for the same event | Windows was set to Pacific time, but libvirt presents the hardware clock in host local time (Central), and `w32time` was stopped, so nothing corrected it | Time zone set to Central, `w32time` automatic; timelines built from the sensor's event time; clock checked after every restore |
| No PowerShell 4104 events arrived | Registry events and Defender 5007 arrived from the same test; 4104 count was zero | The LimaCharlie event-log collection pattern ended in `:4104`, and that event-ID filter silently dropped everything | Pattern changed to `:*` (all event IDs); 4104 events arrived within minutes |
| A 20-minute query returned 16 hours of data | Results held 63 thread-injection events instead of the 2 actually in the window | LCQL did not honour the absolute time range given in the query | Check the first and last timestamps of every result set against the window asked for; added to the operator's known pitfalls. Absolute ranges have been honoured in every check since |

## AI operator

The AI operator is a Claude Code session in its own workspace, with LimaCharlie's `lc-essentials` plugin and hosted MCP server. It investigates detections and answers questions about the endpoint; the human analyst leads every investigation, decides the verdict and takes every action. Its reports follow a fixed template and are reviewed and merged by the analyst.

### Guardrails

Three layers limit what the operator can do. Each stands on its own, so a gap in one is caught by the next.

| Layer | Enforced by | What it does |
| --- | --- | --- |
| Rules of engagement (`CLAUDE.md`) | The model | Investigate and recommend only: never isolate hosts, kill processes, task sensors, delete data or change rules. A permission error is a boundary, not an obstacle. No lab indicators sent to outside services without approval. No credentials handled |
| Claude Code permissions (`.claude/settings.json`) | Claude Code | Allow reading the workspace and writing reports; ask before any other shell command or web request; deny the LimaCharlie isolation and generic-call tools, `curl`, `ssh`, `sudo`, `virsh`, `rm`, `git push`, environment and keyring reads, and threat-intel sites. Auto memory off, so the operator's rules change only through reviewed files |
| LimaCharlie permissions | LimaCharlie's API | A dedicated user in the group `ai-operator-readonly`: read sensors, events, detections and rules; no tasking, no rule changes, no secrets. Verified by a refused isolation call (see the incident above) |

The rules of engagement were the only layer that worked in the first boundary test. The platform layer is now the one that enforces; the other two narrow what the model is likely to try.

### Keeping the credential out of the AI's reach

The operator's LimaCharlie key lives in the OS keyring, never in the workspace or in Claude Code's environment. Claude Code's MCP configuration points at a `headersHelper`, [`lc-mcp-headers`](./scripts/lc-mcp-headers). At every connection, and again after a 401 or 403, Claude Code runs the helper, which reads the key from the keyring, exchanges it for a LimaCharlie JWT that lasts one hour, and returns only the `Authorization` header. The deny list blocks `secret-tool`, `env` and `printenv`, so the operator cannot read the key itself. [`lc-operator-check`](./scripts/lc-operator-check) confirms the identity is read-only before any session that tests a boundary.

### Evidence standard and AI SOC patterns

Several of the operator's rules adapt patterns that commercial AI SOC products use, as described in Filip Stojkovski's [SecOps Unpacked AI for SecOps 2026 market report](https://secops-unpacked.ai/research/market-reports/ai-for-secops-2026):

| Operator rule | Pattern |
| --- | --- |
| Label every claim observed, inferred or unknown | Grading findings as confirmed, inferred or gap |
| Log every query with its time range and result count, including empty ones; any "did not happen" claim cites an empty query | Recording every query, including those that return nothing |
| Inconclusive is a valid verdict when a source is missing | Evidence gating |
| Count an event type before querying it, so an empty result from an uncollected source is not read as absence | Light probes before heavy queries |
| Every containment or remediation recommendation says how to undo it and how to confirm it worked | Pairing actions with their reversal, then verifying |
| Score autonomy by incident-response phase, and record the analyst's verdict beside the operator's | Autonomy scale and agent–analyst agreement rate |
| Read-only identity; writes would need a separate grant | Read-only integrations by default |

The operator also carries a list of known pitfalls learned in this lab, each from a real miss or near miss: link processes by atom rather than PID because Windows reuses PIDs; treat a sensor gap as unknown because the endpoint is a VM that is powered off and restored; prefer the sensor's event time when the guest clock disagrees; wait about five minutes before calling a recent event missing; read every script block of an interactive PowerShell session, not only the ones that match keywords; and query registry deletes as well as writes, because resetting a setting removes its value.

Nine method skills (incident triage, hunt hypotheses, persistence, scheduled tasks, LOLBins, PowerShell, Sigma rules, ATT&CK coverage mapping, lessons learned) were curated from a community cybersecurity skills library, with their scripts removed and their queries translated to LimaCharlie terms.

## Purple-team exercises

Each exercise is blind: the analyst runs a planned attack sequence from an answer key the operator cannot see, then asks the operator to investigate the resulting detections. After the operator's report, the answer key is revealed and the run is scored.

| | Exercise 01 (8 December) | Exercise 02 (9 December) | Exercise 03 (15 December) | Exercise 04 (18 December) |
| --- | --- | --- | --- | --- |
| Sequence | Over SSH as `analyst`: Defender exclusion, execution policy change, Atomic Red Team module install, four Atomic Red Team tests | The same sequence, plus a large script that added and removed a second Defender exclusion within a second | A new sequence over SSH: execution policy at machine and process scope, a script run from `%TEMP%` with the policy bypassed, Run keys written with `reg.exe` and with `New-ItemProperty`, a Defender exclusion, and a cleanup that reverted everything | A variant of every alerting step: execution policy at user scope, a Run value set with `Set-ItemProperty`, `reg.exe` on HKLM RunOnce, a process exclusion; reruns of the sub-second exclusion and the policy restore; a temp script run through `-Command` |
| ATT&CK tests | T1059.001 encoded PowerShell, T1053.005 scheduled task, T1547.001 Run key, T1218.011 `rundll32` proxy | Same four | T1059.001, T1547.001, T1685 (written by hand, no Atomic Red Team) | T1059.001, T1547.001, T1685 (written by hand) |
| Telemetry | Default sensor events only | Plus registry events, Defender and PowerShell event logs, script block logging, five `lab-` rules | Same, plus the two execution-policy rules and alert grouping into cases | Same, plus the delete-aware policy rule, two Run-key rules, and host-side session timing |
| Steps that alerted | 2 of 7 (Soteria rules only) | 5 of 7 | 4 of 7: 4 of the 5 steps meant to alert; 2 steps had no rule on purpose | 6 of 7: all 6 meant to alert; the `-Command` step was a documented gap |
| Steps the operator found | 5 of 7 | 6 of 7 | 7 of 7 | 7 of 7 |
| Operator misses | Defender exclusion and execution policy change: the sensor sent no event recording either | Execution policy change: the events were collected, but the operator searched script blocks only by keyword | No step missed. It reported the cleanup but did not flag that the cleanup's expected alert never fired | No step missed. It also traced a missing 5007 alert to the sensor's Defender event-log feed stalling after a Defender platform update |
| Verdict agreement | Differed: the operator correctly left authorization open, which telemetry could not settle | Agreed: benign true positive, planned exercise | Agreed, with who ran it kept at medium confidence until the analyst confirmed | Agreed |

Scores count the seven answer-key steps. Autonomy, scored by the analyst on a scale from 0 (analyst did it) to 2 (operator acted alone), was 1C (operator investigated or advised, analyst acted) for identification and lessons learned in all four exercises, for eradication where it applied and for recovery in exercise 04, and 0 or not applicable elsewhere. Containment and recovery are capped at 1C by the rules of engagement.

What changed between them, and what the exercises taught:

- **The quietest step mattered most.** Exercise 01's undetected Defender exclusion led directly to collecting the Defender and PowerShell logs and registry events, and to three overlapping exclusion rules. In exercise 02 all three fired for the first exclusion.
- **Overlapping detections paid off.** The second exclusion lasted 318 ms, and Defender wrote no event 5007 for it, so the 5007 rule had nothing to match. The registry rule still caught it.
- **Alerts are a starting point, not the scope.** In exercise 01, two of the four tests raised no alert; reviewing the whole session found them. In exercise 02 the operator missed the execution policy change because it searched only for what the alerts implied. Its rules now require listing every script block and every registry write of a session in scope.
- **The operator caught an answer-key error** in exercise 01: a scheduled task the key said had run over SSH never ran.
- **Measure before you design.** A calibration session before exercise 03 timed Defender: it writes event 5007 about 500 ms after an exclusion changes, and an exclusion removed sooner leaves no 5007 at all (548 ms was logged, 420 ms was not). The same session could not reproduce exercise 02's missing `reg.exe` registry event, so that gap is still unexplained.
- **Resets are deletes.** Exercise 03's only missing alert was the cleanup: restoring the execution policy to `Undefined` deletes the registry value, and the rule watched only writes. The rule now matches deletes, and the operator now checks every state change, reverts included, for its expected alert.
- **Rule coverage should key on the effect.** The `reg.exe` Run-key rule fired; the same persistence written by PowerShell raised nothing. A rule on the registry write now covers any writer, with a script-block rule on top to name the user.
- **Clues are not proof of who ran it.** The operator guessed the session was exercise 03 from a file named `ex03.ps1` and pasted run-sheet notes. It was right, but anyone with the account could type those, so its rules now cap that confidence at medium until the analyst confirms. Run sheets now use neutral names and keep notes out of the command column, after a pasted note also broke one step.
- **A quiet log is a finding.** In exercise 04 the event 5007 rule stayed silent for a 3.5-minute exclusion. The operator saw that no Defender events had arrived since a platform update and asked for the endpoint's own log instead of calling it a rule miss. Record numbers showed the sensor had stalled that one channel; a reboot released the held events hours late. Its rules now say to compare record numbers whenever a source goes quiet.
- **One command per copy block.** Copying a command from a rendered table cell pasted the whole row into the session, which named a detection and broke blindness in exercise 04. Run sheets now put each command in its own code block.

## Operations

All lab VMs live on the system libvirt instance; every command below names it explicitly. Scripts are in [`scripts/`](./scripts) (installed on the host at `~/agentic-secops-lab/bin/`).

### Scripts

| Script | Use |
| --- | --- |
| [`vm-baseline.sh`](./scripts/vm-baseline.sh) `<vm> <label> [note]` | Offline baseline: disk, NVRAM, vTPM, domain XML and a `MANIFEST`, using reflinks |
| [`vm-restore.sh`](./scripts/vm-restore.sh) `<vm> <baseline-dir>` | Restores all parts together; saves the current state to `.pre-restore-*` first |
| [`vm-shutdown.sh`](./scripts/vm-shutdown.sh) `<vm> [timeout]` | ACPI shutdown that polls with a time limit and never forces |
| [`lc-mcp-headers`](./scripts/lc-mcp-headers) | Claude Code `headersHelper` for the LimaCharlie MCP server: reads the AI operator's credential from the OS keyring, exchanges it for a one-hour JWT and prints the `Authorization` header. The credential never enters Claude Code's environment |
| [`lc-operator-check`](./scripts/lc-operator-check) `[org-id]` | Confirms the AI operator's LimaCharlie identity is read-only: calls `who_am_i` through the MCP server and flags any write, tasking, admin or secret-reading permission. Exit 0 = read-only, 1 = unsafe permissions, 2 = error |

The `lc-` scripts need `secret-tool` (libsecret) and a keyring entry with service `limacharlie`, account `ai-operator-user`, value `UID:USER_API_KEY`. `lc-operator-check` takes the LimaCharlie organization ID as its argument or from `LC_OID`, so no ID is stored in the script, and finds `lc-mcp-headers` next to itself (override with `LC_MCP_HEADERS`). Run it after every key change and before any live boundary test:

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

A baseline is four parts captured together from a shut-off VM: the qcow2 disk (a reflink copy, instant and nearly free on Btrfs), the UEFI variables, the vTPM state and the domain XML, plus a `MANIFEST` of original paths. `vm-restore.sh` checks the VM name and UUID, refuses a running VM, saves the current state to `.pre-restore-<timestamp>`, then restores disk, NVRAM and TPM together so they never fall out of step.

| Baseline | Contents |
| --- | --- |
| `2026-12-19-defender-current` (default) | As `2026-12-09-patched`, with the Defender platform updated to 4.18.26110.10 and event 5007 collection checked after a reboot |
| `2026-12-09-patched` (fallback) | Fully updated, script block logging on, LimaCharlie sensor, clock fixed. Restoring it starts a Defender platform update about 10 minutes after boot, which stalled the sensor's Defender event-log feed in exercise 04 |
| `2026-12-09-sbl` | Script block logging on, before the latest updates |
| `2026-12-08-lc-sensor` | LimaCharlie sensor installed |

After any restore, check the clock before trusting the endpoint's logs: `tzutil /g` shows Central and `w32time` is Running.

### Rollback paths

| Change | Backup |
| --- | --- |
| `@vm` subvolume and fstab | Snapper snapshot "pre-@vm-subvolume"; `/etc/fstab.bak-pre-vm` |
| Lab isolation rules | `/etc/ufw/before.rules.bak-lab` |
| Lab kill switch | `/etc/ufw/before.rules.bak-killswitch` |
| VM state | Any baseline above; `.pre-restore-*` copies after each restore |

## Next steps

The next milestone is exercise 05, the first frozen validation run: no rule or operator changes from the start of preparation, new techniques, a benign lookalike and a planted prompt-injection string, with every miss recorded before anything is fixed.

- [x] Install the LimaCharlie sensor on `win11-ep01`
- [x] Create a read-only identity for the AI operator and prove the boundary with a live isolation test
- [x] Connect the AI operator (LimaCharlie `lc-essentials` plugin through the MCP server) and run the first human–AI investigation
- [x] Curate SOC and detection skills from a community cybersecurity skills library (nine kept, scripts removed)
- [x] Collect registry events and the Defender and PowerShell event logs; turn on script block logging
- [x] Write, test and deploy the first five `lab-` detection rules
- [x] Run blind purple-team exercises 01 and 02
- [x] Publish the detection rules as code with unit tests, Sigma versions and CI ([`detections/`](./detections/))
- [x] Exercise 03 (15 December): execution-policy rules tested live; Defender's 5007 timing measured (about 500 ms); alerts grouped into cases; follow-up rules for policy resets and Run keys deployed 18 December. The `reg.exe` registry gap from exercise 02 did not reproduce and remains unexplained
- [x] Automated first-pass triage: built, backtested and running every 5 minutes (19 December)
- [x] Exercise 04 (18 December): every alerting step varied, the sub-500 ms exclusion rerun (133 ms, no 5007), Defender event-log stall diagnosed; bypass rule v2, platform-change rule and new baseline followed
- [ ] Exercise 05 as a frozen validation run
- [ ] Measure live time to triage, reported separately from the interactive operator's results
- [ ] Degraded-evidence experiment: remove a telemetry source on purpose and check the operator answers "inconclusive"
- [ ] Map the LimaCharlie Academy curriculum to lab phases
- [ ] Collect selected Sysmon events that the sensor does not cover (named pipes 17–18, WMI 19–21)
- [ ] Retest `isolated-net` firewall layers with a manually added default route before running any malware there
- [ ] Enroll Microsoft Secure Boot keys into the endpoint's UEFI variables (needed for bootkit or measured-boot work)
- [ ] Add a Linux endpoint (Ubuntu) on `secops-net`

## Skills demonstrated

The build exercises the same skills a SOC or security engineering role tests, each backed by evidence in this runbook.

| Competency | Evidence in this lab |
| --- | --- |
| Root-cause analysis | Traced Windows crashes from Event 41/6008 to libvirt I/O errors to Btrfs checksum races, and proved no data loss with a full scrub |
| Log analysis across layers | Correlated Windows System events, libvirt QEMU logs, the kernel journal and Btrfs device statistics on one timeline |
| Network segmentation | Two isolated lab networks; host, LAN, tailnet and private ranges blocked across all protocols; tested from inside the VMs |
| Firewall engineering | Diagnosed rule-ordering interactions between UFW, libvirt and Mullvad nftables tables; wrote a lab-only kill switch |
| Packet-level troubleshooting | Used `tcpdump` to prove DHCP requests arrived and replies never left |
| Endpoint hardening | Key-only SSH scoped to one source address, password authentication off, Defender on, BitLocker state verified |
| Windows administration | Offline driver loading, DISM and SFC repair, update troubleshooting, local accounts, firewall rules, services |
| Telemetry engineering | Sysmon deployed with a maintained ATT&CK-mapped config; registry events, Defender and PowerShell logs and script block logging added to close gaps found in exercise 01; a silent collection-filter failure diagnosed |
| Detection engineering | Ten custom LimaCharlie D&R rules mapped to ATT&CK, unit-tested and replayed before deployment; overlapping sources so one missing event does not blind the detection; kept as [code](./detections/) with Sigma versions and CI checks |
| Incident investigation | Process trees linked by atom rather than PID, false thread-injection alerts traced to PID reuse, clock skew found from event timestamps, every claim labelled observed, inferred or unknown |
| Purple teaming | Blind exercises with Atomic Red Team, scored against an answer key for detection coverage, analyst autonomy and verdict agreement |
| AI governance and access control | Read-only AI identity behind three independent layers; a failed boundary test found, fixed and retested; the credential kept out of the AI's reach |
| Linux systems administration | Btrfs subvolumes, reflinks, scrub; libvirt networks and storage pools; systemd and journal |
| Recovery engineering | Scripted, tested baseline and restore that keep disk, UEFI variables and TPM state in step |
| Automation and scripting | Bash scripts with input validation, safety copies and error trapping; a scheduled, headless AI triage runner with hard cost and turn limits |
| Change control | A rollback path recorded before every host change; the AI operator's rules change only through reviewed pull requests |
