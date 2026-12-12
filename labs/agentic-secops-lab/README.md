# Agentic SecOps Lab — Build Runbook

*Status: in progress (as of 7 December 2026). The infrastructure and first endpoint are built and verified; the LimaCharlie sensor and AI operator come next.*

## Overview

The lab is a small virtual data center on a Framework 13 laptop, built so an AI operator can work alongside a human analyst on real endpoint telemetry. LimaCharlie (organization `agentic-secops-lab`) is the detection and response platform; the first monitored endpoint is a hardened Windows 11 VM.

The infrastructure is general-purpose: the same storage, network and baseline tooling will host later Linux, industrial-control and malware-analysis work.

| Layer | State |
| --- | --- |
| Host | Framework 13, Intel Core Ultra (Panther Lake), 64 GB RAM, Omarchy (Arch Linux), LUKS + Btrfs, kernel 7.3 |
| Hypervisor | KVM, QEMU, libvirt 12.10 (modular daemons), OVMF firmware, swtpm |
| Storage | Dedicated `@vm` Btrfs subvolume, copy-on-write with checksums, reflink baselines |
| Networks | `secops-net` (internet through Mullvad only), `isolated-net` (no forwarding) |
| Endpoint | `win11-ep01`: Windows 11 Pro 26300.9457, Sysmon 15.22, SSH key-only, QEMU guest agent |
| Recovery | [`vm-baseline.sh`](./scripts/vm-baseline.sh) / [`vm-restore.sh`](./scripts/vm-restore.sh), restore tested |
| Detection platform | LimaCharlie organization created; sensor not yet installed |
| AI operator | Not yet connected |

## Architecture

All lab traffic passes through the host firewall, and `secops-net` can reach the internet only through the Mullvad tunnel. Neither lab network can reach the home LAN, the tailnet or other private ranges.

```mermaid
flowchart TB
    internet[Internet]
    mullvad["Mullvad tunnel<br/>wg0-mullvad"]
    lan["Home LAN, tailnet,<br/>other private ranges"]
    subgraph host["Framework host · Omarchy, KVM/libvirt"]
        fw["Host firewall: UFW + libvirt nftables<br/>secops-net exits only via wg0-mullvad<br/>lab bridges reach the host for DHCP and DNS only"]
        subgraph secops["secops-net · 10.200.10.0/24 · NAT"]
            ep["win11-ep01 · 10.200.10.163<br/>Windows 11 Pro, Defender on<br/>Sysmon 15.22 · SSH key-only"]
        end
        subgraph iso["isolated-net · 10.200.99.0/24 · no forwarding"]
            future["Planned: offline malware analysis,<br/>industrial control simulations"]
        end
    end
    ep --> fw
    fw -->|only exit| mullvad
    mullvad --> internet
    fw -. blocked .-x lan
```

The endpoint sits on `secops-net`; `isolated-net` is reserved for work that must never touch a network.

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

Each phase was verified before the next began. Phases are listed in build order, 6 to 7 December 2026.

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

Ten problems surfaced during the build; each was diagnosed from evidence before it was fixed. The most serious, a storage-layer race that crashed the Windows endpoint, is written up in full first.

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
| `sysmon` (next) | Patched, SSH, guest agent, Sysmon 15.22 |
| `2026-12-07-patched-ssh` | Build 26300.9457, OpenSSH key-only, `cache=writeback`, qemu-ga, 10.200.10.163 |
| `2026-12-07-patched` | Build 26300.9457, before SSH and the guest agent |

### Rollback paths

| Change | Backup |
| --- | --- |
| `@vm` subvolume and fstab | Snapper snapshot "pre-@vm-subvolume"; `/etc/fstab.bak-pre-vm` |
| Lab isolation rules | `/etc/ufw/before.rules.bak-lab` |
| Lab kill switch | `/etc/ufw/before.rules.bak-killswitch` |
| VM state | Any baseline above; `.pre-restore-*` copies after each restore |

## Next steps

The next milestone is the LimaCharlie sensor on `win11-ep01`, which turns the configured VM into a monitored endpoint.

- [ ] Run the Sysmon functional test (event IDs 1, 3, 22), then take the `sysmon` baseline
- [ ] Create a LimaCharlie installation key and install the sensor on `win11-ep01`
- [ ] Ingest the Sysmon Operational log into LimaCharlie alongside native sensor telemetry
- [ ] Create a scoped API key for the AI operator: investigation rights, no remediation
- [ ] Connect the AI operator (LimaCharlie `lc-essentials` plugin through the MCP server) and run the first human–AI investigation
- [ ] Curate 10–15 SOC and detection skills from a community cybersecurity skills library rather than installing all ~818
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
| Telemetry engineering | Sysmon deployed with a maintained ATT&CK-mapped config; binary signature verified before execution |
| Linux systems administration | Btrfs subvolumes, reflinks, scrub; libvirt networks and storage pools; systemd and journal |
| Recovery engineering | Scripted, tested baseline and restore that keep disk, UEFI variables and TPM state in step |
| Automation and scripting | Bash scripts with input validation, safety copies and error trapping |
| Change control | A rollback path recorded before every host change |
