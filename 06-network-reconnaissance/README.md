[← Back to portfolio](../README.md)

# Project 06 — Network Reconnaissance and Defensive Visibility

![Nmap](https://img.shields.io/badge/Nmap-7.993-0E83CD)
![Lab](https://img.shields.io/badge/lab-isolated%20VirtualBox-6E40C9)
![Telemetry](https://img.shields.io/badge/telemetry-Sysmon%20%C2%B7%20auth.log-2E7D32)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1018%20%C2%B7%20T1046-B22222)

Authorised Nmap reconnaissance of an isolated VirtualBox lab, followed by a defender's-eye review of what each scan left behind on the scanner (Sysmon) and on the target (`auth.log`). No exploitation.

**Quick links:** [Full report](docs/report.md) · [Findings](analysis/findings.md) · [Timeline](analysis/timeline.md) · [Evidence register](docs/evidence-register.md) · [Scope & RoE](docs/scope-and-roe.md) · [Scan commands](commands/scan-commands.ps1)

---

| Item | Value |
|---|---|
| Scope | `192.168.56.0/24` (VirtualBox host-only network) only. [Scope & RoE](docs/scope-and-roe.md) |
| Target | Metasploitable 2 at `192.168.56.101` (deliberately vulnerable Linux VM) |
| Scanner | Nmap 7.993 with Npcap on Windows 10 (signature verified, E01) |
| Telemetry | Sysmon Event 3 (scanner), `/var/log/auth.log` (target) |
| ATT&CK | T1018 Remote System Discovery, T1046 Network Service Discovery |
| Sessions | Fri 2026-11-27 · Mon 2026-11-30 (UTC+2) |
| Status | ✅ Complete |

## Lab topology

```mermaid
flowchart TB
    subgraph OUT["OUT OF SCOPE"]
        PHONE["iPhone hotspot 172.20.10.0/28<br/>gateway + DNS 172.20.10.1"]
        MAC["MacBook<br/>workstation, not a target"]
    end
    subgraph SCN["SCANNER · Lenovo"]
        WIFI["Wi-Fi<br/>172.20.10.2"]
        HO["Host-only adapter<br/>192.168.56.1<br/>no IP forwarding (E04)"]
    end
    subgraph LAB["IN SCOPE · lab network"]
        DHCP["VirtualBox DHCP server<br/>192.168.56.100<br/>pool .101–.254"]
        MSF["Metasploitable 2 · target<br/>192.168.56.101<br/>08:00:27:83:F3:CA"]
    end
    PHONE --- WIFI
    WIFI -. "Nmap DNS lookups (F7)<br/>fixed with -n" .-> PHONE
    HO == "Nmap scans 01–05" ==> MSF
    HO -- "discovery only" --> DHCP
    MAC -. "ping: 100% loss (E06)" .-x MSF

    classDef out fill:#fee2e2,stroke:#dc2626,color:#0f172a
    classDef scn fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef lab fill:#dcfce7,stroke:#16a34a,color:#0f172a
    class PHONE,MAC out
    class WIFI,HO scn
    class DHCP,MSF lab
    style OUT fill:#fff5f5,stroke:#dc2626,color:#991b1b
    style SCN fill:#f8fafc,stroke:#94a3b8,color:#334155
    style LAB fill:#f0fdf4,stroke:#16a34a,color:#166534
```

Details and the host table: [docs/topology.md](docs/topology.md) · Scope rationale: [docs/scope-and-roe.md](docs/scope-and-roe.md)

## Results at a glance

| Area | Result | Evidence |
|---|---|---|
| Isolation | Proved three ways before scanning: no gateway on the target, no forwarding on the scanner, and no reachability from a device outside the lab | [E03](screenshots/E03_2026-11-27_target-isolation-checks.png), [E04](screenshots/E04_2026-11-27_scanner-ping-and-forwarding.png), [E06](screenshots/E06_undated_macbook-ping-target.png) |
| Discovery | **3 hosts:** the scanner (`.1`), the VirtualBox DHCP server (`.100`) and Metasploitable (`.101`). ARP and ICMP found the same hosts, but ICMP took **21× longer** | [S01](scans/p06/01-discovery.nmap), [S02](scans/p06/01b-discovery-icmp.nmap), [E12](screenshots/E12_2026-11-30_virtualbox-dhcp-server-config.png) |
| Ports and services | **30 open TCP ports** on Friday. On Monday **26 were open and 25 returned a version**: 4 dynamic RPC ports had changed, most likely after a VM reboot. UDP: **2 open**, **3 open\|filtered** | [S03](scans/p06/02-tcp-all.nmap), [S04](scans/p06/03-versions.nmap), [S05](scans/p06/04-udp-top20.nmap) |
| **Top 3 risks** | 1524/tcp advertises an **unauthenticated root shell** · cleartext, trust-based **telnet and r-services** (23, 512–514) · **databases exposed** to the subnet (3306, 5432) | [Findings](analysis/findings.md) |
| **Defender view** | The SYN scan was invisible to both Sysmon and `auth.log`. The connect and version scans showed up in both. The target runs on **EST**, 7 h behind the scanner; once corrected, every log line matched a specific scan | [E07](screenshots/E07_2026-11-27_target-authlog.png), [E08](screenshots/E08_2026-11-27_sysmon-event3-nmap.png), [E09](screenshots/E09_2026-11-30_target-authlog.png), [E11](screenshots/E11_2026-11-30_target-time-timezone-lease-rpcinfo.png) |
| **Unexpected finding (F7)** | The scan packets stayed in the lab, but **Nmap's DNS lookups went out through the internet-connected hotspot**. The fix, `-n`, was tested and added to the rules of engagement | [E08](screenshots/E08_2026-11-27_sysmon-event3-nmap.png), [E10](screenshots/E10_2026-11-30_dns-hygiene-nmap-n-test.png) |

**The leak, seen by Sysmon:** one Event 3 is Nmap's TCP connect to the target (`.101:21`); the other four are Nmap's DNS lookups leaving through the hotspot to `172.20.10.1:53` ([E08](screenshots/E08_2026-11-27_sysmon-event3-nmap.png)):

![Sysmon Event 3: nmap.exe connections, including DNS to the hotspot](screenshots/E08_2026-11-27_sysmon-event3-nmap.png)

**The target's side:** the version scan left an `sshd` line and six `rlogind` connections in `auth.log`, stamped 06:30 EST, which is 13:30 on the scanner's clock ([E09](screenshots/E09_2026-11-30_target-authlog.png)):

![Metasploitable auth.log: sshd and rlogind lines from the version scan](screenshots/E09_2026-11-30_target-authlog.png)

## What went wrong & what I learned

**1. Isolating the packets isn't the same as isolating the tool.** The scan traffic never left the lab, but Nmap's reverse-DNS lookups followed the host's normal routing, out through the phone hotspot (F7). `-n` turns them off; I tested it ([E10](screenshots/E10_2026-11-30_dns-hygiene-nmap-n-test.png)) and wrote it into the rules of engagement.

**2. The clocks disagreed by 7 hours.** The target runs on EST, the scanner on UTC+2. Nothing correlated until I confirmed the target's time zone ([E11](screenshots/E11_2026-11-30_target-time-timezone-lease-rpcinfo.png)) and corrected for it.

**3. I didn't write a prediction before the scans** (report §5). Without one, I couldn't show what I expected to find. Projects 07 and 08 write the prediction down first.

**4. Capture logs right after each scan, not once at the end.** Tying each log line to one specific scan is much easier when the log is saved straight after it.

**5. Build the query for the event you're looking for.** Filtering Sysmon on the target IP could never show the DNS leak, because those events go to the hotspot. Filtering on the process (`nmap.exe`) did.

## MITRE ATT&CK

| Tactic | Technique | Evidence |
|---|---|---|
| Discovery | **T1018** Remote System Discovery | Scans 01, 01b ([S01](scans/p06/01-discovery.nmap), [S02](scans/p06/01b-discovery-icmp.nmap)) |
| Discovery | **T1046** Network Service Discovery | Scans 02–05 ([S03](scans/p06/02-tcp-all.nmap)–[S06](scans/p06/05-connect-scan.nmap)) |

## How to review

1. [Full report](docs/report.md): the full 13-section write-up.
2. [analysis/findings.md](analysis/findings.md): the service inventory and prioritised remediation.
3. [analysis/timeline.md](analysis/timeline.md) and [analysis/correlation.md](analysis/correlation.md): how the evidence fits together.
4. [Evidence register](docs/evidence-register.md): the evidence index (E01–E12, S01–S06, T01–T02, X01–X03) and hashes.

## How to reproduce

1. Build the lab and prove isolation: [commands/isolation-checks.md](commands/isolation-checks.md)
2. Run the scans: [commands/scan-commands.ps1](commands/scan-commands.ps1) (Admin PowerShell, one block at a time)
3. Compare with the raw output in [scans/p06/](scans/p06/) (`.nmap`, `.gnmap`, `.xml`; verify with `SHA256SUMS`)

## Folder contents

| Path | Purpose |
|---|---|
| `docs/` | Full report, evidence register, topology, scope and RoE, Test 1B (Sysmon DNS comparison), open items |
| `analysis/` | Findings, timeline, cross-source correlation |
| `commands/` | Exact commands, isolation checks, verbatim terminal excerpts, sanitisation record |
| `scans/p06/` | Raw Nmap output, **unedited**, with `SHA256SUMS` |
| `screenshots/` | Sanitised evidence E01–E12, captions in `screenshots/README.md` |
| `evidence-separated/` | A duplicate (X01) and an earlier exploratory `-sV` scan (X02–X03), kept apart from the P06 set |

## Privacy

Windows and macOS usernames and hostnames are masked, and image metadata is stripped. Lab addresses, VirtualBox virtual MACs and the RFC 1918 hotspot addresses are kept because they are the evidence. See [commands/sanitize-checklist.md](commands/sanitize-checklist.md). The unmasked originals are kept privately.

## Limitations

These are scanner-reported versions only: no CVEs were assigned and nothing was exploited. UDP coverage was the top 20 ports. Sysmon coverage is partial. The VM reboot between sessions is inferred, not confirmed (`rpcinfo` is not on the target). See [docs/open-items.md](docs/open-items.md).

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team
