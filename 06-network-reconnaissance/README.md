[← Back to portfolio](../README.md)

# Project 06 — Network Reconnaissance & Defensive Visibility

![Nmap](https://img.shields.io/badge/Nmap-7.993-0E83CD)
![Lab](https://img.shields.io/badge/lab-isolated%20VirtualBox-6E40C9)
![Telemetry](https://img.shields.io/badge/telemetry-Sysmon%20%C2%B7%20auth.log-2E7D32)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1018%20%C2%B7%20T1046-B22222)

Authorised Nmap reconnaissance of an isolated VirtualBox lab, followed by a defender's-eye review of what each scan left behind on the scanner (Sysmon) and on the target (`auth.log`). No exploitation.

**Quick links:** [Full report](report/report.md) · [Findings](analysis/findings.md) · [Timeline](analysis/timeline.md) · [Evidence index](report/appendix.md) · [Scope & RoE](docs/scope-and-roe.md) · [Scan commands](commands/scan-commands.ps1)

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
| Report | [report/report.md](report/report.md) |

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

## Key results

- **3 hosts** on the lab network: the scanner (`.1`), the VirtualBox DHCP server (`.100`, confirmed from the VirtualBox config) and Metasploitable (`.101`). ARP and ICMP discovery found the same hosts, but ICMP took **21× longer**.
- **30 open TCP ports** on Friday. On Monday, **26 were open and 25 returned a version**: 4 dynamic RPC ports had changed, most likely after a VM reboot. UDP showed **2 open** ports and **3 open|filtered**.
- **Top 3 risks:**
  1. 1524/tcp advertises an **unauthenticated root shell**.
  2. Cleartext, trust-based **telnet and r-services** (23, 512–514).
  3. **Databases exposed** to the subnet (3306, 5432).
- **Defender view:** the SYN scan was invisible to both Sysmon and `auth.log`. The connect and version scans showed up in both. The target runs on **EST**, so its clock reads 7 h behind the scanner. Once that was corrected, every log line was matched to a specific scan.
- **Unexpected finding (F7):** the scan packets stayed in the lab, but **Nmap's DNS lookups went out through the internet-connected hotspot**. The fix, `-n`, was tested and added to the rules of engagement.

## How to review

1. [report/report.md](report/report.md): the full 13-section write-up.
2. [analysis/findings.md](analysis/findings.md): the service inventory and prioritised remediation.
3. [analysis/timeline.md](analysis/timeline.md) and [analysis/correlation.md](analysis/correlation.md): how the evidence fits together.
4. [report/appendix.md](report/appendix.md): the evidence index (E01–E12, S01–S06, T01–T02, X01–X03) and hashes.

## How to reproduce

1. Build the lab and prove isolation: [commands/isolation-checks.md](commands/isolation-checks.md)
2. Run the scans: [commands/scan-commands.ps1](commands/scan-commands.ps1) (Admin PowerShell, one block at a time)
3. Compare with the raw output in [scans/p06/](scans/p06/) (`.nmap`, `.gnmap`, `.xml`; verify with `SHA256SUMS`)

## Folder contents

| Path | Purpose |
|---|---|
| `report/` | Full report and evidence appendix |
| `analysis/` | Findings, timeline, cross-source correlation |
| `docs/` | Topology, scope and RoE, Test 1B (Sysmon DNS comparison), open items |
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
