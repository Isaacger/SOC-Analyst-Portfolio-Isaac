[← Project 06](../README.md) · [Report](../report/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../report/appendix.md) · [Portfolio](../../README.md)

# Lab topology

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

**Lab network:** VirtualBox host-only `192.168.56.0/24`, no gateway. **Out of scope:** phone hotspot `172.20.10.0/28` and everything behind it.

| Host | Address | MAC | Role | Scanned | Identity status |
|---|---|---|---|---|---|
| Lenovo host-only adapter | 192.168.56.1 | — | Scanner (lab side) | No (`localhost-response`) | [Confirmed] S01, E08 |
| Lenovo Wi-Fi | 172.20.10.2 | not recorded | Uplink to hotspot | No | [Observed] E08 |
| iPhone hotspot | 172.20.10.1 | not recorded | Gateway/DNS, out of scope | No | [Observed] E08 |
| VirtualBox DHCP server | 192.168.56.100 | 08:00:27:21:CB:D2 | Lab infrastructure (pool `.101`–`.254`) | Discovery only (01, 01b) | [Confirmed] E12, S01 |
| Metasploitable 2 | 192.168.56.101 | 08:00:27:83:F3:CA | Target | Yes (01–05) | [Confirmed] E02, E03, S01–S06 |
| MacBook | hotspot address, not recorded | — | Out-of-scope workstation | No | [Observed] E06 |

**Why the Lenovo matters:** it is the only machine connected to both networks. If IP forwarding were on, the lab would have a path to the internet. The forwarding check (E04, I6) found no forwarding interface. The scan packets stayed on the host-only side. Nmap's DNS lookups were the only traffic that used the Wi-Fi side (finding F7).
