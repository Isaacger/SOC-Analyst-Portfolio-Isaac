# Lab topology

```mermaid
flowchart LR
  subgraph HOTSPOT["OUT OF SCOPE: phone hotspot 172.20.10.0/28 (internet uplink)"]
    PHONE["iPhone hotspot<br/>172.20.10.1 (gateway + DNS)"]
    MAC["MacBook (workstation)<br/>negative ping test only"]
  end
  subgraph LENOVO["Lenovo, Windows 10: scanner<br/>IP forwarding: none (E04)"]
    WIFI["Wi-Fi<br/>172.20.10.2"]
    HO["Host-only adapter<br/>192.168.56.1"]
  end
  subgraph LAB["IN SCOPE: VirtualBox host-only 192.168.56.0/24, no gateway"]
    DHCP["VirtualBox DHCP server<br/>192.168.56.100<br/>pool .101–.254"]
    MSF["Metasploitable 2: target<br/>192.168.56.101<br/>08:00:27:83:F3:CA"]
  end
  PHONE --- WIFI
  PHONE -.- MAC
  MAC -. "ping: 100% loss (E06)" .-> MSF
  HO == "Nmap scans 01–05" ==> MSF
  HO -- "discovery only" --> DHCP
  WIFI -. "Nmap DNS lookups, fixed with -n (F7)" .-> PHONE
```

| Host | Address | MAC | Role | Scanned | Identity status |
|---|---|---|---|---|---|
| Lenovo host-only adapter | 192.168.56.1 | — | Scanner (lab side) | No (`localhost-response`) | [Confirmed] S01, E08 |
| Lenovo Wi-Fi | 172.20.10.2 | not recorded | Uplink to hotspot | No | [Observed] E08 |
| iPhone hotspot | 172.20.10.1 | not recorded | Gateway/DNS, out of scope | No | [Observed] E08 |
| VirtualBox DHCP server | 192.168.56.100 | 08:00:27:21:CB:D2 | Lab infrastructure (pool `.101`–`.254`) | Discovery only (01, 01b) | [Confirmed] E12, S01 |
| Metasploitable 2 | 192.168.56.101 | 08:00:27:83:F3:CA | Target | Yes (01–05) | [Confirmed] E02, E03, S01–S06 |
| MacBook | hotspot address, not recorded | — | Out-of-scope workstation | No | [Observed] E06 |

**Why the Lenovo matters:** it is the only machine connected to both networks. If IP forwarding were on, the lab would have a path to the internet. The forwarding check (E04, I6) found no forwarding interface. The scan packets stayed on the host-only side. Nmap's DNS lookups were the only traffic that used the Wi-Fi side (finding F7).
