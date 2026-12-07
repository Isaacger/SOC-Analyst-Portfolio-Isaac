[← Back to portfolio](../README.md)

# Project 07 — Wireshark Traffic Investigation

![Wireshark](https://img.shields.io/badge/Wireshark-4.6.10-1679A7?logo=wireshark&logoColor=white)
![Nmap](https://img.shields.io/badge/Nmap-SYN%20scan%20on%20the%20wire-0E83CD)
![Sysmon](https://img.shields.io/badge/Sysmon-v15.22%20correlation-2E7D32)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1046%20%C2%B7%20T1040-B22222)

Packet-level analysis of my own lab traffic between a Windows 10 host and Metasploitable 2: the **TCP handshake**, **DNS**, **HTTP vs HTTPS**, and an **Nmap SYN scan** read packet by packet. I then matched the packets to Sysmon on the endpoint, to see what each source can and cannot show a SOC.

**Quick links:** [Full report](docs/report.md) · [Evidence register](docs/evidence-register.md) · [Filters](filters.txt) · [Captures](pcap/) · [Commands](commands/capture-actions.ps1)

---

| Item | Value |
|---|---|
| Scope | VirtualBox host-only network `192.168.56.0/24` only (capture filter `host 192.168.56.101`); HTTPS = my own traffic in a separate, unshared capture. [Scope](docs/report.md#2-scope) |
| Target | Metasploitable 2 at `192.168.56.101` |
| Host | Windows 10 22H2 (build 19045), `192.168.56.1` on the host-only adapter |
| Tools | **Wireshark 4.6.10** (Dumpcap) with Npcap · **Nmap 7.993** · **curl 8.13.0** · `nslookup` · PowerShell · **Sysmon v15.22** (Project 03 config) |
| Captures | `p07-lab` (HTTP + SYN scan, 229 packets) · `p07-dns` (DNS) · HTTPS to example.com (kept off GitHub) |
| Telemetry | Sysmon Event 1 (process), Event 3 (network), Event 22 (DNS) |
| ATT&CK | T1046 Network Service Discovery · T1040 Network Sniffing |
| Session | Wed 2026-12-02 (packet times UTC, PowerShell times UTC+2) |
| Status | ✅ Complete |

## Lab topology

```mermaid
flowchart LR
    subgraph HOST["WINDOWS 10 HOST · 192.168.56.1"]
        TOOLS["curl · nslookup · Nmap"]
        WS["Wireshark / Npcap<br/>filter: host 192.168.56.101"]
        SYS["Sysmon v15.22<br/>Events 1, 3, 22"]
    end
    subgraph LAB["IN SCOPE · host-only 192.168.56.0/24"]
        MSF["Metasploitable 2<br/>192.168.56.101<br/>Apache 2.2.8 · BIND"]
    end
    subgraph NET["OWN INTERNET TRAFFIC · separate capture"]
        EX["example.com<br/>TLS 1.2"]
    end
    TOOLS == "HTTP, DNS, SYN scan" ==> MSF
    WS -. "captures" .-> MSF
    TOOLS -. "curl https" .-> EX
    SYS -. "logs the same activity" .-> TOOLS

    classDef host fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef lab fill:#dcfce7,stroke:#16a34a,color:#0f172a
    classDef net fill:#fee2e2,stroke:#dc2626,color:#0f172a
    class TOOLS,WS,SYS host
    class MSF lab
    class EX net
    style HOST fill:#f8fafc,stroke:#94a3b8,color:#334155
    style LAB fill:#f0fdf4,stroke:#16a34a,color:#166534
    style NET fill:#fff5f5,stroke:#dc2626,color:#991b1b
```

## Results at a glance

| Area | Result | Evidence |
|---|---|---|
| Capture scope | Host-only interface only, capture filter `host 192.168.56.101` | [E01](screenshots/E01_2026-12-02_capture-options.png) |
| TCP handshake | SYN → SYN/ACK → ACK. Raw ISNs: client 3168522827, server 1375665402; the SYN/ACK's raw ack is the client's ISN + 1 | [E05](screenshots/E05_2026-12-02_handshake-syn-raw-seq.png), [E06](screenshots/E06_2026-12-02_handshake-synack.png) |
| HTTP | Fully readable: `GET /`, `curl/8.13.0`, and `Server: Apache/2.2.8 (Ubuntu) DAV/2`, the same version Project 06's `-sV` scan reported | [E07](screenshots/E07_2026-12-02_http-request-packet4.png), [E08](screenshots/E08_2026-12-02_http-follow-tcp-stream.png) |
| HTTPS | Content encrypted, but the **SNI `example.com`**, **TLS 1.2** and the certificate with OCSP status are readable | [E13](screenshots/E13_2026-12-02_tls-clienthello-sni.png), [E14](screenshots/E14_2026-12-02_tls-certificate.png) |
| **SYN scan** | 100 SYN probes from **one source port** (48871) → **6 SYN/ACK** (21, 22, 23, 25, 53, 80), **94 RST**, then 6 RSTs from the scanner side. My written prediction of 6 open ports was correct | [E04](screenshots/E04_2026-12-02_cmd-C-nmap-scan.png), [E09](screenshots/E09_2026-12-02_scan-probes-syn.png), [E10](screenshots/E10_2026-12-02_scan-open-synack.png), [E11](screenshots/E11_2026-12-02_scan-closed-rst.png), [E12](screenshots/E12_2026-12-02_scan-scanner-rst.png) |
| Nmap fingerprint | Window 1024, MSS as the only TCP option, a random TTL (37–59) on every probe, no DF flag. The scanner's RSTs came from **Windows' own TCP stack**, not from Nmap | [E12](screenshots/E12_2026-12-02_scan-scanner-rst.png) |
| DNS | `Resolve-DnsName localhost` **never left the host**. Re-captured with `nslookup`: transaction ID 0x0002, AA = 1, `127.0.0.1`, TTL 604800 | [E03](screenshots/E03_2026-12-02_cmd-B-dns-localhost.png), [E16](screenshots/E16_2026-12-02_sysmon-eid22-query.png), [E17](screenshots/E17_2026-12-02_cmd-nslookup.png) |
| **Sysmon** | curl logged as Event 1, **140 ms before its SYN**. No Event 3 for curl (outside the config's scope) or for the SYN scan (raw packets open no socket) | [E15](screenshots/E15_2026-12-02_sysmon-eid3-query.png), [E18](screenshots/E18_2026-12-02_sysmon-eid1-curl.png), [E19](screenshots/E19_2026-12-02_sysmon-config-query.png) |

**The scan on the wire:** only the 6 open ports answer with SYN/ACK, all to the scanner's single source port 48871 ([E10](screenshots/E10_2026-12-02_scan-open-synack.png)):

![Wireshark: SYN/ACK replies from the 6 open ports](screenshots/E10_2026-12-02_scan-open-synack.png)

**The same moment on the endpoint:** Sysmon Event 1 records curl at 08:34:55.277 UTC, 140 ms before its SYN, but no Event 3 exists for the scan ([E18](screenshots/E18_2026-12-02_sysmon-eid1-curl.png)):

![Sysmon Event 1 for curl.exe](screenshots/E18_2026-12-02_sysmon-eid1-curl.png)

## What went wrong & what I learned

**1. The DNS query never left the host.** My first DNS test, `Resolve-DnsName localhost`, produced no packet at all. The capture wasn't broken: Windows answered `localhost` itself (`Section: Question`, TTL 1200, [E03](screenshots/E03_2026-12-02_cmd-B-dns-localhost.png)), and Sysmon had no Event 22 for it ([E16](screenshots/E16_2026-12-02_sysmon-eid22-query.png)). I re-ran it with `nslookup localhost 192.168.56.101`, which forces a real query to the lab server ([E17](screenshots/E17_2026-12-02_cmd-nslookup.png)). *Lesson: a filter that returns nothing is a result that needs a cause.*

**2. A wrongly named file nearly put my real internet traffic into the evidence.** The HTTPS capture to example.com contains real traffic, not lab traffic. I now keep lab and real captures in separate, clearly named files. Only the two lab captures are in this repository, as classic pcap without system metadata.

**3. The hostname capture filter didn't validate.** `host example.com` was rejected in the capture options, so I captured `tcp port 443` and isolated the connection afterwards by its SNI and TCP stream (52).

**4. The Sysmon config query printed nothing.** `Sysmon64.exe -c | Select-String` returned no output ([E19](screenshots/E19_2026-12-02_sysmon-config-query.png)), so the config rules I cite rest on my notes. The fix is to write the output to a file first.

**The key lesson:** a SYN scan is loud on the network and quiet on the endpoint. Project 06 showed that a *connect* scan does create a Sysmon Event 3, so the difference is the scan method, not missing telemetry. A SOC needs both sources.

## MITRE ATT&CK

| Technique | What it looks like here | How a SOC spots it |
|---|---|---|
| **T1046** Network Service Discovery | 100 SYNs to 100 ports in 25 ms from one source port, window 1024, 94% RST answers | Network IDS/flow rules: one source touching many ports, SYNs without completed handshakes, many RSTs (Zeek `S0`/`REJ`). Endpoint logs alone miss it |
| **T1040** Network Sniffing | This project itself: Wireshark on Npcap | Sysmon Event 1 for `Wireshark.exe`/`dumpcap.exe`, Npcap driver load, new `.pcap` files (Event 11) |

## Limitations

- The DNS fields come from the `nslookup` capture and the packet excerpt; there is no screenshot of the expanded DNS response.
- The ServerHello is not shown; the TLS version is settled by the ClientHello and the readable Certificate message.
- No source-port match between curl and its Sysmon event: the config doesn't log `curl.exe` network connections.
- `commands-output-ABC.txt` is a re-run after the capture; the captured run is shown in E02–E04.

Details: [report §11](docs/report.md#11-limitations).

## Repository structure

```text
07-wireshark-traffic-analysis/
├── README.md
├── filters.txt                     # every capture and display filter, one line each
├── SHA256SUMS                      # hashes of every screenshot, capture and export
├── docs/
│   ├── report.md                   # full write-up: 12 sections + appendices
│   └── evidence-register.md        # E01–E19, P01–P02, R01–R04, T01, with links
├── commands/
│   └── capture-actions.ps1         # commands that generated the traffic
├── pcap/
│   ├── p07-lab-share.pcap          # P01: HTTP + scan (classic pcap, no system metadata)
│   └── p07-dns-share.pcap          # P02: nslookup DNS pairs
├── evidence/                       # R01–R04 exports, T01 timing log (usernames masked)
└── screenshots/                    # E01–E19, captions in screenshots/README.md
```

## Privacy

Only the two lab captures are shared, as classic pcap with no OS, hardware or interface metadata. The HTTPS capture contains real internet traffic and is not in the repository; its screenshots show only the example.com stream, with the MAC addresses and interface ID masked.

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team
