[← Back to portfolio](../README.md)

# Project 07 — Wireshark Traffic Investigation

> Packet-level analysis of my own lab traffic between a Windows 10 host and Metasploitable 2: the TCP handshake, DNS, HTTP vs HTTPS, an Nmap SYN scan read from the packets, and correlation with Sysmon on the endpoint.

| Item | Value |
|---|---|
| Scope | VirtualBox host-only network `192.168.56.0/24` only (capture filter `host 192.168.56.101`); HTTPS = my own traffic in a separate, unshared capture. [Scope](report.md#2-scope) |
| Target | Metasploitable 2 at `192.168.56.101` |
| Host | Windows 10 22H2 (build 19045), `192.168.56.1` on the host-only adapter |
| Tools | **Wireshark 4.6.10** (Dumpcap) with Npcap · **Nmap 7.993** · **curl 8.13.0** · `nslookup` · PowerShell · **Sysmon v15.22** (Project 03 config) |
| Captures | `p07-lab` (HTTP + SYN scan, 229 packets) · `p07-dns` (DNS) · HTTPS to example.com (kept off GitHub) |
| Telemetry | Sysmon Event 1 (process), Event 3 (network), Event 22 (DNS) |
| ATT&CK | T1046 Network Service Discovery · T1040 Network Sniffing |
| Session | Wed 2026-12-02 (packet times UTC, PowerShell times UTC+2) |
| Status | ✅ Complete · passed (82) |
| Report | [report.md](report.md) |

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

## Key results

- **Handshake:** SYN → SYN/ACK (ack 1) → ACK. Raw ISNs: client 3168522827, server 1375665402; packet 2's raw ack is the client's ISN + 1.
- **HTTP is fully readable:** `GET /`, `curl/8.13.0`, and `Server: Apache/2.2.8 (Ubuntu) DAV/2`, the same version that Project 06's `-sV` scan reported.
- **HTTPS to example.com:** the SNI is visible, **TLS 1.2** was negotiated, and the certificate and OCSP status are readable in clear text. The content is encrypted.
- **The scan on the wire:** 100 SYN probes from **one source port** (48871), **6 SYN/ACK** (21, 22, 23, 25, 53, 80), **94 RST** and **6 RSTs from the scanner side**. My prediction of 6 open ports was correct.
- **Nmap fingerprint:** window 1024, MSS as the only TCP option, a random TTL (37–59) on every probe, and no DF flag. The scanner's RSTs came from **Windows' own TCP stack**, not from Nmap.
- **DNS:** `Resolve-DnsName localhost` **never left the host**, because Windows answered it itself. Re-captured with `nslookup`: transaction ID 0x0002, AA = 1, `127.0.0.1`, TTL 604800.
- **Sysmon:** curl was logged as Event 1, **140 ms before its SYN**. There was no Event 3 for curl (outside the config's scope) or for the SYN scan (raw packets open no socket). Project 06 showed that a connect scan does create an Event 3.

## How to review

1. [report.md](report.md): the full write-up, 12 sections plus appendices.
2. [filters.txt](filters.txt): every capture and display filter, with a one-line explanation each.
3. [appendix.md](appendix.md): the evidence index (E01–E19, P01–P02, R01–R04, T01) and hashes.
4. `pcap/`: the shareable captures, which open in Wireshark with the same counts as the report.

## Structure

```text
07-wireshark-traffic-analysis/
├── README.md
├── report.md
├── appendix.md                     # evidence index + integrity
├── filters.txt
├── SHA256SUMS
├── commands/
│   └── capture-actions.ps1         # commands that generated the traffic
├── pcap/
│   ├── p07-lab-share.pcap          # P01: HTTP + scan (classic pcap, no system metadata)
│   └── p07-dns-share.pcap          # P02: nslookup DNS pairs
├── evidence/
│   ├── conversations.csv           # R01
│   ├── endpoints.csv               # R02
│   ├── packets-excerpt.txt         # R03
│   ├── commands-output-ABC.txt     # R04 (usernames masked)
│   └── timing-log.txt              # T01
└── screenshots/                    # E01–E19, captions in screenshots/README.md
```

## Privacy

Only the two lab captures are shared, as classic pcap with no OS, hardware or interface metadata. The HTTPS capture contains real internet traffic and is not in the repository; its screenshots show only the example.com stream, with the MAC addresses and interface ID masked.
