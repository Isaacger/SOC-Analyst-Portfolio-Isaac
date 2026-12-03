# Project 07: Wireshark Traffic Investigation

Packet level analysis of my own lab traffic between a Windows 10 host (192.168.56.1) and Metasploitable2 (192.168.56.101) on a VirtualBox host-only network: TCP handshake, HTTP vs HTTPS, DNS, a Nmap SYN scan read from the packets, and correlation with Sysmon on the endpoint. The full write up is in `report.md`; times are UTC.

## Structure

```
07-wireshark-traffic-analysis/
├── README.md
├── report.md                       # full report (12 sections + appendices)
├── filters.txt                     # every capture/display filter used, one-line explanation each
├── commands/
│   └── capture-actions.ps1         # commands that generated the traffic, in order
├── pcap/
│   ├── p07-lab-share.pcap          # lab capture: HTTP + scan, classic pcap (no pcapng system metadata)
│   └── p07-dns-share.pcap          # second lab capture: nslookup DNS pairs
├── evidence/
│   ├── timing-log.txt              # local times of each command + SYN/ACK prediction (6)
│   ├── commands-output-ABC.txt     # PowerShell transcript of a re-run of A, B, C (usernames masked)
│   ├── conversations.csv           # Statistics > Conversations > IPv4 for the lab capture
│   ├── endpoints.csv               # Statistics > Endpoints > IPv4 for the lab capture
│   └── packets-excerpt.txt         # handshake, Nmap probe, SYN/ACK, scanner RSTs, closed-port RST, DNS pair
└── screenshots/                    # 01 to 19, numbered as the report's figures
```

## Key results

| Item | Result |
| --- | --- |
| Handshake | SYN → SYN/ACK (ack 1) → ACK; client ISN 3168522827, server ISN 1375665402 |
| HTTP | `GET /`, `curl/8.13.0`, response `Apache/2.2.8 (Ubuntu) DAV/2`, all in plain text |
| Scan | 100 SYN probes from source port 48871; 6 SYN/ACK (21, 22, 23, 25, 53, 80); 94 RST; 6 scanner RSTs. Prediction 6 = result 6 |
| Nmap fingerprint | Window 1024, MSS-only options, random TTL 37–59, no DF, one source port |
| HTTPS | example.com (stream 52): SNI visible; TLS 1.2 negotiated; certificate and OCSP status visible in clear |
| DNS | `Resolve-DnsName localhost` never left the host (Windows answers it itself). `nslookup`: id 0x0002, AA=1, `127.0.0.1`, TTL 604800, 2.5 ms |
| Sysmon | curl Event 1 at 08:34:55.277 UTC, 140 ms before its SYN; no Event 3 for curl (config scope) or for the SYN scan (raw packets; Project 06 showed `-sT` does create Event 3) |

## Privacy

- Only the two lab captures are shared, as classic pcap. They contain only lab addresses and VirtualBox MACs.
- The HTTPS capture also contains other real internet traffic and is **not** in this package; its screenshots show only the example.com stream, with MAC addresses and the interface ID masked.
- No usernames or hostnames appear in the files.

## Reproduce

1. Open `pcap/p07-lab-share.pcap` in Wireshark and set View → Time Display Format → UTC.
2. Apply the filters in `filters.txt`; the expected counts are in report section 8.
3. To regenerate the traffic, follow `commands/capture-actions.ps1` with Wireshark capturing on the host-only interface (`host 192.168.56.101`).
