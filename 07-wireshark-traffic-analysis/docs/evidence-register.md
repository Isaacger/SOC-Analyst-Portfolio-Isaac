[← Project 07](../README.md) · [Report](report.md) · [Filters](../filters.txt) · [Evidence index](evidence-register.md) · [Portfolio](../../README.md)

# Appendix: evidence index and integrity

## A. Screenshot evidence (`screenshots/`)

Packet times are UTC; PowerShell times are local (UTC+2). "Time basis": **in-image** = the time is visible in the screenshot; **capture** = the time comes from the packets shown.

| ID | File | Date / time | Time basis | What it shows | Supports | Masked |
|---|---|---|---|---|---|---|
| E01 | [`E01_2026-12-02_capture-options.png`](../screenshots/E01_2026-12-02_capture-options.png) | 2 Dec, before 08:34 UTC | — | Only the host-only interface, capture filter `host 192.168.56.101` | §2, §3 | — |
| E02 | [`E02_2026-12-02_cmd-A-http-200.png`](../screenshots/E02_2026-12-02_cmd-A-http-200.png) | 2 Dec 10:34:55 local | in-image | Command A: curl → `200` | §4 | — |
| E03 | [`E03_2026-12-02_cmd-B-dns-localhost.png`](../screenshots/E03_2026-12-02_cmd-B-dns-localhost.png) | 2 Dec 10:52:33 local | in-image | `Resolve-DnsName localhost`: `Section: Question`, TTL 1200 | §4, §6 | — |
| E04 | [`E04_2026-12-02_cmd-C-nmap-scan.png`](../screenshots/E04_2026-12-02_cmd-C-nmap-scan.png) | 2 Dec 11:03:19 local | in-image | Prediction 6, then `nmap -n -sS -p 1-100`: 6 open, 94 closed | §4, §8 | — |
| E05 | [`E05_2026-12-02_handshake-syn-raw-seq.png`](../screenshots/E05_2026-12-02_handshake-syn-raw-seq.png) | 2 Dec 08:34:55 UTC | capture | Packet 1 SYN: relative seq 0, raw 3168522827 | §5 | — |
| E06 | [`E06_2026-12-02_handshake-synack.png`](../screenshots/E06_2026-12-02_handshake-synack.png) | 2 Dec 08:34:55 UTC | capture | Packet 2 SYN/ACK: raw seq 1375665402, raw ack 3168522828 | §5 | — |
| E07 | [`E07_2026-12-02_http-request-packet4.png`](../screenshots/E07_2026-12-02_http-request-packet4.png) | 2 Dec 08:34:55 UTC | capture | Packet 4: the GET in plain text, len 78, iRTT 0.94 ms | §5, §7 | — |
| E08 | [`E08_2026-12-02_http-follow-tcp-stream.png`](../screenshots/E08_2026-12-02_http-follow-tcp-stream.png) | 2 Dec 08:34:55 UTC | capture | Follow TCP Stream: request + response, `Apache/2.2.8` | §5, §7 | — |
| E09 | [`E09_2026-12-02_scan-probes-syn.png`](../screenshots/E09_2026-12-02_scan-probes-syn.png) | 2 Dec 09:03:21 UTC | capture | SYN probes, curl excluded: Displayed 100, source port 48871 | §8 | — |
| E10 | [`E10_2026-12-02_scan-open-synack.png`](../screenshots/E10_2026-12-02_scan-open-synack.png) | 2 Dec 09:03:21 UTC | capture | SYN/ACK from the target: curl + 6 open ports | §8 | — |
| E11 | [`E11_2026-12-02_scan-closed-rst.png`](../screenshots/E11_2026-12-02_scan-closed-rst.png) | 2 Dec 09:03:21 UTC | capture | RST/ACK from closed ports | §8 | — |
| E12 | [`E12_2026-12-02_scan-scanner-rst.png`](../screenshots/E12_2026-12-02_scan-scanner-rst.png) | 2 Dec 09:03:21 UTC | capture | Scanner-side RSTs to the 6 open ports | §8 | — |
| E13 | [`E13_2026-12-02_tls-clienthello-sni.png`](../screenshots/E13_2026-12-02_tls-clienthello-sni.png) | 2 Dec, evening | capture | ClientHello, stream 52: `name=example.com`, TLS 1.2, no `supported_versions` | §7 | MACs, interface ID |
| E14 | [`E14_2026-12-02_tls-certificate.png`](../screenshots/E14_2026-12-02_tls-certificate.png) | 2 Dec, evening | capture | Certificate (3,672 bytes) + OCSP status, readable | §7 | MACs, interface ID |
| E15 | [`E15_2026-12-02_sysmon-eid3-query.png`](../screenshots/E15_2026-12-02_sysmon-eid3-query.png) | 2 Dec | — | Event 3 query for curl / nmap → no results | §9 | — |
| E16 | [`E16_2026-12-02_sysmon-eid22-query.png`](../screenshots/E16_2026-12-02_sysmon-eid22-query.png) | 2 Dec | — | Event 22 query for `localhost` → no results | §9 | — |
| E17 | [`E17_2026-12-02_cmd-nslookup.png`](../screenshots/E17_2026-12-02_cmd-nslookup.png) | 2 Dec 19:25:15 local | in-image | `nslookup localhost 192.168.56.101`: server UnKnown, `127.0.0.1` / `::1` | §6 | — |
| E18 | [`E18_2026-12-02_sysmon-eid1-curl.png`](../screenshots/E18_2026-12-02_sysmon-eid1-curl.png) | 2 Dec, event 08:34:55.277 UTC | in-image | Event 1: `curl.exe` with command A's command line | §9 | — |
| E19 | [`E19_2026-12-02_sysmon-config-query.png`](../screenshots/E19_2026-12-02_sysmon-config-query.png) | 2 Dec | — | `Sysmon64.exe -c \| Select-String` printed nothing | §9, §11 | — |

## B. Captures (`pcap/`)

| ID | File | Content | Packets |
|---|---|---|---|
| P01 | [`p07-lab-share.pcap`](../pcap/p07-lab-share.pcap) | HTTP session + SYN scan, 08:34:55–09:03:58 UTC | 229 |
| P02 | [`p07-dns-share.pcap`](../pcap/p07-dns-share.pcap) | `nslookup` query/response pairs, 17:25:15 UTC | 3 DNS pairs |

Both are classic pcap: the same packets as the originals, without the pcapng system metadata (OS, hardware, interface names).

## C. Exports and logs (`evidence/`)

| ID | File | Content |
|---|---|---|
| R01 | [`conversations.csv`](../evidence/conversations.csv) | IPv4 conversations of P01 |
| R02 | [`endpoints.csv`](../evidence/endpoints.csv) | IPv4 endpoints of P01 |
| R03 | [`packets-excerpt.txt`](../evidence/packets-excerpt.txt) | Handshake, Nmap probe, SYN/ACK, scanner RST, closed-port RST, DNS pair |
| R04 | [`commands-output-ABC.txt`](../evidence/commands-output-ABC.txt) | PowerShell transcript of a re-run of A, B and C (usernames masked) |
| T01 | [`timing-log.txt`](../evidence/timing-log.txt) | Local times of each command + the SYN/ACK prediction |

## D. Integrity

SHA-256 hashes of every screenshot, capture and export are in [SHA256SUMS](../SHA256SUMS). Check them with `sha256sum -c SHA256SUMS` (Linux/macOS) or `Get-FileHash` (PowerShell).
