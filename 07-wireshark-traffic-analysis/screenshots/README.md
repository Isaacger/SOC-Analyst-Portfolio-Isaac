[← Project 07](../README.md) · [Report](../docs/report.md) · [Filters](../filters.txt) · [Evidence index](../docs/evidence-register.md) · [Portfolio](../../README.md)

# Screenshot captions

Naming: `E<ID>_<YYYY-MM-DD>_<what>.png`. All images are sanitised copies: the MAC addresses and interface ID in the HTTPS screenshots are masked. Packet times are UTC; PowerShell times are UTC+2.

| File | What it shows | Why it matters |
|---|---|---|
| [`E01_2026-12-02_capture-options.png`](E01_2026-12-02_capture-options.png) | Capture options: host-only interface only, filter host 192.168.56.101 | Proves the capture was lab traffic only |
| [`E02_2026-12-02_cmd-A-http-200.png`](E02_2026-12-02_cmd-A-http-200.png) | Command A: curl → 200 | Start of the HTTP session in the capture |
| [`E03_2026-12-02_cmd-B-dns-localhost.png`](E03_2026-12-02_cmd-B-dns-localhost.png) | Resolve-DnsName localhost: Section Question, TTL 1200 | The answer never came from .101 |
| [`E04_2026-12-02_cmd-C-nmap-scan.png`](E04_2026-12-02_cmd-C-nmap-scan.png) | Prediction 6, then the SYN scan: 6 open, 94 closed | Prediction written before the scan |
| [`E05_2026-12-02_handshake-syn-raw-seq.png`](E05_2026-12-02_handshake-syn-raw-seq.png) | Packet 1 SYN, raw seq 3168522827 | Handshake start |
| [`E06_2026-12-02_handshake-synack.png`](E06_2026-12-02_handshake-synack.png) | Packet 2 SYN/ACK, raw ack = ISN + 1 | Why the ACK is 1 |
| [`E07_2026-12-02_http-request-packet4.png`](E07_2026-12-02_http-request-packet4.png) | Packet 4: GET in plain text | What HTTP exposes |
| [`E08_2026-12-02_http-follow-tcp-stream.png`](E08_2026-12-02_http-follow-tcp-stream.png) | Follow TCP Stream: request + Apache/2.2.8 | Server banner matches Project 06 |
| [`E09_2026-12-02_scan-probes-syn.png`](E09_2026-12-02_scan-probes-syn.png) | 100 SYN probes from one source port | Scan count |
| [`E10_2026-12-02_scan-open-synack.png`](E10_2026-12-02_scan-open-synack.png) | SYN/ACK: 6 open ports + curl | Open ports on the wire |
| [`E11_2026-12-02_scan-closed-rst.png`](E11_2026-12-02_scan-closed-rst.png) | RST/ACK from closed ports | 94 closed |
| [`E12_2026-12-02_scan-scanner-rst.png`](E12_2026-12-02_scan-scanner-rst.png) | Scanner RSTs to the open ports | Half-open signature |
| [`E13_2026-12-02_tls-clienthello-sni.png`](E13_2026-12-02_tls-clienthello-sni.png) | ClientHello: SNI example.com, TLS 1.2 | What HTTPS still exposes |
| [`E14_2026-12-02_tls-certificate.png`](E14_2026-12-02_tls-certificate.png) | Certificate + OCSP readable | Proof of TLS 1.2 |
| [`E15_2026-12-02_sysmon-eid3-query.png`](E15_2026-12-02_sysmon-eid3-query.png) | Sysmon Event 3 query: no results | No network event for curl or the scan |
| [`E16_2026-12-02_sysmon-eid22-query.png`](E16_2026-12-02_sysmon-eid22-query.png) | Sysmon Event 22 query: no results | The localhost query was never sent |
| [`E17_2026-12-02_cmd-nslookup.png`](E17_2026-12-02_cmd-nslookup.png) | nslookup: real query to .101 | Corrected DNS capture |
| [`E18_2026-12-02_sysmon-eid1-curl.png`](E18_2026-12-02_sysmon-eid1-curl.png) | Sysmon Event 1: curl at 08:34:55.277 UTC | 140 ms before its SYN |
| [`E19_2026-12-02_sysmon-config-query.png`](E19_2026-12-02_sysmon-config-query.png) | Sysmon config query printed nothing | Why the config rules rest on notes |
