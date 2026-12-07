[← Project 07](../README.md) · [Report](report.md) · [Filters](../filters.txt) · [Evidence index](evidence-register.md) · [Portfolio](../../README.md)

# Project 07 — Wireshark Traffic Investigation

| | |
|---|---|
| Status | Complete |
| Work sessions | **Wed 2026-12-02**: lab capture (HTTP, scan), analysis, DNS re-capture with `nslookup`, HTTPS capture of example.com, Sysmon correlation, write-up |
| Report date | 2026-12-02 |
| Author | Isaac De Arco |
| GitHub folder | `07-wireshark-traffic-analysis/` |
| Time zone | Packet times are **UTC** (Wireshark display set to UTC). PowerShell times are local, **UTC+2**, and are marked "local" |

Conclusion labels used in this report:
**[Observed]** read directly from a packet, screenshot or output · **[Interpretation]** my reading of what was observed · **[Confirmed]** a check that settles it.

Evidence IDs (`E01`–`E19`, `P01`–`P02`, `R01`–`R04`, `T01`) are listed in [evidence register](evidence-register.md).

---

## 1. Overview

I captured lab traffic between the Windows host (192.168.56.1) and Metasploitable2 (192.168.56.101) on the VirtualBox host-only network, using the capture filter `host 192.168.56.101`. The capture contains one curl HTTP request and a Nmap SYN scan of ports 1–100. Wireshark shows the full TCP handshake and the HTTP request and response in plain text. The scan appears on the wire as 100 SYN probes from a single source port: 6 ports answered SYN/ACK and 94 answered RST, matching my prediction of 6 open ports. The first DNS query for `localhost` never reached the wire because Windows answered it locally; repeated with `nslookup`, it produced an authoritative answer from the lab server (section 6). HTTPS to example.com, captured in a separate file, exposes the server name (SNI) and, under TLS 1.2, the certificate, but not the content.

## 2. Scope

- **Lab captures** `p07-lab.pcapng` (HTTP and scan) and `p07-dns.pcapng` (DNS, 17:23–17:25 UTC): host-only interface, capture filter `host 192.168.56.101`. Shareable copy of the DNS capture: `pcap/p07-dns-share.pcap`. The shareable copy is `pcap/p07-lab-share.pcap`, the same 229 packets written as classic pcap, which drops the pcapng system details (OS, hardware, interface names).
- **HTTPS capture** `p07-https.pcapng`: `curl.exe -4 https://example.com` on the internet-facing interface, capture filter `tcp port 443`, in a separate file. It also contains other real internet traffic from the same seconds, so it stays on the laptop and only cropped screenshots of the example.com stream, with MAC addresses and the interface ID masked, are included.
- Out of scope: any host other than the lab target. [Confirmed] Statistics of the lab capture list only lab addresses (section 3).

## 3. Environment

| Item | Value |
| --- | --- |
| Host | Windows 10 22H2, 192.168.56.1 on the VirtualBox host-only adapter ("Ethernet 2") |
| Target | Metasploitable2, 192.168.56.101 (MAC 08:00:27:83:F3:CA, Oracle VirtualBox NIC) |
| Tools | Wireshark with Npcap (installed with Nmap), Nmap 7.993, curl 8.13.0, Sysmon v15.22 (config from Project 03) |
| Time | Wireshark: View → Time Display Format → UTC Date and Time of Day |
| Capture options | Only the host-only interface, capture filter `host 192.168.56.101` (E01) |

[Observed] Lab capture: 229 packets, 2026-12-02 08:34:55.417 to 09:03:58.098 UTC.

IPv4 conversations (`evidence/conversations.csv`) and endpoints (`evidence/endpoints.csv`):

| Address A | Address B | Packets | Bytes | A→B | B→A |
| --- | --- | --- | --- | --- | --- |
| 192.168.56.1 | 192.168.56.101 | 215 | 13,203 | 111 | 104 |
| 192.168.56.101 | 192.168.56.255 | 6 | 1,629 | 6 | 0 |

[Observed] The only other IPv4 address is 192.168.56.255, the host-only subnet broadcast: six NetBIOS "browser announcement" packets sent by Metasploitable2 itself (`\MAILSLOT\BROWSE`, name `METASPLOITABLE`). Eight ARP packets complete the capture. Two of them come from 192.168.56.100, the VirtualBox DHCP server, asking for .101. [Interpretation] Nothing outside the lab subnet was captured.

## 4. Method

Commands (full list in `commands/capture-actions.ps1`), each preceded by `Get-Date` so the output carries its own time:

```powershell
Get-Date -Format "HH:mm:ss"; curl.exe -s -o NUL -w "%{http_code}`n" http://192.168.56.101/
Get-Date -Format "HH:mm:ss"; Resolve-DnsName localhost -Server 192.168.56.101 -Type A
Get-Date -Format "HH:mm:ss"; nmap -n -sS -p 1-100 192.168.56.101
```

Timing log (`evidence/timing-log.txt` and E02–E04):

| Step | Local (UTC+2) | UTC | Result |
| --- | --- | --- | --- |
| A: curl HTTP | 10:34:55 | 08:34:55 | `200` (E02) |
| B: DNS localhost | 10:52:33 | 08:52:33 | `localhost A 1200 Question 127.0.0.1` (E03) |
| Prediction before C | | | **6 SYN/ACKs**, the open ports in 1–100 from Project 06 (`02-tcp-all.nmap`): 21, 22, 23, 25, 53, 80 |
| C: Nmap SYN scan | 11:03:19 | 09:03:19 | 6 open, 94 closed (reset), 1.03 s (E04) |

`evidence/commands-output-ABC.txt` is a PowerShell transcript of a second run of A, B and C at 11:44–11:46 local, after the capture had stopped. It shows the same results (200; the same DNS output; the same 6 open ports) but its packets are not in the capture. The usernames in it are masked.

## 5. TCP handshake

Filter `tcp.port == 80` (stream 0, curl source port 46139). Relative sequence and acknowledgment numbers; Len is the TCP payload.

| # | Time (UTC) | Direction | Flags | Seq | Ack | Len |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 08:34:55.416778 | .1:46139 → .101:80 | SYN | 0 | 0 | 0 |
| 2 | 08:34:55.417515 | .101:80 → .1:46139 | SYN, ACK | 0 | 1 | 0 |
| 3 | 08:34:55.417718 | .1 → .101 | ACK | 1 | 1 | 0 |
| 4 | 08:34:55.418089 | .1 → .101 | PSH, ACK (GET /) | 1 | 1 | 78 |
| 5 | 08:34:55.418315 | .101 → .1 | ACK | 1 | 79 | 0 |
| 6 | 08:34:55.438209 | .101 → .1 | PSH, ACK (HTTP 200) | 1 | 79 | 1067 |
| 7 | 08:34:55.439796 | .1 → .101 | FIN, ACK | 79 | 1068 | 0 |
| 8 | 08:34:55.442649 | .101 → .1 | FIN, ACK | 1068 | 80 | 0 |
| 9 | 08:34:55.442808 | .1 → .101 | ACK | 80 | 1069 | 0 |

[Observed] Raw initial sequence numbers: client **3168522827** (packet 1, E05), server **1375665402** (packet 2, E06). Packet 2's raw acknowledgment is 3168522828, the client's ISN + 1. Wireshark's initial round-trip time is 0.94 ms (E07).

**Why is the ACK in packet 2 equal to 1, not 0?** Wireshark shows sequence numbers relative to each side's random starting number (ISN). A SYN carries no data but counts as one byte of sequence space, so the server acknowledges ISN + 1: "I received your SYN; the next byte I expect is number 1". In raw numbers that is 3168522827 + 1 = 3168522828. [Confirmed in packet 2]

**Packet 5's ACK = packet 4's seq + its length (1 + 78 = 79). What does it mean?** The server has received every byte of the request up to byte 78 and expects byte 79 next. It acknowledges the 78-byte GET before it sends the 1,067-byte response in packet 6, which arrives about 20 ms later.

**Server header.** [Observed] The response (E08, Follow TCP Stream) reads `Server: Apache/2.2.8 (Ubuntu) DAV/2` and `X-Powered-By: PHP/5.2.4-2ubuntu5.10`. [Confirmed] Project 06's version scan (`scans/p06/03-versions.nmap`, 30 Nov) reports `80/tcp open http Apache httpd 2.2.8 ((Ubuntu) DAV/2)`: the banner on the wire and Nmap's version detection agree exactly. [Observed] The server's `Date:` header says 30 Nov 2026 17:18:45 GMT, about 1.6 days behind the capture time, so the VM's clock is wrong. This matches Project 06, where the VM clock was seen falling behind after the VM was paused or restored from a snapshot. The packet timestamps (taken by the host) are used for the timeline, not the server's own clock.

**What an observer reads in HTTP.** [Observed] Everything: method and path (`GET /`), `Host: 192.168.56.101`, `User-Agent: curl/8.13.0`, and the full HTML of the page, including the default login hint `msfadmin/msfadmin` shown on the Metasploitable2 home page (E07 and E08).

## 6. DNS

**The planned query never left the host.** [Observed] Command B ran at 10:52:33 local (08:52:33 UTC), inside the capture window (08:34:55–09:03:58 UTC), yet the lab capture contains **0 DNS packets**: no UDP or TCP port 53 at all. The PowerShell output lists the record under `Section: Question` with TTL 1200 (E03), not under `Answer`. [Interpretation] Windows' DNS client resolves the name `localhost` itself and does not send it to a server, even when `-Server` is given. The empty capture is a real finding with a proven cause, not a capture fault: the same capture recorded the HTTP session and the scan.

**Corrected capture.** `nslookup` uses its own resolver and always sends the query to the server named on the command line:

```powershell
Get-Date -Format "HH:mm:ss"; nslookup localhost 192.168.56.101
```

**Why does this query stay inside the lab when Nmap's lookups in Project 06 didn't?** [Observed in Project 06, finding F7] Without `-n`, Nmap made reverse-DNS lookups through the Windows system resolver, and Sysmon recorded them as UDP `172.20.10.2 → 172.20.10.1:53`: the phone hotspot, outside the lab. [Interpretation] A DNS query goes to whichever server the client asks. `nslookup localhost 192.168.56.101` names the lab server explicitly, so the query is sent only to .101. The Project 07 scan used `-n`, so Nmap made no lookups at all. [Observed] The lab capture has no DNS packets during the scan, and Sysmon has no Event 3 for `nmap.exe` (section 9).

**Lab DNS pair.** [Observed] The query ran at 19:25:15 local (17:25:15 UTC) with capture filter `host 192.168.56.101` (`pcap/p07-dns-share.pcap`, E17). The capture holds three query/response pairs between 192.168.56.1 and 192.168.56.101:53/UDP:

| Frames | Query | Response |
| --- | --- | --- |
| 3–4 | PTR `101.56.168.192.in-addr.arpa` (id 0x0001) | **SERVFAIL** (rcode 2) after 47.9 ms |
| 5–6 | A `localhost` (id 0x0002) | `127.0.0.1`, authoritative |
| 7–8 | AAAA `localhost` (id 0x0003) | `::1`, authoritative |

[Interpretation] `nslookup` first asks the server for its own name with a reverse lookup. The server has no reverse record for .101 and answers SERVFAIL, which is why the output says `Servidor: UnKnown` (E17). It then asks for both the IPv4 (A) and IPv6 (AAAA) address of `localhost`.

The A pair, frames 5 and 6:

| Field | Query (frame 5) | Response (frame 6) |
| --- | --- | --- |
| Transaction ID | 0x0002 | 0x0002 |
| Ports | 192.168.56.1:55633 → 192.168.56.101:53 | 192.168.56.101:53 → 192.168.56.1:55633 |
| QR / RD / RA / AA | 0 / 1 / 0 / 0 | 1 / 1 / 1 / **1** |
| Query name and type | `localhost`, A | `localhost`, A (question repeated) |
| Answer | — | `localhost A 127.0.0.1` |
| Authority | — | `localhost NS localhost.` |
| TTL | — | 604800 s (7 days) |
| Response time (`dns.time`) | — | 2.5 ms |

**How does the client know this response belongs to its query?** [Observed] The response carries the same transaction ID (0x0002), comes back from port 53 to the client's source port 55633, and repeats the question (`localhost`, type A). Each of the three queries used a new ID (0x0001, 0x0002, 0x0003) and a new source port, so the three answers cannot be confused.

**What does the AA flag tell you?** [Observed] AA = 1 on both `localhost` answers, and AA = 0 on the SERVFAIL. [Interpretation] The BIND server on Metasploitable2 (ISC BIND 9.4.2 in Project 06's version scan) holds a `localhost` zone of its own and answers from it as the authority, not from cache. RA = 1 means it also offers recursion to any client that asks: an open resolver, which is acceptable in an isolated lab but a finding on a real network.

[Confirmed] The real server answers with TTL 604800. The earlier `Resolve-DnsName` output showed TTL 1200 under `Section: Question` (E03), so that answer did not come from .101: Windows answered `localhost` itself.


## 7. HTTP vs HTTPS

| | HTTP (lab, port 80) | HTTPS (example.com, port 443) |
| --- | --- | --- |
| Destination IP and port | Visible | Visible |
| Server name | `Host:` header, visible | SNI `example.com` in the ClientHello, visible in plain text |
| Path, headers, User-Agent | Visible (E07) | Encrypted |
| Page content | Visible (E08) | Encrypted (`tls.app_data` shows only "Application Data") |
| Server certificate | n/a | Visible with TLS 1.2 (E14); encrypted with TLS 1.3 |

[Observed] The HTTPS capture `p07-https.pcapng` was taken on the internet-facing interface while running `curl.exe -4 https://example.com`. The example.com connection is TCP stream 52: 192.168.1.102:51199 → 104.20.23.154:443.

- **ClientHello** (frame 11081, `tls.handshake.extensions_server_name == "example.com"`, E13): `Extension: server_name ... name=example.com` in clear text. The client offers version TLS 1.2 (0x0303) with 21 cipher suites, and the extensions are server_name, status_request (OCSP), supported_groups, ec_point_formats, signature_algorithms, session_ticket, ALPN, extended_master_secret and renegotiation_info. There is **no** `supported_versions` extension, so the client did not offer TLS 1.3.
- **Certificate** (frame 11089, `tcp.stream == 52 && tls.handshake.type == 11`, E14): a readable `TLSv1.2 Record Layer: Handshake Protocol: Certificate` of 3,672 bytes, reassembled from 3 TCP segments. It is followed by a readable `Certificate Status` message carrying an OCSP response with `responseStatus: successful`.

[Confirmed] TLS 1.2 was negotiated. A readable Certificate message is only possible in TLS 1.2, because TLS 1.3 encrypts it, and the client never offered 1.3. [Observed] After the handshake, `tls.app_data` shows only "Application Data": the HTTP request and the page are encrypted.

[Interpretation] An observer of HTTPS learns who I talk to (IP, the SNI `example.com`, the certificate and its OCSP status), how much and when, but not what is said. With TLS 1.3 the certificate would be hidden too, but the SNI would still be visible unless Encrypted Client Hello is used.

[Interpretation] `curl.exe` on Windows uses the built-in Schannel TLS library, which on Windows 10 offers TLS 1.2 by default; that matches what the ClientHello shows.

## 8. The scan on the wire

All counts from `p07-lab.pcapng` (`Displayed: N` in Wireshark; E09–E12).

| Filter | Meaning | Count |
| --- | --- | --- |
| `ip.dst==192.168.56.101 && tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.srcport!=46139` | Scan probes (SYN only) | **100** |
| `ip.src==192.168.56.101 && tcp.flags.syn==1 && tcp.flags.ack==1` | SYN/ACK: open ports | **7** = 6 scan (21, 22, 23, 25, 53, 80) + 1 curl handshake |
| `ip.src==192.168.56.101 && tcp.flags.reset==1` | RST/ACK: closed ports | **94** |
| `ip.src==192.168.56.1 && tcp.flags.reset==1` | Scanner RST to open ports | **6** (21, 22, 23, 25, 53, 80) |

- [Confirmed] **Prediction 6, result 6.** The six SYN/ACK ports are exactly Project 06's open ports in 1–100, and exactly what Nmap printed.
- [Observed] 100 probes = 6 SYN/ACK + 94 RST: every probe got one answer, so there were no retransmissions. All 100 probes went out within 25 ms (09:03:21.397 to 09:03:21.422), each to a different port, starting with Nmap's most common ports (80, 21, 53, 25, 23, 22).
- [Observed] 168 ms before the first probe, the host sent an ARP request for .101 and got the reply (frames 19–20). [Interpretation] This is Nmap's host discovery: on a local subnet it uses ARP instead of ping.
- **Half-open pattern.** [Observed] For each open port: SYN → SYN/ACK → RST from the scanner, and never a final ACK. Frames 27–28 show it for port 80; the excerpt is in the appendix. The connection is never completed, so no application on the target sees a session.
- [Observed] The scanner's six RSTs have TTL 128, the DF bit set and window 0, the same IP profile as curl's packets. Nmap's own probes have random TTLs and no DF. [Interpretation] Windows' TCP stack sent the RSTs, not Nmap: it received SYN/ACKs for connections it had never opened and reset them. This is also why Sysmon sees no socket (section 9).

**Fingerprint: curl SYN vs Nmap SYN.** Frame 1 vs frame 21:

| | curl's SYN | Nmap probe SYN |
| --- | --- | --- |
| Source port | 46139 (one ephemeral port per connection) | 48871 for **all 100** probes |
| Window size | 64240 | **1024** on every probe |
| TCP options | MSS 1460, NOP, Window Scale 8, NOP, NOP, SACK permitted (no timestamps) | **MSS 1460 only** |
| IP TTL | 128 (Windows default) | Random per probe: 23 different values between 37 and 59 |
| IP DF bit | Set | Not set |
| Frame length | 66 bytes | 58 bytes |

[Observed] Nmap reuses one source port for the whole scan. [Interpretation] Nmap builds its probes itself instead of asking Windows to connect. That is why they are recognisable: a tiny window of 1024, a single MSS option, no window scaling or SACK, a TTL no real OS would pick at random, one fixed source port, and 100 ports in 25 ms.

## 9. Network ↔ endpoint correlation (Wireshark + Sysmon)

Sysmon v15.22 with the Project 03 configuration was running during the capture. Sysmon `UtcTime` and Wireshark (UTC) line up directly.

| Activity | Wireshark (UTC, source port) | Sysmon | Match? |
| --- | --- | --- | --- |
| A: curl → .101:80 | SYN 08:34:55.417, source port 46139; GET + 200 | Event 1: `curl.exe`, UtcTime **08:34:55.277**, command line `... http://192.168.56.101/` (E18). Event 3: none for port 46139 | Partial: process, command line and time match (process start 140 ms before the SYN); no network event |
| B: DNS localhost | `Resolve-DnsName`: no packet. `nslookup`: 6 DNS packets at 17:25:15 UTC (section 6) | Event 22: none for `localhost` | Consistent: the first query was never sent |
| C: SYN scan | 100 SYNs, 6 SYN/ACK, 94 RST, source port 48871 | Event 3: none for `nmap.exe` | Expected: raw packets create no socket |

**A. curl.** [Observed] Sysmon Event 1 shows `C:\Windows\System32\curl.exe` starting at 08:34:55.277 UTC with the same command line as command A (E18). Wireshark's SYN from port 46139 follows 140 ms later, at 08:34:55.417. [Observed] The Event 3 query filtered on `curl.exe`/`nmap.exe` and destination 192.168.56.101 returned nothing (E15). [Observed] Sysmon was running and logging at that moment: it recorded the curl process itself (Event 1). [Interpretation] The Project 03 configuration uses `include` rules for NetworkConnect (selected programs, paths and ports), and `C:\Windows\System32\curl.exe` on port 80 matches none of them, so its connection is not logged. The config excerpt could not be captured: `Sysmon64.exe -c | Select-String` returned nothing (E19), so this rests on my review of the configuration during the lab. The strongest proof, the same source port in both sources, is therefore not available. Time plus command line is a partial correlation.

**B. DNS.** [Observed] The Event 22 query for `localhost` returned nothing (E16). [Confirmed] The `Resolve-DnsName` query never left the host (section 6), so there was nothing to see on the wire either. [Interpretation] Sysmon Event 22 comes from the Windows DNS client; my review of the configuration also found `localhost` excluded in its DnsQuery rules (not shown, E19). `nslookup` uses its own resolver, so it is not expected in Event 22 at all.

**C. Scan.** [Observed] No Event 3 for `nmap.exe`. [Confirmed] The same configuration does log `nmap.exe`: in Project 06 it recorded Nmap's UDP DNS lookups and its connect-scan TCP connection (Project 06, E08). [Interpretation] Sysmon Event 3 is generated when Windows opens a TCP connection. A SYN scan sends hand-made packets through Npcap and never asks Windows for a connection, so there is nothing for Sysmon to report, and Windows itself resets the half-open connections (section 8). This answers my Project 06 defence question: a SYN scan is visible on the network, not in the endpoint's connection log. [Confirmed] Project 06 ran both on the same host and Sysmon config: the SYN scan (02) left no TCP Event 3, while the connect scan (05, `-sT`) produced `TCP 192.168.56.1:40930 → 192.168.56.101:21` at 16:21:38 on 27 Nov (Project 06, E08). The difference is the scan method, not missing telemetry.

## 10. Detection ideas and ATT&CK

| Technique | What it looks like here | How a SOC spots it |
| --- | --- | --- |
| **T1046 Network Service Discovery** | 100 SYNs to 100 ports in 25 ms, from one source port, with window 1024, MSS-only options, random TTL; a 94 % RST answer rate | Network IDS or flow rules: one source touching many ports on one host within seconds, SYNs without a completed handshake, many RSTs. Signature: window 1024 + MSS-only SYN (for example the Suricata/ET "Nmap SYN scan" rules). Zeek `conn.log` shows the states `S0`/`REJ` in bulk. Endpoint logs alone miss it (section 9). |
| **T1040 Network Sniffing** | This project itself: Wireshark on Npcap in promiscuous mode | Endpoint: Sysmon Event 1 for `Wireshark.exe`, `dumpcap.exe` or `tshark.exe`; the Npcap driver install or load (Sysmon Event 6, service creation 7045); new `.pcap`/`.pcapng` files (Sysmon Event 11). Network: a NIC in promiscuous mode. On switched networks sniffing only sees the host's own and broadcast traffic, which is why this lab used a host-only network. |

Other signals in this capture: plain-text HTTP exposing credentials hints and server versions (`Server:` and `X-Powered-By:`), and SNI exposing destinations even under TLS.

## 11. Limitations

- **DNS on the wire.** The original `Resolve-DnsName localhost` produced no packet; the cause is proven in section 6 and the query was repeated with `nslookup` in a second capture. The DNS fields come from that capture and the packet excerpt; there is no Wireshark screenshot of the expanded response.
- **HTTPS capture filter.** The hostname filter `host example.com` did not validate in the capture options, so the HTTPS capture used `tcp port 443` and the example.com connection was isolated afterwards by its SNI and TCP stream (52). The ServerHello is not shown; the TLS version is settled by the ClientHello and the readable Certificate message.
- **No source-port correlation for curl.** Sysmon's NetworkConnect `include` rules do not cover `curl.exe` on port 80. Adding a rule for it, or for destination 192.168.56.101, would allow the exact match.
- **Sysmon config not shown.** `Sysmon64.exe -c | Select-String` printed nothing (E19); the include/exclude rules are cited from my review during the lab. Writing the output to a file first (`Sysmon64.exe -c > sysmon-config.txt`) is the fix.
- **Transcript timing.** `commands-output-ABC.txt` is a re-run after the capture; the captured run is documented by the screenshots in E02–E04.
- **Project 06 comparison.** Open ports, the Apache version, the connect-scan Event 3 and the DNS leak are taken from my Project 06 package (scan files `02-tcp-all.nmap`, `03-versions.nmap`; evidence E08); they are cited, not repeated here.

## 12. Lessons and interview summary

**Lessons**

- A filter that returns nothing is a result that needs a cause. The DNS query was missing because Windows never sent it, not because the capture failed.
- Relative and raw sequence numbers tell the same story; the "+1" is the SYN being acknowledged.
- A SYN scan is loud on the network and quiet on the endpoint, so the two sources complement each other.
- Keep lab captures and real captures in separate, clearly named files. A wrongly named file nearly put my own internet traffic into the evidence.

**Interview summary**

I captured traffic on the lab network interface using a capture filter to isolate the test traffic, and I used UTC timestamps to make event correlation accurate. I learned that the TCP handshake starts with SYN, continues with SYN/ACK, and finishes with ACK, where the ACK is ISN + 1 because it acknowledges the received SYN sequence number. In HTTP, someone monitoring the network can read the GET request and Apache version, while in HTTPS they cannot read the encrypted content but can still see the SNI `example.com` and the TLS 1.2 certificate. The Nmap scan generated 100 SYN probes from one source port, with 6 SYN/ACK responses and 94 RST responses, and I recognised it by its pattern and its fixed window size of 1024. Sysmon recorded the curl process as Event ID 1 about 140 milliseconds before the SYN, but it did not record Event ID 3 for it because the Sysmon config does not include curl, and the SYN scan was invisible because Nmap sends raw packets and never opens a normal Windows connection. The main problem was that the DNS query never left the host because Windows answered `localhost` itself; I proved it from the empty capture and the TTL 1200 answer, and `nslookup` then sent a real query that the lab server answered.

## Appendix A: Filters

Every filter used, with one line explaining it (also in `filters.txt`):

```text
# Project 07 - Wireshark filters used (one line each: filter  # what it shows)

# Capture filter (set before capturing, BPF syntax)
host 192.168.56.101                                   # capture only packets to or from the lab target

# Display filters - p07-lab
tcp.port == 80                                        # all packets of the curl HTTP session (handshake, GET, 200, close)
http.request                                          # the HTTP request in plain text (method, URI, Host, User-Agent)
tcp.stream eq 0                                       # the single curl TCP stream, used by Follow > TCP Stream
ip.dst==192.168.56.101 && tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.srcport!=46139   # Nmap SYN probes (curl's SYN excluded by its source port)
ip.src==192.168.56.101 && tcp.flags.syn==1 && tcp.flags.ack==1                         # SYN/ACK replies: open ports (plus curl's handshake)
ip.src==192.168.56.101 && tcp.flags.reset==1                                           # RST/ACK replies: closed ports
ip.src==192.168.56.1 && tcp.flags.reset==1                                             # scanner side RSTs to open ports: the half-open signature
tcp.srcport == 48871                                  # every Nmap probe (Nmap reused one source port for the whole scan)
tcp.window_size_value == 1024 && tcp.flags.syn==1 && tcp.flags.ack==0                  # Nmap SYN fingerprint: window 1024
arp                                                   # Nmap's ARP host discovery just before the scan

# Display filters - DNS
dns                                                   # DNS query and response pair
dns.flags.response == 0                               # queries only
dns.flags.response == 1                               # responses only
dns.time                                              # response time, added to the response by Wireshark
dns.id == 0x0002                                      # the A query and its response, paired by transaction ID
dns.flags.authoritative == 1                          # authoritative answers (the server's own localhost zone)
dns.flags.rcode == 2                                  # SERVFAIL: the reverse lookup nslookup makes for the server itself

# Display filters - HTTPS (separate capture, never shared)
tcp port 443                                          # capture filter for the HTTPS capture
tls.handshake.extensions_server_name == "example.com" # the ClientHello for example.com (stream 52)
tcp.stream == 52                                      # every packet of the example.com connection
tls.handshake.type == 1                               # ClientHello: SNI (server_name) visible in plain text
tls.handshake.type == 2                               # ServerHello: negotiated TLS version
tls.handshake.type == 11                              # Certificate message: visible in clear only with TLS 1.2
tls.app_data                                          # encrypted application data: content not readable
```

## Appendix B: Packet excerpts

From `evidence/packets-excerpt.txt` (frames 1–3 handshake, 21 Nmap probe, 27 SYN/ACK, 28 scanner RST, 42 closed-port RST). Short form:

```text
Frame 1   08:34:55.416778  192.168.56.1:46139 > 192.168.56.101:80   [S]   seq=3168522827 win=64240 ttl=128 DF  MSS1460,NOP,WS8,NOP,NOP,SACK
Frame 2   08:34:55.417515  192.168.56.101:80 > 192.168.56.1:46139   [SA]  seq=1375665402 ack=3168522828 win=5840 ttl=64 DF
Frame 3   08:34:55.417718  192.168.56.1:46139 > 192.168.56.101:80   [A]   seq=3168522828 ack=1375665403
Frame 21  09:03:21.396902  192.168.56.1:48871 > 192.168.56.101:80   [S]   win=1024 no-DF  MSS1460 only
Frame 27  09:03:21.397543  192.168.56.101:80 > 192.168.56.1:48871   [SA]  open port
Frame 28  09:03:21.397640  192.168.56.1:48871 > 192.168.56.101:80   [R]   ttl=128 DF win=0  (half-open teardown)
Frame 42  09:03:21.399171  192.168.56.101:62 > 192.168.56.1:48871   [RA]  closed port

p07-dns-share.pcap
Frame 5   17:25:15.478706  192.168.56.1:55633 > 192.168.56.101:53   DNS id=0x0002 QR=0 RD=1  A localhost
Frame 6   17:25:15.481252  192.168.56.101:53 > 192.168.56.1:55633   DNS id=0x0002 QR=1 AA=1 RD=1 RA=1  A 127.0.0.1 TTL 604800 (dns.time 2.5 ms)
```

## Appendix C: Sysmon output

See E15, E16, E18 and E19, and section 9.

## Appendix D: Evidence index

All screenshots, captures and exports with their IDs, times and masking: [evidence register](evidence-register.md).
