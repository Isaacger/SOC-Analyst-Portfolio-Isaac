[← Project 06](../README.md) · [Report](../docs/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../docs/evidence-register.md) · [Portfolio](../../README.md)

# Scan command record

The commands below are copied **verbatim** from the first line of each raw output file (`# Nmap 7.993 scan initiated … as: …`). That line is written by Nmap itself, so it is the authoritative record of what ran. Nothing here is reconstructed from memory.

Scanner: `C:\Program Files (x86)\Nmap\nmap.exe`, Nmap 7.993. Working directory: `C:\LabEvidence\p06` (prompt visible in E08). Time zone: UTC+2.

| # | Output basename | Exact command | Started | Finished | Elapsed | Notes |
|---|---|---|---|---|---|---|
| 01 | `01-discovery` | `nmap.exe -sn -oA 01-discovery 192.168.56.0/24` | Fri 27 Nov 16:08:17 | 16:08:27 | 9.80 s | Default discovery (ARP on a local segment) |
| 01b | `01b-discovery-icmp` | `nmap.exe -sn --disable-arp-ping -oA 01b-discovery-icmp 192.168.56.0/24` | Fri 27 Nov 16:09:51 | 16:13:20 | 209.01 s | 253 `refresh_hostbatch` errors |
| 02 | `02-tcp-all` | `nmap.exe -sS -p- -T4 -oA 02-tcp-all 192.168.56.101` | Fri 27 Nov 16:14:11 | 16:14:23 | 12.44 s | All 65,535 TCP ports |
| 04 | `04-udp-top20` | `nmap.exe -sU --top-ports 20 -oA 04-udp-top20 192.168.56.101` | Fri 27 Nov 16:19:26 | 16:19:41 | 15.82 s | Limited UDP sample |
| 05 | `05-connect-scan` | `nmap.exe -sT -p 21,22,80 -oA 05-connect-scan 192.168.56.101` | Fri 27 Nov 16:21:37 | 16:21:37 | 1.02 s | Selected ports only |
| 03 | `03-versions` | `nmap.exe -sV -T3 -p 21,22,23,25,53,80,111,139,445,512,513,514,1099,1524,2049,2121,3306,3632,5432,5900,6000,6667,6697,8009,8180,8787,50647,52026,57965,58571 -oA 03-versions 192.168.56.101` | **Mon 30 Nov** 13:30:36 | 13:30:54 | 17.64 s | Port list = the 30 open ports from 02 |

## Failed and follow-up runs

| Run | Exact command / result | When | Evidence |
|---|---|---|---|
| First scan 03 attempt | Nmap stopped with `Error #487: Your port specifications are illegal`; it wrote a 0-byte `.gnmap` and a 124-byte `.nmap` | Fri 27 Nov 16:18 | T01 |
| F7 fix test | `nmap -n -sn 192.168.56.101`. Host up, 0.51 s | Mon 30 Nov 18:04 | E10 |

## Differences from the plan (`scan-commands.ps1`)

| Planned | As executed | Effect |
|---|---|---|
| `nmap -sV -p $Ports` | `nmap -sV -T3 -p <list>` | `-T3` is Nmap's default timing, so no practical change |
| Run order 01 → 05 | 01, 01b, 02, *03 failed*, 04, 05 on Friday; 03 re-run on Monday | The 16:18 attempt hit `Error #487` (T01) |
| `Set-Location …\06-network-reconnaissance\scans` | Working directory `C:\LabEvidence\p06` | Path only |
| No `-n` | No `-n` | DNS lookups left the lab (F7). `-n` tested on 30 Nov (E10) and now required |

## Out-of-set run (kept for correlation only)

| Exact command (from the X02 screenshot) | Started | Where saved | Why it is not part of the P06 set |
|---|---|---|---|
| `nmap -sV -T3 192.168.56.101 -oA "C:\LabEvidence\portfolio\05-metasploitable-scan\metasploitable-scan"` | Fri 27 Nov 15:47 +0200 | Old working folder `05-metasploitable-scan` from an earlier project plan (X03) | Top-1000 ports, not the 02 list. Output files were not supplied with this project. It explains the 15:47 `auth.log` entries |
