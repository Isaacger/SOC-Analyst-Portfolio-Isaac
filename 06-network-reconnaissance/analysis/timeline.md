[← Project 06](../README.md) · [Report](../report/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../report/appendix.md) · [Portfolio](../../README.md)

# Investigation chronology

All times are scanner-host local time (**UTC+2**). *Target clock* times are converted with the −7 h offset derived in [correlation.md](correlation.md).

**Time source** for each row: **H** = Nmap file header (authoritative) · **I** = timestamp visible inside the screenshot · **L** = target log line · **M** = file modification time preserved in the project archive (weakest; shows when the file was saved, not when the action happened).

The evidence covers **two work sessions: Friday 27 Nov and Monday 30 Nov 2026**. No file, screenshot or log carries a Thursday (26 Nov) date. If planning work was done on Thursday, it left no artefact, so it is not shown here.

## Session 1 — Friday 2026-11-27: lab build, isolation, scans, telemetry

| Time | Action | Result | Evidence | Source |
|---|---|---|---|---|
| 14:21 | Project scaffold written (README, report template with scope/RoE, isolation and scan command files) | Scope and RoE written down before any scan | (working templates, not published) | M |
| ≤14:34 | Installed Nmap 7.993 and Npcap; verified installer signature and SHA-256 | Authenticode *Valid*, signer Nmap Software LLC | E01 | M |
| — | Found extracted VM inside OneDrive (syncing); moved to `C:\Lab\VMs` | Troubleshooting | author notes | — |
| 14:48 | VirtualBox **Snapshot 1** (*Instantánea 1*) taken | Baseline | E05 | I |
| ≤14:52 | Adapter 1 set to host-only, cable connected, promiscuous deny | I1 ✅ | E02 | M |
| ≤15:16 | Target checks: `ifconfig eth0`, `route -n`, `ping 8.8.8.8` | `.101`, no gateway, network unreachable. I2–I4 ✅ | E03 | M |
| ≤15:24 | Lenovo: `ping -n 3 192.168.56.101`; forwarding check | 3/3 replies; no forwarding interface. I5–I6 ✅ | E04 | M |
| ≤15:34 | Forwarding check repeated | Same result (duplicate) | X01 | M |
| 15:36:28 | VM shut down (`sudo … /sbin/poweroff`) | — | E07 (target 08:36:28) | L |
| 15:38 | **Snapshot 2** (*Instantánea 2*) taken, VM powered off | Pre-scan rollback point. I8 ✅ | E05 | I |
| 15:39:45 | VM booted from Snapshot 2 (`sshd[3900]` starts) | — | E07 (target 08:39:45) | L |
| 15:44:05 | Console login as `msfadmin` | — | E07 (target 08:44:05) | L |
| 15:47 | `nmap -sV -T3` top-1000 run, saved into an old working folder (not part of the P06 set) | 23 open ports | X02, X03 | I |
| 15:47:42–48 | Target logs `sshd` "no identification string" and 2× `rlogind` "illegal port" from `.1` | Footprint of the 15:47 `-sV` | E07 (target 08:47:42–48) | L |
| 16:08:17–16:08:27 | **Scan 01** `-sn` (ARP) | 3 hosts up, 9.80 s | S01 | H |
| 16:08:27 | Sysmon EID 3: nmap UDP → `172.20.10.1:53` | DNS lookup at the end of 01 | E08 | I |
| 16:09:51–16:13:20 | **Scan 01b** `-sn --disable-arp-ping` | 3 hosts up, 209.01 s, 253 MAC errors | S02 | H |
| 16:13:20 | Sysmon EID 3: nmap UDP → `172.20.10.1:53` | DNS lookup at the end of 01b | E08 | I |
| 16:14:11–16:14:23 | **Scan 02** `-sS -p- -T4` | 30 open TCP, 12.44 s | S03 | H |
| 16:14:12 | Sysmon EID 3: nmap UDP → `172.20.10.1:53` | No TCP event for the SYN scan | E08 | I |
| 16:14 (target 09:14) | — | **No** `auth.log` entries for the SYN scan | E07 | L |
| 16:18 | First **scan 03** attempt (`-sV`) | **Failed**: `Error #487: Your port specifications are illegal`. 0-byte `.gnmap` | T01 | M |
| 16:19:26–16:19:41 | **Scan 04** `-sU --top-ports 20` | 2 open, 3 open\|filtered, 15.82 s | S05 | H |
| 16:19:27 | Sysmon EID 3: nmap UDP → `172.20.10.1:53` | — | E08 | I |
| 16:21:37 | **Scan 05** `-sT -p 21,22,80` | 3 open, 1.02 s | S06 | H |
| 16:21:38 | Sysmon EID 3: nmap **TCP** `192.168.56.1:40930 → .101:21` | Connect scan is visible to Sysmon | E08 | I |
| ≤16:30 | Target `auth.log` viewed and captured | Visible window ends at target 09:17:01 (16:17 local), before scan 05 | E07 | M |
| ≤16:33 | `Get-WinEvent` Sysmon EID 3 query (last 30 min, first 5) | 5 nmap events | E08 | M |
| undated | MacBook on hotspot: `ping -c 3 192.168.56.101` | 100 % loss. I7 ✅ | E06 | — |

## Between sessions

- Four dynamic high TCP ports changed state (open → closed). **[Hypothesis]** The VM rebooted between the sessions. This is supported by low PIDs on Monday (see the report, §7.2).

## Session 2 — Monday 2026-11-30: service identification and write-up

| Time | Action | Result | Evidence | Source |
|---|---|---|---|---|
| 13:25:01 | VM running from Snapshot 2 (routine `sudo`/`gconftool` entries) | Target is up | E09 (target 06:25:01) | L |
| 13:30:36–13:30:54 | **Scan 03** `-sV -T3 -p <30 ports from 02>` (re-run in the correct folder) | 26 open, 4 closed, 25 version strings, 17.64 s | S04 | H |
| 13:30:39 | Target `sshd[4761]` "no identification string" from `.1` | Footprint of scan 03 | E09 (target 06:30:39) | L |
| 13:30:46–47 | Target `rlogind` × 6 "illegal port" from `.1` | Footprint of scan 03 | E09 (target 06:30:46–47) | L |
| ≤13:38 | Target `auth.log` captured | — | E09 | M |
| 13:58 | First findings table drafted | Superseded by `analysis/findings.md` | — | M |
| 18:04 | **F7 fix test:** `nmap -n -sn 192.168.56.101` | Host up, 0.51 s, no name resolution | E10 | I |
| after 18:04 (saved 18:18) | Sysmon EID 3 query, last 30 min, filtered on `192.168.56.101` | Only OneDrive events shown. Inconclusive, because the filter excludes DNS events | T02 | M |
| ≤18:27 | Target: `cat dhclient.leases` (no such file), `sudo poweroff` (password refused twice), `rpcinfo -p` (command not found), `date` → `08:33:49 EST` | Time zone **EST** confirmed. No lease file, no rpcinfo | E11 | M |
| ≤18:32 | VirtualBox host-only DHCP configuration captured | Server `.100`, pool `.101`–`.254`, enabled | E12 | M |
| 2026-11-30 | Evidence reconciled; final report | — | this repository | — |
