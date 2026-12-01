[← Project 06](../README.md) · [Report](../report/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../report/appendix.md) · [Portfolio](../../README.md)

# Cross-source correlation

This document shows how I aligned three independent clocks: the Nmap headers, Windows/Sysmon, and the Metasploitable `auth.log`. The alignment lets the evidence be read as one timeline.

## 1. Target clock offset

The target logs in its own time zone and does not record a UTC offset. I derived the offset from one clean anchor, then tested it against three independent events on the other day.

**Anchor, Monday 30 Nov.** Scan 03 is the only network activity in that window.

| Source | Time |
|---|---|
| S04 header: scan 03 start / end | 13:30:36 / 13:30:54 (UTC+2) |
| E09: first `sshd` footprint | 06:30:39 (target) |

Offset = **target = local − 7 h 00 min**. The scanner is on UTC+2, so the target clock reads UTC−5. **[Interpretation]**

**Validation, Friday 27 Nov.** Each event is converted with the same −7 h offset.

| # | Target log (E07) | Converted | Independent evidence | Agrees? |
|---|---|---|---|---|
| V1 | 08:36:28 `sudo … /sbin/poweroff` | 15:36:28 | E05: Snapshot 2 taken 15:38 with the VM **powered off** | ✅ (~1.5 min later) |
| V2 | 08:39:45 `sshd[3900]` starts listening | 15:39:45 | Boot after the snapshot. E07's window title shows `(Instantánea 2) [Corriendo]` (running from Snapshot 2) | ✅ |
| V3 | 08:47:42 `sshd` + 08:47:47–48 `rlogind` from `.1` | 15:47:42–48 | X02: `nmap -sV` started **15:47 +0200**, ran 15.78 s | ✅ |

Three independent anchors agree, so the offset is **[Confirmed]** to within about a minute.

**Direct confirmation, Monday 30 Nov (E11).** On the VM, `date` returns `Mon Nov 30 08:33:49 EST 2026`. EST is UTC−5 and the scanner is UTC+2, so a 7-hour gap is exactly what the time zones predict. The offset is a **time-zone difference**, not clock error.

> Side note **[Unknown]**: E11 was saved at 18:27 local. If it was captured then, the VM clock (08:33 EST = 15:33 local) was about 2 h 53 min behind at that moment. A VM that is paused or restored without guest additions falls behind like this. Any such lag came after the last scan: the 13:30 scan-03 anchor matches the logs to the second. So it does not affect any correlation above. For future labs: run `date` on the VM straight after each scan.

## 2. Scanner clock vs Sysmon

| Sysmon `TimeCreated` (E08) | Nmap header (S0x) | Δ |
|---|---|---|
| 16:08:27 | 01 done 16:08:27 | 0 s |
| 16:13:20 | 01b done 16:13:20 | 0 s |
| 16:14:12 | 02 start 16:14:11 | +1 s |
| 16:19:27 | 04 start 16:19:26 | +1 s |
| 16:21:38 | 05 start 16:21:37 | +1 s |

`TimeCreated` and the Nmap headers come from the same Windows clock and agree to within 1 s. **[Confirmed]**

`UtcTime` inside each event is consistently about **7.4 s later** than `TimeCreated` (+7.3 to +7.6 s). **[Unknown]** cause. Because `TimeCreated` matches the Nmap headers, the analysis uses `TimeCreated` only.

## 3. What each scan left behind

| Scan | Method | Sysmon EID 3 (scanner) | Target `auth.log` | Conclusion |
|---|---|---|---|---|
| 01 | ARP ping sweep | UDP DNS only | none (09:08 target) | Layer-2 only, invisible to the target's applications |
| 01b | ICMP/TCP ping, no ARP ping | UDP DNS only | none | — |
| 02 | SYN (`-sS`) | UDP DNS only, **no TCP** | **none** in 09:14:11–09:14:23 | Half-open scan, invisible to host logs on both ends |
| 04 | UDP | UDP DNS only (shown) | outside E07 window (ran at target 09:19, window ends 09:17:01) | Target side not captured |
| 05 | Connect (`-sT`) | **TCP → .101:21** | outside E07 window | Visible to Sysmon |
| X02 (Fri 15:47) | `-sV` full connect | outside query window | `sshd` + 2× `rlogind` | Visible on the target |
| 03 (Mon 13:30) | `-sV` full connect | not queried | `sshd` + 6× `rlogind` | Visible on the target |

## 4. Identity correlation

| Identifier | E02 VirtualBox | E03 VM `ifconfig` | S01–S06 Nmap | E08 Sysmon |
|---|---|---|---|---|
| Target MAC | `08002783F3CA` | `08:00:27:83:f3:ca` | `08:00:27:83:F3:CA` | — |
| Target IP | — | `192.168.56.101` | `192.168.56.101` | Dest `192.168.56.101`, hostname `METASPLOITABLE` |
| Scanner IP (lab side) | — | — | `.1` localhost-response | Source `192.168.56.1` |
| Scanner IP (hotspot side) | — | — | — | Source `172.20.10.2` → DNS `172.20.10.1` |
| Scanner as seen by target | — | — | — | E07/E09: `from 192.168.56.1` |

## 5. Gaps that limit correlation

- E07 ends at target 09:17:01, so scans 04 and 05 are not covered on the target side.
- E08 shows only the 5 newest events. The ports 22/80 connections from scan 05 and its DNS event are missing.
- E06 (MacBook) has no timestamp, so it cannot be placed on the timeline.
