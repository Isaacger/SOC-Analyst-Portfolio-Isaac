[← Project 06](../README.md) · [Report](../report/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../report/appendix.md) · [Portfolio](../../README.md)

# Scope and Rules of Engagement

## Principle

**Owning a device does not put it in scope. The written scope does.** Anything not listed below is off-limits, even if I own it.

## In scope

| Asset | Address | Permitted activity |
|---|---|---|
| VirtualBox host-only network | `192.168.56.0/24` | Host discovery (01, 01b) |
| Metasploitable 2 | `192.168.56.101` | All-port TCP, `-sV`, top-20 UDP, connect scan, reading its logs |
| VirtualBox DHCP server | `192.168.56.100` (E12) | Discovery only |

## Out of scope, and why

| Asset | Reason |
|---|---|
| MacBook | It is my analysis workstation, not a target. It sits on the hotspot network, which I do not control. Its only role was one negative reachability test (E06) |
| Phone hotspot and its subnet (`172.20.10.0/28`) | The phone acts as a router, and behind it is the mobile carrier's network. Any device that joins shares the subnet. One typo (`/24` instead of `/28`, or the wrong interface) would send packets to systems I have no permission to touch. Carriers may also flag or block scan traffic |
| Internet and carrier addresses | No authorisation |
| Exploitation of any kind, including 1524/tcp | Not authorised. This project is reconnaissance only |

| | Host-only 192.168.56.0/24 | Hotspot |
|---|---|---|
| Who controls it | Me (VirtualBox) | Phone + carrier |
| Internet access | None (E03) | Yes |
| Other devices | Only my VMs | Anything that joins |
| Role in P06 | Target network | Out of scope |

## Rules of engagement

1. Timing no faster than `-T4`.
2. No NSE scripts (`--script`, `-sC`, `-A`).
3. Scan from the host-only adapter, against `192.168.56.0/24` only. `scan-commands.ps1` enforces this with a scope guard.
4. Take a VirtualBox snapshot before scanning.
5. Run isolation checks I1–I7 first. **If any check fails, stop.**
6. **Added after finding F7:** use `-n` on every scan, so that no DNS lookups leave the lab. Tested on 2026-11-30 (E10).

## Compliance record

| Rule | Complied | Evidence |
|---|---|---|
| 1 Timing | ✅ fastest was `-T4` (02) | S01–S06 headers |
| 2 No NSE | ✅ | S01–S06 headers |
| 3 Scope | ✅ every target is `192.168.56.0/24` or `.101` | S01–S06 headers |
| 4 Snapshot | ✅ Snapshot 2 at 15:38, first scan at 16:08 | E05 |
| 5 Isolation checks | ✅ I1–I6 before scans. I7 (MacBook) is undated | E02–E06 |
| Packets stayed in scope | ✅ for scan traffic. ⚠️ DNS lookups went to the hotspot on 27 Nov. Fixed with `-n` (rule 6) | E08, E10 |
| 6 `-n` | ✅ follow-up test, 30 Nov 18:04 | E10 |

*Signed: Isaac De Arco, 2026-11-27.*
