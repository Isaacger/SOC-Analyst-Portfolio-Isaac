[← Project 06](../README.md) · [Report](../report/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../report/appendix.md) · [Portfolio](../../README.md)

# Open items and residual limitations

Status after the follow-up evidence collected on 2026-11-30. None of these items blocks the project. Each one is stated in the report with the right label.

## Closed by the follow-up evidence

| # | Item | How it was closed |
|---|---|---|
| O4 | DHCP server `.100` not confirmed | **Closed.** VirtualBox DHCP config shows server `192.168.56.100`, pool `.101`–`.254` (E12) |
| — | Target clock offset inferred from logs only | **Closed.** VM `date` shows EST, which is UTC−5 (E11) |
| F7 | DNS lookups left the lab | **Fix tested.** `nmap -n -sn` (E10) and `-n` added to the RoE |
| — | Why scan 03 ran on Monday | **Explained.** The Friday 16:18 attempt failed with `Error #487` (T01) |
| O14 | Scope sign-off date | Recorded as 2026-11-27 (scope written 14:21, before the first scan) |

## Partly closed

| # | Item | Status |
|---|---|---|
| O9 | VM reboot between sessions | `rpcinfo` is not installed (E11), so the RPC port map could not be taken. The reboot is still a [Hypothesis], supported by the PIDs |
| F7 | Sysmon proof that `-n` stops the DNS events | Inconclusive (T02): the query filtered on `192.168.56.101`, which can never match a DNS event. Re-run and filter on `nmap`. The steps are in [Test 1B](test-1b-sysmon-dns-comparison.md) |

## Residual limitations (recorded in the report, §11)

| # | Item |
|---|---|
| O1 | No artefact from Thursday 26 Nov; the evidence covers Fri 27 and Mon 30 |
| O2 | MacBook ping (E06) is undated |
| O3 | No prediction was recorded before scan 01, and none was added afterwards |
| O5 | VirtualBox adapters 2–4 not shown. The single route in E03 supports one NIC |
| O6 | VirtualBox, Npcap and Sysmon versions not recorded |
| O7 | Friday Sysmon view limited to the 5 newest events |
| O8 | Friday `auth.log` capture (E07) ends before scans 04 and 05 |
| — | Target lease file absent (`/var/lib/dhcp3/`, E11); the actual lease was not captured |
| O11 | Cause of the VirtualBox "Invalid settings detected" banner not recorded |
