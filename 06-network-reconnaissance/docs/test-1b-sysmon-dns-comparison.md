[← Project 06](../README.md) · [Report](../report/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../report/appendix.md) · [Portfolio](../../README.md)

# Project 06 — Test 1B: Sysmon DNS Comparison

| | |
|---|---|
| Date | 2026-11-30 |
| Test | Controlled Nmap host discovery with name resolution disabled |
| Target | `192.168.56.101` |
| Nmap command | `nmap -n -sn 192.168.56.101` |
| Related finding | **F7**: Nmap DNS lookups left the lab through the hotspot on 27 Nov |
| Result | **Nmap test passed. Sysmon verification inconclusive** |

## Objective

Check whether the `-n` fix stops the DNS lookups that were recorded on 27 Nov. To do that, review the Sysmon Event ID 3 (Network Connection) records from the controlled test and compare them with the earlier evidence.

## Method

1. Ran `nmap -n -sn 192.168.56.101` from the Lenovo. `-n` disables name resolution, and `-sn` does host discovery without a port scan.
2. Queried Sysmon Event ID 3 for the last 30 minutes:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3; StartTime=(Get-Date).AddMinutes(-30)} -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match '192.168.56.101' } | Select-Object -First 10 TimeCreated, Message | Format-List
```

3. Compared the output with the baseline from 27 Nov (E08).

## Results

| | Baseline, 27 Nov, without `-n` (E08) | Test, 30 Nov, with `-n` (E10, T02) |
|---|---|---|
| Nmap result | Scans 01, 01b, 02, 04 and 05 completed | Host up, MAC `08:00:27:83:F3:CA`, 0.51 s **[Observed]** |
| Sysmon query filter | `-match 'nmap'` | `-match '192.168.56.101'` |
| nmap Event 3 records | **4 × UDP** `172.20.10.2 → 172.20.10.1:53` (16:08:27, 16:13:20, 16:14:12, 16:19:27) | **None shown.** Only OneDrive TCP connections appeared **[Observed]** |
| DNS-related activity | Present **[Observed]** | **Not determinable** from this query **[Unknown]** |

## Analysis

- **[Observed]** Nmap ran successfully with name resolution disabled (E10).
- **[Interpretation]** The Sysmon query **cannot answer the test question**. It kept only events whose message contains `192.168.56.101`. A DNS event's destination is `172.20.10.1`, so it would have been filtered out whether or not one happened. The baseline query filtered on `nmap`, so the two queries are not comparable.
- **[Interpretation]** With `-sn` against a host on the local segment, discovery uses ARP. ARP never passes through the Windows TCP/IP connection layer, so no nmap TCP Event 3 was expected either.
- **[Interpretation]** The Nmap documentation states that `-n` disables DNS resolution. The test confirms the option works in this lab. Sysmon has **not yet** shown independently that no DNS lookup happened.

## Conclusion

The Nmap test was run with name resolution disabled and completed successfully. The Sysmon verification is **inconclusive** because the query filtered on the target IP and could not match a DNS event. The finding stays **fix applied (RoE rule 6), independent verification pending**.

## To close this test (about 2 minutes)

Run both commands back to back, in an Admin PowerShell:

```powershell
nmap -n -sn 192.168.56.101
```

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3; StartTime=(Get-Date).AddMinutes(-5)} -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'nmap' } | Select-Object TimeCreated, Message | Format-List
```

**Pass:** no nmap event to `172.20.10.1:53` appears. Screenshot it with the clock visible and save it as `E13_2026-11-30_sysmon-after-n-test.png`.

As a control, run `nmap -sn 192.168.56.101` without `-n` and repeat the query. One UDP `:53` event should appear. This proves the query can detect DNS events, so their absence in the pass case means something.

## Evidence

| ID | File |
|---|---|
| E10 | `screenshots/E10_2026-11-30_dns-hygiene-nmap-n-test.png` (originally `P06-Test1-DNS-Scope-Hygiene.png`) |
| T02 | `commands/terminal-excerpts.md` § T02: the query and its review |
| E08 | `screenshots/E08_2026-11-27_sysmon-event3-nmap.png`: the baseline |

## Sanitisation

Usernames, computer names and unrelated identifying information are excluded. The baseline records in E08 have the `User` and `SourceHostname` fields masked. Lab and RFC 1918 addresses are kept as evidence.
