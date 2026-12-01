[← Project 01](../README.md) · [Full report](report.md) · [Architecture](architecture.md) · [Baseline](baseline.md) · [Portfolio](../../README.md)

# Evidence register

Screenshots were captured on 18–19 November 2026. Hostnames, usernames, SIDs, IP addresses and the Splunk Cloud stack name were masked before publishing, and image metadata has been stripped. Times in PowerShell are local (UTC+2); Splunk times are as displayed (see Finding 1 in the report about the time-zone setting).

| # | File | What it proves | Report |
|---|---|---|---|
| E01 | [E01_2026-11-18_4688-command-line.png](../screenshots/E01_2026-11-18_4688-command-line.png) | Event 4688 records the full command line `cmd.exe /c echo cmdline-test`, launched by powershell.exe | §7 |
| E02 | [E02_2026-11-18_4625-4776-failed-logons.png](../screenshots/E02_2026-11-18_4625-4776-failed-logons.png) | 3 failed `runas` attempts give 3 pairs of 4625 + 4776, each pair in the same second | §7 |
| E03 | [E03_2026-11-19_network-path.png](../screenshots/E03_2026-11-19_network-path.png) | Lenovo → MacBook: TCP 9997 succeeded, ping 0% loss, TTL 64 (same subnet) | §8 Finding 3 |
| E04 | [E04_2026-11-19_cloud-reach-9997.png](../screenshots/E04_2026-11-19_cloud-reach-9997.png) | Lenovo → Splunk Cloud input host on TCP 9997: `TcpTestSucceeded : True` | §7 |
| E05 | [E05_2026-11-19_forwarder-active.png](../screenshots/E05_2026-11-19_forwarder-active.png) | `list forward-server`: one active forward (SSL), no inactive ones | §7 |
| E06 | [E06_2026-11-19_splunk-two-sources.png](../screenshots/E06_2026-11-19_splunk-two-sources.png) | Exactly two sources in 24 h: Sysmon 103,829 + Security 5,975 = 109,804 events | §7 |
| E07 | [E07_2026-11-19_e2e-source.png](../screenshots/E07_2026-11-19_e2e-source.png) | The marked test event at the source: 4688 at 13:48:36 | §7 |
| E08 | [E08_2026-11-19_e2e-splunk.png](../screenshots/E08_2026-11-19_e2e-splunk.png) | The same event in Splunk: 13:48:36.873, same host, 4688. The marker exists only in the command line, so command lines are forwarded | §7 |
| E09 | [E09_2026-11-19_search1-4688.png](../screenshots/E09_2026-11-19_search1-4688.png) | Search 1 (unfiltered run): 3,821 events of 4688 arrive. The top row predates the command-line fix | §7, §11 |
| E10 | [E10_2026-11-19_search2-sysmon1.png](../screenshots/E10_2026-11-19_search2-sysmon1.png) | Search 2: Sysmon Event 1, including the forwarder's own helper processes | §8 Finding 4 |
| E11 | [E11_2026-11-19_search3-4625.png](../screenshots/E11_2026-11-19_search3-4625.png) | Search 3: 7 failed logons on one host (times shown in UTC, before the time-zone fix) | §8 Finding 2 |

## Raw outputs

| File | What it is |
|---|---|
| [2026-11-18_project01_baseline.txt](../commands/2026-11-18_project01_baseline.txt) | Endpoint baseline: OS, Defender, Sysmon, audit policy |
| [audit-policy-before.txt](../commands/audit-policy-before.txt) / [audit-policy-after.txt](../commands/audit-policy-after.txt) | Audit policy before and after the changes |
| [sysmon-self-block before](../troubleshooting/2026-11-18_sysmon-self-block_before.txt) / [after](../troubleshooting/2026-11-18_sysmon-self-block_after.txt) | Sysmon Event 27/28 evidence for the troubleshooting case |
