[← Project 03](../README.md) · [Full report](report.md) · [Config](../config/) · [Portfolio](../../README.md)

# Evidence register

All screenshots were captured on 2026-11-22. Splunk shows times in EET (UTC+2); PowerShell output is in UTC. Usernames and the computer name were masked inside the queries themselves (`<host>\<user>`), so no image was edited. Image metadata has been stripped.

| # | File | What it proves | Report |
|---|---|---|---|
| E01 | [E01_2026-11-22_config-before.png](../screenshots/E01_2026-11-22_config-before.png) | `sysmon64 -c` before the change: config `sysmon-lab.xml`, hash `C20B9B98…`, every logging section set to exclude with no rules (log everything) | §3 |
| E02 | [E02_2026-11-22_noise-before-24h.png](../screenshots/E02_2026-11-22_noise-before-24h.png) | 528,834 Sysmon events in 24 h across 17 IDs; 12, 10, 13 and 7 dominate | §3, §9 |
| E03 | [E03_2026-11-22_forwarder-processes.png](../screenshots/E03_2026-11-22_forwarder-processes.png) | Every Splunk forwarder binary by event ID, ≈ 63,500 events/day | §3 |
| E04 | [E04_2026-11-22_forwarder-exclusion-rules.png](../screenshots/E04_2026-11-22_forwarder-exclusion-rules.png) | The 6 exact-path exclusion rules at lines 86–89 and 551–552 of the applied config | §4 |
| E05 | [E05_2026-11-22_config-after.png](../screenshots/E05_2026-11-22_config-after.png) | `sysmon64 -c` after: config `sysmon-p03.xml`, hash `196066F4…`, image loading disabled | §5 |
| E06 | [E06_2026-11-22_repo-config-hashes.png](../screenshots/E06_2026-11-22_repo-config-hashes.png) | The repo's `sysmon-before.xml` and `sysmon-p03.xml` hash to exactly the before and after values | §5 |
| E07 | [E07_2026-11-22_test-events.png](../screenshots/E07_2026-11-22_test-events.png) | Test Events 3, 11 and 22 logged by powershell.exe, including the later Event 11s for the same file | §6 |
| E08 | [E08_2026-11-22_process-tree.png](../screenshots/E08_2026-11-22_process-tree.png) | GUID chain powershell → cmd → whoami, all Medium integrity | §7 |
| E09 | [E09_2026-11-22_field-guide.png](../screenshots/E09_2026-11-22_field-guide.png) | Event 1 for cmd.exe: Image, ParentImage, CommandLine, Hashes, ProcessGuid, User (masked) | §8 |
| E10 | [E10_2026-11-22_noise-after-1h.png](../screenshots/E10_2026-11-22_noise-after-1h.png) | 232 Sysmon events in 1 h after the change; only IDs 1, 3, 22, 11, 13 remain | §9 |

## Integrity check

You can verify the configs yourself. From the repository folder, run:

```bash
sha256sum config/*.xml
```

The output should be `c20b9b98…` for `sysmon-before.xml` and `196066f4…` for `sysmon-p03.xml`, the same values Sysmon reported in E01 and E05.
