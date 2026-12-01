[← Project 04](../README.md) · [Full report](report.md) · [SPL searches](../splunk/) · [Portfolio](../../README.md)

# Evidence register

All screenshots were captured in Splunk Cloud between 2026-11-20 and 2026-11-23. Times are shown in **EET (UTC+2)**. Image metadata has been stripped from every image.

**Redacted:** the Windows username in E12 and the machine-specific part of the SID in E04. Lab account names (`labuser`, `labfakeuser`) are kept as evidence.

| # | File | What it proves | Related |
|---|---|---|---|
| E01 | [E01_2026-11-23_field-validation.png](../screenshots/E01_2026-11-23_field-validation.png) | Splunk extracts Spanish field names. `mvindex(Nombre_de_cuenta,-1)` gives the target account | Method |
| E02 | [E02_2026-11-23_search01-failed-logons.png](../screenshots/E02_2026-11-23_search01-failed-logons.png) | `labfakeuser` 5 failures (`0xC0000064`), `labuser` 3 failures (`0xC000006A`), with times and sources | [`01`](../splunk/01-failed-logons.spl) |
| E03 | [E03_2026-11-23_search02-logon-types.png](../screenshots/E03_2026-11-23_search02-logon-types.png) | 172 logons by type and result. Failures only in types 2 and 3 | [`02`](../splunk/02-logon-type-breakdown.spl) |
| E04 | [E04_2026-11-23_search03-new-user.png](../screenshots/E04_2026-11-23_search03-new-user.png) | `labuser` created 2026-11-20 15:05:15, SID extracted (masked). Predates the `created_by` column | [`03`](../splunk/03-new-user-created.spl) |
| E05 | [E05_2026-11-23_search04-lolbins.png](../screenshots/E05_2026-11-23_search04-lolbins.png) | LOLBin counts and parents: cmd 59, powershell 15, rundll32 11, whoami 2 | [`04`](../splunk/04-lolbin-process-creation.spl) |
| E06 | [E06_2026-11-23_search05-network-results.png](../screenshots/E06_2026-11-23_search05-network-results.png) | Network connections per process (results table only, query not visible). splunkd on port 9997 only | [`05`](../splunk/05-sysmon-network-by-process.spl) |
| E07 | [E07_2026-11-23_dns-test-domain-check.png](../screenshots/E07_2026-11-23_dns-test-domain-check.png) | **Targeted check:** the Project 03 test domain resolved by powershell.exe, `QueryStatus` 9501. Shows Sysmon 22 reaches Splunk | [`06`](../splunk/06-dns-queries.spl) (summary not captured) |
| E08 | [E08_2026-11-23_alert-config.png](../screenshots/E08_2026-11-23_alert-config.png) | Alert configuration: scheduled, cron, trigger > 0, action, throttle in the description. Taken before the alert fired | [`alert`](../splunk/alert-failed-logons.spl) |
| E09 | [E09_2026-11-23_alert-first-run-blank-logon-type.png](../screenshots/E09_2026-11-23_alert-first-run-blank-logon-type.png) | First alert run: 4 failures for `labfakeuser`, but `logon_types` **blank** (the bug) | [`alert`](../splunk/alert-failed-logons.spl) |
| E10 | [E10_2026-11-23_alert-search-fixed.png](../screenshots/E10_2026-11-23_alert-search-fixed.png) | Fixed search: `logon_types = 3`, substatus `0xC0000064` | [`alert`](../splunk/alert-failed-logons.spl) |
| E11 | [E11_2026-11-23_alert-triggered.png](../screenshots/E11_2026-11-23_alert-triggered.png) | Triggered Alerts: fired 2026-11-23 13:31:32 EET, Medium, per result | [`trigger-alert-test.ps1`](../commands/trigger-alert-test.ps1) |
| E12 | [E12_2026-11-23_dashboard.png](../screenshots/E12_2026-11-23_dashboard.png) | Three-panel dashboard, last 30 days. Account panel is the **pre-fix** version (username masked) | [`dashboard.json`](../splunk/dashboard.json) |

## Not captured

| Item | Why it matters |
|---|---|
| Search 07 (4732) results | The Administrators-group additions remain an unverified lead |
| Search 06 full DNS summary | The per-process DNS picture is not evidenced |
| Dashboard after the account-panel fix | E12 shows the double-counting version |
