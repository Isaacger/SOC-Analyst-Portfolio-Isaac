[← Project 04](../README.md) · [Full report](../docs/report.md) · [Evidence register](../docs/evidence-register.md) · [Portfolio](../../README.md)

# SPL searches

Each `.spl` file can be pasted straight into **Splunk → Search**. The header is a Splunk comment block (` ``` … ``` `), which Splunk ignores when it runs the search. The header gives the question the search answers, its logic, false positives, evidence and next step.

The field names are Spanish (`Nombre_de_cuenta`, `Subestado`, `Tipo de inicio de sesión`), because that is how Splunk extracted them from this Spanish-locale endpoint. On an English system, use `Account_Name`, `Sub_Status` and `Logon_Type`.

## Detection

| File | Detects | MITRE | Status | Evidence |
|---|---|---|---|---|
| [alert-failed-logons.spl](alert-failed-logons.spl) | 3+ failed logons for one account in 15 minutes | T1110.001 | ✅ Fired in a controlled test | [E09](../screenshots/E09_2026-11-23_alert-first-run-blank-logon-type.png)–[E11](../screenshots/E11_2026-11-23_alert-triggered.png) |

## Hunting searches

| # | File | Question it answers | Evidence |
|---|---|---|---|
| 01 | [01-failed-logons.spl](01-failed-logons.spl) | Which accounts fail to log on, how often, from where? | [E02](../screenshots/E02_2026-11-23_search01-failed-logons.png) |
| 02 | [02-logon-type-breakdown.spl](02-logon-type-breakdown.spl) | How is the machine accessed? | [E03](../screenshots/E03_2026-11-23_search02-logon-types.png) |
| 03 | [03-new-user-created.spl](03-new-user-created.spl) | Which local accounts were created, and by whom? | [E04](../screenshots/E04_2026-11-23_search03-new-user.png) |
| 04 | [04-lolbin-process-creation.spl](04-lolbin-process-creation.spl) | Which abusable built-in tools ran, and what started them? | [E05](../screenshots/E05_2026-11-23_search04-lolbins.png) |
| 05 | [05-sysmon-network-by-process.spl](05-sysmon-network-by-process.spl) | Which processes talk to the network? | [E06](../screenshots/E06_2026-11-23_search05-network-results.png) |
| 06 | [06-dns-queries.spl](06-dns-queries.spl) | Which processes resolve which names? | [E07](../screenshots/E07_2026-11-23_dns-test-domain-check.png) (targeted check) |
| 07 | [07-admin-group-changes.spl](07-admin-group-changes.spl) | Who was added to Administrators, and by whom? | Not captured |

## Dashboard

[dashboard.json](dashboard.json) is a Dashboard Studio definition. Import it via **Dashboards → Create New Dashboard → Dashboard Studio → Source**. It has three panels: failed logons over time, by account and by status, with a global time range of the last 30 days.
