[← Project 02](../README.md) · [Full report](report.md) · [Timeline](timeline.md) · [Portfolio](../../README.md)

# Evidence register

All screenshots were captured on 21 November 2026, after the second scenario session. My Windows account name, the machine name and SIDs are masked, and image metadata has been stripped. PowerShell output is in UTC. Splunk shows Helsinki time (UTC+2).

| # | File | What it proves | Report |
|---|---|---|---|
| E01 | [E01_2026-11-21_scenario-commands.png](../screenshots/E01_2026-11-21_scenario-commands.png) | Session 2 PowerShell history: the evidence queries, group removal (by SID) and account deletion | §5 |
| E02 | [E02_2026-11-21_4625-substatus.png](../screenshots/E02_2026-11-21_4625-substatus.png) | `labfakeuser` failures with SubStatus `0xC0000064` and `labuser` failures with `0xC000006A`, each paired with a 4776 | §7 |
| E03 | [E03_2026-11-21_4624-split-token.png](../screenshots/E03_2026-11-21_4624-split-token.png) | Two type 2 logons at 10:36:02 whose logon IDs (`0x2b77670`, `0x2b776ea`) point at each other | §7 |
| E04 | [E04_2026-11-21_account-lifecycle.png](../screenshots/E04_2026-11-21_account-lifecycle.png) | One `New-LocalUser` → 5 events in the same second; 4732/4733 record the member as a SID; 4726 deletion | §7 |
| E05 | [E05_2026-11-21_splunk-timeline.png](../screenshots/E05_2026-11-21_splunk-timeline.png) | The same 46 events in Splunk, matching PowerShell to the second after converting to UTC | §6 |

E05 shows the search with `| table _time EventCode`. The saved search also includes the `Message` column, which was left out of the screenshot because the raw messages contain my account name and SIDs.
