# Gap analysis - what this lab cannot see, and why

Every row is a lesson from an earlier project. The "Evidence" column names the file that says it. A blind spot is not a failure of the detections; it is a limit of what the lab collects.

| # | Blind spot | Why | ATT&CK it would hide | Proven in | Evidence |
|---|---|---|---|---|---|
| 1 | SYN scans on the endpoint | Nmap with Npcap sends raw packets below the Windows network stack, so Sysmon Event 3 has nothing to log for a SYN scan. A connect scan is visible; a SYN scan is not. | T1046 | P06, P07 | P06 `README.md` line 72 and `screenshots/README.md` (E08: "Connect scan visible, SYN scan not") |
| 2 | Email body content | `EmailEvents` holds metadata only (subject, sender, URLs in `EmailUrlInfo`), not the message body. The 182 Cyrillic letters and 393 invisible characters in sample-12813 were invisible to every KQL rule. | T1566 | P09 | P09 `kql/R3-mixed-script-subject.kql` header |
| 3 | LSASS access | Sysmon Event 10 (process access) was turned off to cut noise (about half a million events a day before tuning). Credential dumping would not be logged. | T1003.001 | P03 | P03 `README.md` line 83 and `docs/report.md` line 105 |
| 4 | Kerberos and domain attacks | There is no Active Directory in the lab, so there are no domain controller events (4768, 4769, 4771). | T1558 | Lab design | - (absence, nothing to cite) |
| 5 | Network C2 and exfiltration | No network sensor or IDS. Only the endpoint (Sysmon EID 3) and Wireshark captures taken by hand. | T1071, T1041 | Lab design | - (absence) |
| 6 | SIEM coverage is thin | The Splunk Cloud trial was due to end around 3 Dec, so only saved results remain. The Sentinel collection rule gathers only 5 event IDs (4624, 4625, 4688, 4720, 4732), so 4726 (account deleted) and 4733 (removed from group) never reach Sentinel. | T1070, T1531 | P05, P08 | P05 `kql/04-new-admin-account.kql` (closing note), P05 `docs/report.md` line 34, P08 `docs/report.md` line 328 |

## What this means for the detections

- D1 to D4 depend on 5 Windows event IDs. If one of them is not collected, the detection is silent, and nothing tells you that.
- D5 needs process-creation events with the parent image. Sentinel gets 4688, but P05 never checked that the parent field is filled, so D5 is unverified there.
- An attacker who removes a backdoor account (4726) or removes a group member (4733) is **invisible in Sentinel**. This is the most directly fixable gap: add those two IDs to the collection rule.

## Biggest blind spot

The one I rank highest is telemetry coverage: a detection cannot see an event that is never collected, and nothing in my lab tells me when collection stops. I explain this in my own words in section 12.3 of the report. Credential theft (row 3) and the thin Sentinel collection (row 6) are my own configuration choices, so they are the ones I can actually fix. Rows 4 and 5 are lab-design limits that cannot be closed without new infrastructure.
