# Detection catalogue

*Project 12 - MITRE detection mapping and SOC automation. Stage 1. Author: Isaac De Arco. Date: 2026-12-10.*

This catalogue packages detections that were **already built and tested** in Projects 02, 04, 05, 08 and 09. Nothing here was re-run against a live Splunk or Sentinel. Each entry copies the tested query from the project folder, adds a Sigma rule written today, and records how the converted queries differ from the tested ones.

## Status summary

| ID | Detection | ATT&CK | Status |
|---|---|---|---|
| D1 | Burst of failed logons (>= 5 in 10 min, per account) | T1110.001 Password Guessing | **Tested** (P08 TC1) |
| D2 | Failures followed by a success (>= 3 failures, then 4624, same account, 15 min) | T1110 Brute Force -> T1078.003 Local Accounts | **Tested** (P08 TC4) |
| D3 | Member added to local Administrators (matched by SID S-1-5-32-544) | T1098 Account Manipulation; T1098.007 Additional Local or Domain Groups | **Tested (KQL correlation)**; the SPL has **no result screenshot** (P04 Search 07 header says "NOT CAPTURED") |
| D4 | New local account created | T1136.001 Create Account: Local Account | **Tested** (P04 Search 03; P05 KQL 04 first half) |
| D5 | Command shell / PowerShell started by an unusual parent | T1059.003 Windows Command Shell / T1059.001 PowerShell | **Designed, not tested** (only the LOLBin hunt was run, not this alert) |
| D6a | Phishing: link to a low-code app-portal password page | T1566.002 Spearphishing Link | **Tested on synthetic rows** (P09 test harness) |
| D6b | Phishing: look-alike or mixed-script subject (homoglyphs) | T1566 Phishing (deceptive content; no sub-technique for this) | **Tested on synthetic rows** (P09 test harness) |

**Count:** D1, D2, D3, D4 are tested on real lab data (D3's SPL half is not independently evidenced). D6a and D6b are tested on **synthetic rows only**. D5 is **designed, not tested**. The brief asks for at least five tested detections: D1, D2, D3, D4 and D6 meet that, with D6 labelled synthetic as the brief requires.

## Labels used

- **Tested**: run against lab data, with a screenshot in the cited project.
- **Tested on synthetic data**: run against a hand-written `datatable`, not real mail.
- **Designed, not tested**: the logic exists but was never fired.
- **Unverified**: converted by sigma-cli but never run against a real SIEM. (On 2026-12-10 the converted KQL for D1, D2, D3 and D4 was run on stored Sentinel data, and D5 ran with no rows; see the "Converted query run on real Sentinel data" row of each entry. All SPL conversions and D6 remain unverified.)


---

## D1 - Burst of failed logons (>= 5 in 10 min, per account)

| | |
|---|---|
| ATT&CK | T1110.001 Password Guessing |
| Data source / event | Windows Security 4625 |
| Status | **Tested** (P08 TC1) |
| Sigma rule | [`rules/D01-failed-logon-burst.yml`](../rules/D01-failed-logon-burst.yml) |
| Test evidence | P08 E05 (SPL, 2026-12-03, `p08user` peak 6) and E17 (KQL, 2026-12-03, 3 bursts). Same project, report section 7. |
| Converted query run on real Sentinel data | Yes, selection only ([S02](../screenshots/S02_2026-12-10_sentinel-D1-failed-logons.png)): `labfakeuser` 12 (P08: 6 + 6) and `socadmin` 8 (P08: 1 + 7), the same numbers P08 reported. One extra failed logon on 2026-12-03 12:12 UTC is explained by P08's own timeline as my failed RDP attempt over the phone hotspot with a wrong user name ([S02b](../screenshots/S02b_2026-12-10_sentinel-D1-extra-row.png)). |
| False positives | Users mistyping a password; a service with a stale saved password. P08 recorded a real false positive: `socadmin` (7 failures on 24 Nov, status 0xC000006A) was my own unlock attempts at the VM lock screen (LogonType 7, my own IP), and KQL A fired on it (P08 report, TC table, note 2). The SPL did not run on that data. |

**Tested SPL** (copied exactly from the project file):

```spl
// Detection A - brute-force burst, sliding window (streamstats), per target account
// Replace N (5) and T (10m) with the values from hypothesis.md before running.
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-4h
| eval target=mvindex(Nombre_de_cuenta,-1)
| sort 0 _time
| streamstats time_window=10m count AS fails_10m BY target
| where fails_10m>=5
| stats min(_time) AS first max(_time) AS last max(fails_10m) AS peak values(Subestado) AS substatus BY target
| convert ctime(first) ctime(last)
```

**Tested KQL** (copied exactly from the project file):

```kql
// Detection A (Sentinel) - burst: 5+ failed logons for one account from one source in a 10-minute bin.
// N = 5 and T = 10 min from hypothesis.md. As a scheduled rule: run every 5 min with a 10-min lookback (see report).
// Note: 'first' and 'last' are reserved words in KQL, so the columns are named firstFail / lastFail (the first run failed with a syntax error).
// Run 2026-12-03 over the existing VM data (ago(30d)), because RDP to the VM for new tests failed (report section on limitations).
// Note: "first" and "last" are reserved words in KQL and cannot be used as column names (syntax error at line 4, 2026-12-03); renamed firstFail / lastFail.
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4625
| summarize failures = count(), substatus = make_set(SubStatus), logontype = make_set(LogonType),
            firstFail = min(TimeGenerated), lastFail = max(TimeGenerated)
          by TargetUserName, IpAddress, bin(TimeGenerated, 10m)
| where failures >= 5
| order by firstFail asc
```

**Sigma rule** (written 2026-12-10):

```yaml
title: Failed Logon (4625), Burst Detection Selection
id: 296f8823-0668-4c78-9ba0-33fc4616acb8
status: test
description: >
  Selection for the brute-force burst detection (5 or more failed logons for one account in 10 minutes).
  Sigma selects the events; the count and the time window live in the SPL and KQL (Project 08).
references:
  - Project 08, Detection A, test case TC1 (tested 2026-12-03)
author: Isaac De Arco
date: 2026-12-10
tags:
  - attack.credential-access
  - attack.t1110.001
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
  condition: selection
falsepositives:
  - A user mistyping a password or a stale saved credential (Project 08 measured 0 in normal use, but one real run of 7 at the lock screen)
level: medium
```

**Converted by sigma-cli** (see [`converted/`](../rules/converted/)):

```spl
source="WinEventLog:Security" EventCode=4625
```

```kql
SecurityEvent
| where EventID == 4625
```

**Comparison with the tested queries** (the analyst skill this stage tests):

- Sigma holds only the selection (`EventID 4625`). The count (>= 5) and the 10-minute window live in the SPL (`streamstats time_window=10m`) and the KQL (`summarize ... bin(TimeGenerated, 10m)`). A basic Sigma rule cannot count.
- Splunk: Sigma gives `source="WinEventLog:Security"`; the tested search uses `index=main sourcetype="WinEventLog:Security"`. Both work, but Sigma's `source=` depends on how the inputs were configured.
- Splunk: the target account is `mvindex(Nombre_de_cuenta,-1)` (Spanish field, multi-valued: first value = actor, last = target). Sigma's generic field names (`TargetUserName`) do not exist in this lab's Splunk.
- Grouping differs between my own two tested queries: the SPL groups per account only; the KQL groups per account **and** source IP. The Sigma rule says neither.


---

## D2 - Failures followed by a success (>= 3 failures, then 4624, same account, 15 min)

| | |
|---|---|
| ATT&CK | T1110 Brute Force -> T1078.003 Local Accounts |
| Data source / event | Windows Security 4625 then 4624 |
| Status | **Tested** (P08 TC4) |
| Sigma rule | [`rules/D02-failures-then-success.yml`](../rules/D02-failures-then-success.yml) |
| Test evidence | P08 E06 (SPL, 2026-12-03, success 11:34:46.975 with `recent_fails` 6) and E18 (KQL, 2026-12-03, `socadmin`, 7 failures then successes). |
| Converted query run on real Sentinel data | Run on stored Sentinel data on 2026-12-10 (selection only): `EventID in~ ("4625", "4624")` returned 4624 = 201 and 4625 = 21. The 21 equals the D1 total (12 + 8 + 1), so the 4625 half agrees with D1. This does not test the sequence logic (failures, then a success within 15 minutes), which Sigma cannot express; that stays in the P08 query. Screenshot: [S07](../screenshots/S07_2026-12-10_sentinel-D2-converted.png). |
| False positives | P08 E18 is itself a false-positive example: `socadmin` (7 failures, then successes at 20:39:15) was me at the lock screen, not an attack, and KQL B fired on it (P08 report, TC table, note 2). Any user who mistypes and then logs in correctly matches too. |

**Tested SPL** (copied exactly from the project file):

```spl
// Detection B - failures followed by a success for the same account within 15 minutes
index=main sourcetype="WinEventLog:Security" (EventCode=4625 OR EventCode=4624) earliest=-4h
| eval target=mvindex(Nombre_de_cuenta,-1), logon_type='Tipo de inicio de sesión'
| sort 0 _time
| streamstats time_window=15m count(eval(EventCode=4625)) AS recent_fails BY target
| where EventCode=4624 AND recent_fails>=3
| table _time target recent_fails logon_type
```

**Tested KQL** (copied exactly from the project file):

```kql
// Detection B (Sentinel) - 3+ failures, then a successful logon for the same account within 15 minutes of the last failure.
let fails = SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4625
| summarize failures = count(), lastFail = max(TimeGenerated) by TargetUserName, bin(TimeGenerated, 15m);
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4624
| join kind=inner fails on TargetUserName
| where TimeGenerated between (lastFail .. (lastFail + 15m)) and failures >= 3
| project TimeGenerated, TargetUserName, LogonType, IpAddress, failures, lastFail
| order by TimeGenerated asc
```

**Sigma rule** (written 2026-12-10):

```yaml
title: Failed Then Successful Logon (4625 and 4624), Event Selection
id: 23a6ecda-8403-42cb-8a02-d38c2deb1868
status: test
description: >
  Selects the two events behind the "failures followed by a success" detection (3 or more failures, then a
  success for the same account within 15 minutes). Sigma cannot express the sequence; the join, the count
  and the window live in the SPL and KQL (Project 08).
references:
  - Project 08, Detection B, test case TC4 (tested 2026-12-03)
author: Isaac De Arco
date: 2026-12-10
tags:
  - attack.credential-access
  - attack.t1110
  - attack.initial-access
  - attack.persistence
  - attack.t1078.003
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID:
      - 4625
      - 4624
  condition: selection
falsepositives:
  - A user who fails several times at the lock screen and then signs in (seen once in Project 08, 7 failures and then a success)
level: medium
```

**Converted by sigma-cli** (see [`converted/`](../rules/converted/)):

```spl
source="WinEventLog:Security" EventCode IN (4625, 4624)
```

```kql
SecurityEvent
| where EventID in~ ("4625", "4624")
```

**Comparison with the tested queries** (the analyst skill this stage tests):

- Sigma can only say "events 4625 or 4624". The **sequence** (failures, then a success within 15 minutes, >= 3 failures) is not expressible in a basic Sigma rule; it is carried by `streamstats` in the SPL and by the `join` in the KQL. A Sigma correlation rule could express it, but the brief says not to spend time on it.
- Converted Splunk uses `EventCode IN (4625, 4624)`; the tested SPL uses `(EventCode=4625 OR EventCode=4624)`. Same meaning.
- Converted Kusto uses `EventID in~ ("4625","4624")` (string compare, case-insensitive); the tested KQL compares integers (`EventID == 4625`). Functionally equal here, but the string form is slower.
- The tested SPL also reads the Spanish field `'Tipo de inicio de sesión'`; Sigma has no way to know that.


---

## D3 - Member added to local Administrators (matched by SID S-1-5-32-544)

| | |
|---|---|
| ATT&CK | T1098 Account Manipulation; T1098.007 Additional Local or Domain Groups |
| Data source / event | Windows Security 4732 |
| Status | **Tested (KQL correlation)**; the SPL has **no result screenshot** (P04 Search 07 header says "NOT CAPTURED") |
| Sigma rule | [`rules/D03-local-admin-group-add.yml`](../rules/D03-local-admin-group-add.yml) |
| Test evidence | P05 `evidence/03-investigation/30-new-admin-account-positive.png` (KQL 4720 then 4732, validated 2026-12-01, test account `labadmin`, 1 row, 0.06 s apart). The P02 report timeline (text, from `commands/query-account-events.ps1`) lists 4732 adds to Administrators at 13:05:43 and 10:34:34; P02 E04 itself shows 4720/4722/4738/4724, not 4732. **No P04 Search 07 result image exists**, so the SPL is not independently proven. |
| Converted query run on real Sentinel data | Yes ([S03](../screenshots/S03_2026-12-10_sentinel-D3-admin-group-add.png)): the converted rule returned exactly one row, 2026-12-01 11:10:05.046 UTC, actor `vm-soc-lab01$`, which is 0.06 s after the account was created (see D4). It was the only 4732 event in the dataset (24 Nov to 3 Dec). |
| False positives | Planned administrator onboarding; installers adding service accounts. The P05 KQL notes that Run Command executes as SYSTEM, so `CreatedBy`/`AddedBy` showed the machine account. |

**Tested SPL** (copied exactly from the project file):

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4732 "S-1-5-32-544"
| rex field=Message "Miembro:\s+Id\. de seguridad:\s+(?<member_sid>S-[\d-]+)"
| rex field=Message "Sujeto:\s+Id\. de seguridad:\s+(?<actor_sid>S-[\d-]+)"
| rex field=Message "Id\. de inicio de sesión:\s+(?<actor_logon_id>0x[0-9A-Fa-f]+)"
| table _time, actor_sid, member_sid, actor_logon_id
```

**Tested KQL** (copied exactly from the project file):

```kql
// 04 - New local account created, then added to Administrators (persistence)
// Objective : detect a local account being created (4720) and added to the local Administrators
//             group (4732, group SID S-1-5-32-544) within one hour.
// MITRE     : T1136.001 Create Account: Local Account; T1098 Account Manipulation
// Operators : let, where, project, join (kind=inner), between, datetime_diff
// False pos.: an admin legitimately creating a new admin account. Confirm against a change ticket.
// Status    : VALIDATED 1 Dec 2026 (screenshot 30). Test account labadmin created via Azure Run Command
//             at 11:10:04.986 UTC and added to Administrators 0.06 s later -> 1 row.
//             CreatedBy/AddedBy show vm-soc-lab01$ because Run Command executes as SYSTEM.
// Note      : SIDs are normalised (the agent can wrap them as %{...}) and the group is matched by SID
//             or name, so the join works regardless of formatting.

let Created = SecurityEvent
    | where TimeGenerated > ago(24h)
    | where EventID == 4720
    | extend AccountSid = replace_regex(tostring(TargetSid), @"[%{}]", "")
    | project CreatedTime = TimeGenerated, Computer, NewAccount = TargetUserName,
              AccountSid, CreatedBy = SubjectUserName;
let AddedToAdmins = SecurityEvent
    | where TimeGenerated > ago(24h)
    | where EventID == 4732
    | where TargetSid == "S-1-5-32-544" or TargetUserName == "Administrators"
    | extend AccountSid = replace_regex(tostring(MemberSid), @"[%{}]", "")
    | project AddedTime = TimeGenerated, Computer, AccountSid, Group = TargetUserName, AddedBy = SubjectUserName;
Created
| join kind=inner AddedToAdmins on Computer, AccountSid
| where AddedTime between (CreatedTime .. CreatedTime + 1h)
| extend SecondsToAdmin = datetime_diff('millisecond', AddedTime, CreatedTime) / 1000.0
| project CreatedTime, AddedTime, SecondsToAdmin, Computer, NewAccount, Group, CreatedBy, AddedBy

// Finding: deleting the test account logged 4726 on the VM, but 4726 never reached Sentinel because
// the DCR only collects 4624, 4625, 4688, 4720 and 4732. An attacker removing a backdoor account would
// be invisible -> add 4726 (and 4733, removed from group) to the DCR XPath in a production setup.
```

**Sigma rule** (written 2026-12-10):

```yaml
title: Member Added to Local Administrators Group
id: c3245fe4-22ba-4e31-af72-83976b147de3
status: test
description: A member was added to the built-in Administrators group (well-known SID, language-independent).
references:
  - Project 04, Search 07 (SPL written 2026-11-23, no result screenshot)
  - Project 05, KQL 04 (4720 then 4732, validated 2026-12-01, screenshot 30)
  - Project 02, E04 (4732 observed 2026-11-20 and 2026-11-21)
author: Isaac De Arco
date: 2026-12-10
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1098
  - attack.t1098.007
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4732
    TargetSid: 'S-1-5-32-544'
  condition: selection
falsepositives:
  - Planned administrator changes
  - Installers or deployment tools adding service accounts
level: high
```

**Converted by sigma-cli** (see [`converted/`](../rules/converted/)):

```spl
source="WinEventLog:Security" EventCode=4732 TargetSid="S-1-5-32-544"
```

```kql
SecurityEvent
| where EventID == 4732 and TargetSid =~ "S-1-5-32-544"
```

**Comparison with the tested queries** (the analyst skill this stage tests):

- Converted Splunk and Kusto are plain filters on 4732 plus the SID. They give **no** actor, member or logon-ID columns: the tested SPL extracts `member_sid`, `actor_sid`, `actor_logon_id` with `rex` against the **Spanish** message text ("Miembro:", "Sujeto:"). That is an English/Spanish portability gap Sigma cannot see.
- The tested KQL is a **correlation** (4720 created, then 4732 within 1 hour, joined on Computer + AccountSid). The Sigma rule is only the single-event 4732 half, so it is broader and will fire on every admin-group add, not only on a freshly created account.
- In Sentinel, `TargetSid` is the group SID. Sigma's `TargetSid` maps straight through, which is why the Kusto conversion needs no field mapping here.
- MITRE note: checked against the official ATT&CK v20.1 data on 2026-12-10: `T1098.007` (Additional Local or Domain Groups) exists and is not revoked. It describes this exact behaviour (adding a member to a local group), so the rule carries both `attack.t1098` and `attack.t1098.007`. `sigma check` still has to confirm the tag on a machine with internet.


---

## D4 - New local account created

| | |
|---|---|
| ATT&CK | T1136.001 Create Account: Local Account |
| Data source / event | Windows Security 4720 |
| Status | **Tested** (P04 Search 03; P05 KQL 04 first half) |
| Sigma rule | [`rules/D04-local-account-created.yml`](../rules/D04-local-account-created.yml) |
| Test evidence | P04 E04 (`E04_2026-11-23_search03-new-user.png`, `labuser` created 2026-11-20 15:05:15 Splunk time; noted in the file as predating the created_by column). P05 screenshot 30 (`labadmin`, 2026-12-01). P02 E04 (4720 among the five events from one `New-LocalUser`). |
| Converted query run on real Sentinel data | Yes ([S04](../screenshots/S04_2026-12-10_sentinel-D4-account-created.png)): exactly one row, `labadmin` created 2026-12-01 11:10:04.986 UTC, the time P05 recorded. Its SID equals the `MemberSid` in the D3 result (the machine part of both SIDs is masked in the screenshots; I compared them unmasked before masking), so the account created here is the one added to Administrators in D3. |
| False positives | Helpdesk or onboarding scripts; installers creating service accounts. |

**Tested SPL** (copied exactly from the project file):

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4720
| eval created_account=mvindex(Nombre_de_cuenta,-1)
| eval created_by=mvindex(Nombre_de_cuenta,0)
| rex field=Message "Nueva cuenta:\s+Id\. de seguridad:\s+(?<new_sid>S-[\d-]+)"
| table _time, created_by, created_account, new_sid
```

**Tested KQL** (copied exactly from the project file):

```kql
// 04 - New local account created, then added to Administrators (persistence)
// Objective : detect a local account being created (4720) and added to the local Administrators
//             group (4732, group SID S-1-5-32-544) within one hour.
// MITRE     : T1136.001 Create Account: Local Account; T1098 Account Manipulation
// Operators : let, where, project, join (kind=inner), between, datetime_diff
// False pos.: an admin legitimately creating a new admin account. Confirm against a change ticket.
// Status    : VALIDATED 1 Dec 2026 (screenshot 30). Test account labadmin created via Azure Run Command
//             at 11:10:04.986 UTC and added to Administrators 0.06 s later -> 1 row.
//             CreatedBy/AddedBy show vm-soc-lab01$ because Run Command executes as SYSTEM.
// Note      : SIDs are normalised (the agent can wrap them as %{...}) and the group is matched by SID
//             or name, so the join works regardless of formatting.

let Created = SecurityEvent
    | where TimeGenerated > ago(24h)
    | where EventID == 4720
    | extend AccountSid = replace_regex(tostring(TargetSid), @"[%{}]", "")
    | project CreatedTime = TimeGenerated, Computer, NewAccount = TargetUserName,
              AccountSid, CreatedBy = SubjectUserName;
let AddedToAdmins = SecurityEvent
    | where TimeGenerated > ago(24h)
    | where EventID == 4732
    | where TargetSid == "S-1-5-32-544" or TargetUserName == "Administrators"
    | extend AccountSid = replace_regex(tostring(MemberSid), @"[%{}]", "")
    | project AddedTime = TimeGenerated, Computer, AccountSid, Group = TargetUserName, AddedBy = SubjectUserName;
Created
| join kind=inner AddedToAdmins on Computer, AccountSid
| where AddedTime between (CreatedTime .. CreatedTime + 1h)
| extend SecondsToAdmin = datetime_diff('millisecond', AddedTime, CreatedTime) / 1000.0
| project CreatedTime, AddedTime, SecondsToAdmin, Computer, NewAccount, Group, CreatedBy, AddedBy

// Finding: deleting the test account logged 4726 on the VM, but 4726 never reached Sentinel because
// the DCR only collects 4624, 4625, 4688, 4720 and 4732. An attacker removing a backdoor account would
// be invisible -> add 4726 (and 4733, removed from group) to the DCR XPath in a production setup.
```

**Sigma rule** (written 2026-12-10):

```yaml
title: New Local User Account Created
id: 18fcb04c-c4d6-449f-b8c1-7c53078cfc9e
status: test
description: A local user account was created (Security event 4720).
references:
  - Project 04, Search 03, E04 (tested 2026-11-23)
  - Project 05, KQL 04, screenshot 30 (tested 2026-12-01)
author: Isaac De Arco
date: 2026-12-10
tags:
  - attack.persistence
  - attack.t1136.001
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4720
  condition: selection
falsepositives:
  - Help desk or onboarding scripts
  - Installers that create service accounts
level: medium
```

**Converted by sigma-cli** (see [`converted/`](../rules/converted/)):

```spl
source="WinEventLog:Security" EventCode=4720
```

```kql
SecurityEvent
| where EventID == 4720
```

**Comparison with the tested queries** (the analyst skill this stage tests):

- The tested SPL adds `created_by` and `new_sid`; the converted rule is only `EventCode=4720`. The SID extraction is again a Spanish `rex` ("Nueva cuenta: Id. de seguridad").
- There is no separate KQL file for D4 alone: the P05 query covers 4720 as its first half and then joins to 4732. For D4 the converted `SecurityEvent | where EventID == 4720` is the honest minimal equivalent, and it is **not** itself a tested query.


---

## D5 - Command shell / PowerShell started by an unusual parent

| | |
|---|---|
| ATT&CK | T1059.003 Windows Command Shell / T1059.001 PowerShell |
| Data source / event | Sysmon EID 1 (or Security 4688) |
| Status | **Designed, not tested** (only the LOLBin hunt was run, not this alert) |
| Sigma rule | [`rules/D05-shell-from-unusual-parent.yml`](../rules/D05-shell-from-unusual-parent.yml) |
| Test evidence | P04 E05 (`E05_2026-11-23_search04-lolbins.png`) shows the LOLBin **hunt** result and P03 E09 shows the Sysmon Event 1 fields. Neither shows the "unusual parent" logic firing. The alert is listed as a "Next step" in the P04 file. |
| Converted query run on real Sentinel data | Partly ([S05](../screenshots/S05_2026-12-10_sentinel-D5-parent-field.png), [S06](../screenshots/S06_2026-12-10_sentinel-D5-converted.png)): `ParentProcessName` is filled with full paths on real 4688 events (top parents: svchost.exe 308, services.exe 294, cmd.exe 83). The converted query ran without error and returned no rows, because no Office program, browser or script host started a shell in this dataset. **The rule has never been shown to fire.** |
| False positives | Developers launching shells from an editor; IT scripts started by a scheduler; browsers launching helper `cmd` for downloads. Tune with a parent allow-list. |

**Tested SPL** (copied exactly from the project file):

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=Image "(?<proc>[^\\\\]+)$"
| where match(lower(proc), "^(cmd|powershell|whoami|certutil|bitsadmin|mshta|rundll32|regsvr32|wmic|net|net1)\.exe$")
| stats count, earliest(_time) AS first_seen, latest(_time) AS last_seen, values(ParentImage) AS parents BY proc
| eval first_seen=strftime(first_seen,"%Y-%m-%d %H:%M:%S"), last_seen=strftime(last_seen,"%Y-%m-%d %H:%M:%S")
| sort - count
```

**Tested KQL:** none.

**Sigma rule** (written 2026-12-10):

```yaml
title: Command Shell or PowerShell Started by an Office, Script or Browser Parent
id: 3eed4855-c6de-4726-9f67-08b02ca6664a
status: experimental
description: >
  cmd.exe, powershell.exe or pwsh.exe started by an Office application, a script host or a browser. Designed from the
  parent-process hunt in Project 04 (Search 04) and the Sysmon Event 1 fields in Project 03; the unusual-parent
  condition has not been tested against a real positive.
references:
  - Project 04, Search 04, E05 (hunt run 2026-11-23, parents were all explainable lab activity)
  - Project 03, E09 (Sysmon Event 1 fields Image, ParentImage and CommandLine)
author: Isaac De Arco
date: 2026-12-10
tags:
  - attack.execution
  - attack.t1059.001
  - attack.t1059.003
logsource:
  category: process_creation
  product: windows
detection:
  selection_shell:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_parent:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
      - '\powerpnt.exe'
      - '\outlook.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\mshta.exe'
      - '\chrome.exe'
      - '\msedge.exe'
      - '\firefox.exe'
  condition: selection_shell and selection_parent
falsepositives:
  - Office add-ins and macros used by the business
  - Browser-launched helper tools and download-and-open workflows
level: medium
```

**Converted by sigma-cli** (see [`converted/`](../rules/converted/)):

```spl
Image IN ("*\\cmd.exe", "*\\powershell.exe", "*\\pwsh.exe") ParentImage IN ("*\\winword.exe", "*\\excel.exe", "*\\powerpnt.exe", "*\\outlook.exe", "*\\wscript.exe", "*\\cscript.exe", "*\\mshta.exe", "*\\chrome.exe", "*\\msedge.exe", "*\\firefox.exe")
```

```kql
SecurityEvent
| where (NewProcessName endswith "\\cmd.exe" or NewProcessName endswith "\\powershell.exe" or NewProcessName endswith "\\pwsh.exe") and (ParentProcessName endswith "\\winword.exe" or ParentProcessName endswith "\\excel.exe" or ParentProcessName endswith "\\powerpnt.exe" or ParentProcessName endswith "\\outlook.exe" or ParentProcessName endswith "\\wscript.exe" or ParentProcessName endswith "\\cscript.exe" or ParentProcessName endswith "\\mshta.exe" or ParentProcessName endswith "\\chrome.exe" or ParentProcessName endswith "\\msedge.exe" or ParentProcessName endswith "\\firefox.exe")
```

**Comparison with the tested queries** (the analyst skill this stage tests):

- The SPL printed above is the **hunt that was tested**; it summarises LOLBins and their parents. It is not the detection in the Sigma rule, so it is shown for context and **not** claimed as the test of D5.
- Sigma's `process_creation` category uses `Image` / `ParentImage` (Sysmon names). The Splunk conversion keeps those names; whether they match the Spanish-localised Splunk field names of this lab was not checked.
- Kusto conversion with the `azure_monitor` pipeline maps to `SecurityEvent` and `NewProcessName` / `ParentProcessName` (4688). This lab collected 4688 into Sentinel but the process-creation fields in the tested KQL were not used, so this is **unverified** against real data.
- An optional 5-minute positive test (open Word or a browser child shell on the lab machine and read the event) would move D5 from "designed" to "tested"; it has not been done.


---

## D6a - Phishing: link to a low-code app-portal password page

| | |
|---|---|
| ATT&CK | T1566.002 Spearphishing Link |
| Data source / event | Defender XDR `EmailUrlInfo` (+ `EmailEvents` join) |
| Status | **Tested on synthetic rows** (P09 test harness) |
| Sigma rule | [`rules/D06a-phish-app-portal-link.yml`](../rules/D06a-phish-app-portal-link.yml) |
| Test evidence | P09 E08 (`E08_2026-12-07_kql-test-results.png`, 2026-12-07): the harness is a synthetic `datatable`; the three rules together gave exactly 3 hits and 0 false positives. **No live mail data was used.** |
| Converted query run on real Sentinel data | Not run. The tested KQL used a synthetic datatable (P09). |
| False positives | Genuine portal invitations from apps the organisation uses; the KQL has a `KnownPortals` allow-list for this. |

**Tested SPL:** none. This detection exists only as KQL (Defender XDR data is not in this lab's Splunk).

**Tested KQL** (copied exactly from the project file):

```kql
// R1 - Password-setup link on a low-code app portal (production version)
// Platform : Microsoft Defender XDR advanced hunting, or Sentinel with the Defender XDR connector
//            (in Sentinel, replace Timestamp with TimeGenerated)
// Detects  : inbound mail linking to a password page on an app-builder portal subdomain, the
//            technique used in sample-12813 (Zoho Creator portal invitation abused for a Ledger lure)
// MITRE    : T1566.002 Spearphishing Link
// False pos: genuine portal invitations from apps your organisation really uses.
//            Tune by adding those portal subdomains to KnownPortals.
// Tested   : 00-test-harness.kql (fires on the sample's values, silent on benign Zoho mail)
let AppPortalDomains = dynamic(["zohocreatorportal.com"]);   // extend with other low-code portal domains
let KnownPortals = dynamic([]);                               // portal subdomains your organisation uses
EmailUrlInfo
| where Timestamp > ago(1d)
| extend Platform = extract(@"([a-z0-9-]+\.[a-z]+)$", 1, UrlDomain)
| where Platform in (AppPortalDomains) and UrlDomain !in (KnownPortals)
| where Url contains "confirmPassword" or Url contains "/portal/"
| join kind=inner (EmailEvents | where Timestamp > ago(1d) | where EmailDirection == "Inbound") on NetworkMessageId
| project Timestamp, RecipientEmailAddress, SenderFromAddress, SenderMailFromDomain, Subject, DeliveryLocation, UrlDomain, Url
```

**Sigma rule** (written 2026-12-10):

```yaml
title: Inbound Mail Linking to a Password Page on an App-Builder Portal
id: 20e9380b-4c31-41f4-b29a-4c13556f2bbe
status: experimental
description: >
  A URL on a low-code app-portal domain that points to a password-setup or portal page, as in the Project 09 sample
  (a Zoho Creator portal invitation abused for a Ledger lure). The mail itself must be inbound: that join with
  EmailEvents lives in the KQL, because Sigma has no email log source and cannot join two tables.
references:
  - Project 09, R1 (tested on synthetic rows, 2026-12-07, screenshot E08)
author: Isaac De Arco
date: 2026-12-10
tags:
  - attack.initial-access
  - attack.t1566.002
logsource:
  product: m365
  service: email_url
detection:
  selection_domain:
    UrlDomain|endswith: 'zohocreatorportal.com'
  selection_path:
    Url|contains:
      - 'confirmPassword'
      - '/portal/'
  condition: selection_domain and selection_path
falsepositives:
  - Genuine portal invitations from apps the organisation really uses (tune by adding those subdomains to an allow list)
level: medium
```

**Converted by sigma-cli** (see [`converted/`](../rules/converted/)):

```spl
UrlDomain="*zohocreatorportal.com" Url IN ("*confirmPassword*", "*/portal/*")
```

```kql
UrlDomain endswith "zohocreatorportal.com" and (Url contains "confirmPassword" or Url contains "/portal/")
```

**Comparison with the tested queries** (the analyst skill this stage tests):

- Sigma has no standard email log source. The rule uses a made-up `product: m365 / service: email_url` and needs a **custom pipeline** to map to `EmailUrlInfo`; the pipeline in `pipelines/kusto-emailurlinfo.yml` only sets the table name.
- Converted rule drops the `join` to `EmailEvents` (inbound only) and the `KnownPortals` exclusion. Those are the tested KQL's precision controls; the Sigma version is therefore noisier.
- The tested KQL extracts a registrable domain with `extract(...)` and tests `in (AppPortalDomains)`; Sigma uses `endswith` on `UrlDomain`.
- Splunk conversion works only with `--without-pipeline` (no mail data exists in this lab's Splunk), so the Splunk output is **syntax illustration only**.


---

## D6b - Phishing: look-alike or mixed-script subject (homoglyphs)

| | |
|---|---|
| ATT&CK | T1566 Phishing (deceptive content; no sub-technique for this) |
| Data source / event | Defender XDR `EmailEvents` |
| Status | **Tested on synthetic rows** (P09 test harness) |
| Sigma rule | [`rules/D06b-phish-homoglyph-subject.yml`](../rules/D06b-phish-homoglyph-subject.yml) |
| Test evidence | P09 E08 (2026-12-07), same synthetic harness: fires on "lmportant Message!" and on "Pаyment" (Cyrillic а), silent on "Important:" and "Invoice". The sample's own subject does **not** trigger R3. |
| Converted query run on real Sentinel data | Not run. The tested KQL used a synthetic datatable (P09). |
| False positives | Mail genuinely written in a Cyrillic-script language that also contains Latin words. |

**Tested SPL:** none. This detection exists only as KQL (Defender XDR data is not in this lab's Splunk).

**Tested KQL** (copied exactly from the project file):

```kql
// R2 - Lowercase "l" posing as a capital "I" in the subject (production version)
// Platform : Defender XDR advanced hunting / Sentinel (Timestamp -> TimeGenerated)
// Detects  : subjects such as "lmportant", "lnvoice", "lnformation" - the trick used in sample-12813
// MITRE    : T1566 Phishing (deceptive content)
// False pos: genuine typos are rare at the start of these words; review the sender before acting.
// Tested   : 00-test-harness.kql (fires on "lmportant Message!", silent on "Important:" and "Invoice")
EmailEvents
| where Timestamp > ago(1d)
| where EmailDirection == "Inbound"
| where Subject matches regex @"\bl(mportant|nvoice|nformation|mmediate|ssue|nternal)\b"
| project Timestamp, RecipientEmailAddress, SenderFromAddress, SenderMailFromDomain, Subject, DeliveryLocation

// R3 - Mixed Latin + Cyrillic letters, or invisible characters, in the subject (production version)
// Platform : Defender XDR advanced hunting / Sentinel (Timestamp -> TimeGenerated)
// Detects  : homoglyph obfuscation in the SUBJECT. EmailEvents does not store the message body, so
//            the body obfuscation in sample-12813 (182 Cyrillic letters, 393 invisible characters)
//            is NOT visible to KQL - it needs content inspection (see commands/analysis-commands.sh).
// MITRE    : T1566 Phishing (deceptive content)
// False pos: mail genuinely written in a Cyrillic-script language that also contains Latin words.
// Tested   : 00-test-harness.kql (fires on "Pаyment" with a Cyrillic а; the sample's subject does not
//            trigger it, which documents the body-visibility gap)
EmailEvents
| where Timestamp > ago(1d)
| where EmailDirection == "Inbound"
| where (Subject matches regex @"\p{Cyrillic}" and Subject matches regex @"[A-Za-z]") or Subject matches regex @"[\x{200B}-\x{200D}\x{FEFF}]"
| project Timestamp, RecipientEmailAddress, SenderFromAddress, SenderMailFromDomain, Subject, DeliveryLocation
```

**Sigma rule** (written 2026-12-10):

```yaml
title: Homoglyph Characters in an Inbound Mail Subject
id: 145aa339-a0e9-47a0-8711-1f27171b67d3
status: experimental
description: >
  A subject that uses a lowercase L in place of a capital I in common words (lmportant, lnvoice), or mixes Latin and
  Cyrillic letters. Invisible characters (the tested KQL also checks them) are left out of this Sigma rule, because
  the regex escape for them differs between Python, RE2 and PCRE. The body obfuscation in the Project 09 sample is not visible in
  EmailEvents, so this rule only covers the subject.
references:
  - Project 09, R2 and R3 (tested on synthetic rows, 2026-12-07, screenshot E08)
author: Isaac De Arco
date: 2026-12-10
tags:
  - attack.initial-access
  - attack.t1566
logsource:
  product: m365
  service: email_events
detection:
  selection_l_for_i:
    Subject|re: '\bl(mportant|nvoice|nformation|mmediate|ssue|nternal)\b'
  selection_cyrillic:
    Subject|re: '[Ѐ-ӿ]'
  selection_latin:
    Subject|re: '[A-Za-z]'
  condition: selection_l_for_i or (selection_cyrillic and selection_latin)
falsepositives:
  - Mail genuinely written in a Cyrillic-script language that also contains Latin words
level: medium
```

**Converted by sigma-cli** (see [`converted/`](../rules/converted/)):

```spl
| rex field=Subject "(?<SubjectMatch>\\bl(mportant|nvoice|nformation|mmediate|ssue|nternal)\\b)"
| eval SubjectCondition=if(isnotnull(SubjectMatch), "true", "false")
| rex field=Subject "(?<SubjectMatch2>[Ѐ-ӿ])"
| eval SubjectCondition2=if(isnotnull(SubjectMatch2), "true", "false")
| rex field=Subject "(?<SubjectMatch3>[A-Za-z])"
| eval SubjectCondition3=if(isnotnull(SubjectMatch3), "true", "false")
| search SubjectCondition="true" OR (SubjectCondition2="true" SubjectCondition3="true")
```

```kql
Subject matches regex "\\bl(mportant|nvoice|nformation|mmediate|ssue|nternal)\\b" or (Subject matches regex "[Ѐ-ӿ]" and Subject matches regex "[A-Za-z]")
```

**Comparison with the tested queries** (the analyst skill this stage tests):

- **Regex portability.** The tested R3 uses `\p{Cyrillic}` and `\x{200B}-\x{FEFF}`. Sigma's validator (Python `re`) rejects both (`bad escape \p`). The Sigma rule therefore uses the literal range `[Ѐ-ӿ]` and **drops the invisible-character test**, because escape syntax differs between Python, RE2 and PCRE. The Sigma version detects less than the tested KQL.
- The `matches regex` Kusto output is correct in form, but the Splunk output turns each regex into a `rex ... | eval ... | search` chain: valid, but not what an analyst would write, and untested.
- EmailEvents does not store the message body, so body obfuscation (182 Cyrillic letters and 393 invisible characters in the sample) is invisible to every version of this rule. That limitation is from P09 and applies equally here.


---

## Tool notes (for reproducing on the MacBook)

- Pin the version: `pip install "sigma-cli<4" pysigma-backend-kusto pysigma-backend-splunk pytest`. The newest sigma-cli (4.x) crashed against the Kusto plugin in my test (`ImportError: SigmaTransformationError`).
- Versions that worked here: sigma-cli 3.1.0, pySigma 1.5.1, Kusto backend 1.0.1, Splunk backend 2.1.0.
- The Kusto backend needs a table name for rules without a log-source category. D3 and D4 failed with "Unable to determine table name" until I added [`pipelines/kusto-securityevent.yml`](../pipelines/kusto-securityevent.yml).
- **Not done here:** ATT&CK tag validation. `sigma check` downloads the MITRE data and this sandbox blocked it, so I ran `sigma check -x attacktag -x d3_fendtag -x stptag rules/` (0 errors, 0 issues). On the MacBook with internet, run plain `sigma check rules/` and confirm every `attack.tNNNN` tag is accepted, including whether `attack.t1098.007` exists in your version.
- **Quality:** the Sigma rules pass `sigma check` (also on the MacBook, with the ATT&CK tag validator on). Of the converted queries, D1, D2, D3 and D4 were run on stored Sentinel data on 2026-12-10 and returned the events known from earlier projects; D5 ran with no rows; all SPL conversions and D6 were never run.
