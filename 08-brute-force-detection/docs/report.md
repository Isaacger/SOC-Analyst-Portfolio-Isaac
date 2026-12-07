[← Project 08](../README.md) · [Report](report.md) · [Hypothesis](hypothesis.md) · [Test plan](../tests/test-plan.md) · [Evidence index](evidence-register.md) · [Portfolio](../../README.md)

# Project 08 — Brute Force Detection Engineering

| | |
|---|---|
| Status | Complete |
| Work sessions | **Thu 2026-12-03**: field check, baseline, hypothesis, laptop tests TC1–TC4 and Splunk detections (10:10–13:03); Sentinel session on the Azure VM (13:35–14:39) · **Fri 2026-12-04**: test-window export, write-up, interview answers |
| Report date | 2026-12-04 |
| Author | Isaac De Arco |
| GitHub folder | `08-brute-force-detection/` |
| Time zone | Splunk results and the laptop's PowerShell are local time, **UTC+2**. Sentinel results are **UTC**. Each table says which one it uses |

Conclusion labels used in this report:
**[Observed]** seen directly in a file or screenshot · **[Confirmed]** observed in two or more independent sources · **[Interpretation]** my reading of what was observed · **[Hypothesis]** a likely explanation that still needs a test · **[Unknown]** no evidence either way.

Evidence IDs (`E01`–`E19`, `R01`–`R02`, `T01`) are listed in [evidence register](evidence-register.md).

---

## 1. Overview

I designed a brute-force detection for local Windows accounts, with a threshold based on measured data, and implemented it in SPL (Splunk, on my Windows 10 laptop) and KQL (Microsoft Sentinel, on my Azure VM). I measured the baseline and wrote the hypothesis, with its time, before any test: **5 failed logons for the same account within 10 minutes**. On the laptop, all four planned tests matched the hypothesis. A 6-password burst fired 71 seconds after the first failure, failures followed by a success fired, a single typo did not fire, and a slow attempt (one guess every 4 minutes) stayed at 3 and was not detected: that is the documented evasion. On Sentinel I could not repeat the tests on the VM (§7.2), so both KQL detections were validated on the VM's existing 30-day data. They found the Project 05 test bursts and a real false positive: my own admin account, with 7 failures at the lock screen followed by a success.

## 2. Objectives

1. Write a dated hypothesis **before testing**, naming the events, fields and pattern I expect.
2. Measure a baseline and defend the threshold (N failures in T minutes, per account and per source) **with my own data**.
3. Implement the detection in **SPL** and in **KQL** (`SecurityEvent`).
4. Run three test cases: a true-positive burst, a single harmless typo and a slow attempt under the threshold.
5. Detect **failures followed by a success** for the same account within a defined window.
6. Analyse false positives and evasion honestly, and give tuning notes.
7. Map the activity to ATT&CK **T1110.001**.

## 3. Scope and Authorisation

| Item | In scope |
|---|---|
| Laptop | My Windows 10 laptop (Lenovo), forwarding to Splunk Cloud (Project 01 pipeline) |
| VM | My Azure VM `vm-soc-lab01`, workspace `law-soc-project05` (Project 05) |
| Accounts | Only accounts I created: `p08user` (test account), plus earlier lab accounts `labuser` and `labfakeuser` |
| Out of scope | Any other host, account or network |

Rules I followed:

- **Passwords only at a prompt** (`Read-Host`, the `runas` prompt). Event 4688 records command lines and forwards them to Splunk, so a password in a command would end up in the SIEM.
- **Stay below the lockout policy:** every burst was smaller than the lockout threshold (10), so no real account was locked.
- **Remove the test account** after the tests, and **deallocate the VM** at the end of the session (E19).

## 4. Lab Environment

| Item | Laptop (Splunk) | Azure VM (Sentinel) |
|---|---|---|
| Host | Windows 10 22H2, Spanish locale | `vm-soc-lab01` |
| SIEM | Splunk Cloud, `index=main`, `sourcetype="WinEventLog:Security"` | Log Analytics workspace `law-soc-project05`, table `SecurityEvent` |
| Time shown | Local, UTC+2 | UTC |
| Lockout policy | 10 failures in 10 minutes, lockout 10 minutes (`net accounts`, E03) | Not read (no admin access, §7.2) |
| Test account | `p08user`, created with `Read-Host` (E03); removed after the tests | Not created (§7.2) |

## 5. Scenario and Hypothesis

**Scenario:** an attacker guesses passwords against a local account. A SOC needs a rule that fires on that pattern, ignores normal typing mistakes, and also raises a higher-priority alert when the guessing succeeds.

**Hypothesis, written 2026-12-03 11:05, before any test** ([hypothesis](hypothesis.md)):

> If someone guesses passwords against a local account, I expect at least **5** 4625 events with SubStatus **0xC000006A** for the **same account** within **10 minutes**, LogonType **2**. Normal use in my baseline peaks at **0** per 10 minutes, so N = 5 leaves a margin of 2 above my worst human-like case (3).

| Test | Burst rule (N = 5, T = 10 min) | Fail-then-success rule (3+ fails, success within 15 min) |
|---|---|---|
| TC1: 6 wrong passwords in about 2 min | Fires | — |
| TC4: correct password right after TC1 | — | Fires |
| TC2: 1 wrong + 1 correct | Does not fire | Does not fire |
| TC3: 1 wrong every 4 min, × 4 | Does not fire (evasion) | Does not fire |

**[Observed]** The first test started at 11:31:07, 26 minutes after the hypothesis was saved (T01).

## 6. Methodology

### 6.1 Field validation

Before writing any detection I checked the fields on one known 4625 event (`splunk/01-field-check.spl`, E01). Every column had a value: `target = labfakeuser`, logon type `3`, `Subestado = 0xC0000064`, source `::1`.

| Need | Splunk field (Spanish) | Sentinel field |
|---|---|---|
| Target account | `mvindex(Nombre_de_cuenta,-1)` (last value; the first is the subject) | `TargetUserName` |
| Logon type | `'Tipo de inicio de sesión'`, copied with `eval` because of the spaces | `LogonType` |
| Failure reason | `Subestado` | `SubStatus` |
| Source | `'Dirección de red de origen'`, copied with `eval` | `IpAddress` |

**[Interpretation]** The brief's sample SPL used `Tipo_de_inicio_de_sesión` with underscores. In my Splunk the names contain spaces (validated in Project 04), so the underscore version would have returned empty columns: "no results" that looks like "nothing happened".

### 6.2 Baseline and threshold

**Prediction, written before measuring (10:37):** a single account in normal use reaches at most **10** failed logons in any 10 minutes.

**Measurement (10:41, `splunk/baseline.spl`, E02, R01):** 4625 since 18 Nov 2026, counted per account per 10-minute block.

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest="11/18/2026:00:00:00"
| eval target=mvindex(Nombre_de_cuenta,-1)
| eval kind=if(match(target,"^(labuser|labfakeuser|p08user)$"),"lab test","normal")
| bin _time span=10m
| stats count AS fails BY _time target kind
| stats count AS windows_with_failures max(fails) AS max_10m perc95(fails) AS p95_10m sum(fails) AS total BY target kind
| sort kind - max_10m
```

| Account | Kind | 10-min blocks with failures | Max in 10 min | p95 | Total |
|---|---|---|---|---|---|
| labfakeuser | lab test | 3 | 4 | 4 | 9 |
| labuser | lab test | 1 | 3 | 3 | 3 |

- **[Observed]** There is **no normal row**: all 12 failures in about 15 days are my own tests from Projects 02 and 04.
- **Decision on the earlier tests: labelled, not excluded** (`kind = "lab test"`). Excluding them leaves a normal baseline of 0; keeping them shows the closest thing to real bursts the data has. Both readings are visible in one table.
- **[Interpretation]** My prediction (10) was far too high. On a single-user laptop, failed logons do not happen by themselves.

**Threshold: N = 5 failures, same account, within T = 10 minutes.**

- Normal use peaks at **0**, so any N above 0 has no false positives on this baseline.
- A human typo is 1–2 failures; my worst human-like case in the data is 3 (`labuser`, `runas`, Project 03). N = 5 leaves a margin of 2.
- **[Observed]** The local lockout policy is **10 failures in 10 minutes**, lockout 10 minutes (E03). N = 5 fires at half of that, so the SOC is alerted **before** the account locks.
- T = 10 minutes is long enough for a manual guesser and short enough that slow guessing slips under it (TC3).
- **Known trade-off:** the Project 04 alert test (`labfakeuser`, 4 in 10 minutes) would not fire at N = 5. That test was built for Project 04's threshold of 3.
- **Per source:** the same rule grouped by source IP. On the laptop every failure comes from `::1`, so per-source grouping is only meaningful on the VM (RDP, LogonType 3).

### 6.3 Test procedure

`tests/create-test-account.ps1` created `p08user` with the password typed at a `Read-Host` prompt. Each attempt was:

```powershell
Get-Date -Format "HH:mm:ss"
runas /user:p08user cmd
```

with the password typed at the `runas` prompt. Before each test, `Get-Date` gave the time for the timing log (T01). The full plan is in [tests/test-plan.md](../tests/test-plan.md).

### 6.4 Detections

**SPL A: burst, sliding window** (`splunk/detect-burst.spl`)

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-4h
| eval target=mvindex(Nombre_de_cuenta,-1)
| sort 0 _time
| streamstats time_window=10m count AS fails_10m BY target
| where fails_10m>=5
| stats min(_time) AS first max(_time) AS last max(fails_10m) AS peak values(Subestado) AS substatus BY target
| convert ctime(first) ctime(last)
```

`streamstats time_window=10m` counts, for each failure, the failures for the same account in the 10 minutes before it: a **sliding** window. A burst cannot be split by a fixed 10-minute boundary, which was the defense point I lost in Project 04. Because `where` keeps only the failures where the count reached 5, `first` is the moment the alert would fire, not the start of the burst.

**SPL B: failures followed by a success** (`splunk/detect-fail-then-success.spl`)

```spl
index=main sourcetype="WinEventLog:Security" (EventCode=4625 OR EventCode=4624) earliest=-4h
| eval target=mvindex(Nombre_de_cuenta,-1), logon_type='Tipo de inicio de sesión'
| sort 0 _time
| streamstats time_window=15m count(eval(EventCode=4625)) AS recent_fails BY target
| where EventCode=4624 AND recent_fails>=3
| table _time target recent_fails logon_type
```

For each successful logon, it counts the same account's failures in the previous 15 minutes and keeps the successes preceded by 3 or more.

**KQL A: burst per account and per source** (`kql/detect-burst.kql`)

```kql
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4625
| summarize failures = count(), substatus = make_set(SubStatus), logontype = make_set(LogonType),
            firstFail = min(TimeGenerated), lastFail = max(TimeGenerated)
          by TargetUserName, IpAddress, bin(TimeGenerated, 10m)
| where failures >= 5
| order by firstFail asc
```

**[Observed]** The brief's version named the columns `first` and `last`. Sentinel rejected it with a syntax error at `first` (E16), because `first` and `last` are reserved words in KQL. Renaming them to `firstFail` and `lastFail` fixed it.

**Fixed bins vs a sliding window.** `bin(TimeGenerated, 10m)` cuts time into fixed 10-minute blocks, so a burst crossing a boundary (for example 20:38 to 20:42) can be split. As a scheduled analytics rule, the query drops the `bin()` and counts over the whole lookback (`kql/detect-burst-rule.kql`), with **frequency 5 minutes and lookback 10 minutes**. Each run counts the last 10 minutes, and consecutive runs overlap by 5 minutes. **[Interpretation]** Any burst of 5 that lasts up to 5 minutes falls entirely inside at least one run's window, so the rule behaves like a sliding window with a 5-minute step. A burst spread over 5 to 10 minutes can still be split between two runs; a shorter frequency narrows that gap at the cost of more query runs. SPL's `streamstats` avoids the problem entirely.

**KQL B: failures followed by a success** (`kql/detect-fail-then-success.kql`)

```kql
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

## 7. Evidence and Results

### 7.1 Laptop tests (Splunk, UTC+2)

**TC1: burst.** `Get-Date` 11:31:07; six wrong passwords, each answered `1326` (E04). **[Observed]** Splunk shows the six failures from 11:31:42.428 to 11:33:58.095, all `0xC000006A` (E12, R02). Detection A fired: `p08user`, peak **6**, threshold crossed at **11:32:53.392**, 71 seconds after the first failure (E05).

**TC4: success after the burst.** `Get-Date` 11:34:29; correct password, `cmd` opened as `p08user` (E04). **[Observed]** Detection B fired: success at **11:34:46.975**, `recent_fails = 6`, logon type **2** (E06). The 17 seconds between `Get-Date` and the event is the time spent typing.

**TC2: harmless typo.** `Get-Date` 12:07:35; one wrong password (failure at 12:08:49.454, `fails_10m = 1`, E12), then the correct one; end 12:09:32 (E07). **[Observed]** Both detections still showed only the TC1 and TC4 rows (E08, E09). TC1's failures were more than 15 minutes old, so they did not count towards TC2's success.

**TC3: slow attempt.** One wrong password roughly every 4 minutes (E10):

| Attempt | `Get-Date` | Failure event | `fails_10m` (sliding count) |
|---|---|---|---|
| 1 | 12:27:34 | 12:27:58.687 | 1 |
| 2 | 12:31:38 | 12:32:01.503 | 2 |
| 3 | 12:36:00 | 12:36:21.635 | **3** |
| 4 | 12:40:50 | 12:41:34.381 | **3** (attempt 1 had left the 10-minute window) |

**[Observed]** Detection A still showed only the TC1 row (E11). `splunk/tc3-evasion-check.spl` (E12, exported as R02) shows the sliding count for every failure: TC3 peaked at **3**, 2 below N. **[Confirmed]** Four wrong passwords in 13 min 36 s produced no alert (E11, E12, R02): the evasion predicted in the hypothesis.

### 7.2 Sentinel (KQL, UTC)

**Why the tests were not repeated on the VM:**

- The VM was started, and the NSG rule `Allow-RDP-My-IP` (port 3389) was updated to my current public IP as /32 (E13).
- **On my Wi-Fi**, the Windows App could not connect. The rule matched the Mac's IP, which I checked in the browser. **[Hypothesis]** the Wi-Fi network blocks outgoing RDP; the port test (`nc -vz <vm-ip> 3389`) that would settle it was not run.
- **Over my phone's hotspot**, with the rule moved to the hotspot IP, the connection reached the VM. **[Observed]** Sentinel recorded a 4625 at 2026-12-03 12:12:09 UTC from the hotspot IP, LogonType 3, account `vm-soc-lab01` (I typed the VM's name as the username), SubStatus `0xC0000064` (E15, last row).
- I no longer had the admin password. Two resets with `az vm user update` (VMAccess) failed with *"The password does not meet the password policy requirements"* (Appendix B). **[Unknown]** which requirement the password failed (length, complexity or history).

I therefore validated both KQL detections on the VM's existing data. **[Observed]** The data check (`kql/00-data-check.kql`, E14) shows 4625 events on three days only (8 on 24 Nov, 12 on 1 Dec, 1 on 3 Dec), because the VM was deallocated the rest of the time. At the end of the session the VM was deallocated again: `az vm get-instance-view` returns `VM deallocated` (E19).

**The 21 failures** (`kql/01-failures-overview.kql`, E15):

| When (UTC) | Account | LogonType | SubStatus | Source | Origin |
|---|---|---|---|---|---|
| 24 Nov 16:51:02, then **7** from 20:37:21.973 to 20:38:23.905 (62 s) | `socadmin` | 7 (unlock) | 0xC000006A | my own IP | Me, at the VM's lock screen (Project 05) |
| 1 Dec 11:52:58–11:53:08 **(6)** and 12:28:33–12:28:43 **(6)** | `labfakeuser` | 3 | 0xC0000064 | `::1` | My Project 05 alert-test script on the VM |
| 3 Dec 12:12:09 **(1)** | `vm-soc-lab01` | 3 | 0xC0000064 | my hotspot IP | Today's RDP attempt (above) |

**[Observed] KQL A** returned exactly the three rows I predicted before running it (E17):

| Account | Source | 10-min bin (UTC) | Failures | First → last failure |
|---|---|---|---|---|
| socadmin | my IP | 24 Nov 20:30 | 7 | 20:37:21.973 → 20:38:23.905 |
| labfakeuser | ::1 | 1 Dec 11:50 | 6 | 11:52:58.245 → 11:53:08.434 |
| labfakeuser | ::1 | 1 Dec 12:20 | 6 | 12:28:33.679 → 12:28:43.844 |

The single hotspot failure on 3 Dec is correctly absent: one failure from one source, below N.

**[Observed] KQL B** (E18): `socadmin`, 7 failures with the last at 20:38:23.905, followed by successes at **20:39:15.209** (type 7), 20:48:59.987 (type 3) and 20:49:01.107 (type 7). `labfakeuser` is correctly absent: an account that does not exist can never succeed.

### 7.3 Results matrix

| Test | Expected | SPL burst | SPL fail → success | KQL burst | KQL fail → success |
|---|---|---|---|---|---|
| TC1 burst | Fires | ✅ Fired (peak 6, 11:32:53) | — | Not run on VM¹; equivalent burst (Project 05 script, 6 + 6): ✅ fired | — |
| TC2 typo | Doesn't fire | ✅ No fire | ✅ No fire | Not run on VM¹ | Not run on VM¹ |
| TC3 slow | Doesn't fire (evasion) | ✅ No fire (peak 3) | ✅ No fire | Not run on VM¹ | Not run on VM¹ |
| TC4 success after burst | Fires | — | ✅ Fired (6 fails, success 11:34:46) | — | Not run on VM¹; equivalent (`socadmin`, 7 fails then success): ✅ fired |
| RDP per source (VM only) | 1 failure: doesn't fire | n/a | n/a | ✅ No fire (1 < 5, grouped by `IpAddress`) | ✅ No fire (no success) |
| Real data: `socadmin`, 24 Nov | not in plan | n/a | n/a | ⚠️ Fired: false positive² | ⚠️ Fired: false positive² |

¹ Cause proven in §7.2: no admin access to the VM (the password reset failed on the password policy).
² Cause proven by the events: my own account, from my own IP, LogonType 7 (unlock), followed by a success 52 seconds later (§8, F3).

Every planned cell that ran matched the hypothesis. The two unexpected cells are explained in §8.

## 8. Analysis and Findings

| # | Finding | Evidence |
|---|---|---|
| F1 | The threshold held for every planned test: TC1 fired 71 s after the first failure, TC4 fired on the success, TC2 did not fire | E05, E06, E08, E09 |
| F2 | **Slow guessing evades the rule:** 4 guesses in 13 min 36 s peaked at 3 | E11, E12, R02 |
| F3 | **Real false positive:** my own admin account produced 7 failures in 62 s at the lock screen, then a success; both KQL rules fired | E15, E17, E18 |
| F4 | **Per-account and per-source rules see different attacks:** KQL A groups by account **and** source, so it is blind to one account guessed from many IPs; SPL A groups by account only | §6.4 |
| F5 | **The brief's KQL did not run:** `first` and `last` are reserved words in KQL | E16 |
| F6 | **The brief's SPL field names would return nothing** in my Splunk: the real names contain spaces | E01 |

**F3 in detail.** **[Observed]** 7 wrong passwords in 62 seconds at the lock screen (LogonType 7), from my own IP, then a success 52 seconds later. **[Interpretation]** This contradicts my hypothesis assumption that a human typo is 1–2 failures: a real user produced 7. To the rules it looks exactly like a guessed password, which is why the alert should be triaged (ask the user, check the source) rather than suppressed. The laptop baseline (0 normal failures) could not show this, because it covered a single host.

**Top 3 to report first:**

1. **F2 slow guessing.** An attacker who stays under 5 failures per 10 minutes is never seen by the burst rule. It needs a second, longer rule (§10).
2. **F3 the false positive.** The threshold assumes typos are 1–2 failures, and real data shows 7. Triage steps must be part of the alert, so it is not simply closed as noise.
3. **F4 the grouping gap.** Each rule alone misses one attack shape: rotating IPs or password spraying. Both groupings are needed.

## 9. MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Credential Access | **T1110.001 Brute Force: Password Guessing** | TC1: 6 wrong passwords for `p08user` in 2 min 16 s, `0xC000006A` (E05, E12). Project 05 script: 6 + 6 failures for `labfakeuser` on the VM (E17) |
| Defense Evasion, Persistence, Privilege Escalation, Initial Access | T1078.003 Valid Accounts: Local Accounts | TC4: success for `p08user` after 6 failures (E06): the step after a guess succeeds |
| Credential Access | T1110.003 Brute Force: Password Spraying | Not tested; listed as an evasion in §10 |

## 10. Detection / Response / Remediation

### False positives

- **My own admin account, 24 Nov (F3).** Both KQL rules fired; see §8.
- **TC2 typo (laptop).** **[Observed]** No alert, as designed (E08, E09).
- **Not observed in my data, but expected in a real environment:** a stale saved credential retrying in a loop (many failures, same account and source, regular intervals, no success); a service account with an expired password (steady failures, LogonType 5); users back from holiday who forgot their password (a short burst, then a success or a lockout).

### Evasion

- **Slow guessing (TC3, F2).** **[Confirmed]** 4 guesses in 13 min 36 s peaked at 3 and were not detected. An attacker who knows the threshold stays under it.
- **Password spraying** (one password against many accounts). Not tested. Each account would see 1 failure, so both per-account rules are blind to it. Detection needs a per-source view: many **distinct** accounts from one source, for example `dc(TargetUserName) by IpAddress`.
- **Rotating source IPs (F4).** KQL A groups by account **and** source, so 5 guesses from 5 different IPs would never reach 5 in one group. SPL A groups by account only and would still catch it.
- **Unknown usernames** (`0xC0000064`) are counted by both burst rules, because they filter on EventID only. The Project 05 bursts show this working.

### Tuning

1. **A slow-guessing rule:** 4 or more failures for one account in 30 minutes. It would have caught TC3 (4 in 13.6 minutes), with 0 hits on the normal laptop baseline. The brief's example of 20 failures in 24 hours would **not** have caught anything here: `p08user` totalled 11 failures over the whole test day.
2. **Run both groupings:** per account (catches rotating IPs) and per source with distinct accounts (catches spraying).
3. **One alert per incident** for the fail-then-success rule: `socadmin` produced 3 rows for one incident. Summarise by account and `lastFail` so one incident raises one alert.
4. **Context instead of suppression:** for LogonType 7 from a known admin IP followed by a success, lower the severity rather than exclude the account. An attacker on a stolen session would look the same.
5. **Scheduled-rule settings** for KQL A: frequency 5 minutes, lookback 10 minutes (§6.4).

### Response to an alert

1. **Burst alert:** check the account, the source and the SubStatus. `0xC0000064` (unknown user) points to username guessing; `0xC000006A` (wrong password) means a real account is being targeted.
2. **Fail-then-success alert:** treat it as a possible compromise. Contact the account owner. If they did not log on, reset the password, end the session and review what the session did (Project 04's logon-ID pivot).
3. **Source outside the organisation:** block it at the NSG or firewall, and check whether it tried other accounts (spraying).

## 11. Limitations and Troubleshooting

**Limitations**

- **No tests on the VM** (cause in §7.2). The KQL detections were validated on real VM data instead, which covers a true burst, a success after failures, a per-source failure and a false positive, but not TC2 or TC3.
- **Baseline from one host over about 15 days, with no normal failures.** The threshold therefore rests on lab tests, and the VM's false positive (F3) shows that a real user can exceed my assumed 1–2 typos.
- **The logon type of the laptop failures** is not displayed in the result screenshots. Detection B shows the TC4 success as type 2. **[Interpretation]** `runas` failures are type 2, as in Project 04.
- **Two time zones:** Splunk results are local (UTC+2), Sentinel results are UTC. **[Observed]** The Splunk export carries the offset in each timestamp (`2026-12-03T11:31:42.428+0200`, R02).
- **Splunk Cloud trial:** it was due to end around this date, so R01 and R02 are kept as backups of the results.

**Troubleshooting**

| Problem | Cause | Fix |
|---|---|---|
| Brief's SPL would return empty columns | Spanish field names contain spaces | Copy them with `eval logon_type='Tipo de inicio de sesión'` (E01) |
| `New-LocalUser`: "El argumento es null" | The two lines ran in the wrong order, so `$pw` was empty | Run `Read-Host` first, then `New-LocalUser` (E03) |
| `net`, `Read-Host` "command not found" | Run in Azure Cloud Shell (bash), not on the VM | Windows commands run inside the VM's PowerShell |
| Cloud Shell `curl api.ipify.org` gave the wrong IP | Cloud Shell runs in Microsoft's datacentre | Read my IP from the Mac's browser |
| Windows App could not connect over Wi-Fi | **[Hypothesis]** Wi-Fi blocks outgoing 3389 | Phone hotspot + rule moved to the hotspot IP: the connection reached the VM (E15) |
| `az vm user update` failed twice | VM password policy (**[Unknown]** which rule) | Switched to KQL on the existing data (§7.2) |
| KQL syntax error at `first` | `first` and `last` are reserved words | Renamed to `firstFail` / `lastFail` (E16, E17) |

## 12. Lessons Learned and Summary

1. Measure before choosing: my prediction of 10 failures per 10 minutes was wrong (0 measured), and the threshold changed because of it.
2. Validate fields on a known event first: the brief's underscore field names would have returned empty results in my Splunk.
3. A sliding window (`streamstats`) is more precise than fixed bins; in Sentinel, overlapping rule runs give a similar effect.
4. Real data teaches more than planned tests: my own admin account produced the false positive that my hypothesis had ruled out.
5. Know where each command runs: Cloud Shell, the laptop and the VM each need different commands, and Cloud Shell's IP is not mine.

**Interview answers** *(written in my own words)*

**1. How did you choose your brute-force threshold?**
I first measured my baseline: I predicted 10 failures per 10 minutes, but measured 0 in normal use, and my worst human-like case was 3. With the command `net accounts` I found that Windows locks the account after 10 failures in 10 minutes. So I chose 5 failures in 10 minutes: above normal mistakes, and half of the lockout, so the SOC gets the alert before the account locks.

**2. An attacker tries one password every 10 minutes. Does your rule catch it? What would?**
No, a short-window rule will miss it. My rule needs 5 failures within 10 minutes, but one guess every 10 minutes leaves only about 1 in any window. Even my TC3 test, one guess every 4 minutes, peaked at only 3. Windows' lockout counter also resets after 10 minutes, so the account never locks either. A second, longer rule would catch it, for example 6 failures in 1 hour for the same account.

**3. What's the difference between brute force and password spraying in the logs?**
Brute force traditionally shows many failed login attempts against one single account, but password spraying shows one or two failed logins across dozens of different usernames at the same time.

**4. Why is a failure followed by a success more serious than failures alone?**
Because failures followed by a success is a classic indicator of compromise, and it serves forensics as evidence that the attacker guessed the credentials and entered the environment. With no success, it is active probing: the defenses are still holding, and no unauthorized access has occurred yet.

## 13. References

- MITRE ATT&CK T1110.001 Brute Force: Password Guessing: <https://attack.mitre.org/techniques/T1110/001/>
- MITRE ATT&CK T1110.003 Brute Force: Password Spraying: <https://attack.mitre.org/techniques/T1110/003/>
- MITRE ATT&CK T1078.003 Valid Accounts: Local Accounts: <https://attack.mitre.org/techniques/T1078/003/>
- Microsoft, Event 4625 "An account failed to log on": <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625>
- Splunk Search Reference, `streamstats`: <https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/Streamstats>

---

## Appendix A: Timing log (T01)

```text
Project 08 - timing log (local time, Europe/Helsinki, UTC+2). Each time written BEFORE the action.

Lockout threshold (net accounts): 10 in 10 min, lockout 10 min
Baseline prediction (max fails / account / 10 min, written before running the baseline): 10   at 10:37
Baseline run: 10:41 (measured: 0 normal, 4 lab-test peak)
Hypothesis written: 11:05 (N = 5, T = 10 min)
Test account p08user created: before 11:21 (screenshot 03_test-account.png)

LENOVO (Splunk)
TC1 start: 11:31:07   attempts: 6 wrong (runas, error 1326)   end: before 11:34:29
     (Splunk: failures 11:31:42.428 -> 11:33:58.095; N=5 crossed at 11:32:53.392)
TC4 correct password: 11:34:29 (runas, cmd opened as p08user)
TC2 start: 12:07:35   1 wrong (error 1326), then 1 correct (cmd opened)   end: 12:09:32
TC3 (1 wrong every ~4 min, no success): #1 12:27:34   #2 12:31:38   #3 12:36:00   #4 12:40:50

AZURE VM (Sentinel) - tests not run (see report 8.1); times approximate, local
~13:41  az vm start (Cloud Shell); VM running
~13:52  NSG rule Allow-RDP-My-IP -> Wi-Fi IP /32; Windows App could not connect
~14:08  NSG rule -> phone hotspot IP /32
14:12:09 RDP attempt reached the VM (Sentinel 4625 at 12:12:09 UTC, LogonType 3, wrong user name)
~14:17 and ~14:20  admin password reset (az vm user update) failed twice: password policy
~14:23  switched to KQL on the VM's existing 30-day data
~14:38  az vm deallocate; status: VM deallocated
```

## Appendix B: Password reset error (Cloud Shell, VMAccess)

```text
(VMExtensionProvisioningError) VM has reported a user failure when processing extension 'enablevmaccess'.
Error code: '4'. Error message: 'Cannot update Remote Desktop Connection settings for Administrator account.
... The password does not meet the password policy requirements. Check the minimum password length,
password complexity and password history requirements.
```

## Appendix C: Other queries

`splunk/01-field-check.spl`

```spl
// Step 2 - field check on one known 4625 event (run BEFORE any detection)
// Fields as validated in Project 04: Nombre_de_cuenta (multivalue: first = subject, last = target),
// 'Tipo de inicio de sesión' and 'Dirección de red de origen' contain spaces, so they are copied with eval first.
// Every column must have a value. If one is empty, open the raw event and copy the exact field name.
index=main sourcetype="WinEventLog:Security" EventCode=4625 | head 1
| eval target=mvindex(Nombre_de_cuenta,-1), logon_type='Tipo de inicio de sesión', source_ip='Dirección de red de origen'
| table _time target Nombre_de_cuenta logon_type Subestado source_ip
```

`splunk/tc3-evasion-check.spl`

```spl
// TC3 evidence - the sliding-window count for EVERY failure, without the threshold filter.
// Shows how close the slow attempt got to N = 5: with one failure every 4 minutes, fails_10m should never exceed 3.
index=main sourcetype="WinEventLog:Security" EventCode=4625 earliest=-2h
| eval target=mvindex(Nombre_de_cuenta,-1)
| sort 0 _time
| streamstats time_window=10m count AS fails_10m BY target
| table _time target fails_10m Subestado
```

`kql/00-data-check.kql`

```kql
// Data check before any detection: successful (4624) and failed (4625) logons per day, last 30 days.
// Run 2026-12-03 ~14:23 local: 4625 = 8 (24 Nov), 12 (1 Dec), 1 (3 Dec); 4624 = 86, 62, 53. No data on other days (VM deallocated).
SecurityEvent
| where TimeGenerated > ago(30d) and EventID in (4624, 4625)
| summarize count() by EventID, bin(TimeGenerated, 1d)
| order by TimeGenerated desc
```

`kql/01-failures-overview.kql`

```kql
// Every failed logon in the period, with the fields both detections use.
SecurityEvent
| where TimeGenerated > ago(30d) and EventID == 4625
| project TimeGenerated, TargetUserName, LogonType, SubStatus, IpAddress, WorkstationName
| order by TimeGenerated asc
```

`kql/detect-burst-rule.kql`

```kql
// Detection A as a scheduled analytics rule (Sentinel).
// Rule settings: run every 5 minutes, look up data from the last 10 minutes, alert when results > 0.
// No bin(): each run counts the whole 10-minute lookback; consecutive runs overlap by 5 minutes,
// so a burst of 5 lasting up to 5 minutes always falls inside one run's window (sliding window with a 5-minute step).
SecurityEvent
| where EventID == 4625
| summarize failures = count(), substatus = make_set(SubStatus), logontype = make_set(LogonType),
            firstFail = min(TimeGenerated), lastFail = max(TimeGenerated)
          by TargetUserName, IpAddress
| where failures >= 5
```

