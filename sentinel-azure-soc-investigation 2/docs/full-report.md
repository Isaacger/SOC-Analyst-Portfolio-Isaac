[← Back to README](../README.md) · [Evidence register](evidence-register.md) · [Investigations](investigations/) · [KQL](../kql/) · [Commands](../commands/)

# Sentinel Azure SOC Investigation — Full Report

**Lab sessions:** 24 November 2026 (build, hunt, rule v1) and 1 December 2026 (rule v2/v2.1, persistence test) · **Endpoint:** `vm-soc-lab01` · **Workspace:** `law-soc-project05`

Screenshot numbers (`#NN`) refer to [`evidence/`](../evidence/) and are listed in the [evidence register](evidence-register.md). Every claim links to a screenshot or a query.

> **Time zones:** Log Analytics query results are in **UTC**. Defender portal case and incident pages show the browser's local time (**UTC+2**). For example, the incident window 22:34–22:44 in #22 equals 20:34–20:44 UTC in #23, and case 6 created at 2:37 PM in #43 equals 12:37 UTC in #42.


**Contents:** [1. Setup](#1-setup-and-data-source-decision) · [2. Ingestion](#2-proof-of-ingestion) · [3. KQL](#3-kql-investigation-queries) · [4. Rule v1](#4-analytics-rule-v1-deployed-and-tested) · [5. Triage](#5-incident-triage-v1-incidents-1-and-2) · [6. Rule v2 → v2.1](#6-analytics-rule-v2--v21-deployed-and-validated-1-dec) · [7. Cost](#7-cost-control-and-teardown) · [8. Hardening](#8-production-hardening-what-i-would-change-outside-a-lab) · [9. Takeaways](#9-key-takeaways)

---

## 1. Setup and data-source decision

**Why an Azure VM and not a laptop:** the Windows collection agent path needs a device that can be managed by Azure, and Windows 10 Home cannot join Microsoft Entra ID. A Windows Server VM in Azure gets the Azure Monitor Agent directly and produces the same Security event IDs.

| Item | Value | Evidence |
|---|---|---|
| Resource group / region | `rg-soc-project05`, Sweden Central (one region for everything) | [#01](../evidence/01-infrastructure/01-resource-group.png) |
| Workspace | `law-soc-project05`, retention 30 days, **daily cap 1 GB** | [#02](../evidence/01-infrastructure/02-workspace-retention-daily-cap.png) |
| Sentinel | Onboarded; managed in the Defender portal | [#03](../evidence/01-infrastructure/03-sentinel-onboarded.png) |
| VM | Windows Server 2022 Datacenter Azure Edition, `Standard_D2ls_v5` | [#04](../evidence/01-infrastructure/04-vm-deployed.png) |
| Access | RDP 3389 allowed from a single admin IP only (`/32`) | [#05](../evidence/01-infrastructure/05-vm-rdp-session.png) |

**VM size:** B-series sizes had no capacity in Sweden Central, so the closest available size, `Standard_D2ls_v5`, was used.

**Audit policy** ([`commands/vm-audit-setup.ps1`](../commands/vm-audit-setup.ps1)): `auditpol /get` showed Process Creation auditing **off** by default. Logon, Process Creation, User Account Management and Security Group Management were enabled (success and failure), plus command-line logging for 4688.

## 2. Proof of ingestion

Collection path: AMA extension (provisioning `Succeeded`) → DCR `dcr-soc-project05-windows` (XPath for 4624, 4625, 4688, 4720, 4732) → `SecurityEvent` table.

### Troubleshooting: "Connected" but no data

At first the connector showed **Connected** but zero events ([#07](../evidence/02-ingestion/07-connector-connected.png), [#08](../evidence/02-ingestion/08-connector-zero-data.png)), and `Heartbeat` was empty ([#09](../evidence/02-ingestion/09-heartbeat-empty.png)).
**Root cause:** the VM had no system-assigned managed identity, so AMA could not authenticate to download the DCR or send data.
**Fix:** enable the identity (`az vm identity assign`). Heartbeat ([#10](../evidence/02-ingestion/10-heartbeat-confirmed.png)) and SecurityEvent ([#11](../evidence/02-ingestion/11-securityevent-by-eventid.png): 4688 = 75, 4624 = 18, 4625 = 1) then arrived.

**Lesson:** a "Connected" connector is not proof of data. Check each hop: agent → identity → DCR association → table.

| Check | Result | Evidence |
|---|---|---|
| SecurityEvent over time (`kql/01` C) | Hourly 4688 (46–76), 4624 (8–16); 4625 spikes at 16:00 (1) and 20:00 (7) | [#12](../evidence/02-ingestion/12-securityevent-over-time.png) |
| Billable usage per day (`kql/01` D) | SecurityEvent 0.0002 GB on 24 Nov — far below the 1 GB cap | [#13](../evidence/02-ingestion/13-usage-gb-per-day.png) |

## 3. KQL investigation queries

Each `.kql` file states its objective, operators, false positives and result.

| Query | Purpose | Key operators | Result | Evidence |
|---|---|---|---|---|
| [`01-ingestion-check`](../kql/01-ingestion-check.kql) | Heartbeat, totals, volume, GB/day | `summarize`, `bin`, `sum`, `render` | Done | [#09](../evidence/02-ingestion/09-heartbeat-empty.png)–[#13](../evidence/02-ingestion/13-usage-gb-per-day.png) |
| [`02-failed-logons-5m`](../kql/02-failed-logons-5m.kql) | Failures per account in 5-min bins | `bin`, `dcount` | Two bins for `socadmin`: 16:50 (1), 20:35 (7), one source IP each | [#15](../evidence/03-investigation/15-failed-logons-5m.png) |
| [`03-logon-types`](../kql/03-logon-types.kql) | Success/failure by logon type | `case`, `countif` | Type 3: 4 ok · type 5: 75 ok (SYSTEM) · type 7: 7 ok, 8 failed (`socadmin`) | [#16](../evidence/03-investigation/16-logon-types.png) |
| [`04-new-admin-account`](../kql/04-new-admin-account.kql) | 4720 joined to 4732 on Administrators | `let`, `join`, `replace_regex` | **Validated:** `labadmin` created and added to Administrators 0.06 s later | [#30](../evidence/03-investigation/30-new-admin-account-positive.png) |
| [`05-process-creation`](../kql/05-process-creation.kql) | Processes by who started them | `iff`, `split`, `make_set` | All 4688 started by the computer account; top WmiPrvSE 125, svchost 76 | [#17](../evidence/03-investigation/17-process-creation.png) |
| [`06-logon-timeline`](../kql/06-logon-timeline.kql) | Ordered 4624/4625 timeline | `between`, `project` | See findings below | [#14](../evidence/03-investigation/14-logon-timeline-4624-4625.png), [#20](../evidence/04-detection/20-rule-v1-test-7-failures.png) |
| [`07`–`09`](../kql/) | Post-logon activity, source-IP scope, incidents vs alert windows | `!endswith`, `countif`, `mv-expand`, `join` | Used in triage (sections 5–6) | [#23](../evidence/05-triage/23-alerts-vs-incidents.png)–[#25](../evidence/05-triage/25-source-ip-scope.png), [#36](../evidence/04-detection/36-rule-v2-alert-windows.png), [#42](../evidence/04-detection/42-rule-v2.1-one-alert-proof.png) |
| [`10`–`11`](../kql/) | Test-event validation, incident classification audit | `project`, `arg_max` | Used in section 6 | [#34](../evidence/04-detection/34-rule-v2-test-6-failures.png), [#46](../evidence/05-triage/46-all-cases-classification.png) |

**Findings**

- **Single failed unlock** ([#14](../evidence/03-investigation/14-logon-timeline-4624-4625.png)): one 4625 for `socadmin` at 16:51:02 UTC (logon type 7, Status `0xC000006D`, SubStatus `0xC000006A` = wrong password), followed by a successful unlock 20.7 s later. Other logons were `SYSTEM` type 5 (service) and `socadmin` type 3 (RDP network authentication). **Benign.** → [Investigation 01](investigations/01-single-failed-unlock.md)
- **Persistence test** (1 Dec, [#30](../evidence/03-investigation/30-new-admin-account-positive.png)): a local account `labadmin` was created and added to Administrators through Azure Run Command. `kql/04` returned exactly one row (created 11:10:04.986, added 11:10:05.046 UTC). `CreatedBy` shows `vm-soc-lab01$` because Run Command runs as SYSTEM. The query normalises SIDs (`%{…}` wrapping) so the join works regardless of format. **Gap found:** deleting the account logged 4726 on the VM, but 4726 is not in the DCR, so the deletion never reached Sentinel.
- **Process creation** ([#17](../evidence/03-investigation/17-process-creation.png)): every 4688 in two days came from the computer account — routine Windows and Azure agent processes, with `LogonUI.exe` just before each unlock. No suspicious command lines.

## 4. Analytics rule v1 (deployed and tested)

Query: [`kql/analytics-rule-v1-deployed.kql`](../kql/analytics-rule-v1-deployed.kql)

| Setting | Value | Evidence |
|---|---|---|
| Logic | ≥ 5 failed logons (4625) per account **and IP** | [#18](../evidence/04-detection/18-rule-v1-settings.png), [#19](../evidence/04-detection/19-rule-v1-creation-review.png) |
| Schedule | Every 5 min, lookback 10 min | [#18](../evidence/04-detection/18-rule-v1-settings.png) |
| Entity mapping | Not configured | [#19](../evidence/04-detection/19-rule-v1-creation-review.png) |
| Alert grouping | Disabled | [#19](../evidence/04-detection/19-rule-v1-creation-review.png) |
| Severity / MITRE | Medium · Credential Access, T1110, T1110.001 | [#18](../evidence/04-detection/18-rule-v1-settings.png) |

**Test:** seven wrong passwords at the lock screen at 20:37–20:38 UTC ([#20](../evidence/04-detection/20-rule-v1-test-7-failures.png)). For the test the threshold was temporarily lowered to 1; the burst of 7 would also have triggered the production threshold of 5. The threshold was restored to `>= 5` afterwards ([#26](../evidence/05-triage/26-threshold-restored-to-5.png)).

**Outcome:** **two incidents for one burst** ([#21](../evidence/04-detection/21-rule-v1-two-incidents.png)), and the incident showed only a single IP node and **no Account entity** ([#22](../evidence/04-detection/22-rule-v1-incident-detail.png)).

### What v1 taught me

1. **Overlapping windows create duplicates.** A 10-minute lookback on a 5-minute schedule means every event is evaluated twice. The fix is alert grouping, not removing the overlap — the overlap is what guarantees a burst is never missed.
2. **Without an Account entity the analyst can't see who was targeted.** Entity mapping is part of the detection, not an optional extra.

## 5. Incident triage (v1 incidents 1 and 2)

Full write-up: [Investigation 02](investigations/02-failed-logon-burst-incidents.md)

| # | Question | Answer | Evidence |
|---|---|---|---|
| 1 | Why two incidents for one burst? | Alert windows 20:29:44–20:39:44 (incident 1) and 20:34:44–20:44:44 (incident 2) both contain the 20:37–20:38 failures — a duplicate caused by the overlapping schedule | [#23](../evidence/05-triage/23-alerts-vs-incidents.png) |
| 2 | What happened after the successful unlock at 20:39:15? | No user processes, no new accounts, no group changes (query returned no rows) | [#24](../evidence/05-triage/24-post-logon-activity.png) |
| 3 | Is the source IP seen anywhere else? | One IP, one account (`socadmin`), one host: 17 events, 8 failures, 9 successes. It is the lab owner's admin IP | [#25](../evidence/05-triage/25-source-ip-scope.png) |
| 4 | Threshold back to production value? | Yes: `where FailedAttempts >= 5`, every 5 min, lookback 10 min | [#26](../evidence/05-triage/26-threshold-restored-to-5.png) |
| 5 | How was v1 configured at creation? | Create incidents **Enabled**, alert grouping **Disabled**, entity mapping **Not configured**, no automation — explains both lessons above | [#19](../evidence/04-detection/19-rule-v1-creation-review.png) |
| 6 | Were the incidents closed? | Yes, both **Closed**, but without a classification (*Undetermined*). It could not be changed afterwards — see lesson in section 6 | [#27](../evidence/05-triage/27-incidents-closed.png), [#46](../evidence/05-triage/46-all-cases-classification.png) |

**Disposition:** benign, authorised test. Incident 1 is a duplicate of incident 2. Both closed.

## 6. Analytics rule v2 → v2.1 (deployed and validated, 1 Dec)

Query: [`kql/analytics-rule-v2-deployed.kql`](../kql/analytics-rule-v2-deployed.kql) · Full write-up: [Investigation 03](investigations/03-rule-v2-validation.md)

| Setting | v1 | v2 | v2.1 |
|---|---|---|---|
| Grouping key | account + IP | account + host | account + host |
| Lookback | 10 min | 15 min | 15 min |
| Entities | none | Account, Host, IP | Account, Host, IP |
| Alert grouping | disabled | enabled (all entities, 1 h) | enabled (all entities, 1 h) |
| Suppression | — | — | **15 min after an alert** |
| Noise filters | — | `$` accounts excluded; empty/`-` IPs dropped | same |
| Threshold | ≥ 5 | ≥ 5 | ≥ 5 |
| **Incidents per burst** | **2** | **3** | **1** |

**Test method:** 6 failed network logons for the non-existent user `labfakeuser`, run with `az vm run-command` from Cloud Shell. RDP was not needed ([`commands/run-command-tests.sh`](../commands/run-command-tests.sh)). Each run was checked locally (6 × 4625) and in Sentinel (`kql/10`, [#34](../evidence/04-detection/34-rule-v2-test-6-failures.png)) before judging the rule.

**v2 result (11:53 UTC):** three incidents (3, 4, 5) for one burst ([#35](../evidence/04-detection/35-rule-v2-three-incidents.png)). Query `09` showed three 15-minute alert windows, 5 minutes apart, all containing the burst, with **identical entities** ([#36](../evidence/04-detection/36-rule-v2-alert-windows.png)). Alert grouping set to "match all entities" did not merge them in the Defender portal.

**v2.1 fix:** suppression for 15 minutes after an alert (= the lookback), so a burst can only ever be alerted once ([#37](../evidence/04-detection/37-rule-v2.1-review-query-entities.png)–[#39](../evidence/04-detection/39-rule-v2.1-suppression-saved.png)).

**v2.1 result (12:28 UTC):** **one** incident (6), one alert window, no follow-up duplicates ([#41](../evidence/04-detection/41-rule-v2.1-single-incident.png), [#42](../evidence/04-detection/42-rule-v2.1-one-alert-proof.png)), with Host, User and IP entities and MITRE T1110 / T1110.001 ([#43](../evidence/04-detection/43-rule-v2.1-case6-overview.png), [#44](../evidence/04-detection/44-rule-v2.1-case6-entities.png)).

**Trade-off:** while suppressed, the rule can't alert on a second account. The production alternative is to de-duplicate inside the query, so the rule never pauses.

**Closure:** incidents 3–6 were closed as **Benign Positive — Security testing** ([#45](../evidence/05-triage/45-cases-3-6-classified.png), [#46](../evidence/05-triage/46-all-cases-classification.png)). Incidents 1–2 had been closed on 24 Nov without a classification, and the portal didn't allow adding one afterwards, even after reopening.
**Lesson:** classification is part of closing a case.

## 7. Cost control and teardown

Controls: 1 GB daily cap, 30-day retention, only five event IDs collected through the DCR, RDP from one IP, VM deallocated when idle.

| Item | Status | Evidence |
|---|---|---|
| Ingestion cost | SecurityEvent 0.0002 GB/day | [#13](../evidence/02-ingestion/13-usage-gb-per-day.png) |
| Subscription credit | €179.02 credit remaining at the end of the lab; full Cost Analysis view not captured | [#28](../evidence/06-cleanup/28-azure-credit-remaining.png) |
| VM **Stopped (deallocated)** | Done after each session — compute billing stopped | [#29](../evidence/06-cleanup/29-vm-deallocated.png), [#47](../evidence/06-cleanup/47-vm-deallocated-final.png) |

## 8. Production hardening (what I would change outside a lab)

- **Collect the "undo" events.** Add 4726 (account deleted) and 4733 (removed from group) to the DCR. Without them, an attacker cleaning up a backdoor account leaves no trace in Sentinel.
- **De-duplicate in the query** instead of suppression, so the brute-force rule never pauses.

- **No public RDP.** Even limited to a `/32`, port 3389 on a public IP is an attack surface. Use **Azure Bastion** or **Microsoft Defender for Cloud Just-in-Time VM access** so the port is closed by default and opened per request, time-limited and audited.
- **Automation:** an automation rule to auto-assign and tag incidents from this rule, and a playbook to enrich the IP entity with threat intelligence.
- **Detection tuning:** add a watchlist of service accounts and known admin IPs; tune the threshold against a baseline of real failure rates.
- **Coverage:** add a success-after-failures correlation (4625 burst followed by 4624 for the same account) as a higher-severity rule.

## 9. Key takeaways

- **How does data get from a Windows server into Sentinel?** The Windows Security log is read by the Azure Monitor Agent. A Data Collection Rule selects the event IDs and sends them to the Log Analytics workspace, where they land in `SecurityEvent`. Sentinel queries that table.
- **Why look back 15 minutes when the rule runs every 5?** So a burst near a run boundary is always inside at least one full window. The duplicate alerts this creates are merged by alert grouping.
- **How do you control Sentinel cost?** Ingestion drives cost. Collect only the event IDs you need through the DCR, set a daily cap, keep retention short, and deallocate compute when idle.
- **Why did alert grouping not stop the duplicates?** Grouping merges alerts *after* they are created; in the Defender portal each alert still became its own case. Suppression stops the duplicate alert from being created at all.
- **How do you test a detection without RDP?** `az vm run-command` runs PowerShell inside the VM from Cloud Shell, as SYSTEM, and is repeatable and scriptable.
- **What's the first thing to check when a connector says Connected but there's no data?** Each hop separately: agent running, managed identity present, DCR associated, then the destination table.
