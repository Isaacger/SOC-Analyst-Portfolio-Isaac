[← Back to README](../../README.md) · [All investigations](README.md) · [Full report](../full-report.md) · [Evidence register](../evidence-register.md)

# Investigation 03 — Rule v2 validation: from three incidents to one

| Field | Value |
|---|---|
| Date | 1 Dec 2026 |
| Rule | Multiple Failed Windows Logons — v2, then v2.1 ([`analytics-rule-v2-deployed.kql`](../../kql/analytics-rule-v2-deployed.kql)) |
| Test | 6 × failed network logon for the non-existent user `labfakeuser`, generated with Azure Run Command ([`run-command-tests.sh`](../../commands/run-command-tests.sh)) |
| Incidents | 3, 4, 5 (v2) and 6 (v2.1) |
| Queries | [`10`](../../kql/10-test-failures-check.kql), [`09`](../../kql/09-alerts-vs-incidents.kql), [`11`](../../kql/11-incident-classification.kql) |
| Evidence | [#31](../../evidence/04-detection/31-rule-v2-settings.png)–[#46](../../evidence/05-triage/46-all-cases-classification.png) in the [evidence register](../evidence-register.md) |

## 1. Goal

Rule v1 had two flaws (see [Investigation 02](02-failed-logon-burst-incidents.md)): one burst created **two incidents**, and the incident had **no Account entity**. Rule v2 was designed to fix both:

- entity mapping for **Account, Host and IP**
- **alert grouping** ("match all entities", 1 hour)
- a 15-minute lookback on a 5-minute schedule, so a burst can never fall between two runs

## 2. Test 1 — rule v2 (11:53 UTC)

| Step | Result | Evidence |
|---|---|---|
| Test run (Run Command) | 6 attempts, 11:52:58–11:53:08 UTC; VM counted 6 × 4625 locally | [#33](../../evidence/04-detection/33-rule-v2-test-run-command.png) |
| Ingestion | 6 × 4625 in `SecurityEvent`: LogonType 3, IP `::1`, SubStatus `0xC0000064` (user does not exist) | [#34](../../evidence/04-detection/34-rule-v2-test-6-failures.png) |
| Incidents | **Three** — 3, 4 and 5, one alert each | [#35](../../evidence/04-detection/35-rule-v2-three-incidents.png) |

### Diagnosis

Query [`09`](../../kql/09-alerts-vs-incidents.kql) mapped each incident to its alert window ([#36](../../evidence/04-detection/36-rule-v2-alert-windows.png)):

| Incident | Alert window (UTC) | Contains the 11:53 burst |
|---|---|---|
| 3 | 11:40:30 – 11:55:30 | yes |
| 4 | 11:45:30 – 12:00:30 | yes |
| 5 | 11:50:30 – 12:05:30 | yes |

- The 15-minute lookback means **three consecutive runs** saw the same burst, so three alerts were raised.
- The `Entities` field was **identical** in all three alerts (Account `labfakeuser`, Host `vm-soc-lab01`, IP `::1`).
- "Group if all entities match" should therefore have merged them into one incident, but in the Defender portal each alert became its own case. The rule wizard itself warns that Defender correlation operates "regardless of the alert grouping settings".

**Conclusion:** entity mapping worked (fix #2 confirmed), but alert grouping alone did **not** prevent duplicates. The fix has to stop the duplicate **alerts** from being created.

## 3. Fix — rule v2.1

Added **suppression**: *stop running query for 15 minutes after an alert is generated* — equal to the lookback, so the same events can never be evaluated by a second alerting run ([#37](../../evidence/04-detection/37-rule-v2.1-review-query-entities.png)–[#39](../../evidence/04-detection/39-rule-v2.1-suppression-saved.png)).

**Trade-off:** for 15 minutes after an alert, the rule cannot alert on a *different* account. That is acceptable for a lab. In production I would de-duplicate inside the query instead, so the rule never pauses.

## 4. Test 2 — rule v2.1 (12:28 UTC)

| Step | Result | Evidence |
|---|---|---|
| Test run | 6 attempts, 12:28:33–12:28:43 UTC; 6 × 4625 locally | [#40](../../evidence/04-detection/40-rule-v2.1-retest-run-command.png) |
| Incidents | **One** — incident 6 | [#41](../../evidence/04-detection/41-rule-v2.1-single-incident.png) |
| Alert windows | Incident 6 only, one window 12:17:07–12:32:07 UTC; no incident 7 | [#42](../../evidence/04-detection/42-rule-v2.1-one-alert-proof.png) |
| Case content | Description v2, MITRE T1110 / T1110.001 / TA0006 | [#43](../../evidence/04-detection/43-rule-v2.1-case6-overview.png) |
| Entities | Host `vm-soc-lab01`, User `labfakeuser`, IP `::1` | [#44](../../evidence/04-detection/44-rule-v2.1-case6-entities.png) |

**Why it is proven:** the rule alerted at 12:32. The next two runs (12:37, 12:42), which would have seen the 12:28 burst again, were suppressed. The 12:47 run looks back only to 12:32, so the burst was out of range.

## 5. Results

| | v1 | v2 | v2.1 |
|---|---|---|---|
| Incidents per burst | 2 | 3 | **1** |
| Account entity | no | yes | **yes** |
| Host / IP entities | IP only | yes | **yes** |

## 6. Closure

Incidents 3–6 were closed as **Benign Positive — Security testing** with a comment naming the test ([#45](../../evidence/05-triage/45-cases-3-6-classified.png), [#46](../../evidence/05-triage/46-all-cases-classification.png)). On incident 4, the comment text intended for the v1 cases was pasted by mistake. The classification itself is correct.

## 7. Lessons

1. **Test the fix, not just the design.** v2 looked correct on paper; only the test showed that grouping didn't prevent duplicates.
2. **Diagnose with data.** Mapping incidents to alert windows (query 09) turned "it made three incidents" into a precise root cause.
3. **Every fix has a trade-off.** Suppression removes duplicates but pauses the rule; document it and know the production alternative.
