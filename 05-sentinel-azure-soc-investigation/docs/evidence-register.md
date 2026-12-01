[← Back to README](../README.md) · [Full report](full-report.md) · [Investigations](investigations/) · [KQL](../kql/)

# Evidence register

Screenshots #01–#29 were captured on 24 Nov 2026 and #30–#47 on 1 Dec 2026, in the lab tenant. Subscription and tenant identifiers, IP and MAC addresses, the analytics rule ID and the case assignee (analyst email) are redacted. Log Analytics times are UTC; Defender portal case pages show local time (UTC+2).

## 01 — Infrastructure

| # | File | What it proves | Related |
|---|---|---|---|
| 01 | [01-resource-group.png](../evidence/01-infrastructure/01-resource-group.png) | Resource group `rg-soc-project05` provisioned in Sweden Central | `commands/azure-cli-reference.sh` |
| 02 | [02-workspace-retention-daily-cap.png](../evidence/01-infrastructure/02-workspace-retention-daily-cap.png) | Workspace retention 30 days, daily cap 1 GB | cost control |
| 03 | [03-sentinel-onboarded.png](../evidence/01-infrastructure/03-sentinel-onboarded.png) | Sentinel enabled on `law-soc-project05` | — |
| 04 | [04-vm-deployed.png](../evidence/01-infrastructure/04-vm-deployed.png) | Windows Server 2022 VM `Standard_D2ls_v5` created via CLI | — |
| 05 | [05-vm-rdp-session.png](../evidence/01-infrastructure/05-vm-rdp-session.png) | RDP session to the VM (Server Manager) | — |

## 02 — Ingestion and troubleshooting

| # | File | What it proves | Related |
|---|---|---|---|
| 06 | [06-connector-search.png](../evidence/02-ingestion/06-connector-search.png) | "Windows Security Events via AMA" connector located | — |
| 07 | [07-connector-connected.png](../evidence/02-ingestion/07-connector-connected.png) | Connector shows **Connected** | — |
| 08 | [08-connector-zero-data.png](../evidence/02-ingestion/08-connector-zero-data.png) | …but zero data received — the problem | troubleshooting |
| 09 | [09-heartbeat-empty.png](../evidence/02-ingestion/09-heartbeat-empty.png) | No Heartbeat → agent not authenticating (no managed identity) | `kql/01` A |
| 10 | [10-heartbeat-confirmed.png](../evidence/02-ingestion/10-heartbeat-confirmed.png) | Heartbeat arrives after enabling the managed identity | `kql/01` A |
| 11 | [11-securityevent-by-eventid.png](../evidence/02-ingestion/11-securityevent-by-eventid.png) | SecurityEvent ingested: 4688 = 75, 4624 = 18, 4625 = 1 | `kql/01` B |
| 12 | [12-securityevent-over-time.png](../evidence/02-ingestion/12-securityevent-over-time.png) | Hourly volume by Event ID; only 4624/4625/4688 present | `kql/01` C |
| 13 | [13-usage-gb-per-day.png](../evidence/02-ingestion/13-usage-gb-per-day.png) | 0.0002 GB/day billable — far below cap | `kql/01` D |

## 03 — Investigation

| # | File | What it proves | Related |
|---|---|---|---|
| 14 | [14-logon-timeline-4624-4625.png](../evidence/03-investigation/14-logon-timeline-4624-4625.png) | Single failed unlock at 16:51:02, success 20.7 s later | `kql/06`, Investigation 01 |
| 15 | [15-failed-logons-5m.png](../evidence/03-investigation/15-failed-logons-5m.png) | Failures cluster in two bins: 16:50 (1) and 20:35 (7) | `kql/02` |
| 16 | [16-logon-types.png](../evidence/03-investigation/16-logon-types.png) | Logon types 3 / 5 / 7 with success and failure counts | `kql/03` |
| 17 | [17-process-creation.png](../evidence/03-investigation/17-process-creation.png) | All 4688 from the computer account; nothing suspicious | `kql/05` |

## 04 — Detection (rule v1)

| # | File | What it proves | Related |
|---|---|---|---|
| 18 | [18-rule-v1-settings.png](../evidence/04-detection/18-rule-v1-settings.png) | Rule enabled: Medium, T1110/T1110.001, every 5 min, lookback 10 min | `analytics-rule-v1-deployed.kql` |
| 19 | [19-rule-v1-creation-review.png](../evidence/04-detection/19-rule-v1-creation-review.png) | Full v1 query; entity mapping not configured; alert grouping disabled | `analytics-rule-v1-deployed.kql` |
| 20 | [20-rule-v1-test-7-failures.png](../evidence/04-detection/20-rule-v1-test-7-failures.png) | Controlled test: 7 × 4625 at 20:37–20:38, unlock at 20:39:15 | `kql/06` |
| 21 | [21-rule-v1-two-incidents.png](../evidence/04-detection/21-rule-v1-two-incidents.png) | One burst produced **two** incidents | Investigation 02 |
| 22 | [22-rule-v1-incident-detail.png](../evidence/04-detection/22-rule-v1-incident-detail.png) | Incident shows an IP node only — **no Account entity** | Investigation 02 |

## 05 — Triage and closure

| # | File | What it proves | Related |
|---|---|---|---|
| 23 | [23-alerts-vs-incidents.png](../evidence/05-triage/23-alerts-vs-incidents.png) | Overlapping alert windows explain the duplicate | `kql/09` |
| 24 | [24-post-logon-activity.png](../evidence/05-triage/24-post-logon-activity.png) | No processes, account creation or group change after the unlock | `kql/07` |
| 25 | [25-source-ip-scope.png](../evidence/05-triage/25-source-ip-scope.png) | Source IP touches one account and one host only | `kql/08` |
| 26 | [26-threshold-restored-to-5.png](../evidence/05-triage/26-threshold-restored-to-5.png) | Threshold restored to `>= 5` after the test | `analytics-rule-v1-deployed.kql` |
| 27 | [27-incidents-closed.png](../evidence/05-triage/27-incidents-closed.png) | Both incidents Closed (no classification set — see #46) | Investigation 02 |

## 06 — Cost and cleanup

| # | File | What it proves | Related |
|---|---|---|---|
| 28 | [28-azure-credit-remaining.png](../evidence/06-cleanup/28-azure-credit-remaining.png) | €179.02 credit remaining after the lab | cost control |
| 29 | [29-vm-deallocated.png](../evidence/06-cleanup/29-vm-deallocated.png) | VM deallocated — compute billing stopped | `commands/azure-cli-reference.sh` |

## 07 — Session 2 (1 Dec 2026): persistence test and rule v2 → v2.1

| # | File | What it proves | Related |
|---|---|---|---|
| 30 | [30-new-admin-account-positive.png](../evidence/03-investigation/30-new-admin-account-positive.png) | `kql/04` detects `labadmin` created and added to Administrators 0.06 s later | `kql/04` |
| 31 | [31-rule-v2-settings.png](../evidence/04-detection/31-rule-v2-settings.png) | Rule v2 saved: new query, lookback 15 min, alert grouping enabled | `analytics-rule-v2-deployed.kql` |
| 32 | [32-rule-v2-entity-mapping.png](../evidence/04-detection/32-rule-v2-entity-mapping.png) | Entity mapping: IP, Account (Name + NTDomain), Host | `analytics-rule-v2-deployed.kql` |
| 33 | [33-rule-v2-test-run-command.png](../evidence/04-detection/33-rule-v2-test-run-command.png) | Test via Azure Run Command: 6 failures at 11:52:58–11:53:08 UTC, 6 × 4625 locally | `commands/run-command-tests.sh` |
| 34 | [34-rule-v2-test-6-failures.png](../evidence/04-detection/34-rule-v2-test-6-failures.png) | 6 × 4625 ingested: LogonType 3, IP `::1`, SubStatus 0xC0000064 | `kql/10` |
| 35 | [35-rule-v2-three-incidents.png](../evidence/04-detection/35-rule-v2-three-incidents.png) | v2 created **three** incidents (3, 4, 5) for one burst | Investigation 03 |
| 36 | [36-rule-v2-alert-windows.png](../evidence/04-detection/36-rule-v2-alert-windows.png) | Three overlapping 15-min windows, identical entities — root cause | `kql/09` |
| 37 | [37-rule-v2.1-review-query-entities.png](../evidence/04-detection/37-rule-v2.1-review-query-entities.png) | v2.1 review: query, 15-min period, **suppression 15 min**, entities | `analytics-rule-v2-deployed.kql` |
| 38 | [38-rule-v2.1-review-incident-settings.png](../evidence/04-detection/38-rule-v2.1-review-incident-settings.png) | v2.1 review: incident creation and alert grouping settings | `analytics-rule-v2-deployed.kql` |
| 39 | [39-rule-v2.1-suppression-saved.png](../evidence/04-detection/39-rule-v2.1-suppression-saved.png) | v2.1 saved and enabled with suppression | `analytics-rule-v2-deployed.kql` |
| 40 | [40-rule-v2.1-retest-run-command.png](../evidence/04-detection/40-rule-v2.1-retest-run-command.png) | Retest: 6 failures at 12:28:33–12:28:43 UTC | `commands/run-command-tests.sh` |
| 41 | [41-rule-v2.1-single-incident.png](../evidence/04-detection/41-rule-v2.1-single-incident.png) | v2.1 created **one** incident (6) | Investigation 03 |
| 42 | [42-rule-v2.1-one-alert-proof.png](../evidence/04-detection/42-rule-v2.1-one-alert-proof.png) | Incident 6 has one alert window; no incident 7 | `kql/09` |
| 43 | [43-rule-v2.1-case6-overview.png](../evidence/04-detection/43-rule-v2.1-case6-overview.png) | Case 6: v2 description, MITRE T1110 / T1110.001 / TA0006 | Investigation 03 |
| 44 | [44-rule-v2.1-case6-entities.png](../evidence/04-detection/44-rule-v2.1-case6-entities.png) | Case 6 entities: Host, User `labfakeuser`, IP `::1` | Investigation 03 |
| 45 | [45-cases-3-6-classified.png](../evidence/05-triage/45-cases-3-6-classified.png) | Cases 3–6 Closed, Benign Positive, Security Testing | Investigation 03 |
| 46 | [46-all-cases-classification.png](../evidence/05-triage/46-all-cases-classification.png) | All 6 incidents: status, closure time, classification, comment | `kql/11` |
| 47 | [47-vm-deallocated-final.png](../evidence/06-cleanup/47-vm-deallocated-final.png) | VM deallocated after session 2 | `commands/azure-cli-reference.sh` |
