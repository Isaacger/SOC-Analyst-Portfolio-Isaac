[← Back to README](../README.md) · [Full report](../docs/full-report.md) · [Evidence register](../docs/evidence-register.md) · [Investigations](../docs/investigations/)

# KQL queries

Every file has a header with its **objective, operators, false positives and result**, and points to the screenshot that shows it running. Run them in **Microsoft Sentinel → Logs** on the `law-soc-project05` workspace.

## Detection rules

| File | What it detects | MITRE | Status | Evidence |
|---|---|---|---|---|
| [analytics-rule-v1-deployed.kql](analytics-rule-v1-deployed.kql) | 5+ failed logons per account + IP | T1110.001 | Superseded — 2 incidents per burst, no entities | [#18](../evidence/04-detection/18-rule-v1-settings.png)–[#22](../evidence/04-detection/22-rule-v1-incident-detail.png) |
| [analytics-rule-v2-deployed.kql](analytics-rule-v2-deployed.kql) | 5+ failed logons per account + host, with entities and suppression (v2.1) | T1110.001 | ✅ Validated — 1 incident per burst | [#31](../evidence/04-detection/31-rule-v2-settings.png)–[#44](../evidence/04-detection/44-rule-v2.1-case6-entities.png) |

## Hunting and triage queries

| # | File | Question it answers | Evidence |
|---|---|---|---|
| 01 | [01-ingestion-check.kql](01-ingestion-check.kql) | Is data arriving, and how much does it cost? | [#09](../evidence/02-ingestion/09-heartbeat-empty.png)–[#13](../evidence/02-ingestion/13-usage-gb-per-day.png) |
| 02 | [02-failed-logons-5m.kql](02-failed-logons-5m.kql) | When do failed logons cluster into bursts? | [#15](../evidence/03-investigation/15-failed-logons-5m.png) |
| 03 | [03-logon-types.kql](03-logon-types.kql) | *How* is the machine accessed (network, service, unlock, RDP)? | [#16](../evidence/03-investigation/16-logon-types.png) |
| 04 | [04-new-admin-account.kql](04-new-admin-account.kql) | Was a local account created and made admin? (T1136.001, T1098) ✅ | [#30](../evidence/03-investigation/30-new-admin-account-positive.png) |
| 05 | [05-process-creation.kql](05-process-creation.kql) | Which processes ran, and who started them? | [#17](../evidence/03-investigation/17-process-creation.png) |
| 06 | [06-logon-timeline.kql](06-logon-timeline.kql) | Exact sequence of successes and failures in a window | [#14](../evidence/03-investigation/14-logon-timeline-4624-4625.png), [#20](../evidence/04-detection/20-rule-v1-test-7-failures.png) |
| 07 | [07-post-logon-activity.kql](07-post-logon-activity.kql) | What happened after a suspicious logon succeeded? | [#24](../evidence/05-triage/24-post-logon-activity.png) |
| 08 | [08-source-ip-scope.kql](08-source-ip-scope.kql) | Is this source IP touching other accounts or hosts? | [#25](../evidence/05-triage/25-source-ip-scope.png) |
| 09 | [09-alerts-vs-incidents.kql](09-alerts-vs-incidents.kql) | Why did one attack create several incidents? | [#23](../evidence/05-triage/23-alerts-vs-incidents.png), [#36](../evidence/04-detection/36-rule-v2-alert-windows.png), [#42](../evidence/04-detection/42-rule-v2.1-one-alert-proof.png) |
| 10 | [10-test-failures-check.kql](10-test-failures-check.kql) | Did my detection test events actually reach Sentinel? | [#34](../evidence/04-detection/34-rule-v2-test-6-failures.png) |
| 11 | [11-incident-classification.kql](11-incident-classification.kql) | Audit of every incident's status and classification | [#46](../evidence/05-triage/46-all-cases-classification.png) |

Screenshot numbers (#NN) refer to the [evidence register](../docs/evidence-register.md).
