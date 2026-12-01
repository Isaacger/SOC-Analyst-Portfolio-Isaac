[← Back to README](../../README.md) · [All investigations](README.md) · [Full report](../full-report.md) · [Evidence register](../evidence-register.md)

# Investigation 02 — Failed-logon burst, incidents 1 and 2

| Field | Value |
|---|---|
| Rule | Multiple Failed Windows Logons (v1) — Medium — T1110 / T1110.001 |
| Incidents | 1 and 2 (created 20:45 and 20:49 UTC, 24 Nov 2026) |
| Activity | 7 × 4625 for `socadmin`, logon type 7, 20:37:21–20:38:23 UTC, then 4624 unlock at 20:39:15 |
| Source IP | Lab owner's admin IP (redacted) |
| Evidence | [#20](../../evidence/04-detection/20-rule-v1-test-7-failures.png)–[#27](../../evidence/05-triage/27-incidents-closed.png) and [#46](../../evidence/05-triage/46-all-cases-classification.png) in the [evidence register](../evidence-register.md) |
| Queries | [`06`](../../kql/06-logon-timeline.kql), [`07`](../../kql/07-post-logon-activity.kql), [`08`](../../kql/08-source-ip-scope.kql), [`09`](../../kql/09-alerts-vs-incidents.kql) |

## 1. What triggered

Seven wrong passwords were entered at the lock screen as a controlled test ([#20](../../evidence/04-detection/20-rule-v1-test-7-failures.png)). The rule fired twice and created two incidents ([#21](../../evidence/04-detection/21-rule-v1-two-incidents.png)). The incident page showed one IP node and no Account entity ([#22](../../evidence/04-detection/22-rule-v1-incident-detail.png)).

## 2. Triage questions

| Question | Finding | Evidence |
|---|---|---|
| Is this one event or two? | One burst. Incident 1's alert window (20:29:44–20:39:44) and incident 2's (20:34:44–20:44:44) both contain the failures. The 10-min lookback on a 5-min schedule evaluated the same events twice. | [#23](../../evidence/05-triage/23-alerts-vs-incidents.png) |
| Did the attacker get in? | A successful unlock followed at 20:39:15 from the same IP, by the lab owner. | [#20](../../evidence/04-detection/20-rule-v1-test-7-failures.png) |
| What happened after that logon? | No user-started processes, no account creation (4720), no group changes (4732). | [#24](../../evidence/05-triage/24-post-logon-activity.png) |
| Is the IP active elsewhere? | One IP → one account → one host. 17 events: 8 failures, 9 successes. It is the lab owner's admin IP. | [#25](../../evidence/05-triage/25-source-ip-scope.png) |
| Is the rule back to production settings? | Yes, threshold restored to `>= 5`. | [#26](../../evidence/05-triage/26-threshold-restored-to-5.png) |

## 3. Root cause of the detection issues

| Issue | Cause | Fix |
|---|---|---|
| Duplicate incidents | Alert grouping disabled; overlapping lookback | Grouping alone was not enough; fixed in **v2.1** with 15-min suppression ([Investigation 03](03-rule-v2-validation.md)) |
| No Account entity | Entity mapping not configured at rule creation ([#19](../../evidence/04-detection/19-rule-v1-creation-review.png)) | Account, Host and IP mapped in v2 — confirmed ([#44](../../evidence/04-detection/44-rule-v2.1-case6-entities.png)) |

## 4. Disposition

**Benign — authorised detection test.** Incident 1 is a duplicate of incident 2. Both incidents are **Closed** ([#27](../../evidence/05-triage/27-incidents-closed.png), [#46](../../evidence/05-triage/46-all-cases-classification.png)).

**Process gap:** both incidents were closed on 24 Nov **without a classification**, so they show *Undetermined*. On 1 Dec the classification could not be changed afterwards, even after reopening the incidents. **Lesson:** set the classification as part of closing a case, not afterwards. Incidents 3–6 were classified at closure.
