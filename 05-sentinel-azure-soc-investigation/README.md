]633;E;printf '[← Back to portfolio](../README.md)\\n\\n';f86c328b-a685-4da2-a818-4b0123564683]633;C[← Back to portfolio](../README.md)

# Sentinel Azure SOC Investigation — Windows Telemetry, KQL Hunting & Detection Engineering

![Microsoft Sentinel](https://img.shields.io/badge/Microsoft%20Sentinel-SIEM-0078D4?logo=microsoftazure&logoColor=white)
![KQL](https://img.shields.io/badge/KQL-13%20queries-5C2D91)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110.001%20%C2%B7%20T1136.001%20%C2%B7%20T1098-B22222)
![Status](https://img.shields.io/badge/detections-validated-2E7D32)

A hands-on, end-to-end blue-team lab: a Windows Server 2022 endpoint in Azure sends Security events through the **Azure Monitor Agent** and a **Data Collection Rule** to **Log Analytics**, where **Microsoft Sentinel** hunts with KQL, detects password guessing and admin-account persistence, and raises incidents that are triaged, classified and closed.

What makes the project worth reading is what went wrong. I troubleshot a connector that said "Connected" but sent no data. I found two flaws in my own detection rule, fixed them, tested the fix, and found it **didn't fully work**. I then diagnosed why and fixed it again. That took the rule from **2 incidents per attack → 3 → 1**.

**Quick links:** [Investigation 03 — the detection-engineering story](docs/investigations/03-rule-v2-validation.md) · [Full report](docs/full-report.md) · [KQL queries](kql/) · [Evidence register](docs/evidence-register.md) · [Commands](commands/)

---

## Architecture

```mermaid
flowchart TB
    subgraph EP["Endpoint"]
        VM["<b>vm-soc-lab01</b> · Windows Server 2022<br/>audit policy → Security log"]
    end
    subgraph COL["Azure Monitor"]
        AMA["Azure Monitor Agent<br/>+ managed identity"] --> DCR["Data Collection Rule<br/>4624 · 4625 · 4688 · 4720 · 4732"] --> LAW[("Log Analytics<br/>SecurityEvent")]
    end
    subgraph DET["Microsoft Sentinel"]
        HUNT["KQL hunting<br/>11 queries"]
        R2["Persistence hunt · kql/04<br/>T1136.001 · T1098"]
        R1["Analytics rule v2.1<br/>T1110.001 password guessing"] --> INC["Incident<br/>triage · classify · close"]
    end
    VM --> AMA
    LAW --> HUNT
    LAW --> R2
    LAW --> R1

    classDef ep fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef col fill:#ccfbf1,stroke:#0f766e,color:#0f172a
    classDef det fill:#ede9fe,stroke:#7c3aed,color:#0f172a
    classDef inc fill:#fee2e2,stroke:#dc2626,color:#0f172a
    class VM ep
    class AMA,DCR,LAW col
    class HUNT,R1,R2 det
    class INC inc
    style EP fill:#f8fafc,stroke:#94a3b8,color:#334155
    style COL fill:#f8fafc,stroke:#94a3b8,color:#334155
    style DET fill:#f8fafc,stroke:#94a3b8,color:#334155
```

## Results at a glance

| Area | Result | Evidence |
|---|---|---|
| Telemetry pipeline | Heartbeat + SecurityEvent ingested (4688 = 75, 4624 = 18, 4625 = 1 in a 2 h window) | [#10](evidence/02-ingestion/10-heartbeat-confirmed.png), [#11](evidence/02-ingestion/11-securityevent-by-eventid.png) |
| Ingestion cost | 0.0002 GB/day against a 1 GB daily cap | [#13](evidence/02-ingestion/13-usage-gb-per-day.png) |
| KQL hunting | 11 investigation/triage queries + 2 analytics-rule versions, each documented | [`kql/`](kql/) |
| Brute-force detection v1 | Fired on a controlled burst, but **2 incidents** and **no Account entity** | [#21](evidence/04-detection/21-rule-v1-two-incidents.png), [#22](evidence/04-detection/22-rule-v1-incident-detail.png) |
| Brute-force detection v2 | Entities fixed, but **3 incidents** for one burst; root cause diagnosed | [#35](evidence/04-detection/35-rule-v2-three-incidents.png), [#36](evidence/04-detection/36-rule-v2-alert-windows.png) |
| **Brute-force detection v2.1** | **1 incident** per burst with Account, Host and IP entities ✅ | [#42](evidence/04-detection/42-rule-v2.1-one-alert-proof.png), [#44](evidence/04-detection/44-rule-v2.1-case6-entities.png) |
| **Persistence detection** | New local admin detected: account created → added to Administrators in 0.06 s ✅ | [#30](evidence/03-investigation/30-new-admin-account-positive.png) |
| Triage & closure | 6 incidents investigated and closed; 4 classified Benign Positive / Security testing | [#46](evidence/05-triage/46-all-cases-classification.png) |
| Cost control | VM deallocated after each session | [#47](evidence/06-cleanup/47-vm-deallocated-final.png) |

## What went wrong & what I learned

**1. "Connected" is not proof of data.**
The Sentinel connector reported *Connected*, but no events arrived and `Heartbeat` was empty. The root cause was that the VM had no **system-assigned managed identity**, so the agent could not authenticate to fetch its DCR. Enabling the identity fixed it. I now check every hop separately: agent → identity → DCR association → table.

**Before** — the connector says *Connected*, but no data has ever arrived ([#08](evidence/02-ingestion/08-connector-zero-data.png)):

<img src="assets/readme-connector-zero-data.png" alt="Connector shows Connected but zero data received" width="380">

**After** — managed identity enabled, the agent heartbeat arrives ([#10](evidence/02-ingestion/10-heartbeat-confirmed.png)):

![Heartbeat query returns vm-soc-lab01](assets/readme-heartbeat-confirmed.png)

**2. An incident without an Account entity is hard to triage.**
Rule v1 had no entity mapping, so its incident showed only an IP and an analyst couldn't see who was targeted. Rule v2 maps **Account, Host and IP**, which is now confirmed on a real incident:

<img src="evidence/04-detection/44-rule-v2.1-case6-entities.png" alt="Case 6 with Host, User and IP entities" width="420">

<sub>Case 6 (rule v2.1): Host, User and IP entities — [#44](evidence/04-detection/44-rule-v2.1-case6-entities.png)</sub>

**3. One attack, many incidents, and a fix that didn't work the first time.**
The rule runs every 5 minutes but looks back 15, so a burst is never missed. The downside is that the same burst is seen by several runs.

| Version | Change | Incidents per burst |
|---|---|---|
| v1 | 10-min lookback, no grouping | **2** |
| v2 | 15-min lookback + alert grouping ("match all entities") | **3** |
| v2.1 | + suppression: pause 15 min after an alert | **1** ✅ |

For v2, I mapped each incident to its alert window with KQL. That showed three overlapping windows with **identical entities**, but the Defender portal still created a case per alert. Grouping merges alerts after they exist, so the real fix was to stop the duplicate alert being created at all. The trade-off: the rule pauses for 15 minutes after an alert. I'd de-duplicate inside the query in production. Full write-up: [Investigation 03](docs/investigations/03-rule-v2-validation.md).

![Three incidents, three overlapping alert windows, identical entities](assets/readme-alert-windows.png)

<sub>Rule v2: three incidents, three overlapping 15-minute alert windows, identical entities — [full screenshot #36](evidence/04-detection/36-rule-v2-alert-windows.png) · query [`09`](kql/09-alerts-vs-incidents.kql)</sub>

**4. Visibility gaps hide in what you *don't* collect.**
Deleting the test account logged event 4726 on the VM, but the DCR doesn't collect 4726, so Sentinel never saw it. An attacker removing a backdoor account would be invisible. In production I'd add 4726 and 4733 to the DCR.

**5. Classify when you close.**
Two v1 incidents were closed without a classification, and the portal wouldn't let me add one afterwards. All later incidents were classified at closure.

## MITRE ATT&CK coverage

| Tactic | Technique | Detection / hunt | Status |
|---|---|---|---|
| Credential Access (TA0006) | T1110 Brute Force · **T1110.001 Password Guessing** | [`analytics-rule-v2-deployed.kql`](kql/analytics-rule-v2-deployed.kql) (v2.1), [`02-failed-logons-5m`](kql/02-failed-logons-5m.kql) | ✅ Validated — 1 incident per burst |
| Persistence (TA0003) | **T1136.001** Create Account: Local Account | [`04-new-admin-account.kql`](kql/04-new-admin-account.kql) | ✅ Validated |
| Persistence / Privilege Escalation | **T1098** Account Manipulation (added to Administrators) | [`04-new-admin-account.kql`](kql/04-new-admin-account.kql) | ✅ Validated |
| Execution (TA0002) | Process-creation hunting (4688) | [`05-process-creation.kql`](kql/05-process-creation.kql) | Hunt query — no findings |

## Environment

| Component | Configuration |
|---|---|
| Cloud / region | Microsoft Azure, Sweden Central |
| Endpoint | Windows Server 2022 Datacenter Azure Edition, `Standard_D2ls_v5` (`vm-soc-lab01`) |
| Collection | Azure Monitor Agent, system-assigned managed identity, DCR (5 Security event IDs) |
| Workspace | Log Analytics `law-soc-project05` — 30-day retention, 1 GB/day cap |
| SIEM | Microsoft Sentinel (Defender portal experience) |
| Event IDs | 4624 logon · 4625 failed logon · 4688 process creation · 4720 account created · 4732 added to group |
| Test tooling | PowerShell over RDP (session 1); `az vm run-command` from Cloud Shell (session 2, no RDP needed) |

## Repository structure

```
├── README.md
├── kql/                         # 11 hunting/triage queries + rule v1 and v2.1 (both deployed)
├── commands/                    # Azure CLI, Run Command test scripts, PowerShell audit setup and checks
├── assets/                      # cropped images used in this README
├── evidence/                    # 47 redacted screenshots, numbered in lab order
│   ├── 01-infrastructure/   02-ingestion/   03-investigation/
│   └── 04-detection/        05-triage/      06-cleanup/
└── docs/
    ├── full-report.md           # complete technical write-up
    ├── evidence-register.md     # every screenshot: what it proves + related query
    └── investigations/          # 01 failed unlock · 02 v1 incidents · 03 v2 → v2.1 validation
```

## How to read this project

1. This README, for the story.
2. [Investigation 03](docs/investigations/03-rule-v2-validation.md), the detection-engineering loop: test → diagnose → fix → retest.
3. [`docs/full-report.md`](docs/full-report.md), for every step, result and decision.
4. The [`kql/`](kql/) folder. Each file has its objective, operators, false positives and result in the header.
5. The [evidence register](docs/evidence-register.md), to match any claim to its screenshot.

## Security notes

- **Public RDP is a lab shortcut.** Even restricted to one IP, port 3389 on a public address is attack surface. In production I'd use **Azure Bastion** or **Defender for Cloud Just-in-Time VM access**. Session 2 didn't need RDP at all: tests ran through **Azure Run Command**.
- **No secrets in this repo.** Scripts prompt for passwords or generate random ones at runtime, and the subscription ID is read at runtime. All screenshots are redacted: subscription and tenant identifiers, IP and MAC addresses, the analytics rule ID, and the analyst's email.
- **Scope.** Isolated single-endpoint lab. All test activity was generated by the lab owner, and no compromise occurred.
- **Time zones.** Log Analytics results are in UTC. Defender portal case pages show the browser's local time (UTC+2).

## Limitations

- A single endpoint, not a production SOC. Thresholds would need baselining against real failure rates.
- Rule v2.1 uses suppression: for 15 minutes after an alert, the rule cannot alert on a different account.
- Screenshots are snapshots of specific time windows, not running totals.
- Costs depend on account, region and current Azure pricing.

## Skills demonstrated

`Microsoft Sentinel` · `KQL` · `Azure Monitor Agent` · `Data Collection Rules` · `Log Analytics` · `Windows Security auditing` · `Event IDs 4624/4625/4688/4720/4732` · `Detection engineering` · `Detection testing & tuning` · `MITRE ATT&CK mapping` · `Incident triage & classification` · `Root-cause troubleshooting` · `Cloud cost control` · `Azure CLI / Run Command` · `PowerShell`

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team

Licensed under the [MIT License](LICENSE).
