[← Back to portfolio](../README.md)

# Project 02 — Windows Security Event Investigation

![Windows Security](https://img.shields.io/badge/Windows-Security%20auditing-0078D4?logo=windows&logoColor=white)
![Splunk](https://img.shields.io/badge/Splunk-timeline%20cross--check-65A637?logo=splunk&logoColor=white)
![Events](https://img.shields.io/badge/events-12%20IDs%20explained-2E7D32)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110.001%20%C2%B7%20T1136.001%20%C2%B7%20T1098-B22222)

I ran a controlled account and logon scenario on my own Windows 10 laptop and investigated it like a SOC case. I rebuilt the whole life of a temporary local admin account, from creation to deletion, in a single **UTC timeline** from PowerShell and Splunk, and labelled every conclusion by how strongly the evidence supports it.

**Quick links:** [Full report](docs/report.md) · [Timeline](docs/timeline.md) · [Evidence register](docs/evidence-register.md) · [Scenario script](commands/scenario.ps1) · [Splunk search](splunk/searches.spl)

---

## Scenario

```mermaid
flowchart TB
    subgraph S1["Session 1 · 20 Nov"]
        direction LR
        A["Create labuser<br/>4720 · 4722<br/>4724 · 4738"] --> B["Add to admins<br/>4732"]
        B --> X["Remove<br/>4733"]
    end
    subgraph S2["Session 2 · 21 Nov"]
        direction LR
        B2["Add to admins<br/>4732"] --> C["3 wrong<br/>passwords<br/>0xC000006A"]
        C --> D["Logon<br/>4624 ×2<br/>split token"]
        D --> E["Remove<br/>4733"]
        E --> F["Delete<br/>4726"]
    end
    S1 --> S2

    classDef step fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef risk fill:#fee2e2,stroke:#dc2626,color:#0f172a
    classDef done fill:#dcfce7,stroke:#16a34a,color:#0f172a
    class A,X,E step
    class B,B2,C,D risk
    class F done
    style S1 fill:#f8fafc,stroke:#94a3b8,color:#334155
    style S2 fill:#f8fafc,stroke:#94a3b8,color:#334155
```

A separate control test made 5 failed logons for **`labfakeuser`**, a name that never existed.

## Results at a glance

| Area | Result | Evidence |
|---|---|---|
| **SubStatus separates the cases** | Wrong password on a real account: `0xC000006A` ×3 · unknown user name: `0xC0000064` ×5 | [E02](screenshots/E02_2026-11-21_4625-substatus.png) |
| One command ≠ one event | `New-LocalUser` produced 5 events in the same second (4720, 4722, 4724, 4738 ×2) | [E04](screenshots/E04_2026-11-21_account-lifecycle.png) |
| One sign-in, two 4624s | Logon IDs `0x2b77670` and `0x2b776ea` point at each other: the UAC split token | [E03](screenshots/E03_2026-11-21_4624-split-token.png) |
| PowerShell = Splunk | 46 events, matching to the second after converting Splunk's UTC+2 to UTC | [E05](screenshots/E05_2026-11-21_splunk-timeline.png) |
| No secret reached the logs | The password was typed at a `Read-Host` prompt; no 4688 command line contains it | [scenario.ps1](commands/scenario.ps1) |

## What went wrong & what I learned

**1. My Splunk search missed the most important event.** Searching for `labuser` didn't find 4732/4733, the events where the account was made an administrator. Windows records group members as a **SID**, not a name. I now search identities by SID as well as by name.

**2. A secret on the command line would have logged itself.** Process auditing (4688) records command lines and forwards them to the SIEM. Passing the test password as an argument would have put it in Splunk, so I used a `Read-Host -AsSecureString` prompt instead.

**3. "Unknown" is a valid finding.** Two `labfakeuser` failures aren't in my command history, and four 4738 changes on my own account are unexplained. Rather than guess, I recorded each as **Unknown**, with the next check to run.

**4. Deleting an account doesn't delete its history.** After `labuser` was removed, its SID, logons and group changes were all still in the Security log. Only log clearing removes that, and clearing creates its own event, 1102.

## Forgotten password or password guessing?

| Pattern | Likely meaning |
|---|---|
| Many `0xC0000064` across many different names | User-name guessing or spraying |
| Repeated `0xC000006A` against one real account, no success | Password guessing on a valid account |
| 1–3 `0xC000006A`, then a success, same source, minutes apart | A forgotten or mistyped password (like my 10:35–10:36 sequence) |
| A burst of `0xC000006A`, then a success | **Guessing that worked**: same shape as a typo, so source, timing and what the session did next decide it |

## MITRE ATT&CK

The scenario resembles these techniques. It was a controlled test; nothing here indicates compromise.

| Technique | ID | Evidence |
|---|---|---|
| Brute Force: Password Guessing | T1110.001 | 4625 with `0xC000006A` ×3 and `0xC0000064` ×5 |
| Create Account: Local Account | T1136.001 | 4720 at 20 Nov 13:05:15 UTC |
| Account Manipulation | T1098 | 4732 / 4733 on Administrators (`S-1-5-32-544`) |
| Valid Accounts: Local Accounts | T1078.003 | 4624 type 2 with 4672 special privileges |

## Limitations

- One laptop, one test account, no real attack traffic.
- The two failed-logon tests used different logon types (network vs interactive), so they compare "account exists or not", not logon methods.
- Three findings are still Unknown or a Hypothesis, each with a next check ([report §8](docs/report.md#8-analysis-and-findings)).
- The raw Splunk export contains my account name and SIDs, so it isn't published.

## Repository structure

```
├── README.md
├── docs/
│   ├── report.md             # full 13-section report
│   ├── timeline.md           # UTC timeline, a label on every row
│   └── evidence-register.md  # what each screenshot proves
├── commands/     # scenario.ps1 (no real passwords), auth and account event queries
├── splunk/       # timeline search
└── screenshots/  # E01–E05
```

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team
