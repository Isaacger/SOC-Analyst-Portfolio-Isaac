[← Back to portfolio](../README.md)

# Project 08 — Brute Force Detection Engineering

![Splunk](https://img.shields.io/badge/Splunk-SPL%20streamstats-65A637?logo=splunk&logoColor=white)
![Sentinel](https://img.shields.io/badge/Sentinel-KQL-0078D4)
![Tests](https://img.shields.io/badge/tests-4%20controlled%20cases-2E7D32)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110.001%20%C2%B7%20T1078.003-B22222)

A brute-force detection for local Windows accounts, with the threshold chosen from a **measured baseline** and a **hypothesis written before testing**. I implemented it in **SPL** (Splunk) and **KQL** (Microsoft Sentinel), tested it with four controlled cases, and checked it against 30 days of real data, which surfaced a genuine false positive.

**Quick links:** [Full report](docs/report.md) · [Hypothesis](docs/hypothesis.md) · [Test plan](tests/test-plan.md) · [Evidence register](docs/evidence-register.md) · [SPL](splunk/) · [KQL](kql/)

---

| Item | Value |
|---|---|
| Scope | My Windows 10 laptop (Splunk) and my Azure VM `vm-soc-lab01` (Sentinel); only accounts I created. [Scope](docs/report.md#3-scope-and-authorisation) |
| Data | Windows Security 4625 (failed logon) and 4624 (successful logon) |
| Detections | **A · Burst:** 5 failures, same account, 10 minutes · **B · Fails then success:** a success within 15 minutes of failures |
| Languages | SPL (`streamstats` sliding window) · KQL (`SecurityEvent`, per account and per source) |
| ATT&CK | T1110.001 Password Guessing · T1078.003 Local Accounts |
| Sessions | Thu 2026-12-03 · Fri 2026-12-04 (Splunk UTC+2, Sentinel UTC) |
| Status | ✅ Complete |

## Lab and data flow

```mermaid
flowchart LR
    subgraph LAP["LAPTOP · Lenovo, Windows 10"]
        TEST["runas tests TC1–TC4<br/>account p08user"]
        UF["Splunk Universal Forwarder"]
    end
    subgraph SPL["SPLUNK CLOUD"]
        SA["SPL A · burst<br/>streamstats 10 min"]
        SB["SPL B · fails then success"]
    end
    subgraph AZ["AZURE"]
        VM["vm-soc-lab01<br/>Windows Security events"]
        LAW["law-soc-project05<br/>SecurityEvent"]
        KA["KQL A · burst<br/>per account + source"]
        KB["KQL B · fails then success"]
    end
    MAC["MacBook<br/>Cloud Shell + Windows App"]
    TEST --> UF --> SA
    UF --> SB
    VM --> LAW --> KA
    LAW --> KB
    MAC -. "RDP via hotspot<br/>NSG: my IP /32 only" .-> VM

    classDef lap fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef spl fill:#dcfce7,stroke:#16a34a,color:#0f172a
    classDef az fill:#ede9fe,stroke:#7c3aed,color:#0f172a
    classDef out fill:#fee2e2,stroke:#dc2626,color:#0f172a
    class TEST,UF lap
    class SA,SB spl
    class VM,LAW,KA,KB az
    class MAC out
    style LAP fill:#f8fafc,stroke:#94a3b8,color:#334155
    style SPL fill:#f0fdf4,stroke:#16a34a,color:#166534
    style AZ fill:#f5f3ff,stroke:#7c3aed,color:#5b21b6
```

## Results at a glance

| Area | Result | Evidence |
|---|---|---|
| Field check | The brief's field names return nothing here: the real Splunk fields are Spanish and contain spaces | [E01](screenshots/E01_2026-12-03_spl-field-check.png) |
| **Baseline** | I predicted 10 failures per account per 10 minutes and **measured 0** in normal use. The only failures in 15 days were lab tests, peaking at 4 | [E02](screenshots/E02_2026-12-03_spl-baseline.png) |
| **Threshold** | **5 in 10 minutes**: 2 above my worst human-like case (3), and **half of the Windows lockout** (10 in 10 minutes), so the alert comes before the account locks | [E03](screenshots/E03_2026-12-03_lockout-policy-test-account.png) |
| TC1 · burst | 6 wrong passwords → detection A fired **71 s after the first failure** (peak 6) | [E04](screenshots/E04_2026-12-03_tc1-tc4-runas.png), [E05](screenshots/E05_2026-12-03_spl-burst-after-tc1.png) |
| TC4 · success after the burst | Detection B fired: success with 6 recent failures | [E06](screenshots/E06_2026-12-03_spl-fail-success-after-tc4.png) |
| TC2 · typo | 1 wrong + 1 correct → **no alert**, as designed | [E07](screenshots/E07_2026-12-03_tc2-runas.png), [E08](screenshots/E08_2026-12-03_spl-burst-after-tc2.png), [E09](screenshots/E09_2026-12-03_spl-fail-success-after-tc2.png) |
| TC3 · slow guessing | 4 guesses, one every ~4 minutes → peaked at 3, **not detected**. This is the documented evasion | [E10](screenshots/E10_2026-12-03_tc3-runas.png), [E11](screenshots/E11_2026-12-03_spl-burst-after-tc3.png), [E12](screenshots/E12_2026-12-03_spl-sliding-count-all-failures.png) |
| **Sentinel** | Both KQL rules validated on 30 days of VM data: they caught the Project 05 test bursts (6 + 6) and a **real false positive** | [E14](screenshots/E14_2026-12-03_kql-data-check.png), [E15](screenshots/E15_2026-12-03_kql-failures-overview.png), [E17](screenshots/E17_2026-12-03_kql-burst.png), [E18](screenshots/E18_2026-12-03_kql-fail-then-success.png) |
| Brief's KQL | Didn't run: `first` and `last` are reserved words in KQL. Renamed to `firstFail`/`lastFail` | [E16](screenshots/E16_2026-12-03_kql-burst-syntax-error.png), [E17](screenshots/E17_2026-12-03_kql-burst.png) |

**The sliding window at work:** the TC1 burst climbs 1 → 6, while the typo (TC2) and the slow guesses (TC3) never pass 3 ([E12](screenshots/E12_2026-12-03_spl-sliding-count-all-failures.png)):

![Splunk: sliding 10-minute count for all 11 test failures](screenshots/E12_2026-12-03_spl-sliding-count-all-failures.png)

**The real false positive:** my own admin account, 7 failures at the lock screen, then a success. Detection B can't tell this apart from a guessed password ([E18](screenshots/E18_2026-12-03_kql-fail-then-success.png)):

![Sentinel: failures followed by a success for socadmin](screenshots/E18_2026-12-03_kql-fail-then-success.png)

## What went wrong & what I learned

**1. My prediction was wrong.** I expected about 10 failures per account per 10 minutes of normal activity. I measured **0**. Had I set the threshold from my guess, the rule would have been twice as loose. *Lesson: measure before choosing.*

**2. The brief's queries didn't work as written.** In my Splunk the field names are Spanish and contain spaces, so the SPL returned empty columns ([E01](screenshots/E01_2026-12-03_spl-field-check.png)). In Sentinel, `first` and `last` are reserved words, so the KQL failed ([E16](screenshots/E16_2026-12-03_kql-burst-syntax-error.png)). *Lesson: validate fields on one known event before writing a detection.*

**3. My hypothesis assumed a typo is 1–2 failures; real data showed 7.** My own admin account produced 7 failures in 62 seconds at the lock screen, then a success. To the rules this looks exactly like a guessed password, so the alert needs triage steps (ask the user, check the source), not suppression.

**4. I couldn't repeat the tests on the VM.** RDP didn't connect over my Wi-Fi; over my phone's hotspot, with the NSG rule moved to that IP only ([E13](screenshots/E13_2026-12-03_nsg-rdp-rule.png)), the connection reached the VM. But I no longer had the admin password, and two resets with `az vm user update` failed on the VM's password policy. So I validated both KQL rules on the VM's existing 30-day data instead.

**5. Each grouping misses one attack shape.** KQL A groups by account **and** source, so it's blind to one account guessed from rotating IPs; SPL A groups by account only. Neither catches password spraying. Both groupings, plus a slower rule (4+ failures in 30 minutes, which would have caught TC3), are the documented tuning.

## MITRE ATT&CK

| Tactic | Technique | Evidence |
|---|---|---|
| Credential Access | **T1110.001** Brute Force: Password Guessing | TC1: 6 wrong passwords for `p08user` in 2 min 16 s, `0xC000006A` (E05, E12). Project 05: 6 + 6 failures for `labfakeuser` (E17) |
| Initial Access, Persistence | **T1078.003** Valid Accounts: Local Accounts | TC4: success for `p08user` after 6 failures (E06) |
| Credential Access | T1110.003 Password Spraying | Not tested; documented as an evasion in [report §10](docs/report.md#10-detection--response--remediation) |

## Limitations

- **No controlled tests on the VM.** The KQL rules were validated on real data instead, which covers a burst, a success after failures and a false positive, but not TC2 or TC3.
- **Baseline from one host over about 15 days.** The threshold rests on lab tests, and the false positive shows a real user can exceed the assumed 1–2 typos.
- **Two time zones:** Splunk is UTC+2 and Sentinel is UTC. The Splunk export carries the offset in each timestamp.

Details: [report §11](docs/report.md#11-limitations-and-troubleshooting).

## Repository structure

```text
08-brute-force-detection/
├── README.md
├── SHA256SUMS                       # hashes of every screenshot and export
├── docs/
│   ├── report.md                    # full write-up: 13 sections + interview answers
│   ├── hypothesis.md                # dated 11:05, before the tests
│   └── evidence-register.md         # E01–E19, R01–R02, T01, with links
├── splunk/
│   ├── 01-field-check.spl
│   ├── baseline.spl
│   ├── detect-burst.spl
│   ├── detect-fail-then-success.spl
│   ├── tc3-evasion-check.spl
│   └── results/                     # R01 baseline.csv, R02 test-window-4625.csv
├── kql/
│   ├── 00-data-check.kql
│   ├── 01-failures-overview.kql
│   ├── detect-burst.kql
│   ├── detect-burst-rule.kql        # scheduled rule: every 5 min, 10-min lookback
│   └── detect-fail-then-success.kql
├── tests/
│   ├── test-plan.md
│   ├── timing-log.txt               # T01
│   └── create-test-account.ps1      # Read-Host, no password inside
└── screenshots/                     # E01–E19, captions in screenshots/README.md
```

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team
