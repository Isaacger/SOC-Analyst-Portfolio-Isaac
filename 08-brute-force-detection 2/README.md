[← Back to portfolio](../README.md)

# Project 08 — Brute Force Detection Engineering

> A brute-force detection for local Windows accounts, built from a measured baseline and a hypothesis written before testing, implemented in SPL (Splunk) and KQL (Microsoft Sentinel), tested with four controlled cases and checked against real data.

| Item | Value |
|---|---|
| Scope | My Windows 10 laptop (Splunk) and my Azure VM `vm-soc-lab01` (Sentinel); only accounts I created. [Scope](report.md#3-scope-and-authorisation) |
| Data | Windows Security 4625 (failed logon) and 4624 (successful logon) |
| Detections | Burst: **5 failures, same account, 10 minutes** · Failures followed by a success within 15 minutes |
| Languages | SPL (`streamstats` sliding window) · KQL (`SecurityEvent`, per account and per source) |
| ATT&CK | T1110.001 Password Guessing · T1078.003 Local Accounts |
| Sessions | Thu 2026-12-03 · Fri 2026-12-04 (Splunk UTC+2, Sentinel UTC) |
| Status | ✅ Complete |
| Report | [report.md](report.md) |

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

## Key results

- **Baseline:** I predicted 10 failures per account per 10 minutes and **measured 0** in normal use. The only failures in 15 days were my own lab tests, peaking at 4.
- **Threshold: 5 in 10 minutes.** That is a margin of 2 above my worst human-like case (3), and **half of the Windows lockout** (10 in 10 minutes), so the alert comes before the account locks.
- **Laptop tests, all as predicted:**
  1. **TC1 burst:** fired 71 s after the first failure (peak 6).
  2. **TC4 success after the burst:** fired.
  3. **TC2 typo:** no alert.
  4. **TC3 slow, one guess every 4 minutes:** no alert, peaked at 3. This is the documented evasion.
- **Sentinel:** both KQL rules were validated on 30 days of real VM data. They caught the Project 05 test bursts (6 + 6) and a **real false positive**: my own admin account, with 7 failures at the lock screen and then a success.
- **Two fixes to the brief's queries:** the SPL field names contain spaces in my Splunk, and `first`/`last` are reserved words in KQL.

## How to review

1. [report.md](report.md): the full 13-section write-up, including the results matrix (§7.3) and the interview answers (§12).
2. [hypothesis.md](hypothesis.md): the hypothesis, dated before the tests.
3. [tests/test-plan.md](tests/test-plan.md) and [tests/timing-log.txt](tests/timing-log.txt): what was run, and when.
4. [appendix.md](appendix.md): the evidence index (E01–E19, R01–R02, T01) and hashes.

## Structure

```text
08-brute-force-detection/
├── README.md
├── report.md
├── hypothesis.md                    # dated 11:05, before the tests
├── appendix.md                      # evidence index + integrity
├── SHA256SUMS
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
