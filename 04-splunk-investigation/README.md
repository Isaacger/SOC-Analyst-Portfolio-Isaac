[← Back to portfolio](../README.md)

# Project 04 — Windows Security Investigation with Splunk

![Splunk Cloud](https://img.shields.io/badge/Splunk-Cloud-65A637?logo=splunk&logoColor=white)
![SPL](https://img.shields.io/badge/SPL-7%20searches%20%2B%201%20alert-2E7D32)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110.001%20%C2%B7%20T1136.001-B22222)
![Status](https://img.shields.io/badge/alert-validated-2E7D32)

Windows Security and Sysmon telemetry from a Windows 10 endpoint is investigated in **Splunk Cloud** with seven SPL searches covering authentication, account creation, privileged-group changes, LOLBin execution, network connections and DNS. One search became a **scheduled failed-logon alert**: I tested it with a controlled attack, found and fixed a bug in it, and then summarised the results in a three-panel dashboard.

**Quick links:** [Full report](docs/report.md) · [SPL searches](splunk/) · [Evidence register](docs/evidence-register.md) · [Alert test script](commands/trigger-alert-test.ps1)

---

## Pipeline

```mermaid
flowchart TB
    subgraph EP["Endpoint"]
        WIN["Windows 10 22H2 (Spanish locale)<br/>Security log + Sysmon Operational"]
    end
    subgraph ING["Collection"]
        UF["Splunk Universal Forwarder<br/>→ port 9997"]
    end
    subgraph SPL["Splunk Cloud · index=main"]
        HUNT["7 hunting searches<br/>4624 · 4625 · 4720 · 4732<br/>Sysmon 1 · 3 · 22"]
        ALERT["Scheduled alert<br/>3+ failed logons / 15 min"]
        DASH["Dashboard<br/>Windows Investigation"]
        TRIG["Triggered alert<br/>severity Medium"]
        ALERT --> TRIG
    end
    WIN --> UF
    UF --> HUNT
    UF --> ALERT
    UF --> DASH

    classDef ep fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef ing fill:#ccfbf1,stroke:#0f766e,color:#0f172a
    classDef spl fill:#ede9fe,stroke:#7c3aed,color:#0f172a
    classDef trig fill:#fee2e2,stroke:#dc2626,color:#0f172a
    class WIN ep
    class UF ing
    class HUNT,ALERT,DASH spl
    class TRIG trig
    style EP fill:#f8fafc,stroke:#94a3b8,color:#334155
    style ING fill:#f8fafc,stroke:#94a3b8,color:#334155
    style SPL fill:#f8fafc,stroke:#94a3b8,color:#334155
```

## Results at a glance

| Area | Result | Evidence |
|---|---|---|
| Field validation | Fields extracted in **Spanish** (`Nombre_de_cuenta`, `Subestado`, `Tipo de inicio de sesión`), so English field names return nothing | [E01](screenshots/E01_2026-11-23_field-validation.png) |
| Failed logons | `labfakeuser` 5 failures (`0xC0000064`, no such user) · `labuser` 3 failures (`0xC000006A`, wrong password) | [E02](screenshots/E02_2026-11-23_search01-failed-logons.png) |
| Logon types | 172 events: service logons (type 5) dominate, with 138 successes. All 8 failures are type 2 or 3 | [E03](screenshots/E03_2026-11-23_search02-logon-types.png) |
| Account creation | `labuser` created 2026-11-20 15:05:15 (4720), with its SID extracted | [E04](screenshots/E04_2026-11-23_search03-new-user.png) |
| LOLBins | cmd 59 · powershell 15 · rundll32 11 · whoami 2. Every parent is explainable lab activity | [E05](screenshots/E05_2026-11-23_search04-lolbins.png) |
| Network / DNS | splunkd connects only on port 9997 (2 destinations). The Project 03 DNS test domain was seen resolving (status 9501) | [E06](screenshots/E06_2026-11-23_search05-network-results.png), [E07](screenshots/E07_2026-11-23_dns-test-domain-check.png) |
| **Alert** | Controlled test: 4 failures for `labfakeuser` → **alert fired** 2026-11-23 13:31:32 EET | [E10](screenshots/E10_2026-11-23_alert-search-fixed.png), [E11](screenshots/E11_2026-11-23_alert-triggered.png) |
| Dashboard | 3 panels: failures over time, by account, by status | [E12](screenshots/E12_2026-11-23_dashboard.png) |

## What went wrong & what I learned

**1. The fields were in Spanish.** The endpoint runs a Spanish Windows locale, so Splunk extracted `Nombre_de_cuenta`, not `Account_Name`. Every search written with the English field names returned nothing. I validated the real field names first (E01) and built every search on them. Two searches parse the event *message text* with `rex`, so they only work on Spanish systems. That limitation is documented in the files.

**2. "Account name" holds two accounts.** In a 4625 event, `Nombre_de_cuenta` has two values: the *subject* (often `-` or the logged-on admin) and the *target account*. The first dashboard grouped by the whole field, so it counted every failure twice and showed `-` and my own admin account as top "failing accounts" (E12). The fix is `mvindex(Nombre_de_cuenta,-1)`, which keeps only the target. It's used in every search and in the corrected [`dashboard.json`](splunk/dashboard.json).

**3. The alert's first run had a blank column.** On its first run, the alert returned the right count, but `logon_types` was empty (E09). A field name containing spaces doesn't work inside `values()`. Copying it to a simple name with `eval` first fixed it (E10).

**Before**: `values('Tipo de inicio de sesión')` returns an empty `logon_types` ([E09](screenshots/E09_2026-11-23_alert-first-run-blank-logon-type.png)):

![First alert run with a blank logon_types column](assets/readme-alert-first-run.png)

**After**: the field is copied with `eval logon_type=…` first, and `logon_types = 3` ([E10](screenshots/E10_2026-11-23_alert-search-fixed.png)):

![Fixed alert search showing logon type 3](assets/readme-alert-fixed.png)

**4. Contiguous windows can still miss events.** The alert runs every 15 minutes over the last 15 minutes. That leaves no gap *on paper*, but an event that reaches Splunk late can fall outside both windows. In production I would search a delayed window (for example `earliest=-20m@m latest=-5m@m`).

## Detection: repeated failed logons

| Setting | Value |
|---|---|
| Logic | 4625, grouped by the target account, `failures >= 3` · [`alert-failed-logons.spl`](splunk/alert-failed-logons.spl) |
| Schedule | Cron `*/15 * * * *`, time range last 15 minutes |
| Trigger / throttle | Results > 0, per result · suppress 30 min per `failed_account` |
| Severity / action | Medium · Add to Triggered Alerts |
| MITRE ATT&CK | T1110.001 Password Guessing |

**Validation:** [`trigger-alert-test.ps1`](commands/trigger-alert-test.ps1) makes 4 network logons as `labfakeuser`, an account that doesn't exist, so no real account can be locked out. Splunk returned 4 × 4625 with `0xC0000064`, and the alert fired at **13:31:32 EET** (E11). The configuration screenshot (E08) was taken *before* that run, which is why it still says "no fired events".

A fired alert proves the detection logic works under test conditions. It does not by itself show malicious activity.

## Hunting coverage

| # | Search | Telemetry | MITRE ATT&CK | Evidence |
|---|---|---|---|---|
| 01 | [Failed logons by account](splunk/01-failed-logons.spl) | 4625 | T1110 | [E02](screenshots/E02_2026-11-23_search01-failed-logons.png) |
| 02 | [Logon type breakdown](splunk/02-logon-type-breakdown.spl) | 4624, 4625 | — | [E03](screenshots/E03_2026-11-23_search02-logon-types.png) |
| 03 | [New local account](splunk/03-new-user-created.spl) | 4720 | T1136.001 | [E04](screenshots/E04_2026-11-23_search03-new-user.png) |
| 04 | [LOLBin process creation](splunk/04-lolbin-process-creation.spl) | Sysmon 1 | T1059.001, T1059.003, T1218.011 | [E05](screenshots/E05_2026-11-23_search04-lolbins.png) |
| 05 | [Network connections by process](splunk/05-sysmon-network-by-process.spl) | Sysmon 3 | — | [E06](screenshots/E06_2026-11-23_search05-network-results.png) |
| 06 | [DNS queries by process](splunk/06-dns-queries.spl) | Sysmon 22 | — | [E07](screenshots/E07_2026-11-23_dns-test-domain-check.png) (targeted check) |
| 07 | [Administrators-group additions](splunk/07-admin-group-changes.spl) | 4732 | T1098 | **Not captured** |

## Dashboard

<img src="screenshots/E12_2026-11-23_dashboard.png" alt="Windows Investigation dashboard with three panels" width="640">

*E12 was captured **before** the account-panel fix (lesson 2), so the account panel still shows `-` and the admin account (masked). The exported [`dashboard.json`](splunk/dashboard.json) contains the corrected panel. Status codes: `0xC0000064` = user does not exist · `0xC000006A` = wrong password.*

## What is not proven

- **Search 07 (4732) has no result screenshot.** The lab notes record `labuser` being added to Administrators 28 seconds after it was created, but without captured evidence this is an **unverified lead**, not a finding.
- The search 06 summary was not captured. E07 is a targeted query for one test domain.
- The 7-day Sysmon searches span a configuration change (2026-11-22 16:21 UTC), so they mix the old and new collection settings.
- All activity is lab activity generated by me. Nothing here indicates compromise.

## Repository structure

```
├── README.md
├── splunk/        # 7 hunting searches, the alert, dashboard.json (each .spl pastes straight into Splunk)
├── commands/      # controlled alert test (PowerShell)
├── assets/        # cropped images used in this README
├── screenshots/   # E01–E12, numbered in investigation order
└── docs/
    ├── report.md             # full investigation report
    └── evidence-register.md  # what each screenshot proves
```

**Time zone:** Splunk displays times in the analyst's time zone, **EET (UTC+2)**.

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team
