[← Back to portfolio](../README.md)

# Project 03 — Sysmon Endpoint Monitoring: From Noise to Signal

![Sysmon](https://img.shields.io/badge/Sysmon-v15.22-0078D4?logo=windows&logoColor=white)
![Splunk](https://img.shields.io/badge/Splunk-Cloud-65A637?logo=splunk&logoColor=white)
![Noise](https://img.shields.io/badge/noise-%E2%88%9299%25%20per%20hour-2E7D32)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1059%20%C2%B7%20T1033%20%C2%B7%20T1105-B22222)

My Sysmon sensor logged **everything**: over half a million events a day, most of it noise, including the Splunk forwarder watching itself. I replaced the configuration with a curated baseline plus six exact-path exclusions, then **proved** three things. The new config is the one running (hash match). The noise fell by about 99%. Process, network, file and DNS events still come through.

**Quick links:** [Full report](docs/report.md) · [Evidence register](docs/evidence-register.md) · [Curated config](config/sysmon-p03.xml) · [Commands](commands/) · [Splunk searches](splunk/searches.spl)

---

## Pipeline

```mermaid
flowchart LR
    subgraph EP["Endpoint · Windows 10"]
        SYS["Sysmon v15.22<br/>curated config<br/>hash 196066F4"] --> UF["Splunk Universal<br/>Forwarder"]
    end
    subgraph SIEM["Splunk Cloud"]
        IDX["index=main<br/>Sysmon Operational log"] --> AN["Noise analysis<br/>+ test validation"]
    end
    UF -- "port 9997" --> IDX

    classDef ep fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef siem fill:#ccfbf1,stroke:#0f766e,color:#0f172a
    classDef an fill:#ede9fe,stroke:#7c3aed,color:#0f172a
    class SYS,UF ep
    class IDX siem
    class AN an
    style EP fill:#f8fafc,stroke:#94a3b8,color:#334155
    style SIEM fill:#f8fafc,stroke:#94a3b8,color:#334155
```

## Results at a glance

| Area | Result | Evidence |
|---|---|---|
| Config before → after | Hash `C20B9B98…` → `196066F4…`, applied 2026-11-22 16:21:36 UTC (Sysmon Event 16) | [E01](screenshots/E01_2026-11-22_config-before.png), [E05](screenshots/E05_2026-11-22_config-after.png) |
| Repo = what ran | Both XML files in [`config/`](config/) hash to exactly the values Sysmon reported | [E06](screenshots/E06_2026-11-22_repo-config-hashes.png) |
| Noise before | **528,834 events in 24 h** (≈ 22,035/h) across 17 event IDs. Events 12, 10, 13 and 7 = 89% | [E02](screenshots/E02_2026-11-22_noise-before-24h.png) |
| Forwarder share | ≈ 63,500 events/day (≈ 12%) from the Splunk forwarder's own binaries | [E03](screenshots/E03_2026-11-22_forwarder-processes.png) |
| Exclusions | 6 rules, **exact full path** (`Image is`): 4 in ProcessCreate, 2 in FileCreate | [E04](screenshots/E04_2026-11-22_forwarder-exclusion-rules.png) |
| Noise after | **232 events in 1 h**, about 1% of the old hourly rate (**−99%**) | [E10](screenshots/E10_2026-11-22_noise-after-1h.png) |
| Still visible | Events 1 (process), 3 (network), 11 (file), 22 (DNS) all logged for my tests | [E07](screenshots/E07_2026-11-22_test-events.png) |
| Process tree | `powershell.exe → cmd.exe → whoami.exe`, proven by ProcessGuid / ParentProcessGuid | [E08](screenshots/E08_2026-11-22_process-tree.png) |

**Before**: 528,834 events in 24 hours ([E02](screenshots/E02_2026-11-22_noise-before-24h.png)):

![Sysmon events by ID over 24 hours before tuning](assets/readme-noise-before.png)

**After**: 232 events in 1 hour ([E10](screenshots/E10_2026-11-22_noise-after-1h.png)):

![Sysmon events by ID over 1 hour after tuning](assets/readme-noise-after.png)

## How I tuned it

| Step | What I did | Why |
|---|---|---|
| 1. Measure | Counted Sysmon events by ID over 24 h in Splunk | A baseline makes the improvement measurable |
| 2. Find sources | Counted events per process; listed every forwarder binary | Exclusions should target real noise, not guesses |
| 3. Curate | SwiftOnSecurity baseline + 6 **exact-path** exclusions for the forwarder | `condition="is"` with the full path. A rule like `end with splunkd.exe` would also hide malware named `splunkd.exe` in `C:\Users\Public\` |
| 4. Apply & verify | Made a rollback copy (hash-checked), applied the config, checked the new hash and Event 16 | Proves which config is actually running |
| 5. Test | 4 harmless commands to trigger Events 1, 3, 11 and 22 | Proves the sensor still sees what matters |
| 6. Re-measure | Counted again over 1 h | Quantifies the result |

## What went wrong & what I learned

**1. "No events found" was a permissions problem, not missing data.** In a normal PowerShell window, `Get-WinEvent` returned nothing. Reading the Sysmon log needs admin rights. The tests themselves ran without admin; the log reading needed an elevated window.

**2. My own filter hid events.** I filtered results on a marker string (`p03`). `whoami.exe` and the network event don't contain it, so they seemed "missing". The events were there; my query was the problem.

**3. I misread exclude rules.** I predicted two tests would be logged *because* a rule matched. In an `exclude` section, a match **drops** the event. Both predictions were wrong, and checking which section is live is now the first thing I do.

**4. One unresolved anomaly.** Overwriting an existing file once produced no Event 11, although Microsoft documents overwrites as logged, and later attempts did log. I record this as **unknown** until a control test settles it.

## Trade-offs (honest findings)

- **Most of the drop came from the baseline**, not from my six exclusions. The forwarder was only about 12% of the volume.
- **New blind spots:** Events 7 (image load), 10 (process access), 12 and 13 (registry) are now mostly off. Event 10 is completely off, so **LSASS credential theft (T1003.001) would not be logged**. Next step: one targeted Event 10 rule for `lsass.exe`, instead of turning all process access back on.
- **Forwarder network connections** to Splunk are probably no longer logged. This is a hypothesis, not yet checked with a search.

## Detection ideas from the test data

| Idea | MITRE ATT&CK | Events | False positive | How to tell it apart |
|---|---|---|---|---|
| PowerShell spawning cmd.exe | T1059.001 / T1059.003 | 1 | Admins and scripts | Check PowerShell's own parent and the command line |
| `whoami.exe` execution | T1033 | 1 | IT support checking their account | Look for a burst of discovery commands (`net user`, `ipconfig`, `systeminfo`) |
| PowerShell connects out, then writes a file to Downloads (same ProcessGuid) | T1105 | 3 + 11 | `Update-Help`, module installs | Check the destination host and the file |

## Privacy

Usernames and the computer name never appear in the screenshots. I masked them **inside the queries** (`-replace` turned them into `<host>\<user>` and `C:\Users\<user>`), so no image needed editing. Image metadata has been stripped.

## Repository structure

```
├── README.md
├── config/        # before and curated configs, byte-identical to what ran
├── commands/      # apply-and-verify, test events, Sysmon log query (PowerShell)
├── splunk/        # noise before/after and forwarder searches
├── assets/        # cropped images used in this README
├── screenshots/   # E01–E10, numbered in lab order
└── docs/
    ├── report.md             # full report
    └── evidence-register.md  # what each screenshot proves
```

**Times:** Splunk shows EET (UTC+2); PowerShell output and the report use UTC.

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team
