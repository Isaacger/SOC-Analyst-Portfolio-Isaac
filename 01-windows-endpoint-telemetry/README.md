[← Back to portfolio](../README.md)

# Project 01 — Windows Endpoint Telemetry into Splunk Cloud

![Windows](https://img.shields.io/badge/Windows%2010-Security%20%2B%20Sysmon-0078D4?logo=windows&logoColor=white)
![Splunk](https://img.shields.io/badge/Splunk-Universal%20Forwarder%20%E2%86%92%20Cloud-65A637?logo=splunk&logoColor=white)
![Pipeline](https://img.shields.io/badge/pipeline-validated%20end%20to%20end-2E7D32)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110.001%20%C2%B7%20T1059.003%20%C2%B7%20T1562-B22222)

I built and validated a pipeline that sends Windows Security and Sysmon logs from a Windows 10 laptop to Splunk Cloud. Then I proved, with a marked test event, that events arrive **unchanged** and can answer real questions. Along the way I found and fixed a Sysmon configuration that was **silently blocking every executable** on the machine.

**Quick links:** [Full report](docs/report.md) · [Architecture](docs/architecture.md) · [Evidence register](docs/evidence-register.md) · [Troubleshooting case](troubleshooting/sysmon-27-28-self-block.md) · [Splunk searches](splunk/searches.spl)

---

## Pipeline

```mermaid
flowchart LR
    subgraph EP["Endpoint · Windows 10"]
        SEC["Security log<br/>4688 · 4625 · 4776"] --> UF["Splunk Universal<br/>Forwarder"]
        SYS["Sysmon Operational<br/>Sysmon v15.22"] --> UF
    end
    subgraph SIEM["Splunk Cloud"]
        IDX["index=main<br/>2 sources only"] --> SR["3 validation<br/>searches"]
    end
    UF -- "outbound TCP 9997 · TLS" --> IDX

    classDef ep fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef siem fill:#ccfbf1,stroke:#0f766e,color:#0f172a
    classDef an fill:#ede9fe,stroke:#7c3aed,color:#0f172a
    class SEC,SYS,UF ep
    class IDX siem
    class SR an
    style EP fill:#f8fafc,stroke:#94a3b8,color:#334155
    style SIEM fill:#f8fafc,stroke:#94a3b8,color:#334155
```

## Results at a glance

| Area | Result | Evidence |
|---|---|---|
| Command lines captured | Event 4688 shows `cmd.exe /c echo cmdline-test` | [E01](screenshots/E01_2026-11-18_4688-command-line.png) |
| Failed logons correlated | 3 test attempts → 3 pairs of 4625 + 4776, each in the same second | [E02](screenshots/E02_2026-11-18_4625-4776-failed-logons.png) |
| Forwarding works | TCP 9997 to Splunk Cloud succeeded; one active forward | [E04](screenshots/E04_2026-11-19_cloud-reach-9997.png), [E05](screenshots/E05_2026-11-19_forwarder-active.png) |
| Only intended logs sent | Exactly 2 sources in 24 h: Sysmon 103,829 + Security 5,975 | [E06](screenshots/E06_2026-11-19_splunk-two-sources.png) |
| **Data arrives unchanged** | One marked event: same time (13:48:36), host and EventCode (4688) at source and in Splunk | [E07](screenshots/E07_2026-11-19_e2e-source.png), [E08](screenshots/E08_2026-11-19_e2e-splunk.png) |
| Data answers questions | 3 validation searches; 7 failed logons found and **read**: 3 from my test, 4 benign | [E09](screenshots/E09_2026-11-19_search1-4688.png)–[E11](screenshots/E11_2026-11-19_search3-4625.png) |
| **Broken sensor fixed** | Sysmon Event 27 root cause found, one-setting fix, 0 block events afterwards | [Troubleshooting case](troubleshooting/sysmon-27-28-self-block.md) |

**End-to-end proof:** the marker `splunk-e2e-test` exists only in the command line, so finding it in Splunk also proves command lines are forwarded.

| Field | PowerShell (source) | Splunk (SIEM) | Match |
|---|---|---|---|
| Time | 13:48:36 | 13:48:36.873 | ✅ |
| Host | laptop (masked) | same | ✅ |
| EventCode | 4688 | 4688 | ✅ |

## What went wrong & what I learned

**1. My security tool was breaking the machine, silently.** Tools wouldn't install, with no error. The Sysmon config had `FileBlockExecutable` and `FileBlockShredding` set to an *empty exclude*, which means "block everything". I reproduced it with a harmless file copy, matched it to Sysmon **Event 27** in the same second, changed one setting, and verified the fix (new hash, copy test, zero block events). [Full case →](troubleshooting/sysmon-27-28-self-block.md)

**2. Splunk showed my event two hours early.** That wasn't data loss: Splunk's display time zone was UTC while the laptop runs UTC+2. A whole-hour offset points to settings, not the pipeline. Misreading it would put every event in an investigation timeline in the wrong place.

**3. Seven failed logons, but only three were mine.** Reading each raw message showed the other four were benign: Edge and Chrome password checks, a Guest account lookup and a lock-screen failure. **A count is not a finding; reading the events is.**

**4. Settings don't prove anything until a test event does.** `auditpol` failed with error `0x57` because Windows is in Spanish (subcategory names are localised), so I switched to GUIDs. The command-line registry value also disappeared once; I only noticed because I re-tested with a marked event.

## MITRE ATT&CK coverage

This project builds **visibility**. The table shows which techniques the collected telemetry can now support.

| Technique | ID | Telemetry now available |
|---|---|---|
| Brute Force: Password Guessing | T1110.001 | 4625 + 4776 pairs, countable per host |
| Command and Scripting Interpreter: Windows Command Shell | T1059.003 | 4688 and Sysmon 1, with full command lines |
| Impair Defenses: Disable or Modify Tools | T1562.001 | Sysmon config hash, Event 16, Events 27/28 |
| Impair Defenses: Disable Windows Event Logging | T1562.002 | Two independent process sources (4688 + Sysmon 1); a gap between them is a signal |

## Limitations

- **Lab trade-off:** the forwarder runs as Local System. Production would use a least-privileged account with read-only event-log access.
- The Sysmon config still logs nearly everything (103,829 events/day). It's tuned in [Project 03](../03-sysmon-endpoint-monitoring/).
- Splunk Cloud trial only. Microsoft Sentinel was assessed but not deployed here ([feasibility](docs/sentinel-feasibility.md)); it's used in [Project 05](../05-sentinel-azure-soc-investigation/).
- One cause is still unknown: why the command-line registry value disappeared on 18 Nov.

## Repository structure

```
├── README.md
├── docs/
│   ├── report.md                 # full 13-section report
│   ├── architecture.md           # diagram, ports, data flow
│   ├── baseline.md               # endpoint state before and after
│   ├── sentinel-feasibility.md   # why Sentinel moved to Project 05
│   └── evidence-register.md      # what each screenshot proves
├── troubleshooting/   # Sysmon Event 27/28 case study + raw before/after output
├── commands/          # baseline and command-line scripts, audit policy before/after
├── sysmon/            # sysmon-lab.xml, the config in use
├── splunk/            # inputs.conf (two inputs only), validation searches
└── screenshots/       # E01–E11, numbered in lab order
```

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team
