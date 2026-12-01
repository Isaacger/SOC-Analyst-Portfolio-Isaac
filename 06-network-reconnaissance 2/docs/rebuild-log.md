# Rebuild log

This log records how the raw project folder and the earlier rebuild draft were merged into this repository, and what was corrected.

## Inputs reviewed (every file)

- **Raw project folder:** 38 files. These were 18 Nmap outputs, 12 screenshots and 8 text files (README, report template, notes, topology, findings, the screenshots README, and 2 command files).
- **Earlier rebuild package:** README, report, appendix, findings, timeline, topology, two command notes and a PDF draft.
- **MacBook ping screenshot,** supplied separately.

## File mapping (old → new)

| Old | New | Action |
|---|---|---|
| `scans/p06/*` (18 files) | `scans/p06/*` | Copied unchanged. `SHA256SUMS` added |
| `scans/.gitkeep` | — | Dropped (folder no longer empty) |
| `screenshots/2026-11-27_project06_nmap-installer-verification.png` | `screenshots/E01_…` | Username masked |
| `screenshots/01-vbox-network-host-only.png` | `screenshots/E02_…` | Renamed |
| `screenshots/04-06-vm-network-checks.png` | `screenshots/E03_…` | Renamed |
| `screenshots/07-08-lenovo-connectivity-forwarding.png` | `screenshots/E04_…` | Renamed |
| `screenshots/10-snapshot-clean.png` | `screenshots/E05_…` | Renamed |
| MacBook ping (supplied separately) | `screenshots/E06_undated_…` | user@host masked, metadata stripped |
| `screenshots/06-auth-log-after-scans.png` | `screenshots/E07_…` | Renamed |
| `screenshots/07-sysmon-event3-nmap.png` | `screenshots/E08_…` | User and hostname masked ×5 |
| `screenshots/metasploitable ports.PNG` | `screenshots/E09_…` | Renamed (the old name had a space and an inaccurate description: it shows `auth.log`, not ports) |
| `screenshots/08-lenovo-forwarding-disabled.png` | `evidence-separated/duplicates/X01_…` | **Duplicate** |
| `screenshots/01-nmap-service-scan.png` | `evidence-separated/project05-scan/X02_…` | **Belongs to Project 05** |
| `screenshots/02-nmap-output-files.png` | `evidence-separated/project05-scan/X03_…` | **Belongs to Project 05** |
| `README.md` (raw + draft) | `README.md` | Merged. TODOs filled from evidence |
| `report.md` (raw 13-section template + draft) | `report/report.md` | Merged into the 13-section structure |
| `findings.md` (raw) + `analysis/findings.md` (draft) | `analysis/findings.md` | Merged. Both scans compared, UDP added, F1–F8 |
| `notes.md` (raw) + `analysis/timeline.md` (draft) | `analysis/timeline.md` | Rebuilt from timestamps |
| — | `analysis/correlation.md` | **New**: clock offset and cross-source alignment |
| `topology.md` (raw) + `docs/topology.md` (draft) | `docs/topology.md` | Mermaid fixed (escaped backticks broke it). TODO addresses filled |
| — | `docs/scope-and-roe.md` | **New**: scope rationale and compliance record |
| `commands/isolation-checks.md` | `commands/isolation-checks.md` | Results added. Windows `ping -c` → `-n` |
| `commands/scan-commands.ps1` | `commands/scan-commands.ps1` | **Bug fixed**: `$Scope` held a pasted markdown link `[192.168.56.0/24](http://…)` that would have broken every command. `-T3` added to match what ran. `-n` option added |
| `commands/scan-commands.md` (draft TODO table) | `commands/scan-commands.md` | Filled verbatim from the Nmap file headers |
| `commands/sanitize-checklist.md` (draft) | `commands/sanitize-checklist.md` | Turned into a completed record |
| `report/appendix.md` (draft) | `report/appendix.md` | Real evidence IDs, hashes and chain of custody |
| `report/Project06_Rebuilt_Report_Draft.pdf` | `report/Project06_Report.pdf` | Regenerated from the final report |
| `screenshots/README.md` | `screenshots/README.md` | Captions filled |

## Corrections to earlier drafts

| Earlier claim | Corrected to | Evidence |
|---|---|---|
| Full TCP scan found "29 open ports" | **30** open | S03: `Not shown: 65505 closed` (65,535 − 65,505 = 30) |
| Work was spread over "Thursday, Friday and Monday" | Evidence covers **Fri 27 and Mon 30** only | All timestamps (open item O1) |
| Target IP and DHCP "from source notes" | Target `.101` **[Confirmed]**. DHCP `.100` [Interpretation] | E02, E03, S01 |
| Restart explanation "needs corroboration" | Supported by the PID evidence. Still a [Hypothesis] | E07, E09 |
| Sysmon "additional host-side address context" | Identified as the Lenovo's hotspot interface `172.20.10.2`. DNS lookups to `172.20.10.1` became finding **F7** | E08 |
| Target log "connection-related observations", not attributed | Each line attributed to a specific scan via the −7 h clock offset | correlation.md |
| `auth.log` reflects the P06 scans on Friday | The Friday lines come from the **15:47 X02 `-sV` run**. The P06 SYN scan left none | E07, X02 |
| Raw findings: "Other UDP ports … closed" | Listed explicitly: 15 closed | S05 |
| "Nmap 7.993 (as recorded in source notes)" | Confirmed by the binary's signature and every scan header | E01, S01–S06 |

## Version 4.0: follow-up evidence added (2026-11-30)

| New input | Used as | Action |
|---|---|---|
| `screenshots/P06-Test1-DNS-Scope-Hygiene.png` | **E10** | Metadata stripped. Nothing to mask |
| `screenshots/P06-Evidence3-VM-Time-Timezone.png` | **E11** | Metadata stripped. Nothing to mask |
| `screenshots/P06-Evidence4-VirtualBox-DHCP-Configuration.png` | **E12** | Metadata stripped. Nothing to mask |
| `P06-Sysmon-DNS-Comparison-Sanitized.txt` | **T01, T02** in `commands/terminal-excerpts.md` | Two verbatim excerpts kept. The rest was left out: its four Sysmon records duplicate E08, and the remainder is unrelated errors and folder management |
| `P06-Final-Report.md`, `P06-README.md` | — | **Superseded.** Earlier, less detailed drafts. Their DHCP facts are now backed by E12 |
| `p06.txt` | — | **Excluded.** A pasted working draft, not evidence. Its claim that Sysmon showed destination ports 139, 513, 8180 and 8009 has no supporting evidence, so it is not used |
| `Test1B-Sysmon-DNS-Comparison.md` | `docs/test-1b-sysmon-dns-comparison.md` | The file was empty (0 bytes); the template was supplied afterwards. Its "Pending" fields were completed from E10 and T02 |
| All 18 scan files and the 12 earlier screenshots | unchanged | Hashes identical to the first package |

| Report change | Basis |
|---|---|
| DHCP `.100`: [Interpretation] → **[Confirmed]** | E12 |
| Clock offset now explained as a time-zone difference (EST vs UTC+2) | E11 |
| New §7.4.1: F7 fix test, with the Sysmon check marked inconclusive | E10, T02 |
| Friday 16:18 failed scan 03 added to methodology, timeline and troubleshooting | T01 |
| `rpcinfo` unavailable; the reboot stays a hypothesis | E11 |
| Isolation check I9 added (DHCP configuration) | E12 |
| RoE rule 6 (`-n`) marked as tested | E10 |
