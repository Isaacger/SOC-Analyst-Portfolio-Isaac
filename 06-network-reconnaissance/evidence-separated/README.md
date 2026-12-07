[← Project 06](../README.md) · [Report](../docs/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../docs/evidence-register.md) · [Portfolio](../../README.md)

# Separated evidence

These files are authentic, but they are **not** part of the Project 06 evidence set. I kept them because deleting them would leave gaps in the timeline. The report cites them only where it says so.

| ID | Folder | File | Reason |
|---|---|---|---|
| X01 | `duplicates/` | [`X01_2026-11-27_forwarding-recheck.png`](duplicates/X01_2026-11-27_forwarding-recheck.png) | Repeats the forwarding check shown in E04, with the same empty result. It shows the check was repeated, but it is not independent proof |
| X02 | `earlier-sV-scan/` | [`X02_2026-11-27_earlier-nmap-sV-top1000.png`](earlier-sV-scan/X02_2026-11-27_earlier-nmap-sV-top1000.png) | `nmap -sV -T3` at 15:47 on 27 Nov, saved to `C:\LabEvidence\portfolio\05-metasploitable-scan\`, an old working folder from an earlier project plan (not the portfolio's Project 05). It scanned the top-1000 ports, not the 02 list, and its output files are not in this project. **It explains the 15:47 `sshd`/`rlogind` lines in E07** and confirms the target clock offset (check V3) |
| X03 | `earlier-sV-scan/` | [`X03_2026-11-27_earlier-sV-output-files.png`](earlier-sV-scan/X03_2026-11-27_earlier-sV-output-files.png) | Directory listing of X02's `.nmap/.gnmap/.xml` output (15:47). It belongs with X02 |

