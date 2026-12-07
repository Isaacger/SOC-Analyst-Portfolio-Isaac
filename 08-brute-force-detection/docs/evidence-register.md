[← Project 08](../README.md) · [Report](report.md) · [Hypothesis](hypothesis.md) · [Test plan](../tests/test-plan.md) · [Evidence index](evidence-register.md) · [Portfolio](../../README.md)

# Appendix: evidence index and integrity

## A. Screenshot evidence (`screenshots/`)

"Time basis" tells you how reliable each time is: **in-image** = the time is visible in the screenshot itself; **message time** = the time I sent the screenshot (no time in the image). Splunk and PowerShell times are UTC+2; Sentinel times are UTC.

| ID | File | Date / time | Time basis | What it shows | Supports | Masked |
|---|---|---|---|---|---|---|
| E01 | [`E01_2026-12-03_spl-field-check.png`](../screenshots/E01_2026-12-03_spl-field-check.png) | 3 Dec, run 10:18 | in-image | One known 4625: `target`, `Nombre_de_cuenta`, `logon_type`, `Subestado`, `source_ip` all filled | §6.1, F6 | — |
| E02 | [`E02_2026-12-03_spl-baseline.png`](../screenshots/E02_2026-12-03_spl-baseline.png) | 3 Dec, run 10:41 | in-image | Baseline since 18 Nov: only `lab test` rows; max 4 / 10 min | §6.2 | — |
| E03 | [`E03_2026-12-03_lockout-policy-test-account.png`](../screenshots/E03_2026-12-03_lockout-policy-test-account.png) | 3 Dec, ~11:20 | message time | `net accounts`: lockout 10 in 10 min; `p08user` created (`Read-Host`) | §4, §6.2 | — |
| E04 | [`E04_2026-12-03_tc1-tc4-runas.png`](../screenshots/E04_2026-12-03_tc1-tc4-runas.png) | 3 Dec 11:31:07–11:34:29 | in-image | TC1: 6 × `runas` error 1326; TC4: correct password | §7.1 | computer name ×7 |
| E05 | [`E05_2026-12-03_spl-burst-after-tc1.png`](../screenshots/E05_2026-12-03_spl-burst-after-tc1.png) | 3 Dec, run 11:54 | in-image | SPL A: `p08user`, peak 6, crossed 11:32:53.392 | §7.1, F1 | — |
| E06 | [`E06_2026-12-03_spl-fail-success-after-tc4.png`](../screenshots/E06_2026-12-03_spl-fail-success-after-tc4.png) | 3 Dec, run 11:55 | in-image | SPL B: success 11:34:46.975, `recent_fails` 6, type 2 | §7.1, F1 | — |
| E07 | [`E07_2026-12-03_tc2-runas.png`](../screenshots/E07_2026-12-03_tc2-runas.png) | 3 Dec 12:07:35–12:09:32 | in-image | TC2: 1 wrong (1326) + 1 correct | §7.1 | computer name ×3 |
| E08 | [`E08_2026-12-03_spl-burst-after-tc2.png`](../screenshots/E08_2026-12-03_spl-burst-after-tc2.png) | 3 Dec, run 12:14 | in-image | SPL A: still only the TC1 row | §7.1, F1 | — |
| E09 | [`E09_2026-12-03_spl-fail-success-after-tc2.png`](../screenshots/E09_2026-12-03_spl-fail-success-after-tc2.png) | 3 Dec, run 12:17 | in-image | SPL B: still only the TC4 row | §7.1, F1 | — |
| E10 | [`E10_2026-12-03_tc3-runas.png`](../screenshots/E10_2026-12-03_tc3-runas.png) | 3 Dec 12:27:34–12:40:50 | in-image | TC3: 4 × wrong password, ~4 min apart | §7.1 | computer name ×4 |
| E11 | [`E11_2026-12-03_spl-burst-after-tc3.png`](../screenshots/E11_2026-12-03_spl-burst-after-tc3.png) | 3 Dec, run 12:47 | in-image | SPL A: still only the TC1 row: TC3 not detected | §7.1, F2 | — |
| E12 | [`E12_2026-12-03_spl-sliding-count-all-failures.png`](../screenshots/E12_2026-12-03_spl-sliding-count-all-failures.png) | 3 Dec, run 12:50 | in-image | Sliding 10-min count for all 11 failures: TC1 1→6, TC2 1, TC3 1-2-3-3 | §7.1, F2 | — |
| E13 | [`E13_2026-12-03_nsg-rdp-rule.png`](../screenshots/E13_2026-12-03_nsg-rdp-rule.png) | 3 Dec, ~13:52 | message time | NSG rule `Allow-RDP-My-IP`, port 3389, source = my IP /32 | §7.2 | my IP ×2, username |
| E14 | [`E14_2026-12-03_kql-data-check.png`](../screenshots/E14_2026-12-03_kql-data-check.png) | 3 Dec, ~14:23 | message time | 4625 / 4624 per day: data on 24 Nov, 1 Dec, 3 Dec only | §7.2 | — |
| E15 | [`E15_2026-12-03_kql-failures-overview.png`](../screenshots/E15_2026-12-03_kql-failures-overview.png) | 3 Dec, ~14:26 | message time | All 21 failures in `SecurityEvent` (UTC) | §7.2, F3 | my IP ×8, hotspot IP |
| E16 | [`E16_2026-12-03_kql-burst-syntax-error.png`](../screenshots/E16_2026-12-03_kql-burst-syntax-error.png) | 3 Dec, ~14:31 | message time | Brief's KQL: syntax error at `first` | §6.4, F5 | — |
| E17 | [`E17_2026-12-03_kql-burst.png`](../screenshots/E17_2026-12-03_kql-burst.png) | 3 Dec, ~14:35 | message time | KQL A (fixed): 3 bursts (socadmin 7, labfakeuser 6 + 6) | §7.2, F3 | my IP |
| E18 | [`E18_2026-12-03_kql-fail-then-success.png`](../screenshots/E18_2026-12-03_kql-fail-then-success.png) | 3 Dec, ~14:31 | message time | KQL B: socadmin, 7 fails, then successes from 20:39:15 UTC | §7.2, F3 | my IP ×3 |
| E19 | [`E19_2026-12-03_vm-deallocated.png`](../screenshots/E19_2026-12-03_vm-deallocated.png) | 3 Dec, ~14:39 | message time | `az vm get-instance-view` → `VM deallocated` | §3, §7.2 | username |

## B. Exported results (`splunk/results/`, unedited)

| ID | File | Content | Exported |
|---|---|---|---|
| R01 | [`baseline.csv`](../splunk/results/baseline.csv) | Output of `baseline.spl`: 2 rows (labfakeuser, labuser) | 3 Dec, after the 10:41 run |
| R02 | [`test-window-4625.csv`](../splunk/results/test-window-4625.csv) | All 11 test failures with `fails_10m`; timestamps carry `+0200` | 4 Dec |

## C. Logs

| ID | File | Content |
|---|---|---|
| T01 | `tests/timing-log.txt` | Prediction, hypothesis and every test time; the VM session times |

## D. Integrity

SHA-256 hashes of every screenshot and export are in [SHA256SUMS](../SHA256SUMS). Check them with `sha256sum -c SHA256SUMS` (Linux/macOS) or `Get-FileHash` (PowerShell).
