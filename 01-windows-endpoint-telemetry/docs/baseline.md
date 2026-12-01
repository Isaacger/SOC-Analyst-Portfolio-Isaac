[← Project 01](../README.md) · [Full report](report.md) · [Architecture](architecture.md) · [Baseline](baseline.md) · [Evidence register](evidence-register.md) · [Portfolio](../../README.md)

# Endpoint baseline

State of the Lenovo endpoint before and after the Project 01 changes. Raw outputs are in [`commands/`](../commands/).

| Area | Before (17–18 Nov) | After (18 Nov) | Evidence |
|---|---|---|---|
| OS | — | Windows 10 Home Single Language 22H2, build 19045.6456, 64-bit, es-ES | [baseline output](../commands/2026-11-18_project01_baseline.txt) |
| Defender | McAfee installed (Defender state not captured) | Active (Normal), real-time ON, tamper protection ON, signatures 18/11/2026 | [baseline output](../commands/2026-11-18_project01_baseline.txt) |
| Sysmon | v15.22, hash `B3B9EFA9…`, FileBlock rules blocking all executables | v15.22, hash `C20B9B98…`, FileBlock rules disabled (`include`) | [before](../troubleshooting/2026-11-18_sysmon-self-block_before.txt) / [after](../troubleshooting/2026-11-18_sysmon-self-block_after.txt) |
| Process Creation (4688) | No auditing | Success, with command lines | [before](../commands/audit-policy-before.txt) / [after](../commands/audit-policy-after.txt), [E01](../screenshots/E01_2026-11-18_4688-command-line.png) |
| Security Group Mgmt | Success | Success + Failure | [before](../commands/audit-policy-before.txt) / [after](../commands/audit-policy-after.txt) |
| User Account Mgmt | Success | Success + Failure | [before](../commands/audit-policy-before.txt) / [after](../commands/audit-policy-after.txt) |
| Logon / Logoff / Lockout / Special Logon | Already enabled (S+F / S / S / S) | Unchanged | [before](../commands/audit-policy-before.txt) / [after](../commands/audit-policy-after.txt) |
| Credential Validation (4776) | No auditing | Success + Failure (tested: 3 pairs of 4625 + 4776) | [E02](../screenshots/E02_2026-11-18_4625-4776-failed-logons.png) |
