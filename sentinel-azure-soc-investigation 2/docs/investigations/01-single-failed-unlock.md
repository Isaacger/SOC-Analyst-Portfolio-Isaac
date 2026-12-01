[← Back to README](../../README.md) · [All investigations](README.md) · [Full report](../full-report.md) · [Evidence register](../evidence-register.md)

# Investigation 01 — Single failed unlock (Event ID 4625)

| Field | Value |
|---|---|
| Date / time | 24 Nov 2026, 16:51:02.083 UTC |
| Endpoint | `vm-soc-lab01` |
| Target account | `socadmin` |
| Source IP | Lab owner's admin IP (redacted) |
| Logon type | 7 — Unlock |
| Status | `0xC000006D` — generic logon failure |
| SubStatus | `0xC000006A` — correct user name, wrong password |
| Evidence | [#14 logon timeline](../../evidence/03-investigation/14-logon-timeline-4624-4625.png), [#15 failed logons in 5-min bins](../../evidence/03-investigation/15-failed-logons-5m.png), [#16 logon types](../../evidence/03-investigation/16-logon-types.png) |
| Query | [`kql/06-logon-timeline.kql`](../../kql/06-logon-timeline.kql) |

## Summary

Windows Security Event 4625 recorded one unsuccessful unlock attempt for `socadmin` on `vm-soc-lab01`. The SubStatus shows the account exists and the password was wrong.

## Correlation performed

| Check | Result |
|---|---|
| Events around the failure (16:40–17:05 UTC) | Successful unlock (4624, type 7) for `socadmin` at 16:51:22.754 — **20.7 s after the failure**, same source |
| Other failures against the account in that window | None (only one 4625 in the 16:50 five-minute bin — [#15](../../evidence/03-investigation/15-failed-logons-5m.png)) |
| Other logons in the window | `SYSTEM` type 5 (service) and `socadmin` type 3 (RDP network authentication) — normal |
| Source address | The single admin IP that the NSG allows for RDP; no other source seen (see `kql/08`) |
| Processes around the unlock | Only `LogonUI.exe` and routine system processes from the computer account ([#17](../../evidence/03-investigation/17-process-creation.png)) |

## Assessment

A single wrong password followed within seconds by a successful unlock from the expected admin IP is a classic user typo. It does not meet any brute-force pattern (T1110) and there is no evidence of compromise.

## Disposition

**Benign — user error during the authorised lab session.** No action required.
