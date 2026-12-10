# Evidence register - Project 12

Screenshots are in [`../screenshots/`](../screenshots/) and [`../navigator/`](../navigator/). Files named `P0x_...` are copies of images already published in the earlier project folders; everything else was taken for this project. No screenshot shows a user name, a public IP address or an account e-mail.

## Copied from earlier projects (what each one proves)

| File | From | Proves |
|---|---|---|
| `P08_E05_spl-burst-after-tc1.png` | P08 E05 | D1 SPL: `p08user` crossed the threshold (peak 6), 2026-12-03 |
| `P08_E06_spl-fail-success-after-tc4.png` | P08 E06 | D2 SPL: success after 6 failures, 2026-12-03 |
| `P08_E17_kql-burst.png` | P08 E17 | D1 KQL: 3 bursts (`socadmin` 7, `labfakeuser` 6 + 6) |
| `P08_E18_kql-fail-then-success.png` | P08 E18 | D2 KQL: `socadmin`, 7 failures then successes (a false positive) |
| `P04_E04_search03-new-user.png` | P04 E04 | D4 SPL: `labuser` created, 2026-11-20 (the visible digits of the SID are additionally masked in this copy) |
| `P04_E05_search04-lolbins-hunt.png` | P04 E05 | D5 context only: the LOLBin **hunt**, not the alert |
| `P05_30_new-admin-account-positive.png` | P05 #30 | D3/D4 KQL: `labadmin` created and added to Administrators, 2026-12-01 |
| `P09_E08_kql-test-results-synthetic.png` | P09 E08 | D6: three rules tested on **synthetic** rows, 2026-12-07 |

## Taken for this project

| File | Date | Proves |
|---|---|---|
| `sigma-check.png` | 2026-12-10 | `sigma check rules/` on the MacBook: 0 errors, 0 condition errors, 0 issues, ATT&CK tag validator on |
| `pytest-22-passed.png` | 2026-12-10 | `iocx`: 22 tests passed |
| `../navigator/coverage.png` | 2026-12-10 | The layer in the ATT&CK Navigator (ATT&CK v20): Command and Control has no shaded cell |
| `../navigator/coverage-scrolled.png` | 2026-12-10 | Lower part of the same matrix. The blue cell T1497 is a mouse selection, not part of the layer |
| `S01_2026-12-10_sentinel-data-window.png` | 2026-12-10 | Stored Sentinel data: 2026-11-24 to 2026-12-03, 1,455 events (time range: Custom) |
| `S02_2026-12-10_sentinel-D1-failed-logons.png` | 2026-12-10 | D1 converted selection: `labfakeuser` 12, `socadmin` 8, `vm-soc-lab01` 1 |
| `S02b_2026-12-10_sentinel-D1-extra-row.png` | 2026-12-10 | The extra `vm-soc-lab01` row: 2026-12-03 12:12:09 UTC, LogonType 3, SubStatus `0xc0000064`; explained by the P08 timeline as my own RDP attempt |
| `S03_2026-12-10_sentinel-D3-admin-group-add.png` | 2026-12-10 | D3 converted rule: one row, 2026-12-01 11:10:05.046 UTC |
| `S04_2026-12-10_sentinel-D4-account-created.png` | 2026-12-10 | D4 converted rule: `labadmin` created 11:10:04.986 UTC; SID matches S03 (machine part of the SID masked in S03 and S04) |
| `S05_2026-12-10_sentinel-D5-parent-field.png` | 2026-12-10 | `ParentProcessName` is filled with full paths on real 4688 events |
| `S06_2026-12-10_sentinel-D5-converted.png` | 2026-12-10 | D5 converted rule: no results (expected; the rule has not been shown to fire) |
| `S07_2026-12-10_sentinel-D2-converted.png` | 2026-12-10 | D2 converted selection `EventID in~ ("4625", "4624")`: 4624 = 201, 4625 = 21 (21 = D1 total 12 + 8 + 1). Selection only; the sequence logic is not tested. |

## Not captured (and why)
- D3 SPL (P04 Search 07): no result screenshot exists, and the Splunk trial has ended.
- D5 firing: never tested.
- D6 converted queries on real data: not run (D6 was tested on synthetic rows only).
- Time stamps in the S-series are UTC, as shown by the Sentinel portal.
