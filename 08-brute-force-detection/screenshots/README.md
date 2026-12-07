[← Project 08](../README.md) · [Report](../docs/report.md) · [Hypothesis](../docs/hypothesis.md) · [Test plan](../tests/test-plan.md) · [Evidence index](../docs/evidence-register.md) · [Portfolio](../../README.md)

# Screenshot captions

Naming: `E<ID>_<YYYY-MM-DD>_<what>.png`. All images are sanitised copies: my public IPs, the laptop's computer name and my Cloud Shell username are masked. Splunk and PowerShell times are UTC+2; Sentinel times are UTC.

| File | What it shows | Why it matters |
|---|---|---|
| [`E01_2026-12-03_spl-field-check.png`](E01_2026-12-03_spl-field-check.png) | Every field filled on one known 4625 | Detections rely on fields Splunk really extracts |
| [`E02_2026-12-03_spl-baseline.png`](E02_2026-12-03_spl-baseline.png) | Baseline: no normal failures, lab tests peak at 4 | Basis of the threshold |
| [`E03_2026-12-03_lockout-policy-test-account.png`](E03_2026-12-03_lockout-policy-test-account.png) | Lockout 10 in 10 min; `p08user` created | Tests stay below the lockout; N = 5 is half of it |
| [`E04_2026-12-03_tc1-tc4-runas.png`](E04_2026-12-03_tc1-tc4-runas.png) | TC1 six failures, TC4 success | The true-positive burst and the success after it |
| [`E05_2026-12-03_spl-burst-after-tc1.png`](E05_2026-12-03_spl-burst-after-tc1.png) | SPL A fired: peak 6 | TC1 detected |
| [`E06_2026-12-03_spl-fail-success-after-tc4.png`](E06_2026-12-03_spl-fail-success-after-tc4.png) | SPL B fired: 6 fails, then success | TC4 detected |
| [`E07_2026-12-03_tc2-runas.png`](E07_2026-12-03_tc2-runas.png) | TC2: one typo, then success | The harmless-typo case |
| [`E08_2026-12-03_spl-burst-after-tc2.png`](E08_2026-12-03_spl-burst-after-tc2.png) | SPL A unchanged | TC2: no false positive |
| [`E09_2026-12-03_spl-fail-success-after-tc2.png`](E09_2026-12-03_spl-fail-success-after-tc2.png) | SPL B unchanged | TC2: no false positive |
| [`E10_2026-12-03_tc3-runas.png`](E10_2026-12-03_tc3-runas.png) | TC3: 4 failures, ~4 min apart | The slow attempt |
| [`E11_2026-12-03_spl-burst-after-tc3.png`](E11_2026-12-03_spl-burst-after-tc3.png) | SPL A unchanged | TC3 evades the rule |
| [`E12_2026-12-03_spl-sliding-count-all-failures.png`](E12_2026-12-03_spl-sliding-count-all-failures.png) | Sliding count for all 11 failures | Shows how close TC3 came (3 of 5) |
| [`E13_2026-12-03_nsg-rdp-rule.png`](E13_2026-12-03_nsg-rdp-rule.png) | RDP rule restricted to my IP /32 | VM access limited to me |
| [`E14_2026-12-03_kql-data-check.png`](E14_2026-12-03_kql-data-check.png) | Data per day in `SecurityEvent` | Checks the data exists before detecting |
| [`E15_2026-12-03_kql-failures-overview.png`](E15_2026-12-03_kql-failures-overview.png) | All 21 VM failures | Context for the KQL results |
| [`E16_2026-12-03_kql-burst-syntax-error.png`](E16_2026-12-03_kql-burst-syntax-error.png) | Syntax error at `first` | Reserved words in KQL |
| [`E17_2026-12-03_kql-burst.png`](E17_2026-12-03_kql-burst.png) | KQL A: 3 bursts | Burst rule on real VM data |
| [`E18_2026-12-03_kql-fail-then-success.png`](E18_2026-12-03_kql-fail-then-success.png) | KQL B: socadmin, success after 7 fails | Fail-then-success on real data; the false positive |
| [`E19_2026-12-03_vm-deallocated.png`](E19_2026-12-03_vm-deallocated.png) | `VM deallocated` | Cost control and clean-up |
