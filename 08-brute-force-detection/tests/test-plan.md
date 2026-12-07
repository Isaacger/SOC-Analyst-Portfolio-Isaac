[← Project 08](../README.md) · [Report](../docs/report.md) · [Hypothesis](../docs/hypothesis.md) · [Test plan](test-plan.md) · [Evidence index](../docs/evidence-register.md) · [Portfolio](../../README.md)

# Test plan and results

Each attempt: `runas /user:p08user cmd`, password typed at the prompt. `Get-Date -Format "HH:mm:ss"` before each test; times in `timing-log.txt` (T01).

| Test | What I did | Expected | Result (laptop, Splunk) |
| --- | --- | --- | --- |
| TC1 burst | 6 wrong passwords, 11:31:42–11:33:58 | Burst fires | Fired: peak 6, threshold crossed 11:32:53 (E04, E05) |
| TC4 success after failures | Correct password, success 11:34:46 | Fail-then-success fires | Fired: recent_fails 6, LogonType 2 (E06) |
| TC2 harmless typo | 1 wrong (12:08:49) + 1 correct | Neither fires | Neither fired (E07–E09) |
| TC3 slow attempt | 1 wrong every ~4 min × 4, 12:27:58–12:41:34 | Burst does NOT fire | Not fired: sliding count peaked at 3 (E10–E12, R02) |
| RDP per source (VM) | Planned 3 wrong RDP passwords | 4625 LogonType 3 grouped by source | Not run as planned (no admin access to the VM); 1 real RDP failure from my hotspot IP analysed instead (E15) |
