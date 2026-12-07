[← Project 08](../README.md) · [Report](report.md) · [Hypothesis](hypothesis.md) · [Test plan](../tests/test-plan.md) · [Evidence index](evidence-register.md) · [Portfolio](../../README.md)

# Hypothesis — written before testing

**Date and time written:** 2026-12-03 11:05 (Europe/Helsinki, UTC+2). No Project 08 test had been run at this time.

## Hypothesis

If someone guesses passwords against a local account, I expect at least **N = 5** 4625 events with SubStatus **0xC000006A** (wrong password) for the **same account** within **T = 10 minutes**, LogonType **2** (interactive, `runas`).

## Why N = 5 and T = 10 minutes (from my baseline)

- **Prediction before measuring** (10:37): 10 failures per account per 10 minutes in normal use.
- **Measured baseline** (`splunk/baseline.spl`, run 10:41, 18 Nov – 3 Dec 2026, E02, R01):

| Account | Kind | 10-min windows with failures | Max in 10 min | p95 | Total |
| --- | --- | --- | --- | --- | --- |
| labfakeuser | lab test | 3 | 4 | 4 | 9 |
| labuser | lab test | 1 | 3 | 3 | 3 |

- All 12 failed logons in the period are my own lab tests, so **normal use peaks at X = 0** failures per account per 10 minutes. My prediction (10) was far too high: on a single-user laptop, failed logons do not happen on their own.
- A human typo is 1–2 failures. My worst human-like case in the data is 3 (`labuser`, `runas` with wrong passwords, Project 03). **N = 5 leaves a margin of 2** above it, with 0 false positives on the baseline.
- A 6-attempt burst (TC1) reaches 5 and fires. One attempt every 4 minutes (TC3) puts at most 3 in any 10 minutes and does not fire: that is the expected evasion.
- **T = 10 minutes** is long enough for a manual guesser and short enough that slow guessing slips under it.
- **Known trade-off:** the Project 04 alert test (`labfakeuser`, 4 in 10 minutes) would not fire at N = 5. It was built for that project's threshold of 3.

## Per source

The same rule grouped by source: 5 failures from one source IP in 10 minutes. On the laptop every failure comes from `::1` (local), so per-source grouping is only meaningful on the Azure VM, where RDP failures are LogonType 3 with the client's IP.

## Lab test accounts in the baseline

`labuser` and `labfakeuser` are **labelled, not excluded** (`kind = "lab test"` in `baseline.spl`). They are the only failures in the period: excluding them gives a normal baseline of 0, and keeping them shows the closest thing to real bursts I have.

## Expected results

| Test | Burst rule (N = 5, T = 10 min) | Fail-then-success rule (3+ fails, success within 15 min) |
| --- | --- | --- |
| TC1: 6 wrong passwords in ~2 min | Fires | — |
| TC4: correct password right after TC1 | — | Fires |
| TC2: 1 wrong + 1 correct | Does not fire | Does not fire |
| TC3: 1 wrong every 4 min, x4 | Does not fire (evasion) | Does not fire |
