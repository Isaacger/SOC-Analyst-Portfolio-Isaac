# Tactic check - which ATT&CK tactics are empty in my layer?

*Checked 2026-12-10, after the prediction was saved (see [`prediction.txt`](prediction.txt) and its hash).*

## Method
I did not read this off the Navigator screen. I loaded the official ATT&CK Enterprise data (`enterprise-attack.json` from the `mitre-attack/attack-stix-data` repository: **ATT&CK v20.1**, modified 2026-11-05) and, for each technique in [`coverage-layer.json`](../navigator/coverage-layer.json), looked up its ID, whether it is revoked or deprecated, and the tactics it belongs to. A technique counts toward every tactic it belongs to, which is how the Navigator shades it when the layer gives no tactic.
Confirmed afterwards in the Navigator: see [`coverage.png`](../navigator/coverage.png) and [`coverage-scrolled.png`](../navigator/coverage-scrolled.png). The counts on screen match the layer: T1078 (1/4), T1059 (2/10), T1136 (1/3), T1569 (1/3), T1098 (1/5), and Command and Control shows no shaded cell.

## Result

| Tactic | Shaded techniques in my layer |
|---|---|
| Reconnaissance (TA0043) | **empty** |
| Resource Development (TA0042) | **empty** |
| Initial Access (TA0001) | T1078.003, T1566.002, T1566 |
| Execution (TA0002) | T1059.003, T1059.001, T1569.002 (yellow) |
| Persistence (TA0003) | T1078.003, T1098, T1098.007, T1136.001 |
| Privilege Escalation (TA0004) | T1078.003, T1098, T1098.007 |
| Stealth (TA0005) | T1078.003 |
| Defense Impairment (TA0112) | **empty** |
| Credential Access (TA0006) | T1110.001, T1110 |
| Discovery (TA0007) | T1046 (yellow) |
| Lateral Movement (TA0008) | **empty** |
| Collection (TA0009) | **empty** |
| **Command and Control (TA0011)** | **empty** |
| Exfiltration (TA0010) | **empty** |
| Impact (TA0040) | **empty** |

**8 of 15 tactics are empty.** Prediction: Command and Control would be completely empty. **Accurate.** The prediction was about one tactic and it holds, but it was one of eight, so it is a weaker test than it sounds.

## Why each empty tactic is empty (reasoning, partly hypothesis)
- **Command and Control, Exfiltration:** no network sensor and no C2 or exfiltration traffic in the lab (lab design; matches the prediction and gap analysis row 5).
- **Lateral Movement:** a single-host lab with no Active Directory, so there is nowhere to move. [Hypothesis]
- **Collection, Impact:** nothing in the projects simulated data staging or destructive actions. [Hypothesis]
- **Reconnaissance, Resource Development:** these happen before the attacker reaches the victim, so endpoint and SIEM logs rarely show them. [Interpretation]
- **Defense Impairment:** the most useful one for me. It is empty although I changed the Sysmon configuration myself in P03 (turning Event 10 off), so I know the lab can lose telemetry, and I have no detection for log clearing or for a sensor being stopped. A cheap first test would be Security event 1102 (audit log cleared). [Hypothesis, not tested]

## Reading the map honestly
- **One technique paints several tactics.** T1078.003 belongs to Initial Access, Persistence, Privilege Escalation and Stealth, so D2 makes four columns look covered. D2 only tested a logon sequence, so the map overstates coverage in those columns. The comments in the layer say which detection stands behind each technique.
- **Green means tested in this lab, not "detects the technique in general".** For example D6 is green but ran on synthetic rows only.
- **The 15 tactic names are from v20.1.** This version has *Stealth* and *Defense Impairment* in place of the older *Defense Evasion*, so older write-ups will not match the screen.

## Why the screenshot has 13 columns, not 15
The Navigator hid **Reconnaissance** and **Resource Development**. Every technique in those two tactics has the platform `PRE` (97 of 97 in v20.1), and the layer's platform filter lists only Windows, Office Suite, Linux and macOS, so they are filtered out. Both tactics are empty either way. If you want all 15 columns on screen, add `PRE` to the platform filter in the Navigator and re-take the screenshot.

In `coverage-scrolled.png` the blue cell T1497 is a mouse selection (visible in a hover tooltip), not a score. A cleaner version deselects it first (the X in Selection Controls).

## Related checks done in the same pass
- All 12 technique IDs in the layer exist and none is revoked or deprecated.
- `T1098.007` (Additional Local or Domain Groups) exists in v20.1, so D3 now carries it.
