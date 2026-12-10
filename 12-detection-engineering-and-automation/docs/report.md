# Project 12 - Detection engineering and automation

*MITRE ATT&CK detection mapping, Sigma rules, coverage gap analysis and an IOC extractor. Author: Isaac De Arco. Date: 2026-12-10. Status: final draft.*

**Labels:** **[Observed]** seen in a tool or file; **[Tested]** run in an earlier project with evidence; **[Synthetic]** tested on hand-written rows only; **[Designed]** logic written, never fired; **[Unverified]** produced by a tool but never run against real data; **[Hypothesis]** a reasoned guess.

## 1. Overview

This project packages detections that were built and tested in Projects 02, 04, 05, 08 and 09. It does not redo those tests. It adds (1) a catalogue with a Sigma rule for each detection, (2) an ATT&CK Navigator coverage layer, (3) a gap analysis of what the lab cannot see, and (4) `iocx`, a small Python tool that turns text or `.eml` files into a defanged IOC list, with tests.

## 2. Objectives

1. Catalogue at least 5 detections that were actually tested, with ATT&CK ID, data source, the query exactly as tested, a Sigma rule, evidence, false positives and a status.
2. Convert each Sigma rule to SPL and KQL and compare it with the tested query.
3. Build a coverage map (green = tested, yellow = designed) and state the gaps.
4. Build and test an IOC extractor.

## 3. Scope and safety

- No Splunk or Sentinel rule was deployed and no new data was collected. On 2026-12-10 I ran read-only queries on the data already stored in the Sentinel workspace (section 7.2a). The VM `vm-soc-lab01` stayed deallocated.
- Sigma conversion, the Navigator and `iocx` all work offline on the local machine, except that the Navigator and `sigma check` load MITRE data from the internet.
- `iocx` makes **no network calls** and contains **no API key**. All sample indicators are synthetic: `example.*` names and the reserved documentation ranges `192.0.2.0/24` and `198.51.100.0/24`.
- The evidence screenshots are copies of images already published in the earlier project folders.

## 4. Environment

| Item | Value |
|---|---|
| Rule and tool work | MacBook, Python 3.14.7 (Homebrew) |
| Sigma tooling | sigma-cli 3.1.0, pySigma 1.5.1, Kusto backend 1.0.1, Splunk backend 2.1.0 (versions that worked; sigma-cli 4.x crashed against the Kusto plugin) |
| Navigator | mitre-attack.github.io/attack-navigator, in a browser. ATT&CK data version used for the check: **v20.1** (official STIX data, modified 2026-11-05). The Navigator itself uses v20: it offered a v18 to v20 upgrade for my first layer file and showed no prompt for the corrected one. |
| Evidence source | Earlier project folders (P02, P04, P05, P08, P09, P03, P06) |

## 5. Question and approach

**Question:** which of the techniques I care about does my lab actually detect, and which can it not see at all?
**Approach:** list only detections that have evidence; mark everything else as designed; then read the empty parts of the map as the answer.

## 6. Methodology

1. Read each tested query from its project folder and copy it unchanged into `rules/tested/`.
2. Write one Sigma rule per detection (7 rules for 6 detections: D6 is split into a link rule and a subject rule).
3. `sigma check`, then `sigma convert` to Splunk (`splunk_windows`) and Kusto (`azure_monitor` plus small custom pipelines that set the table name).
4. Compare each conversion with the tested query and record the differences in the catalogue.
5. Build the Navigator layer; add a comment to each technique naming the detection and project.
6. Write the gap analysis from lessons in earlier projects, citing the file that says each one.
7. Write `iocx` and 22 pytest tests; run the tests; check them by deliberately breaking the code (mutation check).

## 7. Evidence and results

### 7.1 Detection catalogue

Full entries, queries and comparisons: [`catalogue/detection-catalogue.md`](../catalogue/detection-catalogue.md).

| ID | Detection | ATT&CK | Status | Evidence |
|---|---|---|---|---|
| D1 | Burst of failed logons (>= 5 in 10 min) | T1110.001 | [Tested] | P08 E05 (SPL), E17 (KQL), 2026-12-03 |
| D2 | Failures then a success | T1110, T1078.003 | [Tested] | P08 E06 (SPL), E18 (KQL), 2026-12-03 |
| D3 | Member added to local Administrators (SID) | T1098 | [Tested] KQL only; the SPL has no result screenshot | P05 screenshot 30, 2026-12-01 |
| D4 | New local account | T1136.001 | [Tested] | P04 E04, 2026-11-23; P05 screenshot 30 |
| D5 | Shell started by an unusual parent | T1059.001/.003 | [Designed] | only the LOLBin hunt ran (P04 E05) |
| D6a | Link to an app-portal password page | T1566.002 | [Synthetic] | P09 E08, 2026-12-07 |
| D6b | Look-alike / mixed-script subject | T1566 | [Synthetic] | P09 E08, 2026-12-07 |

**Count:** 4 detections tested on lab data (D1, D2, D3-KQL, D4); D6 tested on synthetic rows only; D5 designed, not tested. That meets the "at least 5 tested" target with D6 counted as synthetic, as the brief allows.

### 7.2 Sigma conversion

Run on the MacBook with internet access: `sigma check rules/` reported 0 errors, 0 condition errors and 0 issues, with the ATT&CK tag validator enabled (screenshot: [`sigma-check.png`](../screenshots/sigma-check.png)). It first failed with `CERTIFICATE_VERIFY_FAILED`; the fix was to point `SSL_CERT_FILE` at the `certifi` certificate list, because Homebrew's Python 3.14 could not verify the certificate of the ATT&CK data download (see section 11). An earlier run in a sandbox without internet access, with the tag validators switched off, also gave 0 errors. Conversions are in `rules/converted/`. They were generated by sigma-cli. Section 7.2a shows which of them were later run on real Sentinel data; the rest are **[Unverified]**.

### 7.2a Converted queries run on stored Sentinel data (2026-12-10)

The Sentinel workspace still holds the data from the earlier projects (retention is long enough: oldest event 2026-11-24, newest 2026-12-03, 1,455 events; [S01](../screenshots/S01_2026-12-10_sentinel-data-window.png)). The VM stayed deallocated. I ran the Sigma-converted KQL on that stored data and compared the results with what the earlier projects had recorded. Queries are in Appendix B2.

| Detection | Converted query | Result | Matches the earlier project? |
|---|---|---|---|
| D1 | `EventID == 4625`, counted per account ([S02](../screenshots/S02_2026-12-10_sentinel-D1-failed-logons.png)) | `labfakeuser` 12, `socadmin` 8, `vm-soc-lab01` 1 | Yes: P08 had 6 + 6 and 1 + 7. The one extra row is my own failed RDP attempt over the phone hotspot on 3 Dec (P08 timeline, 14:12 local), shown in [S02b](../screenshots/S02b_2026-12-10_sentinel-D1-extra-row.png). |
| D3 | `EventID == 4732` and Administrators SID ([S03](../screenshots/S03_2026-12-10_sentinel-D3-admin-group-add.png)) | One row: 2026-12-01 11:10:05.046 UTC, actor `vm-soc-lab01$` | Yes: P05 recorded the add 0.06 s after the account was created. It was the only 4732 in the dataset. |
| D4 | `EventID == 4720` ([S04](../screenshots/S04_2026-12-10_sentinel-D4-account-created.png)) | One row: `labadmin`, 2026-12-01 11:10:04.986 UTC | Yes: the time P05 recorded. Its SID equals the `MemberSid` in the D3 result (the machine part of both SIDs is masked in the screenshots; I compared them unmasked before masking), so it is the same account. |
| D5 | Parent-process field check ([S05](../screenshots/S05_2026-12-10_sentinel-D5-parent-field.png)), then the converted rule ([S06](../screenshots/S06_2026-12-10_sentinel-D5-converted.png)) | `ParentProcessName` is filled with full paths (svchost.exe 308, services.exe 294, cmd.exe 83, ...). The rule returned **no rows**. | Not comparable: nothing in the data should match. This shows the field names are valid, **not** that the rule fires. |
| D2 | `EventID in~ ("4625", "4624")`, counted per event ID ([S07](../screenshots/S07_2026-12-10_sentinel-D2-converted.png)) | 4624 = 201, 4625 = 21 | Yes for the 4625 half: 21 equals the D1 total (12 + 8 + 1). The query ran without error although it compares a number column with text. It checks the selection only, not the sequence (failures, then a success within 15 minutes), which Sigma cannot express. |
| D6a, D6b | not run | - | D6 was tested on synthetic rows only. |

What this changes: for D1, D2, D3 and D4 the converted query now returns the known events on real data, so those conversions are **validated (selection only)**. D5 is validated for field names but has never fired. All SPL conversions remain unverified, because the Splunk trial has ended.

### 7.3 Coverage map

Layer: [`navigator/coverage-layer.json`](../navigator/coverage-layer.json). 12 techniques: 8 green (tested; T1098.007 was added after checking it exists in v20.1), 4 yellow (T1059.001, T1059.003, T1569.002, T1046; designed, not tested). All 12 IDs exist and none is revoked. Tactic-by-tactic result: [`docs/tactic-check.md`](tactic-check.md).
![Navigator coverage map](../navigator/coverage.png)

*`navigator/coverage.png`: the layer imported into the ATT&CK Navigator (ATT&CK v20, no upgrade prompt). Green = tested, yellow = designed. The columns from Defense Impairment, Lateral Movement, Collection, Command and Control, Exfiltration and Impact have no shaded cell.*

![Navigator, scrolled down](../navigator/coverage-scrolled.png)

*`navigator/coverage-scrolled.png`: the lower part of the same matrix, where T1569.002 (yellow) is visible. **The blue cell T1497 is a mouse selection, not part of my layer.** The Navigator shows 13 columns, not 15: Reconnaissance and Resource Development are hidden because the layer's platform filter excludes `PRE`, the only platform those techniques have (checked: 97 of 97).*

### 7.4 Gap analysis

Six blind spots, each with the project that proved it: [`docs/gap-analysis.md`](gap-analysis.md).

### 7.5 IOC extractor

[`tools/iocx/`](../tools/iocx/): `iocx.py`, 22 tests, a synthetic sample and its CSV output.
- Sample run: 11 IOCs from `samples/sample.txt` (2 URLs, 3 domains, 2 IPv4, 1 email, 3 hashes), all defanged. The version string `2.3.4.5` and `999.1.1.1` were not reported as IPs; the defanged and live copies of the same URL and IP collapsed into one row each.
- Tests: 22 passed on the first run. To be sure they do real work I broke the code three ways (removed the hex-boundary guard, removed the version-string guard, replaced the 0-255 octet pattern with `\d{1,3}`); each break made tests fail.
- Run on the MacBook (`python3 -m pytest -v --no-header -p no:cacheprovider tools/iocx`): **22 passed in 0.14 s**.

![pytest: 22 passed](../screenshots/pytest-22-passed.png)

*`--no-header` hides the line that prints the local path and user name; `-p no:cacheprovider` stops a cache folder being created.*

## 8. Analysis and findings

1. **Sigma cannot count or join.** D1 and D2 are thresholds and sequences; Sigma carries only the event selection. The count, window and sequence stay in SPL/KQL. [Observed]
2. **Field names do not survive conversion.** The lab's Splunk uses Spanish fields (`Nombre_de_cuenta`, `Tipo de inicio de sesión`) and `rex` on Spanish message text. Sigma output uses generic names. [Observed]
3. **A portable rule can detect less.** My R3 regex used `\p{Cyrillic}` and `\x{200B}`; Sigma's validator rejected both, so the Sigma version uses a literal Cyrillic range and drops the invisible-character test. [Observed]
4. **My own queries disagree.** The SPL burst groups per account; the KQL burst groups per account and source IP. [Observed]
5. **Evidence quality varies.** D3's SPL has no result screenshot, D5 was never fired, D6 ran on synthetic rows. The status column says so instead of rounding up. [Observed]
6. **The largest blind spots are collection choices I made** (Event 10 off, 5 event IDs in Sentinel), not tool limits. [Interpretation]
7. **Converted selections reproduced known events exactly.** On stored Sentinel data the converted D1, D2, D3 and D4 queries returned the counts and the second-level timestamps recorded in P08 and P05 (for example 11:10:04.986 and 11:10:05.046). The one extra D1 row was traceable to my own RDP attempt in P08's timeline. [Observed]
8. **The D5 field exists.** `ParentProcessName` is filled on real 4688 events in Sentinel, which P05 had never checked. [Observed]

**Prediction (written 2026-12-10, before opening the Navigator; SHA-256 in [`prediction-hash.txt`](prediction-hash.txt)):** [`prediction.txt`](prediction.txt) says the **Command and Control** tactic will be completely empty, because the lab has no C2 server, no beaconing simulation and no network traffic dataset for C2, so no technique from that tactic is detected or tested. Confidence: fairly confident.
**Result: accurate.** No technique in the layer belongs to Command and Control, so that tactic is completely empty, as predicted. It is not the only one: **8 of 15 tactics are empty** (Reconnaissance, Resource Development, Defense Impairment, Lateral Movement, Collection, Command and Control, Exfiltration, Impact), so the prediction was correct but about one of eight empty columns. The reasons are in [`docs/tactic-check.md`](tactic-check.md). The check was computed from the official ATT&CK v20.1 data and then **confirmed in the Navigator** (`navigator/coverage.png`): the Command and Control column has no shaded cell. On screen only 13 columns appear, so 6 are visibly empty (Defense Impairment, Lateral Movement, Collection, Command and Control, Exfiltration, Impact); the other two empty tactics, Reconnaissance and Resource Development, are hidden by the platform filter.
**Independence note:** the prediction was written after the layer file was drafted, and after the gap analysis (which names network C2 as a blind spot) had been shown to the author. The prediction is therefore not fully blind. This is stated openly.

## 9. MITRE ATT&CK mapping

See 7.1 and the layer. Tested: T1110.001, T1110, T1078.003, T1098, T1098.007, T1136.001, T1566.002, T1566. Designed: T1059.001, T1059.003, T1569.002 (PsExec service install, event 7045, from P10 static analysis only), T1046. `T1098.007` (Additional Local or Domain Groups) exists in ATT&CK v20.1 and is not revoked, so D3 is tagged with both `T1098` and `T1098.007` and the layer shows both. `sigma check` on the MacBook, with internet and the tag validator on, accepted every tag (0 issues, section 7.2). [Observed]

## 10. Detection, response and use (context)

- A defender can load the layer in the Navigator and show a manager which techniques have a tested alert and which do not.
- `iocx` output is safe to paste into a ticket or a mail: URLs are `hxxp`, dots are `[.]`.
- Quick wins from the gaps: add event 4726 and 4733 to the Sentinel collection rule; add a targeted Sysmon Event 10 include rule for `lsass.exe`.

## 11. Limitations and troubleshooting

- Only the converted KQL for D1, D2, D3 and D4 was run on real (stored) Sentinel data, and D5 ran with no rows. The SPL conversions and D6 were never run. [Unverified]
- D3's SPL and D5's alert have no passing evidence; D6 is synthetic. A positive test of D5 on the Windows machine (open a document or browser, start a child shell, read the event) would move it to tested. I chose not to run it because I could not reach the Windows machine today, so D5 stays "designed". [Not done]
- The ATT&CK tags were validated by `sigma check` on the MacBook (0 issues). I do not know which ATT&CK version that tool loaded, so the version claim rests on a separate check of the layer against the official ATT&CK v20.1 data file.
- `iocx`: no IPv6; a bare `2.3.4.5` is still reported as an IP; domains ending in a file-extension name (`.py`, `.sh`, `.zip`) are dropped; encoded URLs (base64, HTML entities) are not decoded.
- Troubleshooting: `sigma check` failed on the MacBook with `ssl.SSLCertVerificationError: CERTIFICATE_VERIFY_FAILED` when it tried to download the MITRE data. Cause: Homebrew's Python 3.14 had no usable certificate list. Fix: `pip install certifi`, then `export SSL_CERT_FILE=$(python3 -c "import certifi; print(certifi.where())")` and run the check again. Certificate checking was not turned off. Also: newest sigma-cli (4.x) crashed against the Kusto plugin (`ImportError: SigmaTransformationError`), so use `"sigma-cli<4"`. D3 and D4 failed on Kusto with "Unable to determine table name" until a one-line pipeline set the table. A YAML line containing `: ` was read as a dictionary and crashed the validator; the text was reworded.

## 12. Lessons learned and summary

### 12.1 What I built
In this project, I created a detection engineering catalogue containing six detections, supported by seven Sigma rules. I also developed a MITRE ATT&CK coverage map, a gap analysis, and a Python utility called `iocx` for working with indicators of compromise (IOCs).

The `iocx` tool includes 22 tests. These tests help validate the tool's behaviour and make its output more reliable. I also documented the detection logic, its intended data sources, and the limitations of the available telemetry.

An important limitation is that I did not deploy the detections as live rules in a SIEM during this project; I only ran some of the converted queries against stored Sentinel data. The work demonstrates detection design and partial validation, not a fully deployed production detection system.

### 12.2 What was actually tested?
I separated the detections according to the evidence available rather than describing all of them as fully tested.

- Four of the six detections were tested using real laboratory data. Detection D3 was demonstrated in KQL only.
- Detection D6 was tested using synthetic data.
- Detection D5 was designed but not tested.

The Sigma rules pass `sigma check`, and `sigma-cli` converted them to SPL and KQL. I later ran the converted KQL for D1, D2, D3 and D4 on stored Sentinel data, where it returned the events I already knew about, and D5 ran with no rows. The SPL conversions and D6 were never run. Therefore, a rule that passes `sigma check` does not by itself prove that the converted query works correctly against real events; running it on data is what shows that.

This distinction is important because a detection can look correct on paper but still fail when it is deployed, when the expected fields are missing, or when the data format differs.

### 12.3 The biggest blind spot: telemetry coverage
The biggest weakness I identified is that detection logic depends on the availability and quality of telemetry. A detection cannot identify an event that the monitoring system never collects.

My Sentinel configuration collected only five Windows Security Event IDs. As a result, events such as 4726 (account deleted) and 4733 (member removed from a group) were not available through that collection configuration.

I also identified that Sysmon Event ID 10, which records process access activity, was disabled in my Sysmon configuration (Project 3). This creates a visibility gap for detections that depend on that type of evidence, such as credential theft from LSASS.

Another gap was **Defense Impairment** on the ATT&CK coverage map: the column is empty because I have no detection for it, for example for the audit log being cleared.

I also identified a monitoring problem: I have no alert that tells me when telemetry collection stops. In Project 5 the Sentinel connector showed "Connected" while no events arrived, and I only found this by running a `Heartbeat` query by hand. I found no alert rule for missing data in the Project 5 files. This means that missing events could be caused by a collection failure rather than by the absence of suspicious activity.

I labelled the Defense Impairment conclusion as a reasoned conclusion because I did not perform a dedicated test to prove that an attacker could clear the log unnoticed.

### 12.4 What I learned from converting Sigma rules
Converting Sigma rules helped me understand that detection logic is not automatically portable between SIEM platforms.

Sigma provides a common format for describing detection logic, but each SIEM has its own query language, field names, data structures, and implementation requirements.

For example, my Splunk searches use Spanish field names such as `Nombre_de_cuenta`, which Sigma does not know about. Sigma also cannot count events or describe a sequence, so the thresholds in D1 and D2 stayed in my SPL and KQL. One of my regexes (R3) had to be simplified because Sigma's validator rejects `\p{Cyrillic}`, so the portable version detects less than the one I tested.

I learned that checking a rule is only one part of the process. A proper validation process must also execute the query against the correct data, confirm that the expected events are returned, and check for false positives.

### 12.5 Prediction and comparison with results
Before opening the ATT&CK Navigator, I predicted that the Command and Control tactic would be empty because my laboratory was focused on endpoint events, SIEM detection logic, and local IOC automation. I did not include a Command and Control server, beaconing simulation, or dedicated C2 traffic dataset.

**Prediction result: accurate.** No technique in my layer belongs to Command and Control, and I confirmed this in the Navigator. But Command and Control was one of 8 empty tactics out of 15, so the prediction was right and still a weak test. The prediction was written after I had drafted the layer and seen the gap analysis, so it was not fully blind.

### 12.6 What I would do next
Add event IDs 4726 and 4733 to the Sentinel collection rule, write a detection for Security event 1102 (audit log cleared), and run a positive test of D5 on the Windows machine so it can move from designed to tested.

### 12.7 Interview line
"I built a detection catalogue with Sigma rules, an ATT&CK coverage map and a small IOC extraction tool, packaging detections from my earlier lab projects. Four of my six detections were tested on real lab data, one on synthetic rows and one is designed only, and the biggest blind spot I found is that my detections stop working silently when telemetry stops arriving: Sentinel collects only five event IDs and I have no Defense Impairment detection."

## 13. References

- Sigma rule specification: github.com/SigmaHQ/sigma-specification
- pySigma and sigma-cli documentation (sigmahq-pysigma.readthedocs.io)
- MITRE ATT&CK Enterprise matrix and the ATT&CK Navigator (mitre-attack.github.io)
- RFC 2045, section 6.7 (quoted-printable encoding)
- RFC 5737 (documentation IP ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
- Python `re`, `email` and `csv` module documentation
- My Projects 02, 03, 04, 05, 06, 08, 09 and 10 (cited by file in the catalogue and gap analysis)

*I cite these from memory; open each one before quoting it.*

## Appendix A: Differences from the brief

- D6 is two Sigma rules (D6a, D6b) because the tested KQL is three rules over two tables.
- D5 is **designed, not tested** and is yellow, not green, in the layer.
- The Navigator layer was **drafted by script**, checked against the ATT&CK v20.1 data, then imported into the Navigator and screenshotted by the author (`navigator/coverage.png`). It was not re-exported from the browser, so `coverage-layer.json` is the scripted file. The brief says to build it in the browser.
- The Sigma rules were drafted with AI assistance from the author's tested queries, then checked with `sigma check` and converted with `sigma-cli`; the author must be able to explain each rule. The brief says the author writes them.
- `iocx` was written with AI assistance and then tested; the author must be able to explain every regex (README walkthrough).
- Section 12 was written by the author and reviewed for accuracy with AI assistance; the corrections, section 12.6 and the interview line wording were added during that review.
- No sample was run; there is no real mail or malware in this project.
- Sentinel was used only to run read-only queries on stored data on 2026-12-10, with `vm-soc-lab01` deallocated. The brief allows this optional step.

## Appendix B: Full commands (text)

### B1. Setup, Sigma and the tool (MacBook)

```bash
python3 --version
python3 -m venv ~/p12venv && source ~/p12venv/bin/activate
pip install "sigma-cli<4" pysigma-backend-kusto pysigma-backend-splunk pytest
pip install certifi
export SSL_CERT_FILE=$(python3 -c "import certifi; print(certifi.where())")
sigma list pipelines
sigma check rules/
python3 -m pytest -v --no-header -p no:cacheprovider tools/iocx
python3 tools/iocx/iocx.py tools/iocx/samples/sample.txt -o tools/iocx/samples/sample_output.csv
```

### B2. Sigma conversions (all 14)

```bash
sigma convert -t splunk -p splunk_windows rules/D01-failed-logon-burst.yml
sigma convert -t splunk -p splunk_windows rules/D02-failures-then-success.yml
sigma convert -t splunk -p splunk_windows rules/D03-local-admin-group-add.yml
sigma convert -t splunk -p splunk_windows rules/D04-local-account-created.yml
sigma convert -t splunk -p splunk_windows rules/D05-shell-from-unusual-parent.yml
sigma convert -t splunk --without-pipeline rules/D06a-phish-app-portal-link.yml
sigma convert -t splunk --without-pipeline rules/D06b-phish-homoglyph-subject.yml
sigma convert -t kusto -p azure_monitor -p pipelines/kusto-securityevent.yml rules/D01-failed-logon-burst.yml
sigma convert -t kusto -p azure_monitor -p pipelines/kusto-securityevent.yml rules/D02-failures-then-success.yml
sigma convert -t kusto -p azure_monitor -p pipelines/kusto-securityevent.yml rules/D03-local-admin-group-add.yml
sigma convert -t kusto -p azure_monitor -p pipelines/kusto-securityevent.yml rules/D04-local-account-created.yml
sigma convert -t kusto -p azure_monitor -p pipelines/kusto-securityevent.yml rules/D05-shell-from-unusual-parent.yml
sigma convert -t kusto -p pipelines/kusto-emailurlinfo.yml rules/D06a-phish-app-portal-link.yml
sigma convert -t kusto -p pipelines/kusto-emailevents.yml rules/D06b-phish-homoglyph-subject.yml
```

### B3. Prediction hash (written before opening the Navigator)

```bash
sha256sum docs/prediction.txt > docs/prediction-hash.txt
```

### B4. KQL run in the Sentinel Logs blade on 2026-12-10 (stored data only)

S01 (time range: Custom):
```kql
SecurityEvent | summarize oldest = min(TimeGenerated), newest = max(TimeGenerated), events = count()
```

S02 (D1, time range: Custom; the same query gave the same rows with "Set in query"):
```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| where EventID == 4625
| summarize failures = count() by TargetUserName
| order by failures desc
```

S02b (the extra row; the version that also showed the source address is not kept, to avoid publishing a public IP):
```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| where EventID == 4625 and TargetUserName == "vm-soc-lab01"
| project TimeGenerated, TargetUserName, LogonType, SubStatus
```

S03 (D3):
```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| where EventID == 4732 and TargetSid =~ "S-1-5-32-544"
| project TimeGenerated, Computer, SubjectUserName, MemberSid
```

S04 (D4):
```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| where EventID == 4720
| project TimeGenerated, TargetUserName, TargetSid, SubjectUserName
```

S05 (D5 field check):
```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| where EventID == 4688
| summarize events = count() by ParentProcessName
| top 10 by events
```

S07 (D2, Sigma's converted condition with a time filter; the `summarize` lines only make the result readable):
```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| where EventID in~ ("4625", "4624")
| summarize events = count() by EventID
| order by EventID asc
```

S06 (D5, Sigma's converted condition with a time filter):
```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| where (NewProcessName endswith "\\cmd.exe" or NewProcessName endswith "\\powershell.exe" or NewProcessName endswith "\\pwsh.exe") and (ParentProcessName endswith "\\winword.exe" or ParentProcessName endswith "\\excel.exe" or ParentProcessName endswith "\\powerpnt.exe" or ParentProcessName endswith "\\outlook.exe" or ParentProcessName endswith "\\wscript.exe" or ParentProcessName endswith "\\cscript.exe" or ParentProcessName endswith "\\mshta.exe" or ParentProcessName endswith "\\chrome.exe" or ParentProcessName endswith "\\msedge.exe" or ParentProcessName endswith "\\firefox.exe")
```

## Appendix C: The tool README (`tools/iocx/README.md`)

## iocx - IOC extractor

Reads a text or `.eml` file and writes a **defanged, de-duplicated CSV** of indicators of compromise (IOCs). It builds on the Project 09 lessons: analysts paste *defanged* indicators, and mail clients break long URLs across lines.

```
read -> undo quoted-printable breaks -> refang -> extract -> de-duplicate -> defang -> CSV
```

Standard library only. It makes **no network calls** and needs **no API key**. (If a VirusTotal lookup is ever added, the key must come from an environment variable, never from the code.)

### Use

```bash
python3 -m pytest -v tools/iocx
python3 tools/iocx/iocx.py tools/iocx/samples/sample.txt -o tools/iocx/samples/sample_output.csv
python3 tools/iocx/iocx.py suspicious.eml            # prints the CSV to the screen
```

Output columns: `type`, `ioc_defanged`. Types: `url`, `domain`, `ipv4`, `email`, `md5`, `sha1`, `sha256`.

### Design decisions (where regexes fail)

| Problem | Decision | Test |
|---|---|---|
| `999.1.1.1` is not an IP | Each octet must be 0-255; rejected | `test_ipv4_range_999_rejected` |
| `Version 2.3.4.5` looks like an IP | If `v`, `ver`, `version`, `build`, `rev` or `release` comes right before it, it is **not** an IP | `test_ipv4_version_string_with_keyword_rejected` |
| A bare `2.3.4.5` with no keyword | **Still reported.** It cannot be told apart from an IP without context. This is a known false positive. | `test_ipv4_bare_version_is_still_taken_documented_limit` |
| `1.2.3.4.5` | Not an IP (five groups) | `test_ipv4_five_groups_is_not_an_ip` |
| Leading zeros (`01.2.3.4`) | Rejected (ambiguous, often a version or date) | covered by the octet pattern |
| A SHA-256 contains a 32-hex and a 40-hex run | Hash patterns may not touch another hex character, so each length matches only an exact-length run | `test_sha256_not_md5_or_sha1`, `test_odd_length_hex_ignored` |
| `report.txt`, `run.py` look like domains | A small list of file extensions is ignored. **Limit:** a real domain ending in one of them (for example `.py`, `.sh`, `.zip`) is dropped. | `test_file_names_are_not_domains` |
| Same IOC live and defanged, or in different case | Everything is refanged first; scheme, host and e-mail are lower-cased; duplicates removed | `test_dedup_*` |
| Quoted-printable breaks | `=` + newline is removed, `=3D` becomes `=`. Other `=XX` codes are left alone on purpose. For `.eml` files the `email` library decodes everything properly. | `test_qp_*`, `test_eml_file_is_decoded` |
| SHA-512 (128 hex) | Out of scope; must not be cut into smaller hashes | `test_odd_length_hex_ignored` |

Not handled: IPv6, base64-encoded or HTML-entity-encoded URLs, URLs inside attachments, internationalised (non-ASCII) domains, and Unicode look-alike characters. Hash length alone does not prove the hash type (a 32-hex string could be something other than MD5).

### Regex walkthrough (be ready to explain any one)

**IPv4** `(?<![\w.])(?:OCTET\.){3}OCTET(?![\w]|\.\d)` where `OCTET = 25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d`
- `OCTET` is a number from 0 to 255, tried in this order: 250-255, 200-249, 100-199, then 0-99 (`[1-9]?\d` = an optional non-zero digit and then a digit, which forbids a leading zero).
- `(?:OCTET\.){3}OCTET` is three octets each followed by a dot, then a fourth: `a.b.c.d`.
- `(?<![\w.])` (negative lookbehind): the match may not start right after a letter, digit, underscore or dot. This stops it from matching the tail of `1.2.3.4.5` or `abc1.2.3.4`.
- `(?![\w]|\.\d)` (negative lookahead): it may not be followed by a word character or by `.digit`. A full stop at the end of a sentence (`...10.`) is allowed.

**URL** `\b(?:https?|ftp)://[^\s<>"'`\\^{}|]+`, case-insensitive
- Scheme, then `://`, then one or more characters that are not whitespace and not characters that cannot appear in a URL. Trailing `. , ; : ! ?` and an unmatched `)` are trimmed afterwards by `_clean_url`, because they usually belong to the sentence.

**E-mail** `\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b`
- Local part, `@`, a first label, any number of extra labels, and a final letters-only label of 2+ characters.

**Domain** `\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b`
- One or more labels (1-63 characters, no hyphen at either end) each followed by a dot, then a **letters-only** last label. Letters-only is what rejects `1.2.3` and `192.0.2.10`.

**Hashes** `(?<![0-9A-Fa-f])[0-9A-Fa-f]{N}(?![0-9A-Fa-f])` for N = 32, 40, 64
- Exactly N hex characters with no hex character immediately before or after. A 64-character string therefore cannot also yield a 32 or 40 match.

**Refang**
- `hxxp(s)` becomes `http(s)` only when followed by `://`, `[:]` or `[://]`, so the word is not changed elsewhere.
- `[.]`, `(.)`, `{.}`, `[dot]` become `.`; `[@]`, `[at]` become `@`.

### Files

- `iocx.py` - `extract(text)`, `defang(type, value)`, `write_csv(rows, path)`, `read_input(path)`
- `test_iocx.py` - 22 pytest tests
- `samples/sample.txt` - synthetic input (reserved documentation ranges and `example.*` names only)
- `samples/sample_output.csv` - its output
