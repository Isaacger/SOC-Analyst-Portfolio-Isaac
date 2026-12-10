# 12 - Detection engineering and automation

Packages the detections from Projects 02-09 into a **catalogue with Sigma rules**, an **ATT&CK Navigator coverage map**, a **gap analysis**, and a small **IOC extractor with tests**. No SIEM rule was deployed and no VM was started; every detection cites the earlier project and screenshot that tested it, and on 2026-12-10 I also ran four of the converted queries as read-only checks on data already stored in Sentinel.

| | |
|---|---|
| Detections | 6 (7 Sigma rules): 4 tested on lab data, 1 on synthetic rows, 1 designed only |
| Techniques mapped | 12 (8 green, 4 yellow); 8 of 15 tactics empty, including Command and Control (predicted) |
| Blind spots | 6, each traced to the project that showed it |
| Tool | `iocx`: 22 pytest tests |

## Read first
- [Report](docs/report.md) - the full write-up
- [Detection catalogue](catalogue/detection-catalogue.md) - queries as tested, Sigma, conversions, comparison
- [Gap analysis](docs/gap-analysis.md) and [tactic check](docs/tactic-check.md) (prediction vs result)
- [Navigator layer](navigator/coverage-layer.json) (import it at mitre-attack.github.io/attack-navigator)
- [IOC tool](tools/iocx/README.md)

## Layout
```
rules/           Sigma rules D01-D06, tested/ (queries copied unchanged), converted/
pipelines/       3 small pipelines that set the Kusto table name
catalogue/       detection-catalogue.md
navigator/       coverage-layer.json, coverage.png, coverage-scrolled.png
tools/iocx/      iocx.py, test_iocx.py, samples/, README.md
docs/            report.md, gap-analysis.md, prediction.txt
commands/        sigma-commands.sh
screenshots/     evidence copied from projects 04, 05, 08, 09, plus the pytest run
```

## Interview line
"I built a detection catalogue with Sigma rules, an ATT&CK coverage map and a small IOC extraction tool, packaging detections from my earlier lab projects. Four of my six detections were tested on real lab data, one on synthetic rows and one is designed only, and the biggest blind spot I found is that my detections stop working silently when telemetry stops arriving."

## Honest limits
The Sigma rules pass `sigma check`. The converted KQL for D1, D2, D3 and D4 was run on stored Sentinel data and returned the known events; D5 ran with no rows; the SPL conversions and D6 were never run. D6 ran on synthetic rows. D5 was never fired. D3's SPL has no result screenshot. See the report, sections 7.1 and 11.
