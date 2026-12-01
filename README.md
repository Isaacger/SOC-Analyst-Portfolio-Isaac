# Cybersecurity Portfolio: SOC Analyst

Hands on projects from my home lab, built to show the practical skills of a Junior SOC / Security Analyst: collecting endpoint telemetry, investigating events, building detections, and documenting findings so another analyst can reproduce them.

Every project includes the commands I ran, the evidence I collected, what the evidence proves (and what it doesn't), and the problems I hit along the way.

## Projects

| # | Project | Focus | Status |
|---|---|---|---|
| 01 | [Windows Endpoint Telemetry and SIEM Integration](01-windows-endpoint-telemetry/) | Sysmon, Windows audit policy, Splunk Universal Forwarder, end-to-end log validation | ✅ Complete |
| 02 | [Windows Security Event Investigation](02-windows-security-investigation/) | Account lifecycle and logon investigation, failed-logon triage, UTC timeline in PowerShell and Splunk | ✅ Complete |
| 03 | [Sysmon Endpoint Monitoring: From Noise to Signal](03-sysmon-endpoint-monitoring/) | Curated Sysmon config, 99% less noise, process/network/file/DNS visibility proven | ✅ Complete |
| 04 | [Windows Security Investigation with Splunk](04-splunk-investigation/) | SPL hunting across Security and Sysmon events, a validated failed-logon alert, dashboard | ✅ Complete |
| 05 | [Sentinel Azure SOC Investigation](05-sentinel-azure-soc-investigation/) | KQL hunting, analytics rules, incident triage, detection tuning | ✅ Complete |
| 06 | [Network Reconnaissance and Defensive Visibility](06-network-reconnaissance/) | Nmap discovery and service enumeration in an isolated lab, plus the scan footprint in Sysmon and auth.log | ✅ Complete |
| 07 | Wireshark Traffic Investigation | DNS, TCP, HTTP analysis | 🚧 Coming soon |
| 08 | Brute Force Detection Engineering | Failed-logon detections in SPL and KQL, thresholds | 🚧 Coming soon |
| 09 | Phishing Investigation | Headers, URLs, IOCs, verdict | 🚧 Coming soon |
| 10 | Malware Static Analysis | Hashes, strings, imports (safe samples only) | 🚧 Coming soon |
| 11 | Vulnerability Assessment | Scanning an isolated vulnerable target, prioritised findings | 🚧 Coming soon |
| 12 | MITRE Detection Mapping and SOC Automation | ATT&CK-mapped detections, Python/PowerShell tooling | 🚧 Coming soon |

## Practice labs

Guided exercises from SOC training platforms (mainly LetsDefend) are in [practice/](practice/). They are kept separate from the numbered projects above, which I built and evidenced in my own lab.

## Lab

| Role | System |
|---|---|
| Windows endpoint | Lenovo laptop, Windows 10, Sysmon, Microsoft Defender |
| Analyst workstation | MacBook Pro, macOS |
| SIEM | Splunk Cloud; Microsoft Sentinel planned for Project 05 |

## Ground rules

- All testing is done only on devices and accounts I own.
- No vulnerable target is ever exposed to the internet.
- Published evidence is sanitised: no usernames, hostnames, email addresses, SIDs, full IP addresses or credentials.

---

© 2026 Isaac De Arco.  All rights reserved. You are welcome to read this work; please ask before reusing or republishing any part of it.
GRacIaS! :)
