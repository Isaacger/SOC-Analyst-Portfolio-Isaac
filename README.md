# Isaac De Arco — SOC Analyst Portfolio

![Role](https://img.shields.io/badge/role-Junior%20SOC%20Analyst%20%2F%20Blue%20Team-1F6FEB)
![SIEM](https://img.shields.io/badge/SIEM-Splunk%20%C2%B7%20Microsoft%20Sentinel-65A637)
![Projects](https://img.shields.io/badge/projects-12%20complete-2E7D32)
![Practice](https://img.shields.io/badge/LetsDefend-2%20alerts-6E40C9)

Hands-on projects from my own home lab. They show the day-to-day skills of a SOC analyst: collecting endpoint telemetry, investigating Windows events, reading network traffic, analysing phishing emails, writing detections in **SPL** and **KQL**, testing and tuning them, and documenting findings so another analyst can reproduce them.

Every project includes the commands I ran, the evidence I collected, **what the evidence proves and what it doesn't**, and the problems I hit along the way.

[LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · [Projects](#projects) · [Highlights](#highlights) · [Practice labs](#practice-labs) · [Skills](#skills-and-tools)

---

## Highlights

| | Story | Project |
|---|---|---|
| 🔁 | **Found a flaw in my own detection, fixed it, and proved the fix didn't fully work.** Diagnosed why and fixed it again: 2 incidents per attack → 3 → **1**. | [05 · Sentinel](05-sentinel-azure-soc-investigation/) |
| 🛑 | **My monitoring tool was silently blocking every executable on the machine.** Traced it to Sysmon Event 27 in the same second and fixed it with one setting. | [01 · Telemetry](01-windows-endpoint-telemetry/) |
| 📉 | **Cut Sysmon noise by 99% per hour** and proved process, network, file and DNS visibility survived, with config hashes matching what ran. | [03 · Sysmon](03-sysmon-endpoint-monitoring/) |
| 🧬 | **Proved a YARA rule describes one tool, not a vendor.** Analysed PsExec, a signed admin tool attackers abuse, without running it. The rule matches it and not `sigcheck64.exe` from the same vendor. DIE's "packer" warning turned out to be an embedded service, not packing. | [10 · Static analysis](10-malware-static-analysis/) |
| 🛡️ | **The most dangerous finding had no CVE, so no score.** A root shell on port 1524 sat at the bottom of any CVSS-sorted list. I ranked by exploitability and exposure, closed it, and proved the fix from the network (port closed) and the host (nothing listening). | [11 · Vulnerability assessment](11-vulnerability-assessment/) |
| 🗺️ | **Predicted the one empty ATT&CK tactic, then checked it against the official data.** Command and Control was empty as I expected, but seven other tactics were empty too. Converted Sigma rules, run on stored Sentinel data, returned the known events to the second. | [12 · Detection engineering](12-detection-engineering-and-automation/) |
| 📏 | **Measured before setting a threshold.** Baseline was 0 failed logons per 10 minutes, so I alert at 5, half of the lockout limit. 4 controlled tests behaved as predicted, and real data surfaced a genuine false positive. | [08 · Brute force](08-brute-force-detection/) |
| 🎣 | **Every check said the email was safe; it was phishing.** SPF, DKIM and DMARC passed and 0/93 vendors flagged the link. Found 182 hidden Cyrillic letters and 393 invisible characters and wrote KQL that catches it. | [09 · Phishing](09-phishing-investigation/) |
| 📡 | **My scans were isolated, but their DNS lookups weren't.** Found the leak in Sysmon and fixed it in the rules of engagement. | [06 · Recon](06-network-reconnaissance/) |

## Projects

| # | Project | What I did | Tools | Status |
|---|---|---|---|---|
| 01 | [Windows Endpoint Telemetry into Splunk Cloud](01-windows-endpoint-telemetry/) | Built and validated an endpoint-to-SIEM pipeline; proved events arrive unchanged; fixed a self-blocking Sysmon config | Windows auditing · Sysmon · Splunk UF | ✅ Complete |
| 02 | [Windows Security Event Investigation](02-windows-security-investigation/) | Rebuilt an admin account's life from creation to deletion in one UTC timeline; separated typos from password guessing by SubStatus | PowerShell · Splunk · Event XML | ✅ Complete |
| 03 | [Sysmon Endpoint Monitoring: From Noise to Signal](03-sysmon-endpoint-monitoring/) | Curated a Sysmon config: 99% less noise, visibility proven by tests and a GUID process tree | Sysmon · Splunk | ✅ Complete |
| 04 | [Windows Security Investigation with Splunk](04-splunk-investigation/) | 7 SPL hunting searches, a scheduled failed-logon alert validated with a controlled test, dashboard | Splunk SPL · Sysmon | ✅ Complete |
| 05 | [Sentinel Azure SOC Investigation](05-sentinel-azure-soc-investigation/) | Azure telemetry pipeline, KQL hunting, brute-force and persistence detections tested and tuned | Microsoft Sentinel · KQL · Azure | ✅ Complete |
| 06 | [Network Reconnaissance and Defensive Visibility](06-network-reconnaissance/) | Scoped Nmap recon of an isolated lab, then traced every scan's footprint in Sysmon and `auth.log` | Nmap · VirtualBox · Sysmon | ✅ Complete |
| 07 | [Wireshark Traffic Investigation](07-wireshark-traffic-analysis/) | Read the TCP handshake, DNS, HTTP vs HTTPS and an Nmap SYN scan packet by packet, then matched them to Sysmon on the endpoint | Wireshark · Nmap · Sysmon | ✅ Complete |
| 08 | [Brute Force Detection Engineering](08-brute-force-detection/) | Set a threshold from a measured baseline, built burst and fails-then-success detections in SPL and KQL, and tested them with 4 controlled cases | Splunk SPL · Sentinel KQL | ✅ Complete |
| 09 | [Phishing Investigation: When Every Check Passes](09-phishing-investigation/) | Proved a Ledger lure malicious although SPF, DKIM and DMARC passed and VirusTotal showed 0/93; wrote 3 KQL detections and tested them in Sentinel | Email headers · KQL · Defender XDR | ✅ Complete |
| 10 | [Malware Static Analysis: A Trusted Tool Attackers Abuse](10-malware-static-analysis/) | Analysed PsExec without running it: header, entropy, imports, strings, signature. Wrote a YARA rule from my own strings and proved it doesn't fire on another tool from the same vendor | PEStudio · Detect It Easy · YARA · Sysinternals | ✅ Complete |
| 11 | [Vulnerability Assessment: The Worst Risk Had No CVE](11-vulnerability-assessment/) | Scanned an isolated target within signed rules, researched 8 CVEs on NVD and CISA KEV, ranked findings beyond CVSS, closed a root shell with no CVE and proved the fix from the network and the host | Nmap NSE · NVD · CISA KEV · VirtualBox | ✅ Complete |
| 12 | [Detection Engineering: What My Lab Can and Can't See](12-detection-engineering-and-automation/) | Wrote 6 detections as Sigma rules, converted them to SPL and KQL, ran four of them on stored Sentinel data, mapped coverage on ATT&CK with a gap analysis, and built an IOC extractor with 22 tests | Sigma · KQL · ATT&CK Navigator · Python · pytest | ✅ Complete |

## How each project is organised

Every project follows the same layout, so you can find things quickly:

| Section | What you'll find |
|---|---|
| **README** | The story in two minutes: diagram, results at a glance, what went wrong and what I learned, MITRE mapping, limitations |
| **`docs/report.md`** | The full write-up: scope, method, evidence, analysis, troubleshooting |
| **`docs/evidence-register.md`** | Every screenshot, numbered `E01…` in lab order, with what it proves |
| **Queries and commands** | SPL, KQL and PowerShell exactly as run, each with its purpose and false positives |
| **Evidence labels** | Conclusions are marked *Observed*, *Confirmed*, *Interpretation*, *Hypothesis* or *Unknown* |

## Practice labs

Guided alert investigations from LetsDefend, kept separate from the projects above, which I built and evidenced in my own lab.

| Alert | Topic | Verdict |
|---|---|---|
| [SOC282 – Phishing Alert – Deceptive Mail Detected](practice/letsdefend/SOC282-phishing-deceptive-mail/) | Phishing link → malware execution, containment, Level 2 hand-off | True Positive |
| [SOC176 – RDP Brute Force Detected](practice/letsdefend/SOC176-rdp-brute-force/) | External RDP brute force followed by a successful logon | True Positive |

## Skills and tools

| Area | Skills |
|---|---|
| **SIEM** | Splunk Cloud (SPL, scheduled alerts, dashboards, Universal Forwarder) · Microsoft Sentinel (KQL, analytics rules, entity mapping, incidents) |
| **Endpoint telemetry** | Windows Security auditing (4624, 4625, 4688, 4720, 4732, 4776 and more) · Sysmon configuration and tuning |
| **Detection engineering** | Writing, testing and tuning detections · false-positive analysis · MITRE ATT&CK mapping · Sigma rules converted to SPL and KQL · ATT&CK Navigator coverage and gap analysis · Python IOC extraction with pytest |
| **Vulnerability assessment** | Scoped Nmap NSE scanning (no `dos`, no `external`) · matching CVEs to detected versions on NVD · CISA KEV checks with a positive control · prioritising by exploitability and exposure, not CVSS alone · fixing one finding and retesting from network and host views |
| **Malware analysis (static)** | PE header and entropy · imports and strings · Authenticode and reputation checks · YARA rules with negative controls · analysing without executing |
| **Email analysis** | Header forensics (Received chain, SPF, DKIM, DMARC alignment) · MIME and quoted-printable decoding · homoglyph and zero-width detection · IOC defanging |
| **Investigation** | Timeline building · cross-source correlation · clock normalisation · evidence handling and sanitisation |
| **Network** | Wireshark packet analysis (TCP, DNS, HTTP, TLS) · Nmap discovery and service enumeration · scoping and rules of engagement · lab isolation |
| **Cloud and scripting** | Azure (Log Analytics, Monitor Agent, DCR, Run Command) · PowerShell · Azure CLI |

## Lab

| Role | System |
|---|---|
| Windows endpoint | Lenovo laptop, Windows 10, Sysmon, Microsoft Defender |
| Analyst workstation | MacBook Pro, macOS |
| SIEM | Splunk Cloud (Projects 01–04, 08) · Microsoft Sentinel on Azure (Projects 05, 08, 09, 12) |
| Static-analysis workstation | Lenovo laptop, Windows 10, PEStudio, Detect It Easy, YARA, Sysinternals (Project 10) |
| Isolated network lab | VirtualBox host-only network with Metasploitable 2 (Projects 06, 07, 11) |

## Ground rules

- All testing is done only on devices and accounts I own, or on training platforms built for it.
- No vulnerable target is ever exposed to the internet.
- Published evidence is sanitised: no usernames, hostnames, email addresses, SIDs, real IP addresses or credentials.

---

**Isaac De Arco** · Junior SOC Analyst / Blue Team · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo)

© 2026 Isaac De Arco. All rights reserved. You're welcome to read this work; please ask before reusing or republishing any part of it.
