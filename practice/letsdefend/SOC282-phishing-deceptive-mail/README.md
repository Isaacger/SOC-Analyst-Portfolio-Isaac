[← Practice labs](../../README.md) · [Portfolio](../../../README.md)

# LetsDefend SOC282 — Phishing Alert: Deceptive Mail Detected

**Phishing-led malware execution: triage, containment and escalation**

| Field | Value |
|---|---|
| **Platform** | LetsDefend (guided SIEM alert) |
| **Alert** | SOC282 – Phishing Alert – Deceptive Mail Detected · Event ID 257 |
| **Date completed** | 2026-11-13 |
| **Role** | Security Analyst (Level 1) |
| **Difficulty** | Medium |
| **Tools used** | LetsDefend SIEM, Email Security, Log Management, Endpoint Security, VirusTotal, URLScan, ANY.RUN |
| **Verdict** | ✅ **True Positive**: phishing email led to malware download and execution |
| **Status** | ✅ **Closed**: contained at Level 1; in-depth malware analysis handed to Level 2 (see [§8](#8-escalation-and-scope)) |

---

## 1. Summary

An Exchange alert flagged an email titled **"Free Coffee Voucher"** from `free@coffeeshooop.com` to `Felix@letsdefend.io`. The email contained a link to a ZIP archive hosted on Amazon S3, and threat intelligence identified `Free_coffee.zip` as malicious.

The email gateway had **allowed** the message. Endpoint logs showed that Felix's host opened the link, downloaded the archive and **executed the malware**, then made outbound connections to infrastructure flagged as malicious.

I deleted the email from the mailbox, contained the endpoint, collected the indicators, and prepared a hand-off for the in-depth malware analysis.

## 2. Alert details

| Field | Value |
|---|---|
| Event time | 2024-05-13 09:22:00 (UTC+3) |
| Severity | Medium |
| SMTP source IP | `103.80.134.63` |
| Sender → recipient | `free@coffeeshooop.com` → `Felix@letsdefend.io` |
| Subject | Free Coffee Voucher |
| Device action | **Allowed** (delivered) |
| Affected host | `172.16.20.151`, as reported in the event notes |
| MITRE ATT&CK tags on the alert | T1566, T1566.002, T1204, T1059 |

![SOC282 alert details](screenshots/02_alert-details.png)

## 3. Investigation steps

| # | Step | Finding |
|---|---|---|
| 1 | **Triage** the alert and open a case | Ticket and case created 2026-11-13 14:55 ([01](screenshots/01_ticket-created.png), [03](screenshots/03_case-created.png)) |
| 2 | **Parse the email** (playbook) | Sender, recipient, SMTP IP and subject collected; embedded link found ([04](screenshots/04_playbook-parse-email.png)) |
| 3 | **Analyse the link and file** | `hxxps://files-ld[.]s3[.]us-east-2[.]amazonaws[.]com/free-coffee.zip` → `Free_coffee.zip` flagged **malicious** by VirusTotal and ANY.RUN |
| 4 | **Check delivery** | Device action `Allowed`: the email reached the mailbox |
| 5 | **Contain the email** | Deleted from Felix's mailbox |
| 6 | **Check user interaction** (Log Management, Processes) | Host accessed the URL → downloaded the ZIP → **executed the malware** |
| 7 | **Collect indicators** | Malware SHA256 recorded; outbound connections to infrastructure flagged as malicious, located in the United States |
| 8 | **Contain the endpoint** | Host contained in LetsDefend Endpoint Security |

## 4. Indicators of compromise

| Type | Indicator (defanged) | Role |
|---|---|---|
| Email | `free[@]coffeeshooop[.]com` | Phishing sender |
| Domain | `coffeeshooop[.]com` | Look-alike sender domain ("shooop") |
| IP | `103.80.134[.]63` | SMTP source of the email |
| URL | `hxxps://files-ld[.]s3[.]us-east-2[.]amazonaws[.]com/free-coffee.zip` | Malicious download link |
| File | `Free_coffee[.]zip` | Malicious archive |
| SHA256 | `CD903AD2211CF7D166646D75E57FB866000F4A3B870B5EC759929BE2FD81D334` | Malware file hash |
| Host | `172.16.20.151` | Affected endpoint (from the event notes) |

**Not recorded:** the outbound destination IP that was flagged as possible C2. I identified it during the investigation but didn't write it down. It is a **different** indicator from the SMTP source IP above, and the two must not be mixed up.

## 5. Timeline

All times are UTC+3 (LetsDefend).

| Order | Event | Source |
|---|---|---|
| 1 | Alert raised, Event ID 257 (2024-05-13 09:22) | SIEM |
| 2 | Email parsed; malicious link found | Email Security |
| 3 | `Free_coffee.zip` confirmed malicious | VirusTotal, ANY.RUN |
| 4 | Delivery confirmed (`Allowed`) | Alert details |
| 5 | Email deleted from the mailbox | Email Security |
| 6 | Host accessed the URL, downloaded and executed the file | Log Management, Processes |
| 7 | Hash and outbound destination collected | Endpoint, network logs |
| 8 | Endpoint contained | Endpoint Security |

The order of the steps is established. The individual timestamps for steps 2–8 were not recorded.

## 6. Analysis

- **Email layer:** a look-alike domain, a "free voucher" lure and a direct download link. The gateway still delivered it, so *Allowed* did not mean *safe*.
- **Endpoint layer:** the user opened the link and ran the file. That turns a suspicious email into an **endpoint compromise**, so the host has to be treated as infected, not just exposed.
- **Network layer:** outbound connections to infrastructure that threat intelligence flags as malicious suggest command-and-control. IP reputation alone doesn't *prove* C2. That needs the process behind the connection and its traffic pattern.

## 7. MITRE ATT&CK

| Technique | Name | Evidence |
|---|---|---|
| T1566.002 | Phishing: Spearphishing Link | Link to the malicious ZIP in the email |
| T1204 | User Execution | Host downloaded and executed the file |
| T1059 | Command and Scripting Interpreter | Tagged on the alert by LetsDefend; **not independently observed** |

## 8. Escalation and scope

This case was handled as a **Level 1 alert**: triage, verdict, containment and indicator collection. Those are complete.

Working out exactly what the malware does is a separate task for Level 2 or a malware analyst, done in an isolated sandbox. This is the hand-off I would pass to Level 2:

| Question for Level 2 | Why |
|---|---|
| What payload is inside the ZIP, and what is its SHA256? | The recorded hash identifies the sample; the extracted payload may differ |
| Which process made the outbound connection? Is the traffic periodic (beaconing)? | Confirms or rules out C2, beyond IP reputation |
| Any persistence (registry Run keys, scheduled tasks, services)? | Decides whether containment is enough or a rebuild is needed |
| Did other users receive the same email or reach the same URL? | Scope of the incident |
| Were credentials exposed on the host? | Whether password resets are needed |

## 9. Recommendations

- Rewrite or block links at time of click, and inspect archives from cloud-storage links.
- Alert when an email delivery is followed by a download and then a new process on the same host.
- Detect new processes making outbound connections shortly after a download.
- Block the collected indicators (sender domain, URL, hash).
- Add look-alike domain detection for common brand and promotional lures.

## 10. Lessons learned

1. A delivered (*Allowed*) email is not a safe email.
2. Correlating the email with endpoint logs is what shows whether the user actually interacted with it.
3. Execution changes the case from "phishing email" to "endpoint incident".
4. Record **every** indicator when you see it. The C2 IP I didn't write down is now a gap in this report.
5. Map MITRE techniques to what you observed, not just to what the alert is tagged with.
6. Know where Level 1 ends: contain, document and hand over a clear set of questions.

## Evidence

| # | Screenshot | Shows |
|---|---|---|
| 01 | [01_ticket-created.png](screenshots/01_ticket-created.png) | Alert taken into the investigation channel; ticket created |
| 02 | [02_alert-details.png](screenshots/02_alert-details.png) | Alert fields: SMTP IP, device action, sender, recipient, MITRE tags |
| 03 | [03_case-created.png](screenshots/03_case-created.png) | Case opened 2026-11-13 14:55:23 |
| 04 | [04_playbook-parse-email.png](screenshots/04_playbook-parse-email.png) | Playbook step 1: parse the email |

The later steps (threat intelligence results, log entries, containment) were completed in the platform but not captured as screenshots.

## References

- [MITRE ATT&CK T1566.002 – Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/)
- [MITRE ATT&CK T1204 – User Execution](https://attack.mitre.org/techniques/T1204/)
- [VirusTotal](https://www.virustotal.com/) · [ANY.RUN](https://any.run/) · [URLScan](https://urlscan.io/)

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team
