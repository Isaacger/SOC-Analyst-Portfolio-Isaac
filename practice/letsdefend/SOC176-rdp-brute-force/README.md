[← Practice labs](../../README.md) · [Portfolio](../../../README.md)

# LetsDefend SOC176 — RDP Brute Force Detected

**External RDP brute force that ended in a successful logon: triage, scoping and response plan**

| Field | Value |
|---|---|
| **Platform** | LetsDefend (guided SIEM alert) |
| **Alert** | SOC176 – RDP Brute Force Detected · Event ID 234 |
| **Date completed** | 2026-11-15 |
| **Role** | Security Analyst (Level 1) |
| **Difficulty** | Medium |
| **Tools used** | LetsDefend SIEM, Log Management, VirusTotal, APNIC WHOIS |
| **Verdict** | ✅ **True Positive**: failed RDP logons followed by a successful logon from the same external IP |
| **Status** | ✅ **Closed**: alert triaged; containment recommended for Level 2 (see [§8](#8-response)) |

---

## 1. Summary

LetsDefend raised an RDP brute-force alert for the internal host **Matthew** (`172.16.17.148`), targeted from the external IP **`218.92.0.56`** on TCP 3389.

Correlating the firewall logs with Windows Security events showed:
- failed logons (4625) against `Matthew` and `sysadmin`
- then a **successful RemoteInteractive logon (4624, type 10)** as `Matthew`

A successful logon after failures from the same source matches the playbook's definition of a successful brute force, so the verdict is **True Positive**. No other internal hosts were targeted in the logs examined.

## 2. Alert details

| Field | Value |
|---|---|
| Event time | 2024-03-07 11:44:00 (UTC+3) |
| Severity | Medium |
| Source IP | `218.92.0.56` (external) |
| Destination | `172.16.17.148` (host `Matthew`), TCP 3389 (RDP) |
| Firewall action | Allowed |
| Trigger reason | Login failure from a single source with different non-existing accounts |
| MITRE ATT&CK tags on the alert | T1078, T1078.002, T1059, T1059.003, T1110, T1087 |

![SOC176 alert details](screenshots/01_alert-details.png)

## 3. Investigation steps

| # | Step | Finding | Evidence |
|---|---|---|---|
| 1 | **Classify the source IP** | `218.92.0.56` is public. APNIC WHOIS: CHINANET Jiangsu, China Telecom, AS4134 | [09](screenshots/09_apnic-whois.png) |
| 2 | **Check reputation** | VirusTotal: **7 of 92** vendors flagged the IP as malicious; community tag "SSH bruteforce attackers" | [08](screenshots/08_virustotal-reputation.png) |
| 3 | **Review traffic** | Repeated RDP connections from `218.92.0.56` to `172.16.17.148:3389`, firewall action *Allowed*, clustered within one minute (10:44, as displayed) | [03](screenshots/03_firewall-logs.png) |
| 4 | **Check failed logons (4625)** | `Matthew`: `0xC000006A`, user exists and the password is wrong. `sysadmin`: `0xC000006D`, unknown user name or bad password | [05](screenshots/05_raw-log-4625-matthew.png), [06](screenshots/06_raw-log-4625-sysadmin.png) |
| 5 | **Check for success (4624)** | **Successful logon as `Matthew` from `218.92.0.56`, logon type 10 (RemoteInteractive = RDP)** | [02](screenshots/02_raw-log-4624-success.png), [04](screenshots/04_raw-log-4624-logon-type-10.png), [07](screenshots/07_4624-search.png) |
| 6 | **Scope** | The source IP touched one internal host. No successful logons to other systems in the logs examined | [03](screenshots/03_firewall-logs.png), [07](screenshots/07_4624-search.png) |

## 4. Indicators

| Type | Indicator (defanged) | Role |
|---|---|---|
| IP | `218.92.0[.]56` | External attack source (AS4134, China) |
| IP | `172.16.17[.]148` | Targeted internal host |
| Host | `Matthew` | Compromised workstation |
| Account | `Matthew` | Account that logged in successfully |
| Account | `sysadmin` | Also targeted; logon failed |
| Port | TCP 3389 | RDP, exposed to the internet |

No file hashes, domains or URLs were involved.

## 5. Timeline

LetsDefend shows the log entries on 2024-03-07 between 10:44:00 and 10:44:59. The alert itself is stamped 11:44:00 UTC+3. The individual event timestamps were not recorded separately.

| Order | Event | Source |
|---|---|---|
| 1 | Repeated RDP connections from `218.92.0.56` to `172.16.17.148:3389` | Firewall |
| 2 | Failed logons for `Matthew` (`0xC000006A`) and `sysadmin` (`0xC000006D`) | Windows 4625 |
| 3 | **Successful RDP logon as `Matthew`** (type 10) | Windows 4624 |
| 4 | Alert SOC176 raised | SIEM |

## 6. Analysis

- **`0xC000006A` for `Matthew`** means the attacker had a valid user name and was guessing the password. Then the password worked.
- **Logon type 10** confirms an interactive RDP session, not just an authentication check. The attacker had a desktop on the host.
- **RDP open to the internet** with the firewall action *Allowed* is the root cause. Exposed RDP is one of the most common initial-access routes.
- **Unknown:** how the password was obtained (guessed, sprayed or already leaked), and what the attacker did during the session.

## 7. MITRE ATT&CK

| Technique | Name | Evidence |
|---|---|---|
| T1110 | Brute Force | Repeated failed logons from one source |
| T1078 | Valid Accounts | Successful logon as `Matthew` |
| T1133 | External Remote Services | RDP reachable from the internet |

## 8. Response

The playbook outcome for a successful brute force is **isolate the host**. These are the actions I recommended for Level 2. They were not executed in the exercise:

| Action | Why |
|---|---|
| Isolate host `Matthew` | Contain a host with a confirmed attacker session |
| Disable and reset the `Matthew` account | The credential is known to the attacker |
| Block `218.92.0.56` at the perimeter | Stop further attempts from this source |
| Review the RDP session's activity (process creation, new accounts, persistence) | Find out what happened after the logon |
| Remove direct internet access to RDP; require VPN and MFA | Fix the root cause |

## 9. Detection idea

Alert when **one source IP produces several 4625 events and then a 4624 for the same account within a short window**. A burst of failures followed by a success is what separates a successful brute force from noise. The same pattern drives [Project 04](../../../04-splunk-investigation/) and [Project 05](../../../05-sentinel-azure-soc-investigation/).

## 10. Lessons learned

1. Correlate the firewall log with Windows authentication. The alert alone doesn't say whether the attacker got in.
2. The 4625 SubStatus tells you whether the attacker knew the user name: `0xC000006A` means they did.
3. A successful logon is not the end of the investigation. What the session did next decides the impact.
4. Threat-intelligence scores change over time. Record the value and the date you saw it (7/92 here).

## Evidence

| # | Screenshot | Shows |
|---|---|---|
| 01 | [01_alert-details.png](screenshots/01_alert-details.png) | Alert fields, source and destination, MITRE tags |
| 02 | [02_raw-log-4624-success.png](screenshots/02_raw-log-4624-success.png) | Raw log: 4624, `Matthew`, from `218.92.0.56`, type 10 |
| 03 | [03_firewall-logs.png](screenshots/03_firewall-logs.png) | Firewall entries from `218.92.0.56` to `172.16.17.148:3389` |
| 04 | [04_raw-log-4624-logon-type-10.png](screenshots/04_raw-log-4624-logon-type-10.png) | The successful logon, logon type 10 |
| 05 | [05_raw-log-4625-matthew.png](screenshots/05_raw-log-4625-matthew.png) | 4625 for `Matthew`, `0xC000006A` (wrong password) |
| 06 | [06_raw-log-4625-sysadmin.png](screenshots/06_raw-log-4625-sysadmin.png) | 4625 for `sysadmin`, `0xC000006D` |
| 07 | [07_4624-search.png](screenshots/07_4624-search.png) | Log search for 4624: the attacker's success highlighted among other RDP logons |
| 08 | [08_virustotal-reputation.png](screenshots/08_virustotal-reputation.png) | VirusTotal: 7/92 vendors flag the IP |
| 09 | [09_apnic-whois.png](screenshots/09_apnic-whois.png) | APNIC WHOIS for the source network |

## References

- [MITRE ATT&CK T1110 – Brute Force](https://attack.mitre.org/techniques/T1110/) · [T1078 – Valid Accounts](https://attack.mitre.org/techniques/T1078/) · [T1133 – External Remote Services](https://attack.mitre.org/techniques/T1133/)
- [Microsoft: 4625 An account failed to log on](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [APNIC WHOIS](https://wq.apnic.net/) · [VirusTotal](https://www.virustotal.com/)

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team
