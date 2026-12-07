[← Back to portfolio](../README.md)

# Project 09 — Phishing Investigation: When Every Check Passes

![Email](https://img.shields.io/badge/email-header%20%26%20body%20analysis-0078D4)
![Verdict](https://img.shields.io/badge/verdict-malicious%20%C2%B7%20high%20confidence-B22222)
![Auth](https://img.shields.io/badge/SPF%20%C2%B7%20DKIM%20%C2%B7%20DMARC-all%20pass-6E40C9)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1566.002%20%C2%B7%20T1583.006-B22222)

I analysed a real phishing email impersonating **Ledger**, the crypto-wallet brand. It **passed SPF, DKIM and DMARC**, and its link scored **0/93 on VirusTotal**, because the attacker sent and hosted everything on **Zoho Creator**, a legitimate app platform. The verdict rests on what the trusted infrastructure couldn't hide: **182 Cyrillic look-alike letters** and **393 invisible characters** per copy of the text, and a subject spelt `lmportant`. I then wrote and tested **three KQL detections**.

**Quick links:** [Full report](docs/report.md) · [IOCs](docs/iocs.md) · [KQL detections](kql/) · [Evidence register](docs/evidence-register.md) · [Commands](commands/analysis-commands.sh)

---

## How the attack worked

```mermaid
flowchart TB
    subgraph ATT["Attacker"]
        A["Free Zoho Creator app<br/>(interpretation)"]
    end
    subgraph Z["Trusted service · Zoho"]
        ZM["Zoho mail servers<br/>165.173.183.50<br/>SPF · DKIM · DMARC pass"]
    end
    subgraph M["Recipient · Microsoft 365"]
        direction LR
        MX["Delivered in 5 s<br/>Safe Links rewrote URLs"]
        U["Inbox: 'lmportant Message!'<br/>Ledger wallet lure"]
        MX --> U
    end
    P["Link: zohocreatorportal.com<br/>…/confirmPassword<br/>VirusTotal 0/93"]
    A --> ZM --> MX
    U -. "Complete Now" .-> P

    classDef att fill:#fee2e2,stroke:#dc2626,color:#0f172a
    classDef trust fill:#ccfbf1,stroke:#0f766e,color:#0f172a
    classDef rcpt fill:#dbeafe,stroke:#2563eb,color:#0f172a
    class A,P att
    class ZM trust
    class MX,U rcpt
    style ATT fill:#fff5f5,stroke:#dc2626,color:#991b1b
    style Z fill:#f0fdfa,stroke:#0f766e,color:#115e59
    style M fill:#f8fafc,stroke:#94a3b8,color:#334155
```

## Results at a glance

| Area | Result | Evidence |
|---|---|---|
| Sample | Phishing Pot `sample-12813.eml`, SHA-256 `e8d26067…`, recipient pre-anonymised | [hash](evidence/sample_hash.txt) |
| Authentication | SPF, DKIM and DMARC **all pass**: the email genuinely came from Zoho's servers | [E01](screenshots/E01_2026-12-07_key-headers.png), [E02](screenshots/E02_2026-12-07_google-message-header.png) |
| Subject | `lmportant Message!`: a lowercase **L** posing as a capital **I** | [E01](screenshots/E01_2026-12-07_key-headers.png) |
| Body obfuscation | **182** Cyrillic look-alike letters, **393** invisible characters per MIME part (the text appears twice: plain + HTML) | [E03](screenshots/E03_2026-12-07_urls-and-obfuscation.png) |
| Phishing link | `…zohocreatorportal[.]com/…/confirmPassword`, a password-setup page on the attacker's portal | [E03](screenshots/E03_2026-12-07_urls-and-obfuscation.png) |
| Reputation | VirusTotal **0/93**; urlscan.io **0** public scans; sending IP **0%** on AbuseIPDB (Zoho, AS2639) | [E04](screenshots/E04_2026-12-07_virustotal-url.png), [E05](screenshots/E05_2026-12-07_urlscan-no-results.png), [E06](screenshots/E06_2026-12-07_abuseipdb-sending-ip.png) |
| **Verdict** | **Malicious, high confidence**, based on 4 indicators independent of authentication and reputation | [Report §8.1](docs/report.md#81-verdict-malicious-high-confidence) |

## What this case teaches

**1. "SPF, DKIM and DMARC pass" doesn't mean "safe".** These checks prove which *servers* sent an email, not who wrote it. Anyone with a free account on a reputable platform passes all three.

**2. A clean reputation can just mean "no data yet".** The phishing page sits on a subdomain of a trusted platform, and nobody had scanned it. Reputation tools score the platform, not the attacker's corner of it.

**3. The raw text shows what the rendered email hides.** The look-alike letters and the `lmportant` subject are invisible in a mail client. Even the Google header tool's font shows "Important". In Terminal, they're obvious.

**4. Verify your own tools.** My first character count returned **0** on the Mac's built-in Perl and hid the error. A cross-check caught it. Review then caught a second error: I had counted the whole file, which holds the text twice. The correct count is per MIME part: 182 and 393.

## Verdict: four independent indicators

| # | Indicator | Why it matters |
|---|---|---|
| 1 | Ledger wallet notice from a generic Zoho Creator address | The brand has nothing to do with the sender |
| 2 | 182 Cyrillic letters + 393 invisible characters per copy | Deliberate filter evasion; no legitimate sender does this |
| 3 | `lmportant` subject | Deliberate deception |
| 4 | Threat ("wallet may become unavailable") + password-setup button | Classic pressure towards a credential page |

## Detection: three KQL rules

| Rule | Detects | Fires on this sample? |
|---|---|---|
| [R1](kql/R1-app-portal-password-link.kql) | Password-setup link on a low-code app portal subdomain | ✅ |
| [R2](kql/R2-lookalike-subject.kql) | `lmportant`-style subjects (lowercase l for capital I) | ✅ |
| [R3](kql/R3-mixed-script-subject.kql) | Mixed Latin + Cyrillic, or invisible characters, in the subject | ❌, because the obfuscation is in the body, which Defender's `EmailEvents` table doesn't store |

All three rules were tested in Sentinel with [00-test-harness.kql](kql/00-test-harness.kql): **3 expected hits, 0 false positives** ([E08](screenshots/E08_2026-12-07_kql-test-results.png)). [hunt-scope-and-clicks.kql](kql/hunt-scope-and-clicks.kql) finds every recipient and click.

**Did Safe Links protect the user?** Not on its own. It checks a link's reputation at click time, and this link scored 0/93. What helped was Microsoft's content filter, which put the email in **Junk** (SCL 6), and Junk is still clickable. [Report §8.4](docs/report.md#84-did-safe-links-protect-the-user)

## Response (lab scenario: one recipient, no click)

- Block the **portal subdomain and URL**, not all of Zoho.
- Purge the message from every mailbox, and report the portal to Zoho's abuse team.
- **If clicked:** treat the wallet's recovery phrase as compromised and move the funds to a new wallet.

Full response plan and user notification: [report §10.3–10.4](docs/report.md#103-response).

## MITRE ATT&CK

| Technique | ID | Evidence |
|---|---|---|
| Phishing: Spearphishing Link | T1566.002 | "Complete Now" link to the portal page |
| Acquire Infrastructure: Web Services | T1583.006 | Sending and hosting on Zoho Creator (interpretation) |

## How I worked safely

- Downloaded with `curl` and read as text only. I never opened the email in Mail or Quick Look, which would render the HTML and load remote content.
- Visited no links: every check was a reputation lookup.
- Deleted the files containing live links after analysis. They're not in this repo; the sample is referenced by filename and hash.

## Limitations

- Static analysis of one sample. The phishing page wasn't visited, so what it actually asks for (likely the wallet's recovery phrase) is unconfirmed.

## Repository structure

```
├── README.md
├── docs/
│   ├── report.md             # full report
│   ├── iocs.md               # defanged indicator table
│   └── evidence-register.md  # what each screenshot proves
├── kql/           # 3 detection rules, a test harness, a scoping hunt
├── commands/      # analysis-commands.sh: every macOS command, in order
├── evidence/      # hash, key headers, defanged URLs, obfuscation counts (no live links)
└── screenshots/   # E01–E08
```

---

**Author:** Isaac De Arco · [LinkedIn](https://www.linkedin.com/in/isaacdearcosalcedo) · Junior SOC Analyst / Blue Team
