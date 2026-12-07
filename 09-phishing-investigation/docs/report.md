[← Project 09](../README.md) · [IOCs](iocs.md) · [Evidence register](evidence-register.md) · [KQL](../kql/) · [Commands](../commands/analysis-commands.sh) · [Portfolio](../../README.md)

# Phishing Investigation — Full Report

| | |
|---|---|
| Author | Isaac De Arco |
| Analysis date | 2026-12-07 |
| Sample | Phishing Pot `email/sample-12813.eml`, SHA-256 `e8d26067fbbcc9b1fbee34c0760ea1b7c007fff33ee98d7bee9c246fa34f60db` |
| Verdict | **Malicious — credential / recovery-phrase phishing, high confidence** |

**Contents:** [1](#1-overview) Overview · [2](#2-objectives) Objectives · [3](#3-scope-and-authorisation) Scope · [4](#4-lab-environment) Environment · [5](#5-scenario-and-hypothesis) Scenario · [6](#6-methodology) Method · [7](#7-evidence-and-results) Evidence · [8](#8-analysis-and-findings) Analysis · [9](#9-mitre-attck-mapping) MITRE · [10](#10-detection-response-and-remediation) Detection & response · [11](#11-limitations-and-troubleshooting) Limitations · [12](#12-lessons-learned) Lessons · [13](#13-references) References · [Appendix](#appendix-a--commands-as-run)

Labels: **[Observed]** seen in the sample or a tool · **[Confirmed]** seen in two independent sources · **[Interpretation]** my reading · **[Hypothesis]** likely, untested · **[Unknown]** no evidence.

---

## 1. Overview

A real phishing email from the Phishing Pot collection impersonates **Ledger**, the hardware crypto-wallet brand, and pushes the recipient to "synchronise" their wallet through a **Complete Now** button. Every automated check called it clean:

- **SPF, DKIM and DMARC passed.**
- VirusTotal scored the link **0/93**.
- urlscan.io had **no scans** of it.
- AbuseIPDB scored the sending IP **0%**.

The email was sent through, and linked to, **Zoho Creator**, a legitimate app platform.

The verdict rests on the content instead:
- a brand unrelated to the sender;
- **182 Cyrillic look-alike letters and 393 invisible characters per copy** of the body, a trick to defeat keyword filters;
- a subject spelt `lmportant`, with a lowercase L;
- a link to a **password-setup page** on a newly seen portal subdomain.

Microsoft's own filter put the email in **Junk** (SCL 6). I wrote and tested **three KQL detection rules** for Microsoft Defender XDR / Sentinel.

## 2. Objectives

1. Establish where the email really came from, compared with where it claims to come from.
2. Interpret SPF, DKIM and DMARC correctly, including **which domain each check covered**.
3. Extract and assess every link without visiting any of them.
4. Reach a verdict supported by at least two independent indicators.
5. Write the response for a SOC, and detections that would catch this technique again.

## 3. Scope and Authorisation

| In scope | Out of scope |
|---|---|
| One public sample, `sample-12813.eml`, with the recipient pre-anonymised (`phishing@pot`) | Visiting the phishing page or any link |
| Static analysis of headers and body as plain text | Submitting new scans (urlscan.io: search only) |
| Reputation lookups (VirusTotal, urlscan.io, AbuseIPDB) | Attributing the attacker beyond "a Zoho Creator account" |
| KQL detections tested on synthetic data | Running detections on production mailboxes |

**Safe handling:**
- The sample was downloaded with `curl` and read only in Terminal. It was never opened in Mail or Quick Look, which would render the HTML and load remote content.
- Every indicator in this report is **defanged**.
- The files that contained live links were deleted after analysis.

## 4. Lab Environment

| Component | Detail |
|---|---|
| Analyst workstation | MacBook, macOS, Terminal (zsh) |
| Command-line tools | `curl`, `shasum`, `awk`, `grep`, `sed`, `perl` (all built into macOS) |
| Online lookups | Google Admin Toolbox Messageheader, VirusTotal, urlscan.io, AbuseIPDB |
| Detection testing | Microsoft Sentinel Log Analytics workspace (from Project 05), using `datatable` test data |

## 5. Scenario and Hypothesis

**Incident scope (lab scenario):**

| Item | Value |
|---|---|
| Recipients | One (`phishing@pot`, anonymised) |
| Delivery | Microsoft 365, **Junk Email folder** (`dest:J`, `RF:JunkEmail`, SCL 6) |
| Received | 20 Oct 2026, 12:01:57 UTC |
| User interaction | **None observed.** The sample contains no click or sign-in data |

**Hypothesis:** an attacker abused a legitimate SaaS platform, so authentication and reputation will look clean, and the evidence of intent will sit in the content.

## 6. Methodology

The exact commands are in [Appendix A](#appendix-a--commands-as-run) and [`commands/analysis-commands.sh`](../commands/analysis-commands.sh).

1. **Integrity:** downloaded the sample and recorded its SHA-256.
2. **Headers:** extracted the key fields; read the Received chain bottom-up; checked SPF, DKIM and DMARC and which domain each covered; read Microsoft's spam verdict.
3. **Body:** decoded the quoted-printable body; extracted and defanged the links; counted Cyrillic and invisible characters **per MIME part**.
4. **Reputation:** VirusTotal (URL), urlscan.io (search only) and AbuseIPDB (sending IP).
5. **Verdict:** at least two indicators independent of authentication and reputation.
6. **Detection:** wrote three KQL rules and tested them on positive and negative test rows.

## 7. Evidence and Results

### 7.1 Header fields

| Field | Value | Assessment |
|---|---|---|
| From | `notifications@zohocreatorportal.com` | Zoho Creator's notification address. Unrelated to Ledger |
| Return-Path | `bounces+08a87780-…_vt1@usmails.mailer-zp.com` | **Different domain from From** (`mailer-zp.com` vs `zohocreatorportal.com`); both are Zoho's |
| Reply-To | **none** | The attacker isn't collecting replies; the goal is the click |
| Message-ID | `<2d6f.38a11ea.m1.08a87780-cc7e-11f1-a4e6-963d1902c9da.1a1593076f8@usmails.mailer-zp.com>` | Generated by Zoho's sending system (same domain as Return-Path) |
| Date | Tue, 20 Oct 2026 05:01:52 −0700 (12:01:52 UTC) | Matches the first Received hop |
| Subject | `lmportant Message!` | Lowercase **L** posing as a capital **I** |

[Observed] [E01](../screenshots/E01_2026-12-07_key-headers.png), [E02](../screenshots/E02_2026-12-07_google-message-header.png)

### 7.2 Received chain (read bottom-up: hop 1 is the origin)

| Hop | From | By | Time (UTC) | Notes |
|---|---|---|---|---|
| 1 | (Zoho application) | `smtp.zohomail.com` (SMTPS) | 12:01:52 | Origin: the message entered Zoho's mail system here |
| 2 | `sender5-50.zohomail360.com` **(165.173.183.50)** | `BN3PEPF00022BC9.mail.protection.outlook.com` | 12:01:57 | **Hand-off from Zoho to Microsoft.** This hop was written by Microsoft, so it's the first one that can be trusted |
| 3 | `BN3PEPF00022BC9.namprd05.prod.outlook.com` | `BN0PR04CA0152.outlook.office365.com` | 12:01:57 | Microsoft internal |
| 4 | `BN0PR04CA0152.namprd04.prod.outlook.com` | `CH3PR10MB7396.namprd10.prod.outlook.com` | 12:01:57 | Microsoft internal |
| 5 | `CH3PR10MB7396.namprd10.prod.outlook.com` | `MW4PR10MB5749.namprd10.prod.outlook.com` (HTTPS) | 12:02:00 | Final delivery to the mailbox |

[Observed] Every hop is Zoho or Microsoft infrastructure, and delivery took 5 seconds. Hop 1 was written by Zoho. Hop 2 onwards were written by the receiving provider and are the trustworthy part of the chain.

### 7.3 Authentication — which domain each check covered

| Check | Result | Domain checked | What it actually proves |
|---|---|---|---|
| SPF | **pass** | `usmails.mailer-zp.com` (the **Return-Path**) | `165.173.183.50` may send for **mailer-zp.com**. It says nothing about the From domain |
| DKIM | **pass** | `d=zohocreatorportal.com` | Zoho signed the message, and it wasn't altered in transit |
| DMARC | **pass** | From `zohocreatorportal.com` | Passed through **DKIM alignment**: the DKIM domain matches the From domain. SPF didn't align (`mailer-zp.com` ≠ `zohocreatorportal.com`) |

[Observed] [E01](../screenshots/E01_2026-12-07_key-headers.png)

**[Interpretation]** All three checks are honest. The message genuinely came from Zoho, signed by Zoho. That's the point: authentication proves **which infrastructure sent an email**, not **who wrote it** or whether it's honest. Anyone with a Zoho Creator account gets the same passes.

**Microsoft's verdict:** `X-MS-Exchange-Organization-SCL: 6` and `dest:J … RF:JunkEmail`, so the message was **delivered to the Junk folder**. [Observed] [E07](../screenshots/E07_2026-12-07_per-part-counts-and-junk-verdict.png) Microsoft's content filter was suspicious despite the passing authentication.

### 7.4 Body: the lure and its obfuscation

The visible text, with invisible characters removed:

> *"We regularly update our systems to keep Ledger wallets and the crypto assets they hold secure. Our records show that your wallet has not been synchronized with the latest update. If you do not complete the synchronization, your wallet may become unavailable…"*

The email has two MIME parts with the same text, `text/plain` and `text/html`. The counts are **per part**:

| Part | Cyrillic letters | U+FEFF (zero-width no-break space) | U+200B (zero-width space) | Invisible total |
|---|---|---|---|---|
| text/plain | **182** | 380 | 13 | **393** |
| text/html | **182** | 380 | 13 | **393** |

[Observed] [E07](../screenshots/E07_2026-12-07_per-part-counts-and-junk-verdict.png) (per-part counts) and the command in [Appendix A](#appendix-a--commands-as-run).

**[Interpretation]** Letters such as е, а, о, р, ѕ and і are Cyrillic characters that look identical to Latin ones, and invisible characters sit between them. A human reads normal English. A filter searching for "Ledger", "wallet" or "synchronize" finds none of those words. No legitimate sender has a reason to do this.

### 7.5 Links

| # | Link (defanged) | Role |
|---|---|---|
| 1 | `hxxps://infopenguinclassicpublis[.]zohocreatorportal[.]com/936084219/portal/ma-premi-re-application-creator/confirmPassword?serviceurl=…` | **The "Complete Now" button**: password-setup page of a Zoho Creator portal |
| 2 | `hxxps://d3nauzviflkfb4[.]cloudfront[.]net/tenants/…/branding/…` | Branding image |
| 3 | `hxxps://google[.]com/` | Decoy |

[Observed] In the delivered message every link was wrapped in Microsoft Safe Links (`na01[.]safelinks[.]protection[.]outlook[.]com/?url=…`). The French button text *"Créer un nouveau mot de passe"* ("Create a new password") also appears in the body.

### 7.6 Reputation

| Lookup | Result | Evidence |
|---|---|---|
| VirusTotal, link 1 | **0/93**; HTTP 200; hosted at `204.141.42[.]97` (Zoho) | [E04](../screenshots/E04_2026-12-07_virustotal-url.png) |
| urlscan.io search, portal subdomain | **0 public scans** in the last 30 days | [E05](../screenshots/E05_2026-12-07_urlscan-no-results.png) |
| AbuseIPDB, `165.173.183[.]50` | **0%**, never reported. ISP Zoho, AS2639, `sender5-50.zohomail360[.]com`, Seattle data centre | [E06](../screenshots/E06_2026-12-07_abuseipdb-sending-ip.png) |

## 8. Analysis and Findings

### 8.1 Verdict: malicious, high confidence

The verdict rests on four indicators, **none of which depends on authentication or reputation**:

| # | Indicator | Why it matters |
|---|---|---|
| 1 | A Ledger wallet notice from a generic Zoho Creator address | The brand has nothing to do with the sender |
| 2 | 182 Cyrillic letters + 393 invisible characters per copy | Deliberate filter evasion |
| 3 | `lmportant` subject | Deliberate deception |
| 4 | A threat ("wallet may become unavailable") + a button to `…/confirmPassword` | Pressure towards a credential page |

The passing authentication and the clean 0/93, 0-scan and 0% results don't weaken the verdict. They're **the expected result when a trusted platform is abused**.

### 8.2 How the attacker operated

**[Interpretation]** The attacker used a **free Zoho Creator account**. The app name `ma-premi-re-application-creator` (French for "my first Creator application") looks unedited and throwaway, and the link is a portal **password-setup** page. Together, these fit the abuse of Creator's **portal-invitation** feature, with the invitation text replaced by the Ledger lure. This is inferred from the sender and the URL; I didn't observe it directly.

**[Hypothesis]** Ledger lures usually aim to steal the wallet's **24-word recovery phrase**. The page wasn't visited, so what it actually requests is **[Unknown]**.

### 8.3 Impact

| If the user… | Impact |
|---|---|
| Ignored it (the observed case) | None. The message sat in Junk |
| Clicked and entered a **recovery phrase** | **Total and irreversible loss** of the wallet's crypto assets. A recovery phrase can't be reset |
| Clicked and set a **password** | A portal account the attacker controls; reuse of that password elsewhere puts other accounts at risk |

### 8.4 Did Safe Links protect the user?

**No, not on its own.** Safe Links rewrites every link and checks it **when it's clicked**. That check relies on the URL's reputation and on Microsoft detonating the page. Here, the link points to a legitimate Zoho domain, VirusTotal scores it 0/93, and nobody has scanned it, so a click at that moment would most likely have been **allowed**.

What actually protected the user was the **content-based spam filter**, which put the message in **Junk** (SCL 6). Even that is partial: Junk is still reachable, and a user who opens it can click through.

Safe Links' real value here is **after the fact**. If Microsoft later flags the URL, clicks are blocked from then on, and `UrlClickEvents` records who clicked (see the scoping hunt in §10.2).

## 9. MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
|---|---|---|---|
| Initial Access | Phishing: Spearphishing Link | T1566.002 | The "Complete Now" link to the portal page |
| Resource Development | Acquire Infrastructure: Web Services | T1583.006 | Sending and hosting on Zoho Creator **[Interpretation]** |

If the page collects the recovery phrase rather than a password, *Phishing for Information: Spearphishing Link* (T1598.003) would describe the objective more precisely. That stays **[Hypothesis]**.

## 10. Detection, Response and Remediation

### 10.1 KQL detections (Microsoft Defender XDR / Sentinel)

| Rule | Detects | File | Fires on this sample? |
|---|---|---|---|
| R1 | Inbound mail with a password-setup link on a low-code app portal subdomain | [R1-app-portal-password-link.kql](../kql/R1-app-portal-password-link.kql) | **Yes** |
| R2 | `lmportant` / `lnvoice` / `lnformation`-style subjects (lowercase l for capital I) | [R2-lookalike-subject.kql](../kql/R2-lookalike-subject.kql) | **Yes** |
| R3 | Mixed Latin + Cyrillic letters, or invisible characters, in the subject | [R3-mixed-script-subject.kql](../kql/R3-mixed-script-subject.kql) | **No**: the obfuscation is in the body |

**The visibility gap:** Microsoft's `EmailEvents` table stores the subject, sender and authentication data, **but not the message body**. KQL therefore can't see the 182 Cyrillic letters. Detecting body obfuscation needs content inspection at the mail gateway, such as the per-part count in Appendix A.

**Test:** [00-test-harness.kql](../kql/00-test-harness.kql) runs all three rules against five test rows: the sample's real values (with the portal subdomain replaced, so no live link is stored), three benign emails and one synthetic Cyrillic subject. I ran it in the Sentinel Log Analytics workspace `law-soc-project05`.

| Test row | Expected | Observed ([E08](../screenshots/E08_2026-12-07_kql-test-results.png)) |
|---|---|---|
| msg-001: the sample's values | R1 + R2 | ✅ R1 + R2 |
| msg-002: "Important: maintenance tonight" | nothing | ✅ nothing |
| msg-003: genuine Zoho invoice link | nothing | ✅ nothing |
| msg-004: "Pаyment" with a Cyrillic а | R3 | ✅ R3 |
| msg-005: "Invoice for October" | nothing | ✅ nothing |

**Result: 3 hits, 0 false positives.** [Observed] Sentinel's results grid displays the msg-001 subject as "Important Message!", because its font hides the lowercase L, yet R2's regex matched it. Rendered views can't be trusted for this; the raw value can.

### 10.2 Scoping

[hunt-scope-and-clicks.kql](../kql/hunt-scope-and-clicks.kql) lists every recipient and delivery location (input for the purge), and every click with whether Safe Links let it through (`IsClickedThrough`).

### 10.3 Response

| Priority | Action | Why |
|---|---|---|
| 1 | Block the **portal subdomain and URL** at the mail gateway and web proxy | Stops access without blocking all of Zoho, which businesses use legitimately |
| 2 | Purge the message from **every** mailbox, Junk folders included | Junk is still clickable |
| 3 | Run the click hunt (`UrlClickEvents`) | Turns "no click observed" into a verified answer |
| 4 | Report the portal to Zoho's abuse team, and the URL to Microsoft | Takedown at the source, and improved Safe Links verdicts |
| 5 | **If anyone clicked:** treat the recovery phrase as compromised, move funds to a new wallet, reset any password entered, review sign-ins | A leaked recovery phrase can't be revoked |

### 10.4 User notification

Sent to the recipient by the security team (written in my own words):

> Our security team has identified a phishing email pretending to be from Ledger, asking users to provide sensitive wallet information. Please do not click any links or open attachments in the email, and delete it immediately. Remember that Ledger will never ask you to share your recovery phrase. If you have already clicked the link or entered any information, contact the security team immediately. This is urgent because attackers could use your information to access your cryptocurrency wallet and steal your funds.

## 11. Limitations and Troubleshooting

**Limitations**
- One sample, analysed statically. The phishing page wasn't visited, so its exact objective is [Unknown].
- The sample contains no click or sign-in data, so "no user interaction" means *none observed*, not *proven none*.
- The KQL rules were tested on synthetic rows that mirror the Defender schema (3/3 expected hits, 0 false positives, E08), not on live mailbox data. Their false-positive rate at scale is unknown.
- The urlscan.io search covers only the last 30 days without an account.

**Troubleshooting**

| Problem | Cause | Fix |
|---|---|---|
| The character count returned **0** on the Mac | macOS's built-in Perl treated one malformed byte in the email differently, and my command hid the error | Rewrote the count to match raw UTF-8 bytes, which works on every Perl version |
| The first counts were **364 / 786** | I counted the whole file, but the email carries the text twice (plain + HTML) | Count **per MIME part**: 182 / 393. Corrected after review |
| The header extract included body text with live links | This sample's structure places the first blank line inside the body | Published only the key header lines; the full extract wasn't published |

## 12. Lessons Learned

1. **"Pass" isn't "safe".** SPF covered the Return-Path domain, and DMARC passed through DKIM alignment. Both were honest, and the email was still phishing.
2. **Clean reputation can be an absence of data.** Tools score the platform, not the attacker's subdomain on it.
3. **Read the raw text.** The homoglyphs and the `lmportant` subject are invisible once rendered; even Google's header tool displays "Important".
4. **Count per message, not per file.** A MIME email often carries the same content twice.
5. **Know your telemetry's limits.** KQL in Defender can't see the body, so a body-level trick needs a body-level control.
6. **Safe Links is a click-time reputation check.** It can't stop a link with a clean reputation.

## 13. References

- MITRE ATT&CK: [T1566.002](https://attack.mitre.org/techniques/T1566/002/) · [T1583.006](https://attack.mitre.org/techniques/T1583/006/) · [T1598.003](https://attack.mitre.org/techniques/T1598/003/)
- Microsoft: [Safe Links in Defender for Office 365](https://learn.microsoft.com/defender-office-365/safe-links-about) · [Spam confidence level (SCL)](https://learn.microsoft.com/defender-office-365/anti-spam-spam-confidence-level-scl-about) · [EmailEvents table](https://learn.microsoft.com/defender-xdr/advanced-hunting-emailevents-table) · [UrlClickEvents table](https://learn.microsoft.com/defender-xdr/advanced-hunting-urlclickevents-table)
- [RFC 7489: DMARC (identifier alignment)](https://www.rfc-editor.org/rfc/rfc7489)
- [Phishing Pot](https://github.com/rf-peixoto/phishing_pot)

---

## Appendix A — Commands as run

All commands are unshortened and in order. They're also in [`commands/analysis-commands.sh`](../commands/analysis-commands.sh).

```bash
PROMPT='$ '
mkdir -p ~/Documents/09-phishing-investigation/evidence && cd ~/Documents/09-phishing-investigation/evidence
curl -fsSL -o sample.eml https://raw.githubusercontent.com/rf-peixoto/phishing_pot/main/email/sample-12813.eml
shasum -a 256 sample.eml | tee sample_hash.txt

awk 'NF==0{exit} {print}' sample.eml > headers.txt
grep -iE '^(From|Return-Path|Reply-To|To|Subject|Date|Message-ID|Authentication-Results|Received-SPF):' -A2 headers.txt | tee key_headers.txt
grep -E '^X-MS-Exchange-Organization-SCL:|^X-Microsoft-Antispam-Mailbox-Delivery:' -A1 sample.eml

perl -MMIME::QuotedPrint -0777 -ne 'print decode_qp($_)' sample.eml > body_decoded.txt
grep -Eo 'https?://[^ "<>]+' body_decoded.txt | grep -v 'safelinks.protection.outlook.com' | sed 's/&amp;/\&/g' | sort -u > urls_raw.txt
sed -e 's/^http/hxxp/' -e 's/\./[.]/g' urls_raw.txt | tee urls_defanged.txt

perl -MMIME::QuotedPrint -0777 -ne '($b)=/boundary="?([^";\r\n]+)/; for $p (split /--\Q$b\E/) { next unless $p=~/Content-Type:\s*(text\/(?:plain|html))/i; $t=$1; $d=decode_qp($p); $c=()=$d=~/[\xD0-\xD3][\x80-\xBF]/g; $f=()=$d=~/\xEF\xBB\xBF/g; $z=()=$d=~/\xE2\x80[\x8B-\x8D]/g; print "$t: Cyrillic $c | U+FEFF $f | U+200B-D $z | invisible total ",$f+$z,"\n" }' sample.eml

rm sample.eml body_decoded.txt urls_raw.txt headers.txt
```

## Appendix B — Indicators of compromise

See [iocs.md](iocs.md): a full defanged table with the sender, Return-Path domain, portal subdomain, URL, IP, Message-ID and SHA-256.
