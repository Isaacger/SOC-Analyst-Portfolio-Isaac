[← Project 09](../README.md) · [Full report](report.md) · [Evidence register](evidence-register.md) · [Portfolio](../../README.md)

# Indicators of compromise

All values are defanged. Don't re-fang them or visit them. Reputation results are from 2026-12-07.

| Type | Indicator (defanged) | Source | Reputation | Action |
|---|---|---|---|---|
| URL | `hxxps://infopenguinclassicpublis[.]zohocreatorportal[.]com/936084219/portal/ma-premi-re-application-creator/confirmPassword?serviceurl=…` | Body ("Complete Now") | VirusTotal **0/93** | **Block** |
| Domain (portal subdomain) | `infopenguinclassicpublis[.]zohocreatorportal[.]com` | Body | urlscan **0 scans** (30 days); resolves to `204.141.42[.]97` (Zoho) | **Block the subdomain, not the parent domain** |
| Sender | `notifications[@]zohocreatorportal[.]com` | From | — | Legitimate Zoho address, abused. Hunt and purge, don't block |
| Return-Path domain | `usmails[.]mailer-zp[.]com` (`bounces+08a87780-…_vt1[@]usmails[.]mailer-zp[.]com`) | Return-Path, SPF | — | Zoho's bounce domain (legitimate) |
| IP (sending server) | `165.173.183[.]50` (`sender5-50[.]zohomail360[.]com`, AS2639) | Received hop 2, SPF | AbuseIPDB **0%**, never reported | Legitimate Zoho mail server; don't block |
| Message-ID | `<2d6f.38a11ea.m1.08a87780-cc7e-11f1-a4e6-963d1902c9da.1a1593076f8[@]usmails[.]mailer-zp[.]com>` | Message-ID | — | Use for the mailbox search and purge |
| Subject | `lmportant Message!` | Subject | — | Use for the purge; detected by KQL rule R2 |
| URL (image) | `hxxps://d3nauzviflkfb4[.]cloudfront[.]net/tenants/…/branding/…` | Body | Not checked | Portal branding image |
| URL (decoy) | `hxxps://google[.]com/` | Body | Benign | None |
| SHA-256 | `e8d26067fbbcc9b1fbee34c0760ea1b7c007fff33ee98d7bee9c246fa34f60db` | `sample-12813.eml` | — | Identifies the analysed sample |

**Why most of these are "legitimate":** the attacker used Zoho's own infrastructure. Blocking Zoho's sending IPs or domains would also stop genuine business email. The indicators to block are the **attacker's portal subdomain and URL**. The others are for **hunting and purging**, and the content patterns are for **detection**: an unrelated brand, a look-alike subject, and mixed-script body text.
