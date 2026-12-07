[← Project 09](../README.md) · [Full report](report.md) · [IOCs](iocs.md) · [Portfolio](../../README.md)

# Evidence register

Analysis date: 2026-12-07, on macOS. The sample's recipient was already anonymised by Phishing Pot (`phishing@pot`). The analyst's username and hostname are masked in E01. Image metadata has been stripped.

| # | File | What it proves | Report |
|---|---|---|---|
| E01 | [E01_2026-12-07_key-headers.png](../screenshots/E01_2026-12-07_key-headers.png) | Key headers: SPF, DKIM and DMARC **pass**; From `zohocreatorportal.com`; Return-Path `usmails.mailer-zp.com`; no Reply-To; subject `lmportant` | §6.1 |
| E02 | [E02_2026-12-07_google-message-header.png](../screenshots/E02_2026-12-07_google-message-header.png) | Google Messageheader: delivered in 5 s, SPF/DKIM/DMARC pass. The tool's font shows the subject as "Important" — the l/I trick is invisible | §6.1 |
| E03 | [E03_2026-12-07_urls-and-obfuscation.png](../screenshots/E03_2026-12-07_urls-and-obfuscation.png) | 3 defanged links including `…/confirmPassword`. **Note:** its counts (364 / 786) cover the whole file, which holds the text twice; the corrected per-part counts (182 / 393) are in E07 | §7.4, §7.5 |
| E04 | [E04_2026-12-07_virustotal-url.png](../screenshots/E04_2026-12-07_virustotal-url.png) | VirusTotal: the phishing URL scores **0/93**, status 200, hosted at `204.141.42.97` | §6.4 |
| E05 | [E05_2026-12-07_urlscan-no-results.png](../screenshots/E05_2026-12-07_urlscan-no-results.png) | urlscan.io: **0** public scans of the portal subdomain in the last 30 days | §6.4 |
| E06 | [E06_2026-12-07_abuseipdb-sending-ip.png](../screenshots/E06_2026-12-07_abuseipdb-sending-ip.png) | AbuseIPDB: sending IP `165.173.183.50` has a 0% abuse score; ISP Zoho, AS2639, hostname `sender5-50.zohomail360.com` (adverts cropped out) | §6.4 |
| E07 | [E07_2026-12-07_per-part-counts-and-junk-verdict.png](../screenshots/E07_2026-12-07_per-part-counts-and-junk-verdict.png) | Sample hash `e8d26067…`; the old whole-file count (364/786) next to the corrected **per-part count: 182 Cyrillic, 380 U+FEFF + 13 U+200B = 393 invisible** in each of the text/plain and text/html parts; Microsoft verdict **SCL 6, `dest:J`, `RF:JunkEmail`** | §7.3, §7.4, §11 |
| E08 | [E08_2026-12-07_kql-test-results.png](../screenshots/E08_2026-12-07_kql-test-results.png) | KQL test harness run in Sentinel (`law-soc-project05`): exactly 3 hits (msg-001 R1 + R2, msg-004 R3), 0 false positives | §10.1 |

## Text evidence (`evidence/`)

| File | Contents |
|---|---|
| [sample_hash.txt](../evidence/sample_hash.txt) | SHA-256 of `sample-12813.eml` |
| [key_headers.txt](../evidence/key_headers.txt) | The key header lines (no links) |
| [urls_defanged.txt](../evidence/urls_defanged.txt) | The 3 extracted links, defanged |
| [obfuscation_counts.txt](../evidence/obfuscation_counts.txt) | Cyrillic and invisible-character counts **per MIME part** |

**Not published:** `sample.eml`, `body_decoded.txt`, `urls_raw.txt` and `headers.txt`, because they contain live links. The sample is referenced by its Phishing Pot filename and hash instead.
