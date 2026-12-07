#!/bin/bash
# Project 09 - phishing email analysis on macOS (Terminal, zsh). Run one step at a time.
# SAFETY: never double-click or Quick Look the .eml (Mail renders HTML and loads remote content).
#         Never visit the URLs: check them by reputation lookup only.

PROMPT='$ '        # hide username@hostname from screenshots (this window only)

# --- Setup: download the public sample and record its hash -------------------
mkdir -p ~/Documents/09-phishing-investigation/evidence && cd ~/Documents/09-phishing-investigation/evidence
curl -fsSL -o sample.eml https://raw.githubusercontent.com/rf-peixoto/phishing_pot/main/email/sample-12813.eml
shasum -a 256 sample.eml | tee sample_hash.txt     # expect e8d26067fbbcc9b1...

# --- Step 1: headers ----------------------------------------------------------
awk 'NF==0{exit} {print}' sample.eml > headers.txt  # NOTE: in this sample the block also contains body parts with live links - do not publish
grep -iE '^(From|Return-Path|Reply-To|To|Subject|Date|Message-ID|Authentication-Results|Received-SPF):' -A2 headers.txt | tee key_headers.txt
pbcopy < headers.txt                                # paste into toolbox.googleapps.com/apps/messageheader

# --- Step 2: links and text obfuscation ---------------------------------------
perl -MMIME::QuotedPrint -0777 -ne 'print decode_qp($_)' sample.eml > body_decoded.txt
grep -Eo 'https?://[^ "<>]+' body_decoded.txt | grep -v 'safelinks.protection.outlook.com' | sed 's/&amp;/\&/g' | sort -u > urls_raw.txt
sed -e 's/^http/hxxp/' -e 's/\./[.]/g' urls_raw.txt | tee urls_defanged.txt
# Count Cyrillic look-alike letters and invisible characters PER MIME PART.
# The email carries the same text twice (text/plain and text/html), so counting the whole file
# double-counts. Byte-based on purpose: the \p{Cyrillic} version silently returned 0 on macOS Perl.
perl -MMIME::QuotedPrint -0777 -ne '($b)=/boundary="?([^";\r\n]+)/; for $p (split /--\Q$b\E/) { next unless $p=~/Content-Type:\s*(text\/(?:plain|html))/i; $t=$1; $d=decode_qp($p); $c=()=$d=~/[\xD0-\xD3][\x80-\xBF]/g; $f=()=$d=~/\xEF\xBB\xBF/g; $z=()=$d=~/\xE2\x80[\x8B-\x8D]/g; print "$t: Cyrillic $c | U+FEFF $f | U+200B-D $z | invisible total ",$f+$z,"\n" }' sample.eml
# Expected: text/plain and text/html each -> Cyrillic 182 | U+FEFF 380 | U+200B-D 13 | invisible total 393

# Microsoft's own verdict on the message (spam confidence level and delivery folder)
grep -E '^X-MS-Exchange-Organization-SCL:|^X-Microsoft-Antispam-Mailbox-Delivery:' -A1 sample.eml
# Expected: SCL: 6 and "dest:J ... RF:JunkEmail" -> delivered to the Junk Email folder

# --- Step 3: reputation (in the browser, lookups only) ------------------------
# VirusTotal: the zohocreatorportal.com URL from urls_raw.txt
# urlscan.io: SEARCH infopenguinclassicpublis.zohocreatorportal.com (do not submit a scan)
# AbuseIPDB:  the sending IP 165.173.183.50

# --- Clean-up: remove files that contain live links ---------------------------
rm sample.eml body_decoded.txt urls_raw.txt headers.txt
