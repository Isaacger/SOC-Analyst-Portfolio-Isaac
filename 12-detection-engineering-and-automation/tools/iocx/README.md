# iocx - IOC extractor

Reads a text or `.eml` file and writes a **defanged, de-duplicated CSV** of indicators of compromise (IOCs). It builds on the Project 09 lessons: analysts paste *defanged* indicators, and mail clients break long URLs across lines.

```
read -> undo quoted-printable breaks -> refang -> extract -> de-duplicate -> defang -> CSV
```

Standard library only. It makes **no network calls** and needs **no API key**. (If a VirusTotal lookup is ever added, the key must come from an environment variable, never from the code.)

## Use

```bash
python3 -m pytest -v tools/iocx
python3 tools/iocx/iocx.py tools/iocx/samples/sample.txt -o tools/iocx/samples/sample_output.csv
python3 tools/iocx/iocx.py suspicious.eml            # prints the CSV to the screen
```

Output columns: `type`, `ioc_defanged`. Types: `url`, `domain`, `ipv4`, `email`, `md5`, `sha1`, `sha256`.

## Design decisions (where regexes fail)

| Problem | Decision | Test |
|---|---|---|
| `999.1.1.1` is not an IP | Each octet must be 0-255; rejected | `test_ipv4_range_999_rejected` |
| `Version 2.3.4.5` looks like an IP | If `v`, `ver`, `version`, `build`, `rev` or `release` comes right before it, it is **not** an IP | `test_ipv4_version_string_with_keyword_rejected` |
| A bare `2.3.4.5` with no keyword | **Still reported.** It cannot be told apart from an IP without context. This is a known false positive. | `test_ipv4_bare_version_is_still_taken_documented_limit` |
| `1.2.3.4.5` | Not an IP (five groups) | `test_ipv4_five_groups_is_not_an_ip` |
| Leading zeros (`01.2.3.4`) | Rejected (ambiguous, often a version or date) | covered by the octet pattern |
| A SHA-256 contains a 32-hex and a 40-hex run | Hash patterns may not touch another hex character, so each length matches only an exact-length run | `test_sha256_not_md5_or_sha1`, `test_odd_length_hex_ignored` |
| `report.txt`, `run.py` look like domains | A small list of file extensions is ignored. **Limit:** a real domain ending in one of them (for example `.py`, `.sh`, `.zip`) is dropped. | `test_file_names_are_not_domains` |
| Same IOC live and defanged, or in different case | Everything is refanged first; scheme, host and e-mail are lower-cased; duplicates removed | `test_dedup_*` |
| Quoted-printable breaks | `=` + newline is removed, `=3D` becomes `=`. Other `=XX` codes are left alone on purpose. For `.eml` files the `email` library decodes everything properly. | `test_qp_*`, `test_eml_file_is_decoded` |
| SHA-512 (128 hex) | Out of scope; must not be cut into smaller hashes | `test_odd_length_hex_ignored` |

Not handled: IPv6, base64-encoded or HTML-entity-encoded URLs, URLs inside attachments, internationalised (non-ASCII) domains, and Unicode look-alike characters. Hash length alone does not prove the hash type (a 32-hex string could be something other than MD5).

## Regex walkthrough (be ready to explain any one)

**IPv4** `(?<![\w.])(?:OCTET\.){3}OCTET(?![\w]|\.\d)` where `OCTET = 25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d`
- `OCTET` is a number from 0 to 255, tried in this order: 250-255, 200-249, 100-199, then 0-99 (`[1-9]?\d` = an optional non-zero digit and then a digit, which forbids a leading zero).
- `(?:OCTET\.){3}OCTET` is three octets each followed by a dot, then a fourth: `a.b.c.d`.
- `(?<![\w.])` (negative lookbehind): the match may not start right after a letter, digit, underscore or dot. This stops it from matching the tail of `1.2.3.4.5` or `abc1.2.3.4`.
- `(?![\w]|\.\d)` (negative lookahead): it may not be followed by a word character or by `.digit`. A full stop at the end of a sentence (`...10.`) is allowed.

**URL** `\b(?:https?|ftp)://[^\s<>"'`\\^{}|]+`, case-insensitive
- Scheme, then `://`, then one or more characters that are not whitespace and not characters that cannot appear in a URL. Trailing `. , ; : ! ?` and an unmatched `)` are trimmed afterwards by `_clean_url`, because they usually belong to the sentence.

**E-mail** `\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b`
- Local part, `@`, a first label, any number of extra labels, and a final letters-only label of 2+ characters.

**Domain** `\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b`
- One or more labels (1-63 characters, no hyphen at either end) each followed by a dot, then a **letters-only** last label. Letters-only is what rejects `1.2.3` and `192.0.2.10`.

**Hashes** `(?<![0-9A-Fa-f])[0-9A-Fa-f]{N}(?![0-9A-Fa-f])` for N = 32, 40, 64
- Exactly N hex characters with no hex character immediately before or after. A 64-character string therefore cannot also yield a 32 or 40 match.

**Refang**
- `hxxp(s)` becomes `http(s)` only when followed by `://`, `[:]` or `[://]`, so the word is not changed elsewhere.
- `[.]`, `(.)`, `{.}`, `[dot]` become `.`; `[@]`, `[at]` become `@`.

## Files

- `iocx.py` - `extract(text)`, `defang(type, value)`, `write_csv(rows, path)`, `read_input(path)`
- `test_iocx.py` - 22 pytest tests
- `samples/sample.txt` - synthetic input (reserved documentation ranges and `example.*` names only)
- `samples/sample_output.csv` - its output
