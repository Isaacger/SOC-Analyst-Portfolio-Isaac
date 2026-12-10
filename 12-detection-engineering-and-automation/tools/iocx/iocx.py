#!/usr/bin/env python3
"""iocx - extract indicators of compromise (IOCs) from a text or .eml file.

Pipeline:  read -> undo quoted-printable breaks -> refang -> extract -> de-duplicate -> defang -> CSV
Public functions: extract(text), defang(ioc_type, value), write_csv(rows, path)

Only the standard library is used. Nothing is sent over the network.
"""
import argparse
import csv
import email
import re
import sys
from email import policy

# ---------------------------------------------------------------- patterns
# Every pattern is explained in README.md ("Regex walkthrough").

# 4 groups of 0-255. Alternatives are tried in this order: 250-255, 200-249, 0-199.
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV4_RE = re.compile(
    r"(?<![\w.])"                     # not glued to a letter, digit, underscore or a dot before it
    rf"(?:{_OCTET}\.){{3}}{_OCTET}"   # a.b.c.d
    r"(?![\w]|\.\d)"                  # not followed by a word char, or by '.digit' (a 5th group)
)

# http(s) or ftp, then everything up to whitespace or a character that cannot be in a URL.
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`\\^{}|]+", re.IGNORECASE)

# local-part @ domain . tld
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}\b")

# labels separated by dots, last label letters only (so '1.2.3' and '192.0.2.10' are not domains).
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")

# Hex strings of an exact length that are not part of a longer hex run.
def _hex(n):
    return re.compile(rf"(?<![0-9A-Fa-f])[0-9A-Fa-f]{{{n}}}(?![0-9A-Fa-f])")
SHA256_RE, SHA1_RE, MD5_RE = _hex(64), _hex(40), _hex(32)

# Words after which a dotted number is a version, not an IP: "version 2.3.4.5", "v1.2.3.4", "build 10.0.1.2"
VERSION_BEFORE_RE = re.compile(r"(?:\b(?:v|ver|version|build|rev|release)[\s:_\-]*)$", re.IGNORECASE)

# File extensions that look like a TLD. A dotted name ending in one of these is not reported as a domain.
FILE_EXTS = {
    "txt", "csv", "log", "json", "xml", "yml", "yaml", "md", "ini", "cfg", "conf", "bak", "tmp",
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "msi", "jar", "bin", "dat", "db", "lnk",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf", "png", "jpg", "jpeg", "gif", "bmp",
    "svg", "ico", "html", "htm", "css", "js", "php", "asp", "aspx", "py", "pyc", "sh", "rb", "pl",
    "c", "h", "cpp", "java", "class", "eml", "msg", "pcap", "pcapng", "zip", "gz", "tar", "rar", "7z",
    "yar", "spl", "kql",
}

TYPE_ORDER = ["url", "domain", "ipv4", "email", "md5", "sha1", "sha256"]


# ---------------------------------------------------------------- cleaning
def unfold_quoted_printable(text):
    """Undo the two quoted-printable artefacts seen in P09: soft line breaks and =3D.

    '=' + newline is a soft break (the line was only wrapped): remove both.
    '=3D' is an encoded '=': turn it back (this restores '?id=1' in URLs).
    Other =XX codes are left alone on purpose: in plain text 'a=BC' is more likely a URL
    parameter than an encoded byte. For real .eml files the email library decodes everything properly.
    """
    text = re.sub(r"=\r?\n", "", text)
    return re.sub(r"=3[Dd]", "=", text)


def refang(text):
    """Turn defanged indicators back into live form so one extractor handles both."""
    text = re.sub(r"\bhxxp(s?)(?=\s*(?:://|\[:\]|\[://\]))", lambda m: "http" + m.group(1), text, flags=re.IGNORECASE)
    text = re.sub(r"\bfxp(?=://)", "ftp", text, flags=re.IGNORECASE)
    text = re.sub(r"\[\s*://\s*\]", "://", text)
    text = re.sub(r"\[\s*:\s*\]", ":", text)
    text = re.sub(r"[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]", ".", text, flags=re.IGNORECASE)
    text = re.sub(r"[\[\(\{]\s*(?:@|at)\s*[\]\)\}]", "@", text, flags=re.IGNORECASE)
    return text


# ---------------------------------------------------------------- extraction
def _clean_url(url):
    """Strip trailing punctuation that belongs to the sentence, not the URL."""
    url = url.rstrip(".,;:!?")
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1]
    return url.rstrip(".,;:!?")


def _normalise_url(url):
    """Lower-case the scheme and host (they are case-insensitive); keep the path as written (it is not)."""
    m = re.match(r"([a-z]+://)([^/?#]*)(.*)", url, re.IGNORECASE | re.DOTALL)
    return m.group(1).lower() + m.group(2).lower() + m.group(3) if m else url


def _is_version(text, start):
    return bool(VERSION_BEFORE_RE.search(text[max(0, start - 12):start]))


def extract(text):
    """Return a de-duplicated list of (type, value). Values are in refanged (live) form."""
    text = refang(unfold_quoted_printable(text))
    found = {}                           # (type, value) -> first position, for stable order

    def add(kind, value, pos):
        found.setdefault((kind, value), pos)

    for m in URL_RE.finditer(text):
        url = _normalise_url(_clean_url(m.group(0)))
        add("url", url, m.start())
        host = re.match(r"[a-z]+://(?:[^/@]*@)?([^/:?#]+)", url, re.IGNORECASE)
        if host and DOMAIN_RE.fullmatch(host.group(1)):
            _add_domain(add, host.group(1), m.start())

    for m in EMAIL_RE.finditer(text):
        add("email", m.group(0).lower(), m.start())
        _add_domain(add, m.group(0).split("@", 1)[1], m.start())

    for m in IPV4_RE.finditer(text):
        if not _is_version(text, m.start()):
            add("ipv4", m.group(0), m.start())

    for m in DOMAIN_RE.finditer(text):
        # skip names that are the tail of an e-mail address (already handled) or file names
        if m.start() > 0 and text[m.start() - 1] == "@":
            continue
        _add_domain(add, m.group(0), m.start())

    for kind, rx in (("sha256", SHA256_RE), ("sha1", SHA1_RE), ("md5", MD5_RE)):
        for m in rx.finditer(text):
            add(kind, m.group(0).lower(), m.start())

    ordered = sorted(found, key=lambda k: (TYPE_ORDER.index(k[0]), found[k]))
    return ordered


def _add_domain(add, name, pos):
    name = name.lower().rstrip(".")
    tld = name.rsplit(".", 1)[-1]
    if tld in FILE_EXTS or not DOMAIN_RE.fullmatch(name):
        return
    add("domain", name, pos)


# ---------------------------------------------------------------- output
def defang(ioc_type, value):
    """Make an IOC safe to paste into mail or chat: no live link, no clickable host."""
    if ioc_type == "url":
        value = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
        value = re.sub(r"^ftp", "fxp", value, flags=re.IGNORECASE)
        return value.replace(".", "[.]")
    if ioc_type in ("domain", "ipv4"):
        return value.replace(".", "[.]")
    if ioc_type == "email":
        return value.replace("@", "[@]").replace(".", "[.]")
    return value                         # hashes are not clickable


def write_csv(rows, path):
    """rows: iterable of (type, value). Writes type,ioc where ioc is defanged."""
    out = sys.stdout if path in (None, "-") else open(path, "w", newline="", encoding="utf-8")
    try:
        w = csv.writer(out, lineterminator="\n")
        w.writerow(["type", "ioc_defanged"])
        for kind, value in rows:
            w.writerow([kind, defang(kind, value)])
    finally:
        if out is not sys.stdout:
            out.close()


# ---------------------------------------------------------------- input
def read_input(path):
    """Plain text is read as UTF-8. A .eml is parsed so that quoted-printable and base64 are decoded properly."""
    if path.lower().endswith(".eml"):
        with open(path, "rb") as fh:
            msg = email.message_from_binary_file(fh, policy=policy.default)
        parts = ["%s: %s" % (k, v) for k, v in msg.items()]          # headers: Received IPs, Return-Path ...
        for part in msg.walk():
            if part.get_content_type() in ("text/plain", "text/html"):
                try:
                    parts.append(part.get_content())
                except (LookupError, UnicodeDecodeError):
                    pass
        return "\n".join(parts)
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Extract defanged IOCs from a text or .eml file.")
    ap.add_argument("input", help="text file or .eml")
    ap.add_argument("-o", "--output", help="CSV file (default: print to the screen)")
    args = ap.parse_args(argv)
    rows = extract(read_input(args.input))
    write_csv(rows, args.output)
    print("%d IOCs" % len(rows), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
