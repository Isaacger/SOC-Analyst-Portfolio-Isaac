import os
import tempfile

import iocx
from iocx import defang, extract, refang, unfold_quoted_printable, write_csv


def kinds(rows, kind):
    return [v for k, v in rows if k == kind]


# ---- defang / refang -------------------------------------------------------
def test_defang_url():
    assert defang("url", "https://login.example.org/a?x=1") == "hxxps://login[.]example[.]org/a?x=1"


def test_defang_email_ip_domain():
    assert defang("email", "a.b@example.net") == "a[.]b[@]example[.]net"
    assert defang("ipv4", "192.0.2.10") == "192[.]0[.]2[.]10"
    assert defang("domain", "example.com") == "example[.]com"


def test_defang_leaves_hashes_alone():
    h = "d41d8cd98f00b204e9800998ecf8427e"
    assert defang("md5", h) == h


def test_refang_input():
    text = "hxxps://bad[.]example[.]org/x and 192[.]0[.]2[.]10 and a[@]example[.]net"
    out = refang(text)
    assert "https://bad.example.org/x" in out
    assert "192.0.2.10" in out
    assert "a@example.net" in out


def test_refang_then_extract_finds_defanged_iocs():
    rows = extract("seen at hxxp://bad[.]example[.]org/p and 198[.]51[.]100[.]7")
    assert "http://bad.example.org/p" in kinds(rows, "url")
    assert "bad.example.org" in kinds(rows, "domain")
    assert "198.51.100.7" in kinds(rows, "ipv4")


# ---- quoted-printable ------------------------------------------------------
def test_qp_softbreak_rejoins_url():
    rows = extract("go to https://files.example.com/portal/a=\nbc/download?token=3D42 now")
    assert kinds(rows, "url") == ["https://files.example.com/portal/abc/download?token=42"]


def test_qp_helper_handles_crlf():
    assert unfold_quoted_printable("ab=\r\ncd=3Dx") == "abcd=x"


# ---- de-duplication --------------------------------------------------------
def test_dedup_live_and_defanged_copies():
    text = "https://x.example.org/a  hxxps://x[.]example[.]org/a  HTTPS://x.example.org/a"
    urls = kinds(extract(text), "url")
    assert len(urls) == 1          # scheme and host are case-insensitive, so all three are one URL
    assert extract("192.0.2.10 192[.]0[.]2[.]10 192.0.2.10").count(("ipv4", "192.0.2.10")) == 1


def test_dedup_email_case_insensitive():
    rows = extract("Billing@Example.NET and billing@example.net")
    assert kinds(rows, "email") == ["billing@example.net"]


# ---- IPv4 ------------------------------------------------------------------
def test_ipv4_range_999_rejected():
    assert kinds(extract("host 999.1.1.1 and 256.0.0.1"), "ipv4") == []


def test_ipv4_valid_edges_accepted():
    assert kinds(extract("0.0.0.0 255.255.255.255 192.0.2.10"), "ipv4") == ["0.0.0.0", "255.255.255.255", "192.0.2.10"]


def test_ipv4_version_string_with_keyword_rejected():
    assert kinds(extract("Version 2.3.4.5 and v1.2.3.4 and build 10.0.1.2"), "ipv4") == []


def test_ipv4_bare_version_is_still_taken_documented_limit():
    # Without a keyword in front, 2.3.4.5 is indistinguishable from an IP. This test records that choice.
    assert kinds(extract("the value 2.3.4.5 appears"), "ipv4") == ["2.3.4.5"]


def test_ipv4_five_groups_is_not_an_ip():
    assert kinds(extract("1.2.3.4.5"), "ipv4") == []


# ---- hashes ----------------------------------------------------------------
def test_sha256_not_md5_or_sha1():
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    rows = extract(sha256)
    assert rows == [("sha256", sha256)]


def test_each_hash_length_goes_to_its_own_type():
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    rows = extract(f"{md5} {sha1}")
    assert kinds(rows, "md5") == [md5] and kinds(rows, "sha1") == [sha1]


def test_odd_length_hex_ignored():
    assert extract("a" * 33) == []
    assert extract("b" * 128) == []     # sha512: out of scope, must not be split into smaller hashes


# ---- domains / false positives --------------------------------------------
def test_file_names_are_not_domains():
    assert kinds(extract("see report.txt and run.py and evil.exe"), "domain") == []


def test_domain_from_url_and_email():
    rows = extract("http://a.example.org/x and u@mail.example.net")
    assert set(kinds(rows, "domain")) == {"a.example.org", "mail.example.net"}


def test_trailing_punctuation_not_in_url():
    assert kinds(extract("Open https://example.com/a. Then (https://example.com/b)."), "url") == [
        "https://example.com/a", "https://example.com/b"]


# ---- files and CSV ---------------------------------------------------------
def test_write_csv_is_defanged(tmp_path):
    out = tmp_path / "o.csv"
    write_csv(extract("http://a.example.org/x 192.0.2.10"), str(out))
    text = out.read_text(encoding="utf-8")
    assert text.splitlines()[0] == "type,ioc_defanged"
    assert "hxxp://a[.]example[.]org/x" in text and "192[.]0[.]2[.]10" in text
    assert "http://" not in text


def test_eml_file_is_decoded(tmp_path):
    eml = tmp_path / "m.eml"
    eml.write_bytes(
        b"From: a@example.net\r\nTo: b@example.org\r\nSubject: x\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
        b"link https://files.example.com/p/a=\r\nbc?x=3D1\r\n")
    rows = extract(iocx.read_input(str(eml)))
    assert "https://files.example.com/p/abc?x=1" in kinds(rows, "url")
    assert "a@example.net" in kinds(rows, "email")
