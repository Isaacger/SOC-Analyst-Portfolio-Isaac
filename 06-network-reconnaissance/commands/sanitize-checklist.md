[← Project 06](../README.md) · [Report](../docs/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../docs/evidence-register.md) · [Portfolio](../../README.md)

# Sanitisation record

## Policy

| Data | Decision | Reason |
|---|---|---|
| Windows username | **Masked** | Personal identifier |
| Windows computer name (`LAPTOP-…`) | **Masked** | Device identifier |
| macOS username and hostname in the prompt | **Masked** | Personal and device identifier |
| Image metadata (EXIF/XMP/ICC) | **Stripped** from every published PNG | Can carry device or user details |
| Lab IPs `192.168.56.0/24` | Kept | Non-routable lab addresses. They are the evidence |
| VirtualBox MACs `08:00:27:…` | Kept | Randomly generated virtual NICs on an isolated network, not hardware identifiers. They appear in the raw scan files, which must not be edited, and they are needed for the ARP and identity correlation |
| Hotspot addresses `172.20.10.1` / `.2` | Kept | RFC 1918 private range and the iPhone hotspot default, so they identify nobody. Needed to show finding F7. *(Personal-hotspot MAC or public IP would be masked. Neither appears.)* |
| Nmap code-signing certificate details (E01) | Kept | Public certificate of Nmap Software LLC |
| Author name "Isaac De Arco" | Kept | Intentional portfolio attribution |
| Raw scan files `scans/p06/*` | **Unchanged** | Integrity. Checked against `SHA256SUMS`. They contain no username or hostname |

## What was masked, file by file

| Published file | Masked | Boxes |
|---|---|---|
| E01_2026-11-27_nmap-installer-verification.png | Username in `C:\Users\…\Downloads` | 1 |
| E06_undated_macbook-ping-target.png | `user@hostname` in two prompts | 2 |
| E08_2026-11-27_sysmon-event3-nmap.png | `User:` (DOMAIN\user) and `SourceHostname:` in all 5 events | 10 |
| All others (incl. E10–E12) | Nothing personal present. Metadata stripped only | 0 |
| `terminal-excerpts.md` | Source transcript was already sanitised (host name and account removed). Checked again: no identifiers | — |

Masks are solid black boxes with a white `REDACTED` label, so nothing can be recovered from the published copy. Nothing was redrawn or retyped. Every other pixel is the original screenshot.

## Checklist

- [x] Windows username, profile path and hostname masked
- [x] Title bars, prompts, event fields and filenames checked (`metasploitable`/`METASPLOITABLE` is the lab target's own name and is kept)
- [x] No tokens, licence keys, account IDs or public IPs present
- [x] Technical fields kept: timestamps, process image, ProcessId, protocol, IPs, ports
- [x] No evidence redrawn. Masks only
- [x] Originals kept privately (outside this repo, `private-originals/` is git-ignored)
- [x] Every sanitised image inspected at full resolution
- [x] Raw scan hashes verified identical to the originals
