[← Project 03](../README.md) · [Full report](../docs/report.md) · [Portfolio](../../README.md)

# Sysmon configurations

| File | What it is | SHA-256 (start) | Evidence |
|---|---|---|---|
| [sysmon-before.xml](sysmon-before.xml) | The "log everything" config that was running before (applied as `sysmon-lab.xml`). Every logging section is set to exclude with no rules, so everything is logged | `c20b9b98…` | [E01](../screenshots/E01_2026-11-22_config-before.png) |
| [sysmon-p03.xml](sysmon-p03.xml) | The curated config: SwiftOnSecurity baseline (v74) + 6 exact-path forwarder exclusions at lines 86–89 and 551–552 | `196066f4…` | [E05](../screenshots/E05_2026-11-22_config-after.png), [E04](../screenshots/E04_2026-11-22_forwarder-exclusion-rules.png) |

Both files are kept **byte-for-byte** as they ran, so their hashes match what Sysmon reported ([E06](../screenshots/E06_2026-11-22_repo-config-hashes.png)). Don't edit them in place: copy one first, or its hash will no longer match.

Apply a config (elevated PowerShell): `sysmon64 -c sysmon-p03.xml` · Roll back: `sysmon64 -c sysmon-before.xml`

The baseline is [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) (CC BY 4.0). The attribution is kept in the file header.
