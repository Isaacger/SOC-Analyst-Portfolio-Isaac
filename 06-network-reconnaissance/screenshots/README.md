[← Project 06](../README.md) · [Report](../docs/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../docs/evidence-register.md) · [Portfolio](../../README.md)

# Screenshot captions

Naming: `E<ID>_<YYYY-MM-DD>_<what>.png`. All images are sanitised copies (see [../commands/sanitize-checklist.md](../commands/sanitize-checklist.md)). Times are UTC+2.

| File | What it shows | Why it matters |
|---|---|---|
| [`E01_2026-11-27_nmap-installer-verification.png`](E01_2026-11-27_nmap-installer-verification.png) | Authenticode signature **Valid** (Nmap Software LLC, DigiCert) and SHA-256 of `nmap-7.993-setup.exe` | The scanner was the genuine, untampered build |
| [`E02_2026-11-27_virtualbox-adapter-host-only.png`](E02_2026-11-27_virtualbox-adapter-host-only.png) | `metasploitable2` Adapter 1 = host-only, promiscuous deny, MAC `08002783F3CA` | Target attached only to the isolated network (I1). The MAC matches E03 and all scans |
| [`E03_2026-11-27_target-isolation-checks.png`](E03_2026-11-27_target-isolation-checks.png) | `ifconfig eth0` = `.101`, `route -n` has no gateway, `ping 8.8.8.8` → *Network is unreachable* | Target has no way out (I2–I4) |
| [`E04_2026-11-27_scanner-ping-and-forwarding.png`](E04_2026-11-27_scanner-ping-and-forwarding.png) | Lenovo → `.101` 3/3 replies; forwarding query empty | Scanner reaches the lab and does not route between its two networks (I5–I6) |
| [`E05_2026-11-27_virtualbox-snapshots.png`](E05_2026-11-27_virtualbox-snapshots.png) | Snapshot 1 at 14:48, Snapshot 2 at 15:38, VM powered off | Rollback point before scanning (RoE 4). Anchors clock check V1 |
| [`E06_undated_macbook-ping-target.png`](E06_undated_macbook-ping-target.png) | MacBook on the hotspot: `ping .101` → 100 % loss | The out-of-scope network cannot reach the lab (I7). **Undated** |
| [`E07_2026-11-27_target-authlog.png`](E07_2026-11-27_target-authlog.png) | Target `auth.log` 08:36–09:17 (target clock): poweroff, boot, login, `sshd`/`rlogind` from `.1`, cron | Target-side footprint. Shows that the SYN scan left **no** entries |
| [`E08_2026-11-27_sysmon-event3-nmap.png`](E08_2026-11-27_sysmon-event3-nmap.png) | 5 Sysmon Event 3 records from `nmap.exe`: 4× UDP DNS to `172.20.10.1:53`, 1× TCP to `.101:21` | Endpoint view. Connect scan visible, SYN scan not. DNS lookups left the lab (F7) |
| [`E09_2026-11-30_target-authlog.png`](E09_2026-11-30_target-authlog.png) | Target `auth.log` 06:25–06:30 (target clock): `sshd` + 6× `rlogind` from `.1` | Footprint of scan 03. Anchor for the −7 h clock offset |
| [`E10_2026-11-30_dns-hygiene-nmap-n-test.png`](E10_2026-11-30_dns-hygiene-nmap-n-test.png) | `nmap -n -sn 192.168.56.101` at 18:04: host up in 0.51 s | Test of the F7 fix: discovery works with DNS lookups turned off |
| [`E11_2026-11-30_target-time-timezone-lease-rpcinfo.png`](E11_2026-11-30_target-time-timezone-lease-rpcinfo.png) | VM: no `dhcp3` lease file, `rpcinfo` not found, `date` → `08:33:49 EST` | Confirms the target time zone (EST = UTC−5) behind the −7 h offset. Records what could not be collected |
| [`E12_2026-11-30_virtualbox-dhcp-server-config.png`](E12_2026-11-30_virtualbox-dhcp-server-config.png) | VirtualBox host-only network: DHCP enabled, server `192.168.56.100`, pool `.101`–`.254` | Confirms `.100` is the DHCP server and that `.101` comes from the lab's own pool (I9) |
