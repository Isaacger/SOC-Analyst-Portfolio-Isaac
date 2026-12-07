[← Project 06](../README.md) · [Report](report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](evidence-register.md) · [Portfolio](../../README.md)

# Appendix: evidence index and integrity

## A. Screenshot evidence (`screenshots/`)

Times are UTC+2. "Time basis" tells you how reliable each time is. See [../analysis/timeline.md](../analysis/timeline.md) for the source codes.

| ID | File | Date / time | Time basis | What it shows | Supports | Masked |
|---|---|---|---|---|---|---|
| E01 | [`E01_2026-11-27_nmap-installer-verification.png`](../screenshots/E01_2026-11-27_nmap-installer-verification.png) | 27 Nov, saved 14:34 | file time | `Get-AuthenticodeSignature` = Valid (Nmap Software LLC / DigiCert). SHA-256 `22E5928D…3782F1B` of `nmap-7.993-setup.exe` | Tool integrity, §4 | username |
| E02 | [`E02_2026-11-27_virtualbox-adapter-host-only.png`](../screenshots/E02_2026-11-27_virtualbox-adapter-host-only.png) | 27 Nov, saved 14:52 | file time | VM `metasploitable2` Adapter 1 → host-only, promiscuous deny, MAC `08002783F3CA`, cable connected | I1 | — |
| E03 | [`E03_2026-11-27_target-isolation-checks.png`](../screenshots/E03_2026-11-27_target-isolation-checks.png) | 27 Nov, saved 15:16 | file time | `loadkeys es`, `ifconfig eth0` (.101), `route -n` (no gateway), `ping 8.8.8.8` → unreachable | I2–I4 | — |
| E04 | [`E04_2026-11-27_scanner-ping-and-forwarding.png`](../screenshots/E04_2026-11-27_scanner-ping-and-forwarding.png) | 27 Nov, saved 15:24 | file time | Failed `ping -c`, then `ping -n 3` 3/3 replies; forwarding query returns nothing | I5–I6 | — |
| E05 | [`E05_2026-11-27_virtualbox-snapshots.png`](../screenshots/E05_2026-11-27_virtualbox-snapshots.png) | 27 Nov 15:38 | in-image | *Instantánea 1* 14:48, *Instantánea 2* 15:38, VM *Apagada* (powered off) | I8, RoE 4 | — |
| E06 | [`E06_undated_macbook-ping-target.png`](../screenshots/E06_undated_macbook-ping-target.png) | **undated** | none | MacBook `ping -c 3 192.168.56.101` → 100 % loss | I7 | user@host |
| E07 | [`E07_2026-11-27_target-authlog.png`](../screenshots/E07_2026-11-27_target-authlog.png) | 27 Nov, saved 16:30; log 08:36–09:17 target | log lines | Poweroff, boot, login, `sshd`/`rlogind` footprint of the 15:47 `-sV`; no SYN-scan footprint | §7.3, §7.4, clock | — |
| E08 | [`E08_2026-11-27_sysmon-event3-nmap.png`](../screenshots/E08_2026-11-27_sysmon-event3-nmap.png) | 27 Nov 16:08–16:21 | in-image | 5 nmap Event 3 records: 4× UDP DNS → `172.20.10.1:53`, 1× TCP → `.101:21` | §7.3, §7.4, F7 | user, host ×5 |
| E09 | [`E09_2026-11-30_target-authlog.png`](../screenshots/E09_2026-11-30_target-authlog.png) | 30 Nov, saved 13:38; log 06:25–06:30 target | log lines | `sshd` + 6× `rlogind` footprint of scan 03 | §7.4, clock anchor | — |
| E10 | [`E10_2026-11-30_dns-hygiene-nmap-n-test.png`](../screenshots/E10_2026-11-30_dns-hygiene-nmap-n-test.png) | 30 Nov 18:04 | in-image | `nmap -n -sn 192.168.56.101`: host up, 0.51 s | F7 fix test, §7.4.1 | — |
| E11 | [`E11_2026-11-30_target-time-timezone-lease-rpcinfo.png`](../screenshots/E11_2026-11-30_target-time-timezone-lease-rpcinfo.png) | 30 Nov, saved 18:27; VM `date` 08:33:49 EST | in-image (VM clock) | No `dhcp3` lease file; `sudo poweroff` password refused; `rpcinfo` not found; `date` → EST | Time zone, §7.2, §7.5 | — |
| E12 | [`E12_2026-11-30_virtualbox-dhcp-server-config.png`](../screenshots/E12_2026-11-30_virtualbox-dhcp-server-config.png) | 30 Nov, saved 18:32 | file time | Host-only adapter `192.168.56.1/24`; DHCP enabled, server `.100`, mask `/24`, pool `.101`–`.254` | I9, §7.1 | — |

## B. Raw scan evidence (`scans/p06/`, unedited)

| ID | Basename | Formats | Scan | Run |
|---|---|---|---|---|
| S01 | `01-discovery` | .nmap .gnmap .xml | `-sn` ARP discovery | Fri 27 Nov 16:08:17 |
| S02 | `01b-discovery-icmp` | .nmap .gnmap .xml | `-sn --disable-arp-ping` | Fri 27 Nov 16:09:51 |
| S03 | `02-tcp-all` | .nmap .gnmap .xml | `-sS -p- -T4` | Fri 27 Nov 16:14:11 |
| S04 | `03-versions` | .nmap .gnmap .xml | `-sV -T3 -p <30>` | **Mon 30 Nov 13:30:36** |
| S05 | `04-udp-top20` | .nmap .gnmap .xml | `-sU --top-ports 20` | Fri 27 Nov 16:19:26 |
| S06 | `05-connect-scan` | .nmap .gnmap .xml | `-sT -p 21,22,80` | Fri 27 Nov 16:21:37 |

To verify integrity, run this from `scans/p06/`: `sha256sum -c SHA256SUMS`. In PowerShell, use `Get-FileHash` and compare the values. All 18 files match the originals byte for byte.

## B2. Terminal excerpts ([../commands/terminal-excerpts.md](../commands/terminal-excerpts.md))

| ID | What | Supports |
|---|---|---|
| T01 | Folder listing plus `Error #487`: the first scan 03 attempt failed at Fri 16:18 | §6, §11 |
| T02 | Sysmon query after the `-n` test, with an assessment of why it is inconclusive | §7.4.1 |

## C. Separated evidence (`evidence-separated/`)

| ID | File | Why separated |
|---|---|---|
| X01 | `duplicates/X01_2026-11-27_forwarding-recheck.png` | The same forwarding check as E04, repeated about 10 minutes later with an identical result. Kept to show the check was repeated, but not cited as independent proof |
| X02 | `earlier-sV-scan/X02_2026-11-27_earlier-nmap-sV-top1000.png` | A `-sV` run at 15:47 with top-1000 ports, saved to an old working folder from an earlier project plan (`05-metasploitable-scan`), not the portfolio's Project 05. Not part of the P06 scan set. Used **only** to explain the 15:47 `auth.log` lines (clock check V3) |
| X03 | `earlier-sV-scan/X03_2026-11-27_earlier-sV-output-files.png` | Directory listing of X02's output files (15:47). Same reason |

## D. Chain of custody: originals → published copies

SHA-256 values are truncated to 16 characters. Originals are kept privately and are not in this repository.

| Original filename (raw folder) | Original SHA-256 | Published as | Published SHA-256 |
|---|---|---|---|
| `2026-11-27_project06_nmap-installer-verification.png` | `0226a93c21719545` | E01 | `15367fa645dea88c` |
| `01-vbox-network-host-only.png` | `4d20c936ba4b8cac` | E02 | `7c85ac6940297c0a` |
| `04-06-vm-network-checks.png` | `722108fa32c19980` | E03 | `bf20e68768708650` |
| `07-08-lenovo-connectivity-forwarding.png` | `2908cb0caa4398c7` | E04 | `7da91024dc15b521` |
| `10-snapshot-clean.png` | `2f4f7b5bce4951a6` | E05 | `031f9017d4c47ad6` |
| MacBook ping (supplied separately) | `3be185c09a0a50c4` | E06 | `cf67ae720ac9a88f` |
| `06-auth-log-after-scans.png` | `2db26f12e8f3a91f` | E07 | `433668882b34bcaa` |
| `07-sysmon-event3-nmap.png` | `e151504574e288aa` | E08 | `581926d6b3a384c5` |
| `metasploitable ports.PNG` | `f4c62c7b17caa654` | E09 | `dc02b7a626b8a465` |
| `08-lenovo-forwarding-disabled.png` | `3bb8982a128a26cc` | X01 | `26e4b58449c1cb26` |
| `01-nmap-service-scan.png` | `38012a4bbc07a065` | X02 | `dc3bbc3452ab3b5b` |
| `02-nmap-output-files.png` | `dba8121b9c325d93` | X03 | `43a146f9a212b744` |
| `P06-Test1-DNS-Scope-Hygiene.png` | `c25842e00535c9d5` | E10 | `264bffd8ce26227b` |
| `P06-Evidence3-VM-Time-Timezone.png` | `e4060dd9026babe0` | E11 | `03a3474d2da3a1e8` |
| `P06-Evidence4-VirtualBox-DHCP-Configuration.png` | `89f10da42d50b213` | E12 | `a4a173698537140d` |

## E. Reproducibility

- Isolation checks: [../commands/isolation-checks.md](../commands/isolation-checks.md)
- Exact commands: [../commands/scan-commands.md](../commands/scan-commands.md)
- Runnable script: [../commands/scan-commands.ps1](../commands/scan-commands.ps1)
- Sanitisation: [../commands/sanitize-checklist.md](../commands/sanitize-checklist.md)

## F. Evidence rules followed

- Raw scan files are preserved unchanged and verified by hash.
- Published screenshots differ from the originals only by masks and stripped metadata. Nothing was redrawn.
- Every claim in the report carries an evidence ID or a label: [Interpretation], [Hypothesis] or [Unknown].
