[← Project 06](../README.md) · [Report](../report/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../report/appendix.md) · [Portfolio](../../README.md)

# Project 06 — Network Reconnaissance & Defensive Visibility

| | |
|---|---|
| Status | Complete |
| Work sessions | **Fri 2026-11-27**: lab build, isolation, scans 01/01b/02/04/05, telemetry · **Mon 2026-11-30**: scan 03 re-run, log review, follow-up evidence (DNS `-n` test, VM time zone, DHCP config), write-up |
| Report date | 2026-11-30 |
| Author | Isaac De Arco |
| GitHub folder | `06-network-reconnaissance/` |
| Time zone | All times are scanner-host local time, **UTC+2**, unless marked *target clock* (see §7.5) |

Conclusion labels used in this report:
**[Observed]** seen directly in a file or screenshot · **[Confirmed]** observed in two or more independent sources · **[Interpretation]** my reading of what was observed · **[Hypothesis]** a likely explanation that still needs a test · **[Unknown]** no evidence either way.

Evidence IDs (`E01`–`E12`, `S01`–`S06`, `T01`–`T02`) are listed in [appendix.md](appendix.md).

---

## 1. Overview

I ran authorised Nmap reconnaissance from a Windows 10 host against a Metasploitable 2 VM on an isolated VirtualBox host-only network (`192.168.56.0/24`). Before scanning, I checked the isolation from three sides: the target, the scanner and an out-of-scope device. I then ran six scans: two host-discovery methods, all 65,535 TCP ports, service versions, the top 20 UDP ports and a TCP connect scan. Discovery found **3 live hosts**. The target exposed **30 open TCP ports** on Friday. On Monday, **26** were open, with **25** returning a version string. UDP showed **2 open** and **3 open|filtered** ports. I then compared what the scans left in the defender's logs, using Windows Sysmon Event 3 and the target's `auth.log`. One finding was unexpected. The scan packets stayed inside the lab, but **Nmap's DNS lookups went out through the internet-connected hotspot**. I re-ran discovery with `-n`, which turns off those lookups, as the fix (E10).

## 2. Objectives

- Discover the live hosts on the isolated lab network and explain the difference between ARP and ICMP discovery.
- Enumerate all TCP ports, the service versions and the top 20 UDP ports.
- Compare SYN and connect scans, including what each one leaves in the logs.
- Turn the raw output into prioritised findings and remediation.
- Correlate scanner-side, endpoint-side and target-side evidence on one timeline.

## 3. Scope and Authorisation

I own every system in scope. The full rationale is in [../docs/scope-and-roe.md](../docs/scope-and-roe.md).

| In scope | Out of scope |
|---|---|
| `192.168.56.0/24`, the VirtualBox host-only network on the Lenovo | Phone hotspot subnet (`172.20.10.0/28`) and the phone itself |
| Metasploitable 2 at `192.168.56.101`: discovery, all-port TCP, `-sV`, top-20 UDP, connect scan | MacBook (workstation, not a target; used only for one negative reachability test) |
| VirtualBox DHCP server `192.168.56.100`: discovery only | Any internet or carrier address |
| Reading logs on Metasploitable | Any exploitation, including port 1524. Vulnerability assessment is planned for Project 11 |

**Rules of engagement:** timing no faster than `-T4`; no NSE scripts; host-only adapter only; snapshot before scanning; stop if any isolation check fails.

**RoE compliance** **[Confirmed]** (S01–S06 command lines): the fastest timing used was `-T4` (scan 02), no `--script`/`-sC`/`-A` was used, and every target was inside `192.168.56.0/24`. Snapshot 2 was taken at 15:38, before the first P06 scan at 16:08 (E05).

The scope was written down at 14:21 on 2026-11-27, before the first scan at 16:08. *Signed: Isaac, 2026-11-27.*

## 4. Lab Environment

| Component | Detail | Source |
|---|---|---|
| Scanner host | Lenovo IdeaPad 320, Windows 10 Home 22H2, Spanish locale | Author notes |
| Scanner | Nmap **7.993**. The installer's Authenticode signature is valid (signer: Nmap Software LLC; issuer: DigiCert) and its SHA-256 was recorded | E01, S01–S06 headers |
| Packet driver | Npcap. **Version not recorded** | [Unknown] |
| Hypervisor | Oracle VirtualBox. Host-only adapter `192.168.56.1/24`; **DHCP server enabled at `192.168.56.100`**, pool `.101`–`.254`. VirtualBox version not recorded | E02, E05, E12 |
| Target | Metasploitable 2, VM name `metasploitable2`, clock time zone **EST (UTC−5)**, adapter 1 = *Adaptador sólo anfitrión* (host-only), promiscuous mode *Denegar* (deny), MAC `08:00:27:83:F3:CA` | E02, E11 |
| Endpoint telemetry | Sysmon, Event ID 3 (network connection). **Version and config not recorded** | E08 |
| Network | Host-only `192.168.56.0/24`. VM route table has no default gateway | E03 |
| Lenovo interfaces | Host-only `192.168.56.1` (scanner) and Wi-Fi to the phone hotspot `172.20.10.2` | E08, S01 |

### Isolation proof

Checks I1–I8 ran on 2026-11-27, before the scans. The MacBook check (I7) is undated, and I9 was captured on 2026-11-30.

| # | Check | Command | Result | Pass | Evidence |
|---|---|---|---|---|---|
| I1 | VM adapter mode | VirtualBox → Settings → Red | Adapter 1 attached to **VirtualBox Host-Only Ethernet Adapter**, cable connected | ✅ | E02 |
| I2 | VM address | `ifconfig eth0` | `inet addr:192.168.56.101`, Mask `255.255.255.0`, HWaddr `08:00:27:83:f3:ca` | ✅ | E03 |
| I3 | No default gateway | `route -n` | One route only: `192.168.56.0  0.0.0.0  255.255.255.0  U  eth0`. No `0.0.0.0` destination line | ✅ | E03 |
| I4 | No internet from VM | `ping -c 3 8.8.8.8` | `connect: Network is unreachable` | ✅ | E03 |
| I5 | Lenovo reaches VM | `ping -n 3 192.168.56.101` | 3/3 replies, TTL=64, 1–4 ms | ✅ | E04 |
| I6 | No IP forwarding on Lenovo | `Get-NetIPInterface \| Where-Object {$_.Forwarding -eq "Enabled"}` | No output, so no interface forwards | ✅ | E04 (re-check X01) |
| I7 | Hotspot side cannot reach VM | MacBook: `ping -c 3 192.168.56.101` | 3 sent, 0 received, 100 % loss | ✅ | E06 |
| I8 | Clean rollback point | VirtualBox snapshots | *Instantánea 1* 14:48, *Instantánea 2* 15:38, VM powered off | ✅ | E05 |
| I9 | Addressing comes only from the lab's own DHCP | VirtualBox → Red → Redes solo-anfitrión → Servidor DHCP *(captured 30 Nov)* | Server `192.168.56.100`, mask `255.255.255.0`, pool `.101`–`.254`, enabled | ✅ | E12 |

**[Confirmed]** The target identity is consistent across three independent sources. The MAC `08:00:27:83:F3:CA` appears in the VirtualBox settings (E02), in the VM's `ifconfig` (E03) and in every Nmap result for `.101` (S01–S06).

**[Interpretation]** Isolation rests on the combined checks I1–I6: host-only mode, no gateway, no forwarding. The MacBook test (I7) adds a view from outside the lab, but on its own it does not prove isolation. The E06 screenshot has **no timestamp**, so its exact time is [Unknown].

### Topology

See [../docs/topology.md](../docs/topology.md).

## 5. Scenario and Hypothesis

**Scenario:** an attacker has a foothold on one machine inside a small network and maps everything it can reach from there.

**Prediction before scan 01:** **[Unknown]** No prediction was written down before scan 01 ran. I have not added one afterwards, because a prediction written after the results is not a real test. This gap is listed as a process lesson (§12, lesson 3).

## 6. Methodology

Commands are copied verbatim from the header of each raw output file. The full record is in [../commands/scan-commands.md](../commands/scan-commands.md).

| # | Command (as executed) | Started | Duration | Why |
|---|---|---|---|---|
| 01 | `nmap -sn -oA 01-discovery 192.168.56.0/24` | Fri 16:08:17 | 9.80 s | Host discovery with Nmap's default method (ARP on a local segment) |
| 01b | `nmap -sn --disable-arp-ping -oA 01b-discovery-icmp 192.168.56.0/24` | Fri 16:09:51 | 209.01 s | Same sweep with ARP ping disabled, to compare methods |
| 02 | `nmap -sS -p- -T4 -oA 02-tcp-all 192.168.56.101` | Fri 16:14:11 | 12.44 s | Half-open SYN scan of all 65,535 TCP ports |
| 04 | `nmap -sU --top-ports 20 -oA 04-udp-top20 192.168.56.101` | Fri 16:19:26 | 15.82 s | Sample of the most common UDP services |
| 05 | `nmap -sT -p 21,22,80 -oA 05-connect-scan 192.168.56.101` | Fri 16:21:37 | 1.02 s | Full-handshake connect scan, to compare the log footprint with 02 |
| 03 | `nmap -sV -T3 -p <30 ports from 02> -oA 03-versions 192.168.56.101` | **Mon 30 Nov** 13:30:36 | 17.64 s | Version detection on exactly the ports that 02 found open |

Scan 03 ran on **Monday 30 Nov**, after 04 and 05. Its port list is exactly the 30 open ports from 02. This matches Block 3 of the script, which builds the list from `02-tcp-all.gnmap`.

## 7. Evidence and Results

### 7.1 Host discovery: ARP vs ICMP

| IP | Identified as | In 01 (ARP) | In 01b (no ARP ping) | MAC |
|---|---|---|---|---|
| 192.168.56.1 | Lenovo host-only adapter (scanner itself) | ✅ `localhost-response` | ✅ `localhost-response` | — |
| 192.168.56.100 | VirtualBox host-only DHCP server **[Confirmed]** (E12) | ✅ `arp-response` | ✅ `echo-reply` | `08:00:27:21:CB:D2` |
| 192.168.56.101 | Metasploitable 2 **[Confirmed]** (E02, E03) | ✅ `arp-response` | ✅ `echo-reply` | `08:00:27:83:F3:CA` |

- **[Observed]** Both methods found the same 3 hosts. The ARP sweep took **9.80 s**. The sweep without ARP took **209.01 s** and logged **253** `refresh_hostbatch: Failed to determine dst MAC address` lines, one for each address with no host on it (256 − 3 live hosts).
- **[Interpretation]** On Ethernet, the scanner cannot send an ICMP echo until it knows the destination's MAC address, and it learns that through ARP. `--disable-arp-ping` only stops Nmap from *using ARP as the discovery probe*. Layer-2 resolution still has to happen first. Empty addresses could not be resolved, which explains the 253 errors and most of the slowdown. 01b still printed MAC addresses for both VMs, which shows that ARP had resolved them.
- **[Interpretation]** **Why ARP cannot be blocked on a local segment:** IPv4 over Ethernet cannot deliver any frame without ARP. A host that refused to answer ARP could not talk to its own subnet at all. That makes ARP discovery the most reliable method for an attacker on the same segment, and it cannot be filtered with the host firewalls that block ICMP.
- **[Confirmed]** `.100` is the VirtualBox DHCP server. The VirtualBox DHCP configuration lists the server address as `192.168.56.100` (E12), and the host that answered at `.100` has a VirtualBox MAC (`08:00:27:21:CB:D2`, S01). The target's address `.101` is the first address in the pool (`.101`–`.254`). **[Unknown]** which lease the target actually holds: there is no lease file at `/var/lib/dhcp3/` (E11).

### 7.2 Port and service scans

| Scan | Result | Evidence |
|---|---|---|
| 02 `-sS -p-` (Fri) | **30 open** TCP ports, 65,505 closed (RST) | S03 |
| 03 `-sV` (Mon) | **26 open**, **4 closed** (50647, 52026, 57965, 58571). **25** ports returned a version string; 513/tcp returned only `login?` | S04, E09 |
| 04 `-sU --top-ports 20` (Fri) | **2 open** (53 domain, 137 netbios-ns), **3 open\|filtered** (68 dhcpc, 69 tftp, 138 netbios-dgm), 15 closed | S05 |
| 05 `-sT -p 21,22,80` (Fri) | 21, 22 and 80 open, matching 02 for the same ports | S06 |

The full service inventory and risk notes are in [../analysis/findings.md](../analysis/findings.md).

**Port-state difference between 02 and 03:**
- **[Observed]** The four high ports that were open on Friday were closed on Monday. All 26 well-known service ports matched.
- **[Hypothesis]** These are dynamically assigned RPC ports (for example NFS `mountd`, `nlockmgr` and `status`, registered through `rpcbind` on 111). They move whenever the VM boots.
- **[Interpretation]** One clue supports a reboot between the two sessions. On Friday, `sshd` started as PID 3900 after the 15:39 boot. On Monday, the PIDs were still only around 4571–4821 (E09). Three days of continuous uptime with hourly cron jobs would have pushed PIDs much higher, so a fresh boot shortly before Monday's scan is more likely.
- **Tried on 30 Nov:** `rpcinfo -p` on the target returned `command not found` (E11), so there is no RPC port map. Nothing was installed to get one. The explanation stays a **[Hypothesis]**. Next step: `uptime` and `netstat -tlnp` on the target, compared with a new `-p-` scan.

### 7.3 SYN vs connect

| | `-sS` (02) | `-sT` (05) |
|---|---|---|
| Handshake | Half-open: SYN → SYN/ACK → RST. The connection never completes | Full 3-way handshake through the OS socket API, then closed |
| Privileges needed | Administrator plus Npcap (raw packets) | None (ordinary user sockets) |
| Time taken | 12.44 s for **65,535** ports | 1.02 s for **3** ports. Not comparable per port, because the scopes differ |
| Seen in target `auth.log` | **No [Observed].** No `sshd`/`rlogind` entry during the 02 window (target clock 09:14:11–09:14:23), between CRON entries at 09:09:01 and 09:17:01 (E07) | **[Unknown]** for scan 05. E07 ends at 09:17:01 target time (16:17 local), before scan 05 at 16:21:37. Full-connect `-sV` runs **do** appear: Fri 15:47 and Mon 13:30, see §7.4 |
| Seen in Sysmon Event 3 | **No TCP event [Observed].** The only nmap event at 16:14:12 is a UDP DNS query to `172.20.10.1:53` (E08) | **Yes [Observed].** TCP `192.168.56.1:40930 → 192.168.56.101:21` (ftp), `Initiated: true`, 16:21:38 (E08) |

**[Interpretation]** Npcap sends SYN-scan packets below the Windows TCP/IP stack, so the stack never records a connection and Sysmon Event 3 has nothing to log. On the target, the handshake never completes, so `inetd`/`sshd` never accept a connection and write nothing. A connect scan uses normal sockets and is visible at both ends. *Stealth* here means "not logged by applications". The packets still cross the wire, and network monitoring (IDS, flow logs) would see the SYN burst.

### 7.4 Defender-side footprint

**Target `auth.log`, Friday 27 Nov (E07, captured 16:30):**

| Target clock | Local (UTC+2) | Entry | Matches |
|---|---|---|---|
| 08:36:28 | 15:36:28 | `sudo … COMMAND=/sbin/poweroff` | VM shut down before Snapshot 2 at 15:38 (E05) |
| 08:39:45 | 15:39:45 | `sshd[3900]: Server listening on :: port 22` | VM boot after the snapshot |
| 08:44:05 | 15:44:05 | `login: session opened for user msfadmin` | Console login |
| 08:47:42 | 15:47:42 | `sshd[4547]: Did not receive identification string from 192.168.56.1` | `nmap -sV -T3` run at 15:47 (X02) |
| 08:47:47–48 | 15:47:47–48 | `rlogind[4557/4575]: Connection from 192.168.56.1 on illegal port` | Same `-sV` run |
| 09:09:01, 09:17:01 | 16:09, 16:17 | CRON sessions only | Scans 01/01b/02 ran in this window and left **no** entries |

**Target `auth.log`, Monday 30 Nov (E09, captured 13:38):**

| Target clock | Local | Entry | Matches |
|---|---|---|---|
| 06:30:39 | 13:30:39 | `sshd[4761]: Did not receive identification string from 192.168.56.1` | Scan 03, started 13:30:36 |
| 06:30:46–47 | 13:30:46–47 | `rlogind` × 6: `Connection from 192.168.56.1 on illegal port` | Scan 03, finished 13:30:54 |

- **[Observed]** Every footprint line names `192.168.56.1`, the scanner's host-only address. None of them shows a successful authentication.
- **[Interpretation]** The `-sV` probes open full connections. `sshd` logs a client that connects but never sends an SSH banner. `rlogind` rejects the connection because Nmap's source port is above 1023, and the r-services trust only "privileged" source ports below 1024, which they treat as proof of a root-owned client.

**Sysmon Event 3, Friday 27 Nov (E08):** the query returned the 5 newest nmap events from the last 30 minutes.

| TimeCreated | Proto | Source → Destination | Matches |
|---|---|---|---|
| 16:08:27 | UDP | `172.20.10.2:55284 → 172.20.10.1:53` | End of scan 01 (done 16:08:27) |
| 16:13:20 | UDP | `172.20.10.2:50772 → 172.20.10.1:53` | End of scan 01b (done 16:13:20) |
| 16:14:12 | UDP | `172.20.10.2:62462 → 172.20.10.1:53` | Start of scan 02 (16:14:11) |
| 16:19:27 | UDP | `172.20.10.2:58653 → 172.20.10.1:53` | Start of scan 04 (16:19:26) |
| 16:21:38 | TCP | `192.168.56.1:40930 → 192.168.56.101:21` | Scan 05 (16:21:37) |

- **[Confirmed]** Each Sysmon event falls within about 1 s of a scan start or end in the Nmap file headers. All five events come from different nmap processes (ProcessId 2852, 11012, 13328, 10572, 10340), one per scan.
- **[Interpretation]** **The scan packets stayed in the lab, but Nmap's DNS lookups did not.** For every live host, Nmap by default asks the system DNS server for the host's name. On the Lenovo, that server is the phone hotspot (`172.20.10.1`), on the internet-facing side. The query contents are not visible in E08, so "these were reverse-DNS (PTR) lookups for the lab addresses" remains a **[Hypothesis]**. It fits Nmap's default behaviour and the timing. Either way, scan-related traffic crossed out of the isolated network. See finding **F7** and the `-n` recommendation.
- **[Observed]** Sysmon shows only **one** TCP event for scan 05 (port 21), and no DNS event for scan 05. Ports 22 and 80 are absent from the 5 events shown. **[Unknown]** whether the Sysmon configuration filtered them or the `-First 5` limit cut them off. Sysmon does not show every probe.
- **[Observed]** In every event, `UtcTime` is about 7.4 s later than `TimeCreated` (for example 14:21:45.913 UTC against 16:21:38 local). **[Unknown]** cause. The analysis relies on `TimeCreated`, which matches the Nmap headers to the second.

### 7.4.1 Fix tested: `-n` (Mon 30 Nov, 18:04)

| Step | Result | Evidence |
|---|---|---|
| `nmap -n -sn 192.168.56.101` | Host up, MAC `08:00:27:83:F3:CA`, 0.51 s. `-n` turns off all DNS lookups | E10 [Observed] |
| Sysmon Event 3 query, last 30 min, messages matching `192.168.56.101`, first 10 | Only OneDrive connections shown, no nmap events | T02 [Observed] |

**[Interpretation]** Per the Nmap documentation, `-n` prevents the lookups behind F7, and the test confirms the option works in this lab. The Sysmon check is **inconclusive**, though. The query kept only events whose message contains `192.168.56.101`, while a DNS event goes to `172.20.10.1`, so a DNS event could not have shown up either way. A clean before/after comparison needs a query filtered on the process (`-match 'nmap'`). The rules of engagement now require `-n` on every lab scan ([scope-and-roe.md](../docs/scope-and-roe.md)). The full test write-up and the 2-minute closing procedure are in [Test 1B](../docs/test-1b-sysmon-dns-comparison.md).

### 7.5 Clock correlation

The target's clock runs **7 h 00 min behind** the scanner's local time. I derived this from Monday's scan 03 and checked it against three independent Friday anchors: poweroff → snapshot, `sshd` start → reboot, and the 15:47 `-sV` → `sshd`/`rlogind` lines. All three agree to within a minute. **[Confirmed]** The VM's own `date` output shows its time zone as **EST** (E11), which is UTC−5. The scanner runs on UTC+2, so the 7-hour gap is a time-zone difference, not clock error. Details are in [../analysis/correlation.md](../analysis/correlation.md).

## 8. Analysis and Findings

No CVE research here, only versions. CVE mapping is planned for Project 11 (Vulnerability Assessment). Every version string is scanner-reported **[Observed]** and was not checked on the target.

| # | Port/Proto | Service | Version (S04) | Initial risk note |
|---|---|---|---|---|
| F1 | 1524/tcp | bindshell | `Metasploitable root shell` | Banner says unauthenticated root shell. Highest priority, out of scope to test |
| F2 | 512, 513, 514/tcp + 23/tcp | rexec / rlogin / rsh + telnet | netkit-rsh rexecd, `login?`, Netkit rshd, Linux telnetd | Cleartext, trust-based remote access. `rlogind` was seen rejecting the scanner in the logs |
| F3 | 21/tcp, 2121/tcp | ftp | vsftpd 2.3.4, ProFTPD 1.3.1 | Two cleartext FTP daemons, both legacy builds |
| F4 | 3306, 5432/tcp | mysql, postgresql | MySQL 5.0.51a-3ubuntu5, PostgreSQL 8.3.0–8.3.7 | Databases reachable from the whole subnet |
| F5 | 5900, 6000/tcp | vnc, X11 | VNC protocol 3.3, X11 (access denied) | Remote display services |
| F6 | 139, 445, 111, 2049/tcp | Samba, rpcbind, NFS | Samba 3.X–4.X, RPC #100000, NFS 2-4 | File sharing and RPC exposure |
| F7 | — (scanner side) | DNS from scan host | — | Nmap DNS lookups left the lab through the hotspot (§7.4). `-n` fix tested (E10, §7.4.1) |
| F8 | 22, 25, 53, 80, 1099, 3632, 6667/6697, 8009, 8180, 8787 | various | see findings | Legacy application stack. Large attack surface |

**Top 3 to report first:**
1. **F1 1524/tcp.** If the banner is accurate, any host on the network gets a root shell without a password. That is the worst possible outcome, and it needs no exploit at all.
2. **F2 r-services + telnet.** Authentication is cleartext or based on host trust. One sniffed session or one spoofed trusted host gives full access.
3. **F4 databases.** Data stores should never be reachable from a general subnet. Together with legacy versions, they are a direct path to the data itself.

## 9. MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Discovery | T1018 Remote System Discovery | Scans 01, 01b (S01, S02) |
| Discovery | T1046 Network Service Discovery | Scans 02, 03, 04, 05 (S03–S06) |

## 10. Detection / Response / Remediation

### Remediation per service

| Service | Action | Why |
|---|---|---|
| 1524 bindshell | **Disable** and investigate. In a real environment, treat the host as compromised and rebuild it | No legitimate reason for a listening root shell |
| 512–514 r-services, 23 telnet | **Disable**. Replace with SSH using key auth | Cleartext and host-trust authentication |
| 21 vsftpd, 2121 ProFTPD | **Disable**, or replace with SFTP | Cleartext credentials; two daemons for one job |
| 3306 MySQL, 5432 PostgreSQL | **Restrict** with a host firewall to the app server only, then **update** | Data exposure |
| 5900 VNC, 6000 X11 | **Disable**, or tunnel over SSH | Remote control of the desktop |
| 139/445 Samba, 111/2049 NFS | **Restrict** exports and shares, then **update** | Unauthorised file access |
| 3632 distccd, 8787 DRb, 1099 RMI | **Disable** | Remote code-execution-by-design services |
| 6667/6697 IRC, 8009 AJP, 8180 Tomcat, 80 Apache, 25 SMTP, 53 BIND | **Update**, then disable what has no role | Legacy versions, wide surface |
| Scanner DNS (F7) | Run every scan with **`-n`**. This is now RoE rule 6, and was tested on 30 Nov (E10) | Keeps all scan-related traffic inside scope |

### How a SOC would detect this scan

- **Network view:** one source (`192.168.56.1`) touching dozens or thousands of destination ports on one host within seconds. Scan 02 covered 65,535 ports in 12 s. Rule idea: more than N distinct destination ports from one source in T seconds. For UDP, a burst of ICMP port-unreachable replies from the target.
- **SYN vs connect:** `-sS` is visible to network sensors (IDS, flow logs, firewall logs) but **not** in host application logs or Sysmon Event 3 (§7.3). `-sT` and `-sV` show up in both: Sysmon Event 3 on the scanner, and `sshd` "Did not receive identification string" plus `rlogind` "illegal port" on the target.
- **Host view, for a defender on the scanning machine:** Sysmon Event 3 with `Image` ending in `nmap.exe`. A process-creation event (Sysmon Event ID 1) would also record the full command line.
- **Correlation tip:** normalise the clocks first. Without the 7-hour offset (§7.5), the target logs look unrelated to the scans.

## 11. Limitations and Troubleshooting

**Limitations**
- Versions come from Nmap and were not checked on the target. No CVEs were assigned and nothing was exploited.
- UDP coverage was the top 20 ports only. `open|filtered` is ambiguous and not counted as open.
- Sysmon Event 3 coverage is incomplete (see the scan 05 gap in §7.4). Only 5 events were displayed, and the Sysmon config was not recorded.
- The Friday `auth.log` capture (E07) ends before scan 05, so the target-side footprint of `-sT` was not captured.
- DHCP **configuration** is confirmed (E12). The target's actual lease was not captured, because there is no lease file.
- The VM restart between sessions is supported by indirect evidence only (PIDs). `rpcinfo` is not available on the target.
- The `-n` fix was tested (E10), but the Sysmon check of it is inconclusive (T02).
- The MacBook test (E06) is undated.
- VirtualBox, Npcap and Sysmon versions were not recorded.

**Troubleshooting log**
- The extracted VM was inside a **OneDrive-synced folder**, so it was moved to `C:\Lab\VMs`. A syncing cloud folder can corrupt a running `.vmdk` and would upload a deliberately vulnerable image to the cloud.
- **Hidden file extensions** in Windows Explorer made the `.vmdk` hard to find. Turning on file-extension display fixed it.
- The **Spanish keyboard** layout on the VM console was fixed with `sudo loadkeys es` (E03). The typo `ifconfi` is visible and was corrected.
- **`ping -c 3` fails on Windows** (`Valor incorrecto de la opción -c`, "invalid value for option -c"). Windows uses `-n` (E04).
- **`--disable-arp-ping`** produced 253 `refresh_hostbatch` errors and a 21× slower sweep. The cause is explained in §7.1.
- A `-sV` run on **Friday at 15:47** was saved into an old working folder from an earlier project plan (`05-metasploitable-scan`), not the portfolio's Project 05, with the top-1000 ports. It is kept separately as X02/X03.
- The planned **scan 03 at Friday 16:18 failed**: `Error #487: Your port specifications are illegal`. It left a 0-byte `.gnmap` (T01). On **Monday at 13:30** it was re-run with an explicit port list and succeeded (S04).
- On the target, `sudo` was refused twice because of a mistyped password, `/var/lib/dhcp3/` does not exist, and `rpcinfo` is not installed (E11). No software was added to the target.
- The VirtualBox settings dialog showed **"Invalid settings detected"** (E02). The cause was not recorded. The network page itself is valid.

## 12. Lessons Learned and Summary

**In my own words:**

> "I built an isolated VirtualBox lab and, before scanning anything, proved isolation three ways: no gateway or internet on the target, no forwarding on my host, and no reachability from a device outside the lab. I wrote the scope down first, and kept my MacBook and the phone hotspot out of it because I didn't control those networks. Then I ran a staged Nmap workflow: ARP vs ICMP discovery, a full SYN sweep, version detection, top-20 UDP and a connect scan. It found 30 open TCP ports, including a root bind shell, cleartext r-services and exposed databases. Then I switched sides. A SYN scan was invisible to Sysmon and to the target's auth.log, while full-connect and version scans showed up in both. To match the logs up, I had to work out that the target clock was 7 hours behind. The surprise was that my scans had leaked DNS lookups out through the internet-connected hotspot even though the scan packets themselves stayed isolated. So I re-tested with `-n`, which turns DNS lookups off, and wrote it into the rules of engagement. I also confirmed the VM runs on EST, which explained the 7-hour clock gap, and I captured the VirtualBox DHCP configuration to confirm the lab's addressing."

**Lessons**
1. Isolating the *packets* is not the same as isolating the *tool*. Side effects like DNS lookups follow the host's routing, not the scan target.
2. Fix the clocks before you correlate anything.
3. Write the prediction down **before** the scan. This attempt skipped it (§5).
4. Capture logs right after each scan, not once at the end.
5. Build a log query to fit the event you are looking for. Filtering on the target IP can never show a DNS event (T02).

## 13. References

- Nmap Reference Guide: <https://nmap.org/book/man.html>
- Nmap host discovery: <https://nmap.org/book/man-host-discovery.html>
- Nmap DNS resolution options (`-n`): <https://nmap.org/book/host-discovery-dns.html>
- Sysmon Event ID 3: <https://learn.microsoft.com/sysinternals/downloads/sysmon>
- MITRE ATT&CK T1046: <https://attack.mitre.org/techniques/T1046/>
- MITRE ATT&CK T1018: <https://attack.mitre.org/techniques/T1018/>
