[← Project 06](../README.md) · [Report](../report/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../report/appendix.md) · [Portfolio](../../README.md)

# Findings and remediation analysis

**Target:** `192.168.56.101` (Metasploitable 2)
**Sources:** `scans/p06/02-tcp-all.*` (S03), `03-versions.*` (S04), `04-udp-top20.*` (S05), E07–E12, T01–T02
**Rule:** an open port means Nmap got a response it reads as open. A version string is a banner, not proof of the installed package. No CVEs are assigned and nothing was exploited. CVE mapping is planned for Project 11 (Vulnerability Assessment).

## 1. TCP service inventory

| Port | 02 Fri 27 Nov | 03 Mon 30 Nov | Service / version reported by 03 | Initial risk observation | Finding |
|---|---|---|---|---|---|
| 21/tcp | open | open | ftp — vsftpd 2.3.4 | Cleartext FTP, legacy build | F3 |
| 22/tcp | open | open | ssh — OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) | Legacy SSH. Logged the scanner (E07, E09) | F8 |
| 23/tcp | open | open | telnet — Linux telnetd | Cleartext remote login | F2 |
| 25/tcp | open | open | smtp — Postfix smtpd | Review relay settings and need | F8 |
| 53/tcp | open | open | domain — ISC BIND 9.4.2 | Legacy DNS server | F8 |
| 80/tcp | open | open | http — Apache httpd 2.2.8 ((Ubuntu) DAV/2) | Legacy web server, WebDAV enabled | F8 |
| 111/tcp | open | open | rpcbind — 2 (RPC #100000) | RPC portmapper. Exposes the dynamic ports | F6 |
| 139/tcp | open | open | netbios-ssn — Samba smbd 3.X–4.X (WORKGROUP) | SMB file sharing | F6 |
| 445/tcp | open | open | netbios-ssn — Samba smbd 3.X–4.X (WORKGROUP) | SMB file sharing | F6 |
| 512/tcp | open | open | exec — netkit-rsh rexecd | Cleartext remote execution | F2 |
| 513/tcp | open | open | `login?` (not identified) | rlogin. Rejected the scanner for using an "illegal port" (E07, E09) | F2 |
| 514/tcp | open | open | shell — Netkit rshd | Trust-based remote shell | F2 |
| 1099/tcp | open | open | java-rmi — GNU Classpath grmiregistry | Remote object registry | F8 |
| 1524/tcp | open | open | bindshell — **Metasploitable root shell** | **Unauthenticated root shell banner** | **F1** |
| 2049/tcp | open | open | nfs — 2-4 (RPC #100003) | Network file system exports | F6 |
| 2121/tcp | open | open | ftp — ProFTPD 1.3.1 | Second FTP daemon | F3 |
| 3306/tcp | open | open | mysql — MySQL 5.0.51a-3ubuntu5 | Database reachable from the whole subnet | F4 |
| 3632/tcp | open | open | distccd — distccd v1 ((GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4)) | Distributed compiler. Runs jobs for remote clients | F8 |
| 5432/tcp | open | open | postgresql — PostgreSQL DB 8.3.0–8.3.7 | Database reachable from the whole subnet | F4 |
| 5900/tcp | open | open | vnc — VNC (protocol 3.3) | Remote desktop | F5 |
| 6000/tcp | open | open | X11 — (access denied) | Remote display server | F5 |
| 6667/tcp | open | open | irc — UnrealIRCd | IRC server | F8 |
| 6697/tcp | open | open | irc — UnrealIRCd | IRC server (TLS port) | F8 |
| 8009/tcp | open | open | ajp13 — Apache Jserv (Protocol v1.3) | Tomcat connector, should be internal only | F8 |
| 8180/tcp | open | open | http — Apache Tomcat/Coyote JSP engine 1.1 | Java application server | F8 |
| 8787/tcp | open | open | drb — Ruby DRb RMI (Ruby 1.8) | Remote Ruby object service | F8 |
| 50647/tcp | open | **closed** | — | Dynamic RPC port, changed after reboot **[Hypothesis]** | — |
| 52026/tcp | open | **closed** | — | as above | — |
| 57965/tcp | open | **closed** | — | as above | — |
| 58571/tcp | open | **closed** | — | as above | — |

**Totals:** 02 found **30 open / 65,505 closed**. 03 found **26 open / 4 closed**, with **25** version strings (513 returned only `login?`).

> Cross-check: the out-of-set Friday `-sV` run (X02, top-1000 ports) reports the same versions for the 23 ports it covered. That run identified 513 as `OpenBSD or Solaris rlogind`, and it did not cover 3632, 6697, 8787 or the high ports, which are outside the top-1000 list.

## 2. UDP top-20 (S05)

| Port | State | Service | Note |
|---|---|---|---|
| 53/udp | **open** | domain | Matches BIND on 53/tcp |
| 137/udp | **open** | netbios-ns | Matches Samba |
| 68/udp | open\|filtered | dhcpc | Ambiguous. The VM is a DHCP client, so this port is expected |
| 69/udp | open\|filtered | tftp | Ambiguous, would need a TFTP probe to confirm |
| 138/udp | open\|filtered | netbios-dgm | Ambiguous |
| 15 others | closed | — | 67, 123, 135, 139, 161, 162, 445, 500, 514, 520, 631, 1434, 1900, 4500, 49152 |

`open|filtered` means no reply came back, so the port is either open or filtered. It is **not** counted as open.

## 3. Prioritised findings

| ID | Priority | Finding | Evidence | Defensive significance | Recommended action |
|---|---|---|---|---|---|
| **F1** | Critical | Root shell banner on 1524/tcp | S03, S04 | If the banner is accurate, anyone on the network gets a root shell with no password and no exploit | Disable. In a real environment, treat the host as compromised and rebuild it |
| **F2** | High | Cleartext and trust-based remote access: telnet 23, rexec 512, rlogin 513, rsh 514 | S04, E07, E09 | Credentials cross the wire in cleartext, and host-trust can be spoofed | Disable all four. Use SSH with keys |
| **F3** | High | Two legacy cleartext FTP daemons (21, 2121) | S04 | Cleartext credentials, and two services doing one job | Remove both, or replace with SFTP |
| **F4** | High | Databases reachable from the whole subnet (3306, 5432) | S04 | Direct path to the data | Firewall to the application host only, then update |
| **F5** | High | Remote display services (5900 VNC, 6000 X11) | S04 | Remote control of the desktop session | Disable, or tunnel over SSH |
| **F6** | Medium–High | File sharing and RPC (139, 445, 111, 2049) | S04, S05 | Shares and exports may be readable over the network | Restrict exports and shares, then update |
| **F7** | Medium (process) | Scanner DNS lookups left the lab through the hotspot | E08, E10, T02 | Scan side effects crossed the scope boundary even though the scan packets stayed isolated | `-n` is now required by the RoE. **Tested on 30 Nov:** `nmap -n -sn` works (E10). The Sysmon check was inconclusive because of the query filter (T02); re-check with a filter on `nmap` |
| **F8** | Medium | Large legacy application stack (SSH 4.7, Apache 2.2.8, BIND 9.4.2, Tomcat, AJP, distccd, DRb, RMI, IRC, SMTP) | S04 | Every extra service adds attack surface and patching work | Remove anything with no role, then update the rest |

Priorities are lab triage ranks, not CVSS scores.

## 4. Remediation sequence

1. Confirm the inventory on the target itself (`netstat -tulpn`, `rpcinfo -p`) and decide which services each have a real purpose.
2. Disable F1 and F2 first. They give access without any exploit.
3. Restrict F4, F5 and F6 to trusted hosts with a host firewall.
4. Replace or update the legacy components listed in F3 and F8.
5. Re-scan within scope only, with `-n` (F7), and compare against S03/S04.
6. Keep the logs and record the result of each check.
