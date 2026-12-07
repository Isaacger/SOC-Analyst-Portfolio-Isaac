[← Project 06](../README.md) · [Report](../docs/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../docs/evidence-register.md) · [Portfolio](../../README.md)

# Terminal excerpts (verbatim)

These blocks are copied **unchanged** from the sanitised PowerShell transcript `P06-Sysmon-DNS-Comparison-Sanitized.txt`, which was saved on 2026-11-30 at 18:18. They show two facts that no screenshot covers. The rest of that transcript has been left out: it was unrelated command errors and folder management. Its four Sysmon records duplicate E08.

## T01 — Friday's first `03-versions` attempt failed (listing taken Monday 30 Nov)

The 0-byte `.gnmap` and the 124-byte `.nmap`, both written at **27/11/2026 16:18**, are what remains of the failed run. Nmap rejected the port list and wrote only the error.

```text
    Directorio: C:\LabEvidence\06-network-reconnaissance\scans\p06
Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
-a----        27/11/2026     16:08            341 01-discovery.gnmap
-a----        27/11/2026     16:08            545 01-discovery.nmap
-a----        27/11/2026     16:08           1569 01-discovery.xml
-a----        27/11/2026     16:13            368 01b-discovery-icmp.gnmap
-a----        27/11/2026     16:13          21211 01b-discovery-icmp.nmap
-a----        27/11/2026     16:13           1635 01b-discovery-icmp.xml
-a----        27/11/2026     16:14           1073 02-tcp-all.gnmap
-a----        27/11/2026     16:14           1168 02-tcp-all.nmap
-a----        27/11/2026     16:14           6020 02-tcp-all.xml
-a----        27/11/2026     16:18              0 03-versions.gnmap
-a----        27/11/2026     16:18            124 03-versions.nmap
-a----        27/11/2026     16:18            406 03-versions.xml
-a----        27/11/2026     16:19            875 04-udp-top20.gnmap
-a----        27/11/2026     16:19           1066 04-udp-top20.nmap
-a----        27/11/2026     16:19           4622 04-udp-top20.xml
-a----        27/11/2026     16:21            375 05-connect-scan.gnmap
-a----        27/11/2026     16:21            457 05-connect-scan.nmap
-a----        27/11/2026     16:21           1957 05-connect-scan.xml
PS C:\LabEvidence\06-network-reconnaissance\scans\p06> Get-Content .\03-versions.nmap
Error #487: Your port specifications are illegal.  Example of proper form: "-100,200-1024,T:3000-4000,U:60000-"
QUITTING!
```

Scan 03 was then re-run on **Mon 30 Nov 13:30:36** with an explicit port list, and the run succeeded (S04). The successful output replaced the failed files.

## T02 — Sysmon check after the `-n` test (Mon 30 Nov)

```text
PS C:\LabEvidence\06-network-reconnaissance\scans\p06> Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3; StartTime=(Get-Date).AddMinutes(-30)} -ErrorAction SilentlyContinue | Where-Object { $_.Message -match '192.168.56.101' } | Select-Object -First 10 TimeCreated, Message | Format-List

Review of the pasted 2026-11-30 recent Event ID 3 output:
- The displayed records were OneDrive-related TCP connections, not Nmap activity.
- No Nmap-related event was visible in the pasted output for that query window.
- This is not proof that no DNS traffic occurred; it only describes the records shown in the pasted output.
- The controlled Nmap command on 2026-11-30 was: nmap -n -sn 192.168.56.101
- The command disables Nmap name resolution; the Sysmon comparison must be limited to available records and the query time window.

Sanitization notes:
- Masked host name and Windows account.
- Kept private lab IP addresses and event data for lab reproducibility.
- Omitted unrelated command errors and directory-management output.
```

**Assessment:** this check is **inconclusive**, not a pass. The query kept only events whose message contains `192.168.56.101`, but a DNS lookup's destination is `172.20.10.1`. A DNS event would therefore have been filtered out whether or not one happened. The output was also not saved as a screenshot. To verify properly, re-run the test and filter on the process instead, for example `Where-Object { $_.Message -match 'nmap' }`.
