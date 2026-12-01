# Project 06 - scan commands (as executed, see scan-commands.md for the verbatim record)
# Run in an ADMIN PowerShell, ONE BLOCK AT A TIME. Do not run the whole file blindly.
# Scope: 192.168.56.0/24 ONLY. Run commands/isolation-checks.md first; if any check fails, STOP.
#
# NOTE (finding F7): the original runs did NOT use -n, so Nmap's DNS lookups went to the
# hotspot DNS server (172.20.10.1). For any re-run, set $Dns = @('-n') to keep all traffic in the lab.

# ---- Block 0: target, scope guard, working folder ----
$Target = '192.168.56.101'
$Scope  = '192.168.56.0/24'
$Dns    = @()           # original runs; use @('-n') for future runs
if ($Target -notmatch '^192\.168\.56\.\d{1,3}$') { throw "Target '$Target' is outside scope $Scope. Stopping." }
Set-Location 'C:\LabEvidence\p06'

# ---- Block 1: host discovery (ARP, then without ARP ping) ----
nmap -sn @Dns -oA 01-discovery $Scope
nmap -sn --disable-arp-ping @Dns -oA 01b-discovery-icmp $Scope

# ---- Block 2: all TCP ports, SYN scan ----
nmap -sS -p- -T4 @Dns -oA 02-tcp-all $Target

# ---- Block 3: versions on exactly the open ports found in block 2 ----
$Ports = ((Select-String -Path .\02-tcp-all.gnmap -Pattern '(\d+)/open/tcp' -AllMatches).Matches |
          ForEach-Object { [int]$_.Groups[1].Value } | Sort-Object -Unique) -join ','
"Open TCP ports: $Ports"
nmap -sV -T3 -p $Ports @Dns -oA 03-versions $Target

# ---- Block 4: top 20 UDP ports ----
nmap -sU --top-ports 20 @Dns -oA 04-udp-top20 $Target

# ---- Block 5: connect scan for comparison with block 2 ----
nmap -sT -p 21,22,80 @Dns -oA 05-connect-scan $Target

# ---- Block 6: list output and capture Sysmon EID 3 straight after the scans ----
Get-ChildItem . | Select-Object Name, Length, LastWriteTime
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=3; StartTime=(Get-Date).AddMinutes(-30)} -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match 'nmap' } | Select-Object -First 5 TimeCreated, Message | Format-List
# Improvement: export everything rather than the first 5, e.g.
#   ... | Select-Object TimeCreated, Message | Export-Csv .\sysmon-eid3.csv -NoTypeInformation
