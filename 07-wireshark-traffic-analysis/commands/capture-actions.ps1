# Project 07 - commands used to generate the lab traffic (Admin PowerShell on the Windows host)
# Wireshark: VirtualBox Host-Only interface ("Ethernet 2"), capture filter: host 192.168.56.101, time display UTC.
# Each command prints the local time first (UTC+2); those times are the timing log (evidence/timing-log.txt).

# 0. Target reachable
ping -n 2 192.168.56.101

# A. TCP handshake + HTTP (captured 10:34:55 local = 08:34:55 UTC)
Get-Date -Format "HH:mm:ss"; curl.exe -s -o NUL -w "%{http_code}`n" http://192.168.56.101/

# B. DNS inside the lab
#    Resolve-DnsName answered "localhost" locally (Section: Question) and sent no packet (10:52:33 local).
Get-Date -Format "HH:mm:ss"; Resolve-DnsName localhost -Server 192.168.56.101 -Type A
#    Re-run with nslookup, which always sends a real query to the named server:
Get-Date -Format "HH:mm:ss"; nslookup localhost 192.168.56.101    # 19:25:15 local = 17:25:15 UTC, saved as p07-dns.pcapng

# C. SYN scan, ports 1-100, no reverse DNS (captured 11:03:19 local = 09:03:19 UTC). Prediction written first: 6 SYN/ACKs.
Get-Date -Format "HH:mm:ss"; nmap -n -sS -p 1-100 192.168.56.101

# HTTPS (internet-facing interface, capture filter: tcp port 443; separate file that never leaves the laptop)
# The example.com connection is then isolated with: tls.handshake.extensions_server_name == "example.com"  ->  tcp.stream == 52
Get-Date -Format "HH:mm:ss"; curl.exe -4 -s -o NUL https://example.com

# Shareable copy without the pcapng system metadata (OS, hardware, interface names).
# pcap/p07-lab-share.pcap was written as classic pcap (same packets, no pcapng header blocks); the editcap equivalent is:
& "C:\Program Files\Wireshark\editcap.exe" -F pcap C:\LabEvidence\p07\p07-lab.pcapng C:\LabEvidence\p07\p07-lab-share.pcap
