[← Project 06](../README.md) · [Report](../docs/report.md) · [Findings](../analysis/findings.md) · [Timeline](../analysis/timeline.md) · [Evidence index](../docs/evidence-register.md) · [Portfolio](../../README.md)

# Isolation checks (run before any scan)

If any check fails: **STOP. Do not scan.** The results below are from 2026-11-27 and match the report's §4 table.

## Inside Metasploitable (console, user `msfadmin`)

```bash
sudo loadkeys es        # only needed for a Spanish keyboard
ifconfig eth0           # expect 192.168.56.x
route -n                # expect NO 0.0.0.0 destination line (no default gateway)
ping -c 3 8.8.8.8       # expect unreachable / 100% loss
```

| Check | Result (E03) | Pass |
|---|---|---|
| `ifconfig eth0` | `inet addr:192.168.56.101  Mask:255.255.255.0`, HWaddr `08:00:27:83:f3:ca` | ✅ |
| `route -n` | Only `192.168.56.0  0.0.0.0  255.255.255.0  U  eth0` | ✅ |
| `ping -c 3 8.8.8.8` | `connect: Network is unreachable` | ✅ |

## On the Lenovo (Admin PowerShell)

```powershell
ping -n 3 192.168.56.101                   # Windows uses -n, not -c
Get-NetIPInterface | Where-Object {$_.Forwarding -eq "Enabled"} | Format-Table InterfaceAlias,AddressFamily,Forwarding -AutoSize
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" showvminfo metasploitable2 | Select-String "NIC"
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" list dhcpservers
```

| Check | Result (E04) | Pass |
|---|---|---|
| `ping -n 3 192.168.56.101` | 3 sent / 3 received, TTL=64, 1–4 ms | ✅ |
| Forwarding check | No output, so no interface forwards | ✅ (repeated in X01) |
| `showvminfo … NIC` | **Not captured.** E02 shows Adapter 1 host-only, but not adapters 2–4 | ⚠️ open item |
| DHCP server config (GUI equivalent of `list dhcpservers`) | Server `192.168.56.100`, mask `/24`, pool `.101`–`.254`, enabled (E12, 30 Nov) | ✅ |

## On the MacBook (hotspot side, out of scope)

```bash
ping -c 3 192.168.56.101                   # expect failure
```

| Check | Result (E06) | Pass |
|---|---|---|
| `ping -c 3 192.168.56.101` | 3 transmitted, 0 received, 100.0 % loss | ✅ (screenshot undated) |

## VirtualBox

| Check | Result | Pass |
|---|---|---|
| Adapter 1 attached to host-only adapter, cable connected, promiscuous *Denegar* (deny) | E02 | ✅ |
| Snapshot before scanning | *Instantánea 2* 27/11/2026 15:38, VM powered off (E05) | ✅ |

## Follow-up checks on the target (30 Nov, E11)

| Check | Result |
|---|---|
| `sudo cat /var/lib/dhcp3/dhclient.leases`, `ls /var/lib/dhcp3/` | No such file or directory. Lease not available |
| `rpcinfo -p` | `command not found`. Not installed, and nothing was added |
| `date` | `Mon Nov 30 08:33:49 EST 2026`. Time zone is EST (UTC−5) |
