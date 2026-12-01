#!/usr/bin/env bash
# Controlled test activity run from Azure Cloud Shell with "az vm run-command" - no RDP needed.
# Run Command executes as SYSTEM, so 4720/4732 show SubjectUserName = vm-soc-lab01$.
# Used on 1 Dec 2026 (screenshots 30, 33, 40).
set -euo pipefail
RG="rg-soc-project05"
VM="vm-soc-lab01"

# 1) Brute-force test for the analytics rule: 6 failed network logons for a non-existent user
#    -> 6 x 4625 (LogonType 3, SubStatus 0xC0000064). Prints a local count as a sanity check.
az vm run-command invoke -g "$RG" -n "$VM" --command-id RunPowerShellScript \
  --scripts '1..6 | ForEach-Object { net use \\localhost\IPC$ /user:labfakeuser not-a-real-password 2>&1 | Out-Null; "Attempt $_ at $([DateTime]::UtcNow.ToLongTimeString()) UTC"; Start-Sleep -Seconds 2 }; "4625 events in last 5 min: " + @(Get-WinEvent -FilterHashtable @{LogName="Security";Id=4625;StartTime=(Get-Date).AddMinutes(-5)} -ErrorAction SilentlyContinue).Count' \
  --query "value[].message" -o tsv

# 2) Persistence test for kql/04: create a local account and add it to Administrators (4720 + 4732).
#    The password is random and never printed or stored.
az vm run-command invoke -g "$RG" -n "$VM" --command-id RunPowerShellScript \
  --scripts '$p = ConvertTo-SecureString ([guid]::NewGuid().ToString() + "Aa1!") -AsPlainText -Force; New-LocalUser -Name labadmin -Password $p -Description "SOC lab persistence test account" | Out-Null; Add-LocalGroupMember -Group Administrators -Member labadmin; Get-LocalGroupMember -Group Administrators | Select-Object -ExpandProperty Name' \
  --query "value[].message" -o tsv

# 3) Cleanup: remove the test account (logs 4726 - not collected by this DCR, see kql/04)
az vm run-command invoke -g "$RG" -n "$VM" --command-id RunPowerShellScript \
  --scripts 'Remove-LocalUser -Name labadmin; "removed"' \
  --query "value[].message" -o tsv

# Diagnostics used during the session: host name, local accounts, local event counts, agent process
# az vm run-command invoke -g "$RG" -n "$VM" --command-id RunPowerShellScript \
#   --scripts 'hostname; Get-LocalUser | ForEach-Object { $_.Name + " enabled=" + $_.Enabled }; Get-WinEvent -FilterHashtable @{LogName="Security";Id=4624,4625,4720,4726,4732;StartTime=(Get-Date).AddHours(-3)} -ErrorAction SilentlyContinue | Group-Object Id | ForEach-Object { "EventID " + $_.Name + " : " + $_.Count }; Get-Process MonAgentCore -ErrorAction SilentlyContinue | ForEach-Object { "MonAgentCore running" }' \
#   --query "value[].message" -o tsv
