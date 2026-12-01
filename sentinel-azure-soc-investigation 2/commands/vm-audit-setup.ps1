# vm-audit-setup.ps1
# Run in an elevated Windows PowerShell on the lab VM.
# Parts 1 and 2 were run on 24 Nov 2026. Part 3 (persistence test for kql/04) was run on
# 1 Dec 2026 through Azure Run Command instead - see commands/run-command-tests.sh.

# --- Part 1: check, then enable the audit subcategories this lab needs ---------
auditpol /get /category:*
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable

# --- Part 2: include the command line in process creation events (4688) --------
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
  /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
Get-ItemPropertyValue "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" `
  -Name ProcessCreationIncludeCmdLine_Enabled   # expect 1

# --- Part 3: persistence test for kql/04 (4720 then 4732) ----------------------
# You are prompted for a temporary password; nothing is stored in this file.
$TestUser = "labadmin"
$Password = Read-Host "Temporary password for $TestUser" -AsSecureString
New-LocalUser -Name $TestUser -Password $Password -Description "SOC lab persistence test account"   # 4720
Add-LocalGroupMember -Group "Administrators" -Member $TestUser                                     # 4732
Get-LocalGroupMember -Group "Administrators"

# Wait ~10 minutes for ingestion, run kql/04, capture the result, then clean up:
# Remove-LocalUser -Name labadmin
