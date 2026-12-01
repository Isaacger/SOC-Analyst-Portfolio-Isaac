# Run inside Windows Server PowerShell as Administrator.
# Read-only checks; no credentials or secrets are needed.

# Confirm AMA core process
Get-Process MonAgentCore -ErrorAction SilentlyContinue |
    Select-Object ProcessName, Id, StartTime

# Inspect MCS configuration files
Get-ChildItem "C:\WindowsAzure\Resources\AMADataStore.vm-soc-lab01\mcs" -Recurse -Force |
    Select-Object FullName, Length, LastWriteTime

# Confirm configured event IDs in downloaded XML
Select-String `
  -Path "C:\WindowsAzure\Resources\AMADataStore.vm-soc-lab01\mcs\mcsconfig.latest.xml" `
  -Pattern "4624|4625|4688|4720|4732"

# Check local Security event counts
$ids = 4624,4625,4688,4720,4732
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = $ids
    StartTime = (Get-Date).AddHours(-3)
} -ErrorAction SilentlyContinue |
Group-Object Id |
Select-Object @{Name='EventID';Expression={$_.Name}}, Count
