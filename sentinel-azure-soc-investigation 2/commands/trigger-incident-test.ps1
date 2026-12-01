# trigger-incident-test.ps1
# Generates a controlled failed-logon burst to test analytics rule v2
# (kql/analytics-rule-v2-deployed.kql, threshold >= 5). Interactive (RDP) version;
# the version actually used is in commands/run-command-tests.sh.
# Run in PowerShell on the lab VM only. The account does not exist and the password is a
# deliberately wrong placeholder, so no real credential is used.

$FakeUser = "labfakeuser"
$Attempts = 6          # above the threshold of 5

1..$Attempts | ForEach-Object {
    net use \\localhost\IPC$ /user:$FakeUser "not-a-real-password" 2>&1 | Out-Null
    Write-Output "Attempt $_ at $((Get-Date).ToUniversalTime().ToString('HH:mm:ss')) UTC failed as expected"
    Start-Sleep -Seconds 2
}

# Confirm locally that the failures were logged (expect $Attempts x 4625, LogonType 3, SubStatus 0xC0000064)
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddMinutes(-5) } |
    Select-Object TimeCreated, Id, @{ Name = 'Account'; Expression = { $_.Properties[5].Value } }

# Then wait 5-20 minutes and check Defender portal -> Cases for ONE incident named
# "Multiple Failed Windows Logons" with Account, Host and IP entities.
