# Project 08 - create the test account (Admin PowerShell). No password is ever written in this file or on the command line:
# event 4688 records command lines and they are forwarded to Splunk.
net accounts                                   # read "Lockout threshold": every burst must stay BELOW it
$pw = Read-Host -AsSecureString "Password for p08user"
New-LocalUser -Name p08user -Password $pw -Description "P08 lab test account"

# Each test attempt:  runas /user:p08user cmd   (type the password at the prompt)
# Clean-up at the end: Remove-LocalUser p08user
