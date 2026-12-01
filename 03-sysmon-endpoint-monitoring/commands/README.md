[← Project 03](../README.md) · [Full report](../docs/report.md) · [Portfolio](../../README.md)

# Commands

| File | Run as | What it does |
|---|---|---|
| [apply-and-verify.ps1](apply-and-verify.ps1) | **Admin** PowerShell | Shows the current hash, makes a hash-checked rollback copy, applies the curated config, verifies the new hash |
| [test-events.ps1](test-events.ps1) | **Normal** PowerShell | Four harmless tests: process chain (Event 1), TCP to example.com (Event 3), DNS lookup (Event 22), file in Downloads (Event 11) |
| [query-sysmon-events.ps1](query-sysmon-events.ps1) | **Admin** PowerShell | Reads Events 1, 3, 11 and 22 from the last 45 minutes, with GUIDs, command lines and destinations |

Reading the Sysmon log needs admin rights. A normal window returns "no events found", which looks like missing data but isn't.
