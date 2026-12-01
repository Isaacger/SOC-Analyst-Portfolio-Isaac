[← Back to README](../README.md) · [KQL](../kql/) · [Full report](../docs/full-report.md) · [Evidence register](../docs/evidence-register.md)

# Commands

| File | Where to run it | What it does |
|---|---|---|
| [azure-cli-reference.sh](azure-cli-reference.sh) | Azure Cloud Shell (Bash) | Health checks for agent, identity, DCR and workspace; deallocate and teardown |
| [run-command-tests.sh](run-command-tests.sh) | Azure Cloud Shell (Bash) | **Detection tests without RDP:** brute-force burst, persistence test, cleanup, diagnostics |
| [vm-audit-setup.ps1](vm-audit-setup.ps1) | VM, elevated PowerShell | Enables the audit subcategories and command-line logging this lab depends on |
| [trigger-incident-test.ps1](trigger-incident-test.ps1) | VM, PowerShell (RDP) | Interactive version of the brute-force test |
| [windows-event-checks.ps1](windows-event-checks.ps1) | VM, elevated PowerShell | Read-only checks: agent process, downloaded DCR config, local event counts |

All test activity targets the lab VM only. No passwords are stored: scripts prompt for them or generate random ones at runtime.
