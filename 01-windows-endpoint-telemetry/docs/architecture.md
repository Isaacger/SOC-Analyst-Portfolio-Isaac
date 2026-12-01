[← Project 01](../README.md) · [Full report](report.md) · [Architecture](architecture.md) · [Baseline](baseline.md) · [Evidence register](evidence-register.md) · [Portfolio](../../README.md)

# Architecture

The Lenovo is the only endpoint. Its forwarder opens one **outbound** encrypted connection to Splunk Cloud on TCP 9997. No inbound port is opened on the laptop. The MacBook took part only in a one-off reachability test.

```mermaid
flowchart TB
    subgraph L["ENDPOINT · Lenovo"]
        direction LR
        SEC["Security log (Windows 10)<br/>4688 · 4624/4625 · 4776"] --> UF["Splunk Universal Forwarder<br/>10.6.1.1 · Local System"]
        SYS["Sysmon Operational<br/>Sysmon 15.22"] --> UF
    end
    subgraph C["SPLUNK CLOUD · trial"]
        direction LR
        IDX[("index = main")] --> SR["Search & Reporting<br/>3 validation searches"]
        AN(["Analyst browser"]) -- "HTTPS" --> SR
    end
    subgraph M["TEST ONLY · MacBook"]
        NC["nc -l 9997<br/>temporary listener<br/>(macOS)"]
    end
    UF -- "outbound TCP 9997 · TLS" --> IDX
    UF -. "test: TCP 9997 ok · ping 0% loss" .-> NC

    classDef ep fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef siem fill:#ccfbf1,stroke:#0f766e,color:#0f172a
    classDef an fill:#ede9fe,stroke:#7c3aed,color:#0f172a
    classDef test fill:#f1f5f9,stroke:#64748b,color:#0f172a
    class SEC,SYS,UF ep
    class IDX siem
    class SR,AN an
    class NC test
    style L fill:#f8fafc,stroke:#94a3b8,color:#334155
    style C fill:#f8fafc,stroke:#94a3b8,color:#334155
    style M fill:#f8fafc,stroke:#94a3b8,color:#334155,stroke-dasharray: 5 5
```

## Connections

| From | To | Port / protocol | Direction | Purpose | Verified |
|---|---|---|---|---|---|
| Universal Forwarder (Lenovo) | Splunk Cloud input host | TCP 9997, TLS | Outbound from the Lenovo | Event forwarding | `TcpTestSucceeded : True`; `list forward-server` shows one active forward |
| Analyst browser | Splunk Cloud web | HTTPS | Outbound | Searching | Searches ran |
| Lenovo | MacBook | TCP 9997 and ICMP | Test only | Client-isolation check | TCP succeeded, ping 0% loss, TTL 64 (same subnet, no router hop) |

## Design decisions

- **Inputs:** only `WinEventLog://Security` and `WinEventLog://Microsoft-Windows-Sysmon/Operational`, in the classic text format (`renderXml = false`). Splunk then extracts `EventCode` and `LogName` without an add-on.
- **Destination:** Splunk Cloud trial (14 days, 5 GB/day). The address and TLS certificate come from the credentials package, not from typed settings.
- **Why not the MacBook as SIEM:** Splunk Enterprise has no macOS support, so the MacBook is the analyst workstation, not the server.
- **Network verdict:** the Wi-Fi network does **not** isolate clients. The two machines can reach each other, which Project 06 needs.
