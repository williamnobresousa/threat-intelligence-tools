# IP Reputation Analyzer

Status: **Python reference implementation in progress**.

Read-only enrichment for public IPv4 and IPv6 indicators using independent provider adapters.

## Implementations

- Python — initial reference implementation: [README](python/README.md)
- PowerShell — planned
- Go — planned
- Bash — planned

## Provider coverage

- AbuseIPDB — implemented in Python.
- ThreatFox — implemented in Python.
- AlienVault OTX — implemented in Python.
- VirusTotal — excluded from the MVP due to strict Public API non-commercial restrictions and indicator data-sharing implications.
- URLhaus — pending validation of IP lookup support and applicable policy.

## Safety

The initial Python release is restricted to personal/lab use. It rejects non-global IPs and performs read-only lookups only. Corporate/SOC usage requires provider-specific terms and plan approval; a free key alone is not authorization. See [provider policy](../../docs/provider-policy.md).
