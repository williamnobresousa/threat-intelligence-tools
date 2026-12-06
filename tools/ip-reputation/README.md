# IP Reputation Analyzer

Status: planned.

## Purpose

Perform read-only enrichment of public IPv4 and IPv6 indicators using configured threat-intelligence providers.

## Initial providers

- AbuseIPDB
- VirusTotal
- AlienVault OTX
- URLhaus (only where an IP lookup is supported)
- ThreatFox (only where an IP lookup is supported)

## Planned capabilities

- Single IP lookup.
- IPv4 and IPv6 validation.
- Provider selection.
- Independent provider status and partial results.
- Terminal, JSON and CSV output.
- Batch input.
- Provider-specific timeout and rate-limit handling.

## Implementations

- `python/`
- `powershell/`
- `go/`
- `bash/`

Each implementation will be standalone and will follow the output contract in `schemas/ip-reputation.schema.json`.

## Safety

The initial release is read-only. It will not submit indicators, upload samples, block IPs or perform remediation. Private, loopback, link-local and reserved IPs will not be sent to providers by default.

See the root README and `docs/provider-policy.md` before configuring any provider, especially for corporate/SOC use.
