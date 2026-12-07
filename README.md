# Threat Intelligence Tools

Open-source collection of independent command-line tools for defensive security research, IOC enrichment and threat intelligence workflows.

## Project goals

- Query publicly available threat-intelligence sources using their free/community access where permitted.
- Provide independent CLI implementations in **Python, PowerShell, Go and Bash**.
- Normalize provider responses into documented JSON/CSV outputs.
- Preserve source attribution, query timestamps, provider status and data freshness.
- Fail safely when a provider is unavailable, rate-limited or not configured.

## Tools

| Tool | Purpose | Status |
|---|---|---|
| IP Reputation Analyzer | Enrich IPv4/IPv6 indicators | Python MVP in progress |
| Hash Intelligence Analyzer | Enrich file hashes | Planned |
| Domain Discovery | Passive domain discovery from Certificate Transparency | Python MVP in progress |
| Phishing Intelligence | Read-only PhishStats lookups for domains, IPs and URLs | Python MVP in progress |
| URL Intelligence Analyzer | Multi-source URL enrichment | Planned |
| IOC Correlator | Correlate results from multiple sources | Planned |

## Supported implementations

Each implementation is standalone. No language runtime is required by another implementation.

- Python
- PowerShell
- Go
- Bash (Linux)

## Intelligence sources

Initial provider candidates include AbuseIPDB, VirusTotal, URLhaus, ThreatFox, AlienVault OTX and PhishStats. Provider availability, supported indicator types, quotas and terms vary. A provider is queried only when the requested operation is supported and its credentials/configuration are available.

## Important: personal and corporate use

This project distinguishes personal/lab use from corporate or commercial workflows. A free API key or community endpoint is **not automatically licensed for corporate use**.

Before enabling a provider in a corporate environment, the operator must verify the provider's current terms, plan restrictions, fair-use policy and organizational approval. In particular:

- VirusTotal Public API is restricted to non-commercial/academic use and must not be used in commercial products, services or business workflows.
- AbuseIPDB Free/Individual plans are restricted to non-commercial personal projects.
- abuse.ch community APIs are subject to fair-use principles; commercial or for-profit use may require the enhanced commercial API.
- PhishStats permits documented read-only API queries subject to quotas and acceptable-use terms; redistribution/resale of raw feeds is restricted without written permission.

The tool must not bypass these restrictions. Provider policies can change; consult the official documentation linked in `docs/provider-policy.md`.

## Safety boundaries

- Read-only lookups by default.
- No sample uploads, IOC submissions, reporting, blocking or automated remediation.
- No automatic verdicts based solely on one provider's score.
- No internal indicators are sent to third parties unless the operator explicitly authorizes the lookup and has approval to do so.
- Never commit API keys, tokens, customer data, production logs or sensitive indicators.

## Repository layout

```text
docs/       Architecture, standards and provider policy
schemas/    Versioned output contracts
tools/      Independent CLI tools and language implementations
examples/   Synthetic input and output examples
```

## Status

The repository is in its architecture and initial implementation stage. The IP Reputation Analyzer has an initial Python implementation with AbuseIPDB, ThreatFox and AlienVault OTX adapters. Domain Discovery has an initial Python CLI for crt.sh Certificate Transparency lookups. Phishing Intelligence has an initial Python CLI for read-only PhishStats domain, IP and URL lookups. These are early implementations with basic unit tests; PowerShell, Go and Bash implementations remain planned. Interfaces and schemas may evolve before the first stable release.

## Disclaimer

This project is intended for defensive security research and authorized security operations. Users are responsible for complying with provider terms, applicable law and their organization's policies.

<!-- CI validation update -->
