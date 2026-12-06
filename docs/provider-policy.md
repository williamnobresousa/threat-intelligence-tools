# Provider policy and permitted use

This document is a conservative implementation guide, not legal advice. Provider terms and quotas can change. Re-check official terms before each deployment and obtain organizational approval for corporate use.

## Operating modes

### Personal / lab

Use only the provider's free/community access within its current limits and permitted non-commercial purpose. Use synthetic or public indicators where possible.

### Corporate / SOC

Do not assume a personal free tier can be used in a business workflow. Enable a provider only after confirming that the exact plan, API, purpose and organizational context are permitted. Where the free tier is restricted, use an approved commercial plan or disable the provider.

## Initial provider notes

| Provider | Free/community access | Corporate/SOC default |
|---|---|---|
| AbuseIPDB | Individual free plan exists; its legal terms restrict Free/Individual plans to non-commercial personal projects. | Disabled unless an appropriate paid plan/authorization is confirmed. |
| VirusTotal | Public API is free with strict quotas. | Disabled: Public API must not be used in commercial products, services or business workflows. |
| URLhaus | Community API is free under fair-use principles. Commercial/for-profit needs may require the enhanced commercial API. | Disabled pending review/approval of the exact use case and applicable terms. |
| ThreatFox | Community API is free under fair-use principles. Commercial/for-profit needs may require the enhanced commercial API. | Disabled pending review/approval of the exact use case and applicable terms. |
| AlienVault OTX | Community intelligence and API access are available. | Review current terms, account conditions and organizational policy before enabling. |

## Official references

- AbuseIPDB pricing: https://www.abuseipdb.com/pricing
- AbuseIPDB legal terms: https://www.abuseipdb.com/legal
- VirusTotal API getting started and restrictions: https://docs.virustotal.com/reference/getting-started
- VirusTotal Public vs Premium API: https://docs.virustotal.com/reference/public-vs-premium-api
- URLhaus Community API: https://urlhaus.abuse.ch/api/
- ThreatFox Community API: https://threatfox.abuse.ch/api/
- AlienVault OTX: https://otx.alienvault.com/

## Enforcement in this project

- Provider adapters must be configurable and independently disableable.
- A documented provider policy must be visible before a corporate operator enables an adapter.
- The tool must not rotate accounts, keys or identities to evade quotas.
- The tool must not scrape web interfaces to bypass API restrictions.
- No provider may be enabled for corporate mode solely because a free key can be obtained.
- Record provider name, query timestamp, response status and relevant data freshness in outputs.

Last reviewed: 2026-12-06. Revalidate before use; this date does not guarantee future policy accuracy.
