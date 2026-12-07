# IP Reputation Analyzer — Python

Initial reference implementation (v0.1.0), for read-only enrichment of public IPv4/IPv6 indicators. Provider responses remain independent; no universal reputation score is calculated.

## Providers

| Provider | Lookup | Credential | Policy note |
|---|---|---|---|
| AbuseIPDB | IP check | ABUSEIPDB_API_KEY | Free/Individual plan is for non-commercial personal use only. |
| ThreatFox | Exact IOC search | THREATFOX_AUTH_KEY | Community fair-use applies; commercial/for-profit use may require enhanced commercial API. |
| AlienVault OTX | IPv4/IPv6 general indicator | OTX_API_KEY | Review current terms and organizational policy. |

VirusTotal and URLhaus are not integrated in this MVP. VirusTotal Public API has strict non-commercial restrictions and queried indicators are added to its dataset; it is intentionally excluded pending a separate privacy and policy decision.

## Security boundaries

- v0.1.0 is restricted to IPREP_MODE=personal_lab. Corporate/SOC mode is blocked.
- Only globally routable IPs are queried. Private, loopback, link-local, multicast and reserved IPs are rejected before network requests.
- No uploads, submissions, reporting, blocking or remediation.
- API keys are read from environment variables, never CLI arguments or source files.
- Do not query confidential/internal indicators. A public IP may still be sensitive in context.
- Do not use AbuseIPDB Free/Individual or ThreatFox Community in corporate workflows unless current terms and an appropriate plan explicitly permit it.

## Requirements and installation

- Python 3.10+
- Install from this directory:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

On Windows PowerShell, activate with .venv\\Scripts\\Activate.ps1.

Set credentials in the current shell, for example:

```bash
export IPREP_MODE=personal_lab
export ABUSEIPDB_API_KEY="your-new-key"
export THREATFOX_AUTH_KEY="your-threatfox-key"
export OTX_API_KEY="your-otx-key"
```

Never commit real keys or paste them into tickets/screenshots. Prefer a local secret manager where available.

## Usage

```bash
ip-reputation --help
ip-reputation 8.8.8.8
ip-reputation 8.8.8.8 --format json
ip-reputation 8.8.8.8 --format csv --output result.csv
```

Missing credentials are reported as not_configured. A provider failure does not erase results from other sources.

## Tests

```bash
pytest
```

Unit tests do not call external services and require no API credentials.

## Known limitations

- One IP per execution; batch mode is not implemented.
- Bounded retry/backoff and persistent cache are not implemented yet.
- Provider response fixtures and schema contract tests need expansion before stable release.
- The emitted JSON is validated against the shared schema in the test suite (schema contract test); provider response fixtures still need expansion.
