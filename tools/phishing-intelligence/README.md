# Phishing Intelligence — PhishStats

Independent, read-only CLI for querying the current PhishStats phishing-intelligence API.

## Source and API

- API: `https://api.phishstats.info/api/phishing`
- Documentation: https://phishstats.info/api-docs
- Read-only lookups; this tool never submits URLs, reports false positives, or downloads bulk feeds.
- Supports exact domain, IP and URL lookups.
- Anonymous access is documented as 50 requests/day per source IP. Registered free API keys are documented as 150 requests/day, subject to burst limits. Limits can change.
- The database is refreshed approximately every 90 minutes. Avoid repetitive polling and cache or schedule lookups accordingly.

The client uses the documented `_where`, `_sort`, `_p` and `_size` parameters. It requests one bounded page and does not automatically paginate or retry HTTP 429 responses.

## Data interpretation

The API returns provider records, not a universal verdict. A `no_match` result means only that the query returned no records; it does not prove that an indicator is benign. A returned record or PhishStats score must be assessed with its timestamp, context, and other evidence.

Results retain the provider's record fields and include source, query metadata, retrieval time, and provider status. Do not treat a PhishStats score as directly comparable to scores from other vendors.

## Privacy and operational use

A lookup sends the selected indicator to PhishStats. Do not submit internal, confidential, customer-specific or otherwise sensitive indicators unless disclosure to this third party is explicitly authorized by your organization and permitted by applicable policy.

The service terms prohibit bulk harvesting beyond quotas/fair-use limits and redistribution/resale of raw feeds without written permission. This implementation performs bounded lookups and does not implement bulk export, feed mirroring, or redistribution. Corporate/SOC use still requires review of the current terms and organizational approval.

API keys are read from `PHISHSTATS_API_KEY` and sent in the `X-API-Key` header. Never place a key in source code, command-line arguments, logs, or committed files.

## Install

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Configuration

Optional environment variable:

- `PHISHSTATS_API_KEY`: API key created in the PhishStats account settings. Without it, the anonymous quota applies.

## Usage

```bash
phishing-intelligence --help
phishing-intelligence --domain example.com
phishing-intelligence --ip 203.0.113.10 --format json
phishing-intelligence --url "https://example.com/login" --format csv
phishing-intelligence --domain example.com --size 50 --format json --output result.json
```

Only one indicator can be queried per invocation. The page size is bounded (1–100); pagination is intentionally not automatic.

## Status values

- `success`: one or more records returned.
- `no_match`: valid query completed with an empty result set.
- `rate_limited`: API returned HTTP 429.
- `error`: network, HTTP, or response-format failure.

A failure is never converted into `no_match`.

## Tests

```bash
pytest
```

Tests use mocked HTTP responses and do not require credentials or live API access.
