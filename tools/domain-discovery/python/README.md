# Domain Discovery — crt.sh (Python)

Initial implementation (v0.1.0) for passive discovery of names present in publicly logged TLS certificates.

## Data source

The tool queries `https://crt.sh/` using the public JSON search interface. It does not require an API key. The query is scoped to `%.<domain>`, requests JSON, asks crt.sh to deduplicate precertificate pairs, and excludes expired certificates by default.

The crt.sh interface is not a formally versioned API contract. It may be slow, return transient 5xx errors, or behave inconsistently for broad searches. The client uses a bounded timeout and fails clearly rather than interpreting an invalid response as an empty result.

## What the output means

- `domains`: unique DNS names extracted from certificate `name_value` fields. Multi-line SAN values are split and wildcard prefixes are removed for the normalized hostname list.
- `certificates`: certificate metadata retained separately, including ID, issuer, validity dates and names.
- `entry_timestamp`: included when present in the response. It is not synthesized from certificate validity dates.

A CT record is evidence that a name appeared in a logged certificate. It does not prove that the name currently resolves, is reachable, belongs to the queried organization, or is malicious. This tool does not perform DNS resolution or active scanning.

## Date filtering

The supplied 2021 example adds a `date` query parameter, but the current crt.sh interface source does not establish a stable date-filter contract for this JSON endpoint. This initial version therefore does not send that parameter or silently approximate it. A later option can filter client-side by a clearly named certificate field (for example `not_before` or `entry_timestamp`) once the intended time semantics are defined.

## Install

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Usage

```bash
domain-discovery --help
domain-discovery example.com
domain-discovery example.com --format json
domain-discovery example.com --format csv --output domains.csv
domain-discovery example.com --include-expired
```

## Tests

```bash
pytest
```

Tests are local and do not make requests to crt.sh.
