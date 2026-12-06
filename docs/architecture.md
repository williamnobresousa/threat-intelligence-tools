# Architecture

## 1. Architectural decision

The repository is a monorepo containing **independent CLI tools**. Each tool owns its input validation, provider adapters, normalization, analysis, reporting, configuration and tests.

There is no mandatory shared runtime, central service or cross-language execution dependency. Shared conventions are expressed through documentation and versioned schemas.

## 2. Supported languages

- Python: API integrations and structured data processing.
- PowerShell: Windows-oriented automation and CLI workflows.
- Go: standalone compiled CLI binaries.
- Bash: lightweight Linux CLI workflows using common system utilities.

A tool may initially be implemented in one language. Additional implementations are added only when there is a clear use case and parity can be tested.

## 3. Logical execution flow

1. CLI parses arguments and configuration.
2. Validator checks indicator type, syntax and scope.
3. Provider selector determines which sources support the requested lookup.
4. Independent provider adapters perform read-only requests.
5. Normalizer maps provider-specific responses into the common result contract.
6. Analyzer summarizes evidence without inventing a universal provider score.
7. Reporter writes terminal, JSON or CSV output.

A provider failure must not discard successful results from other providers.

## 4. Provider adapter responsibilities

Each adapter must implement:

- Supported indicator types and lookup operations.
- Authentication handling.
- HTTPS request construction.
- Configurable timeout.
- Provider-specific rate-limit handling.
- Bounded retry for transient errors only.
- Response validation and normalization.
- Explicit status mapping.
- Source attribution and query timestamp.

Do not retry authentication, authorization or malformed-request errors automatically. Respect Retry-After when present.

## 5. Provider states

- success: valid response received.
- no_match: lookup completed with no matching record.
- not_applicable: provider does not support this indicator/operation.
- not_configured: required credential/configuration is absent.
- rate_limited: provider rejected the request due to quota/rate limits.
- timeout: request exceeded configured timeout.
- error: other request or response failure.

These states are not interchangeable. In particular, not_configured, not_applicable, timeout and error must never be represented as no_match.

## 6. Output formats

- Terminal: concise human-readable summary.
- JSON: canonical machine-readable output.
- CSV: tabular export for batch workflows.

JSON schemas are versioned under `schemas/`. Implementations must not silently change field meaning between versions.

## 7. Security and privacy

- Read-only lookup operations only.
- No file/sample uploads or IOC submissions.
- No automatic firewall blocking or remediation.
- Do not query private, loopback, link-local or reserved IPs by default.
- Require explicit operator opt-in before sending potentially sensitive/internal indicators to external providers.
- Keep API credentials in environment variables or an approved secret manager.
- Never print secrets or include them in exception messages.
- Avoid logging full internal indicators unless the operator explicitly enables an appropriate diagnostic mode.

## 8. Reliability

- Per-provider timeout and status.
- Partial results are valid output.
- Bounded concurrency, with conservative defaults.
- Provider-specific quota handling.
- Optional cache with configurable TTL and visible cache timestamp.
- Deterministic tests using fixtures/mocks; live API tests are opt-in.

## 9. Independence and parity

Each language implementation must run without depending on another implementation. Behavioral parity is validated using shared synthetic test cases and schema validation, not shared runtime code.

## 10. Initial implementation

The first tool is IP Reputation Analyzer. Python is the reference implementation for the first release. PowerShell, Go and Bash follow after the input/output contract and provider behavior are validated.
