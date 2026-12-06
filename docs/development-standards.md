# Development standards

## CLI behavior

Every tool should provide:

- `--help` and `--version`.
- A single-indicator option and a batch-input option where appropriate.
- Explicit provider selection.
- Configurable timeout.
- `--format terminal|json|csv` where supported.
- `--output` for file export.
- A non-zero exit code for invalid input or execution failure.
- Partial-result reporting when only some providers fail.

## Configuration

- Environment variables are the preferred local configuration mechanism.
- Provide `.env.example` only where a dotenv workflow is used.
- Never accept API secrets as ordinary CLI arguments.
- Never commit real credentials.
- Document each variable, its provider, and the operations it enables.

## HTTP behavior

- HTTPS only.
- Set a descriptive User-Agent identifying the tool and version.
- Use bounded timeouts.
- Handle 401/403, 404, 429 and 5xx distinctly.
- Honor Retry-After when supplied.
- Retry only transient failures and cap retry attempts.
- Keep concurrency conservative and provider-specific.

## Data handling

- Preserve provider attribution.
- Preserve query time and provider data timestamps when available.
- Distinguish missing values from numeric zero.
- Do not collapse no_match, not_applicable, not_configured and error.
- Do not create a universal reputation score unless a documented and validated methodology is introduced.

## Testing

- Unit tests must not require live API credentials.
- Use sanitized fixtures and synthetic indicators.
- Test valid/invalid IPv4 and IPv6, reserved ranges, malformed responses, timeouts, rate limits and partial failures.
- Live integration tests must be opt-in and clearly marked.
- Validate generated JSON against the repository schema.

## Bash-specific requirements

- Target Bash 4.4+ unless a tool explicitly documents another baseline.
- Use `curl` for HTTPS and `jq` for JSON parsing.
- Quote variables and use arrays safely.
- Avoid `eval`.
- Use `mktemp` and cleanup traps for temporary files.
- Return meaningful exit codes.
- Validate inputs before network calls.
- Run ShellCheck and Bats tests in CI.

## PowerShell-specific requirements

- Prefer PowerShell 7+ unless Windows PowerShell compatibility is explicitly required.
- Use structured objects internally; serialize only at the output boundary.
- Include Pester tests.
- Avoid writing secrets to verbose/debug output.

## Go-specific requirements

- Use the standard `net/http` client with explicit timeout.
- Propagate context cancellation.
- Keep dependencies minimal.
- Use table-driven tests and `go test`.
- Build reproducible binaries for documented target platforms.

## Python-specific requirements

- Declare dependencies and supported Python version in `pyproject.toml`.
- Use type hints for public functions.
- Separate CLI, provider adapters, normalization and reporting.
- Use pytest and mock HTTP responses.
- Keep network access out of unit tests.
