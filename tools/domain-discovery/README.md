# Domain Discovery

Independent CLI tools for passive domain discovery from Certificate Transparency data.

## Providers

- [crt.sh](python/README.md) — certificate and DNS-name discovery from publicly logged certificates.

## Important limitations

Certificate Transparency results are historical certificate observations, not proof that a hostname currently resolves, is reachable, is owned by the searched organization, or is malicious. Validate discoveries against authorized asset inventories and DNS sources before operational use.
