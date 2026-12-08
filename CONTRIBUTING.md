# Contributing to op-broker

Contributions are welcome! Because `op-broker` sits directly on a security boundary (gating access to 1Password vaults and SSH keys), we prioritize simplicity, auditability, and defense-in-depth over feature sprawl.

## Design Principles

- **Zero external runtime dependencies**: Keep `broker.py` and `remote/op-remote` on the Python 3 standard library, `src/AgentSecrets.swift` on macOS system frameworks (`Foundation` + `LocalAuthentication`), and helper scripts in standard `bash`/`sh`.
- **Fail closed**: Errors, timeouts, unknown hosts, missing configs, or ambiguous signatures must deny access or require an interactive prompt—never silently allow.
- **Small, readable code**: Changes should be straightforward for users to audit in full.
- **No secret leakage**: Never log secret values to stderr, stdout, or `audit.log`.

## Running Tests Locally

```bash
make test
make lint
# On macOS:
make build
```

## Pull Requests

1. Add or update unit/integration tests under `tests/` for behavioral changes.
2. Update `README.md` and `SECURITY.md` if you change policy options, wire protocols, or security assumptions.
3. Ensure `make test` and `make lint` pass cleanly.
