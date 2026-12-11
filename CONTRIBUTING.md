# Contributing to `mp-lint`

Thank you for your interest in improving `mp-lint`!

## Development Setup

Requirements:
- Go 1.25+
- Git
- Optional: [`ast-grep`](https://ast-grep.github.io/) (`sg`) to exercise embedded and custom `kind: ast-grep` rules

```bash
# Build the single all-in-one binary
make build

# Run full test suite with race detector
make test

# Run mp-lint self-check on this repository
./bin/mp-lint check --all
```

## Guidelines

1. **MECE Rules Only**: Do not duplicate diagnostics already enforced by `go vet`, `golangci-lint`, `ruff`, `eslint`, or `tsc`. Focus on AI code slop, test integrity, silent failure masking, architecture boundaries, and customizable team invariants.
2. **Schema-First Contracts**: Any change to config, policy, custom rules, or boundary formats must update the corresponding JSON Schema under `schemas/` and its validator in `internal/schema/validate.go`.
3. **Zero-Trust Security Boundary**: Repository-committed `.mp-lint.*` files must never control judge providers, API keys, endpoints, remote policy URLs, or cost caps. Repository policies in CI must remain strictly `tighten-only`.
4. **Rule Fixtures & Benchmarks**: Every new built-in or custom rule should include both positive (violation) and negative (clean idiomatic code) test fixtures to guard against false positives on real-world repositories.
5. **No Secrets in Tests**: Construct any synthetic token strings used for redaction tests dynamically at runtime so secret scanners stay clean across Git history.
