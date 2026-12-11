# Security Policy

## Security Architecture

`mp-lint` is designed to run safely on untrusted Pull Requests in CI and inside local AI coding agents:

1. **Zero-Trust Repository Configuration**:
   - Untrusted `.mp-lint.yml` / `.mp-lint.json` files inside scanned repositories are strictly refused if they attempt to set `provider`, `model`, `mode`, `profile`, `base_url`, `api_key`, `api_key_env`, `headers`, `policy_url`, `policy_file`, `policy_source`, or budget caps (`max_questions_per_request`, `max_cost_usd_per_run`, etc.).
   - Personal credentials and endpoints are stored exclusively in environment variables or `0600` private user configs (`~/.config/mp-lint/config.toml`).
2. **CI `tighten-only` Policy Enforcement**:
   - When `CI=true` or `GITHUB_ACTIONS=true`, repository-committed `.mp-lint-policy.json` files may only **tighten** thresholds (lower `noise_below_permille`) or escalate rules to `error`. Any attempt by a PR to loosen thresholds or turn off error gates is silently ignored.
3. **Client-Side Secret Redaction**:
   - Before any code snippet or context leaves the host for an optional `--judge` call, `internal/redact` scrubs API keys, bearer tokens, JWTs, PEM private keys, and high-entropy credentials. Repository-committed `.gitleaks.toml` files are intentionally ignored so untrusted PRs cannot weaken secret redaction; only an optional trusted user-level allowlist at `~/.config/mp-lint/.gitleaks.toml` is honored.
4. **Fail-Closed Semantic Judging**:
   - Network timeouts, malformed model responses, or budget exhaustion never silently downgrade findings to passing; unanswered findings remain blocking and the scan report marks `complete: false`.

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately through GitHub Security Advisories on this repository with reproduction steps and affected versions.
