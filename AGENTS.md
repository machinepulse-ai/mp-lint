# Working on mp-lint

## Commands

- `make build`: builds the single static binary at `bin/mp-lint`.
- `make test`: runs `go test -race -count=1 ./...` (install `ast-grep` to exercise `ast-grep` analyzer tests).
- `make vet`: runs `go vet ./...`.
- `make check`: builds `bin/mp-lint` and runs `./bin/mp-lint check --all` and `./bin/mp-lint doctor`.
- `go mod tidy -diff`: verifies `go.mod` and `go.sum` stay clean.

## Layout

- `cmd/mp-lint/`: CLI entrypoint.
- `embed.go`: embedded `Version`, built-in `ast-grep` rules (`rules/`), default policy (`defaults/`), JSON Schemas (`schemas/`), and agent skill (`skills/mp-lint/`).
- `internal/analyzer/`: deterministic Go/Python/TS/JS AST and quality checks, `ast-grep` runner, custom rule engine, declarative layer boundaries, external plugin runner (`mp-lint-plugin/1`), and `lint-exception` parser.
- `internal/agent/`: one-click skill and lifecycle hook installation (`setup`, `hook`, `pre-push`) for Claude Code, Codex, and Antigravity (AGY).
- `internal/judge/`: optional BYO semantic judge clients (`decisions` / System One, `openai-compat`, `http-judge`), probability cache, retries, and offline threshold calibration.
- `internal/policy/` and `internal/config/`: 5-layer policy merge (`tighten-only` in CI), remote HTTP policy client, and zero-trust repository boundary validation.
- `internal/redact/`: client-side secret redaction honoring optional user-level `~/.config/mp-lint/.gitleaks.toml` allowlists (ignoring repository-committed `.gitleaks.toml`) before any judge request leaves the host.
- `internal/report/`, `internal/schema/`, `internal/stats/`, `internal/gitdiff/`, `internal/types/`: output renderers (`text`, `json`, `sarif`, `agent-md`), JSON Schema validation, strictly local ROI stats, git diff line filtering, and shared types.
- `skills/mp-lint/` and `.claude-plugin/`: skill and plugin metadata installed by coding agents.

## Rules

- Keep rules MECE with native language linters (`go vet`, `golangci-lint`, `ruff`, `eslint`, `tsc`).
- Update `schemas/` and `internal/schema/validate.go` together whenever a config, policy, rule, boundary, or plugin contract changes.
- Keep `Version` in `embed.go`, `.claude-plugin/plugin.json`, `action.yml`, `scripts/ci/run-mp-lint.sh`, and `CHANGELOG.md` in sync.
- Never allow repository-committed `.mp-lint.*` files to control judge providers, API keys, endpoints, remote policy URLs, plugins, or budget caps; repository policies in CI must remain strictly `tighten-only`.
- Every built-in or custom rule needs positive (violation) and negative (clean idiomatic code) fixtures.
- Never commit keys, private endpoints, internal runner names, or synthetic secrets written as literal tokens (build test fixtures dynamically at runtime).
