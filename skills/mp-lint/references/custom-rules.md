# Custom Code Review Rules & Architecture Boundaries

`mp-lint` automatically discovers rule packs from:
1. `<repo>/.mp-lint/rules/*.{yml,yaml,json}` (repository rules)
2. `~/.config/mp-lint/rules/*.{yml,yaml,json}` (personal rules across all repos)
3. Any extra directory passed via `--rules-dir` or `rules_dirs` in `~/.config/mp-lint/config.toml`

Every pack is strictly validated against `schemas/rules.schema.json` (exportable via `mp-lint schema export rules`).

## Rule Kinds

### 1. `kind: regex` (Fast Deterministic Line Rule)
Runs natively in Go with zero external dependencies and supports `examples.valid` / `examples.invalid` self-tests via `mp-lint rule test`.

```yaml
schema_version: 1
rules:
  - id: team-no-fmt-println
    kind: regex
    severity: warning
    languages: [go]
    exclude_paths: ["cmd/**", "**/*_test.go"]
    pattern: '\bfmt\.Print(?:ln|f)?\s*\('
    message: "Use structured logger instead of fmt.Print in library packages."
    fix_hint: "Inject or call slog.Info / slog.Error."
    examples:
      valid:
        - 'slog.Info("started", "port", 8080)'
      invalid:
        - 'fmt.Println("started")'
```

### 2. `kind: ast-grep` (Structural Tree-Sitter AST Rule)
Executed automatically whenever `ast-grep` (`sg`) is installed.

```yaml
schema_version: 1
rules:
  - id: go-no-context-todo
    kind: ast-grep
    severity: error
    languages: [go]
    ast_grep:
      pattern: context.TODO()
    message: "Pass a real context.Context instead of context.TODO()."
    fix_hint: "Propagate ctx from the caller or use context.Background() at the entrypoint."
```

### 3. `kind: judge` (Deterministic Candidate + Semantic Judge Verification)
First matches suspicious lines deterministically with `pattern`, then lets the configured BYO Judge estimate `P(genuine violation)` using `judge.question` and `noise_below_permille[family]`.

```yaml
schema_version: 1
rules:
  - id: team-silent-retry-fallback
    kind: judge
    severity: error
    languages: [go, python, typescript]
    pattern: '(?i)(fallback|default_value|ignore_error)'
    judge:
      family: team-silent-fallback
      question: "Does this line silently mask a failure or return misleading success data without surfacing an error?"
      default_bound_permille: 200
    message: "Potential silent fallback hiding an upstream error."
    fix_hint: "Propagate the error or log and surface degraded state explicitly."
```

## Declarative Cross-Layer Boundaries (`.mp-lint-boundaries.yml`)
Scaffold with `mp-lint boundary init` and validate against `schemas/boundaries.schema.json`:

```yaml
schema_version: 1
rules:
  - id: domain-no-http-layer
    language: go
    severity: error
    from: ["internal/domain/**"]
    exclude_from: ["**/*_test.go"]
    forbid_imports: ["internal/api", "internal/handler", "net/http"]
    message: "Domain layer must remain independent of HTTP transport handlers."
```
