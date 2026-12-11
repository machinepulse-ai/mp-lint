---
name: mp-lint
description: Run AST + AI code-quality checks, author custom review rules, tune local or remote policy thresholds, configure BYO semantic judges, and manage one-click hooks for Claude Code, Codex, and Antigravity (AGY).
---

# mp-lint — AI-Era Code Quality & Custom Review Gate

Use `mp-lint` (single-binary Go CLI) to catch AI code slop, test-slop, hollow stubs, error-swallowing, layer-boundary leaks, and team-specific review rules in milliseconds — with optional BYO probabilistic semantic judging.

## Quick Commands

### 1. Run Quality Checks
- **Incremental PR diff check** (recommended before commit/PR):
  ```bash
  mp-lint check --base origin/main --format agent-md
  ```
- **Fast check on specific edited files** (sub-second, zero LLM calls):
  ```bash
  mp-lint check --files path/to/file.go,path/to/test.py --fast --format agent-md
  ```
- **Full repository audit**:
  ```bash
  mp-lint check --all --format text
  ```
- **With BYO semantic judge enabled** (filters high-ambiguity false positives via probability bounds):
  ```bash
  mp-lint check --base origin/main --judge --format agent-md
  ```

### 2. One-Click Setup for Claude Code, Codex & Antigravity (AGY)
Install the embedded `mp-lint` skill, fast edit-time hooks (`PostToolUse` / `Stop`), and automatic hard-blocking `PreToolUse` `git push` gates (`mp-lint hook pre-push`) in one command:
```bash
# User-wide for all three coding agents (Claude Code, Codex, Antigravity)
mp-lint setup --agent all --scope user

# Or repository-scoped for a single agent
mp-lint setup --agent claude --scope project
mp-lint setup --agent codex --scope project
mp-lint setup --agent agy --scope project

# Verify environment & installed hooks/skills
mp-lint doctor
```

### 3. Author & Test Custom Code Review Rules
When the user asks to add a custom coding standard or team review rule:
```bash
# Scaffold .mp-lint/rules/custom-rules.yml (or --scope user for ~/.config/mp-lint/rules/)
mp-lint rule init --scope project

# Or add a regex / judge rule directly from CLI
mp-lint rule add \
  --id no-raw-sql-concat \
  --kind regex \
  --severity error \
  --languages go,python \
  --pattern '(?i)(SELECT|UPDATE|DELETE)\s+.+\+' \
  --message "Do not build SQL strings via concatenation; use parameterized queries." \
  --fix-hint "Pass query placeholders ($1/?) and bind parameters separately."

# Run built-in examples.valid / examples.invalid self-tests on custom rules
mp-lint rule test

# List every active built-in, ast-grep, and custom rule with effective severity
mp-lint rule list
```
For full `regex`, `ast-grep`, and `judge` rule schemas, read [references/custom-rules.md](references/custom-rules.md).

### 4. Tune Thresholds & Gates (Local File or Remote HTTP API)
Adjust noise probability bounds (`noise_below_permille`, 0–1000) or rule gates (`error | warning | off`) without modifying source code:
```bash
# Inspect effective 5-layer merged policy and sources
mp-lint policy show

# Set per-family threshold or rule severity in local user or project policy
mp-lint policy set --scope project --bound error-handling=220 --gate large-linear-function=warning

# Validate any local file or remote HTTP/HTTPS policy endpoint against policy.schema.json
mp-lint policy validate .mp-lint-policy.json
mp-lint policy validate https://policy.example.com/mp-lint/policy.json --auth-env POLICY_TOKEN
```
For 5-layer precedence, CI `tighten-only` security, BYO Judge (`decisions` / `openai-compat`), and offline threshold calibration, read [references/judge-and-policy.md](references/judge-and-policy.md).

## Anti-Gaming Discipline (MANDATORY)
When `mp-lint` reports a blocking finding:
1. **Fix the root cause** in the implementation or test.
2. **Never silence real bugs** with `lint-exception`, `noqa`, or `nolint`, and never weaken tests into `assert True` or empty bodies.
3. Only add an inline `// lint-exception: <rule-id> reason: <concrete technical reason>` when a rule truly misclassifies an intentional pattern (must specify a registered rule ID and non-empty reason).
4. **Never commit secrets, endpoints, or judge provider settings** into repository `.mp-lint.yml` (refused by zero-trust guard); keep personal judge configs in `~/.config/mp-lint/config.toml` (0600) or environment variables.
