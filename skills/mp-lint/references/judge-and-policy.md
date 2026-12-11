# BYO Semantic Judge & Dynamic Policy Tuning

`mp-lint` combines deterministic static checks with an optional single-forward-pass decision model (**System 1**) governed by dynamic threshold policies, returning actionable work-orders to your coding agent (**System 2**).

## 5-Layer Dynamic Policy Precedence

Policies conform to `schemas/policy.schema.json` (`mp-lint schema export policy`) and merge in strict order:
1. **L0 Embedded Defaults** (`defaults/policy.json`)
2. **L1 Local File or Remote HTTP/HTTPS API** (`--policy-url` / `policy_source` in personal config; supports `ETag`/`If-None-Match` `304`, TTL cache, bearer token via `auth_env`, `max_response_bytes`, and graceful stale cache fallback)
3. **L2 Repository Policy** (`.mp-lint-policy.json` or `.mp-lint/policy.{json,yml}`) — **enforced `tighten-only` under `CI=true`/`GITHUB_ACTIONS=true`** so untrusted PRs can never loosen thresholds or disable error gates
4. **L3 Local User Policy** (`--policy-file` / `~/.config/mp-lint/policy.json`)
5. **L4 Explicit CLI / Env Overrides** (`--bound family=permille`, `--gate rule=error|warning|off`, `--max-questions`, `--max-cost-usd`)

## Configure Your Own Judge Provider

### Option A: Single-Forward-Pass Decisions Endpoint (`decisions`, Default)
Defaults to [Karpo Platform](https://platform.karpo.ai/docs/sdks) (`https://router.karpo.ai/v1/systemone`, **`karpo-decision-31b`**, `KARPO_API_KEY` or `KARPO_DECISION_API_KEY`), and also supports OpenRouter `/api/alpha/decisions` (`typesafe/jev-1.14`) or self-hosted `noul` servers:
```bash
# Default: Karpo Platform (https://router.karpo.ai -> /v1/systemone)
mp-lint judge init \
  --provider decisions \
  --base-url https://router.karpo.ai \
  --model karpo-decision-31b \
  --api-key-env KARPO_API_KEY

# Or OpenRouter with typesafe/jev-1.14 (/api/alpha/decisions)
mp-lint judge init \
  --profile jev \
  --provider decisions \
  --base-url https://openrouter.ai \
  --model typesafe/jev-1.14 \
  --api-key-env OPENROUTER_API_KEY
```

### Option B: Any OpenAI-Compatible Endpoint (`openai-compat`)
Works with OpenAI, Azure OpenAI, vLLM, LiteLLM, Ollama, or DeepSeek (`--mode auto` tries token `logprobs` YES/NO softmax first and falls back cleanly to batched structured JSON):
```bash
mp-lint judge init \
  --provider openai-compat \
  --base-url https://api.openai.com/v1 \
  --model gpt-5-mini \
  --mode auto \
  --api-key-env OPENAI_API_KEY
```

### Attach a Local or Remote Dynamic Policy API
```bash
mp-lint judge init \
  --policy-url https://policy.example.com/mp-lint/policy.json \
  --policy-auth-env MP_LINT_POLICY_AUTH_TOKEN \
  --policy-ttl 300
```

## Verify, Redact & Calibrate
```bash
# Inspect resolved config (API keys always masked) and test connectivity + client-side redaction
mp-lint judge show
mp-lint judge test

# Calibrate per-family thresholds for a new model against labeled positive/negative cases
mp-lint judge calibrate \
  --cases examples/calibration-cases.json \
  --target-recall 1.0 \
  --write-policy ~/.config/mp-lint/policy.json
```

## Zero-Trust Security Boundaries
- Repository-committed `.mp-lint.yml` is **strictly forbidden** from setting `provider`, `model`, `mode`, `profile`, `base_url`, `api_key`, `api_key_env`, `headers`, `policy_url`, `policy_file`, `policy_source`, or budget caps.
- All code snippets and surrounding context are scrubbed locally for secrets before leaving the machine. Repository-committed `.gitleaks.toml` files are intentionally ignored so untrusted PRs cannot weaken redaction; only an optional user-level `~/.config/mp-lint/.gitleaks.toml` allowlist is honored.
- Judge failures are strictly **fail-closed**: unjudged findings stay blocking and the report sets `complete: false`.
