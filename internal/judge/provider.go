// Package judge implements pluggable BYO semantic judge providers (`decisions`
// and `openai-compat`), fail-closed probability filtering, local caching, and
// offline threshold calibration.
package judge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/redact"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

const (
	MaxQuestionsPerBatch        = 40
	MaxBatchPayloadBytes        = 64 * 1024
	MaxJudgeResponseBytes       = 4 * 1024 * 1024
	DecisionsEndpointPath       = "/v1/systemone"
	LegacyDecisionsEndpointPath = "/api/alpha/decisions"
	OpenAIChatEndpointPath      = "/v1/chat/completions"

	maxTransientRetries = 3
	initialRetryBackoff = 500 * time.Millisecond
	maxRetryBackoff     = 4 * time.Second
	maxRetryAfterWait   = 10 * time.Second
	retryAfterHeader    = "Retry-After"
	maxErrorBodySnippet = 240

	systemOneSuffix  = "/systemone"
	apiVersionPrefix = "/v1"
	domainDotPrefix  = "."
)

// retrySleep is injectable in unit tests so transient retry backoff stays deterministic and fast.
var retrySleep = sleepWithContext

// Candidate is one redacted code review candidate sent to a judge provider.
type Candidate struct {
	Key           string `json:"key"`
	Rule          string `json:"rule"`
	Family        string `json:"family"`
	FamilyVersion string `json:"family_version,omitempty"`
	FamilyText    string `json:"family_text,omitempty"`
	File          string `json:"file"`
	Line          int    `json:"line"`
	Language      string `json:"language,omitempty"`
	Snippet       string `json:"snippet"`
	Context       string `json:"context"`
	Question      string `json:"question"`
}

// Answer is a single probabilistic judgement P(violation) in [0, 1].
type Answer struct {
	Key         string  `json:"key"`
	Probability float64 `json:"probability"`
}

// Usage captures model token and cost metrics for one or more judge calls.
type Usage struct {
	Calls         int     `json:"calls"`
	InputTokens   int     `json:"input_tokens"`
	OutputTokens  int     `json:"output_tokens"`
	EstimatedCost float64 `json:"estimated_cost_usd"`
}

// AskResult bundles provider answers, usage, effective mode, and redaction audit count.
type AskResult struct {
	Provider       string
	Model          string
	EffectiveMode  string
	Answers        map[string]float64
	Usage          Usage
	RedactionCount int
}

// Provider evaluates redacted review candidates and returns P(violation) scores.
type Provider interface {
	Name() string
	Version() string
	Ask(ctx context.Context, candidates []Candidate, maxCostUSD float64) (*AskResult, error)
}

// ComputeVersion returns a model/endpoint/mode-isolated fingerprint so local probability
// caches never reuse probabilities computed by a different provider or model.
func ComputeVersion(provider, endpoint, model, mode string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{"v2", provider, endpoint, model, mode}, "|")))
	return hex.EncodeToString(h[:8])
}

// BuildProvider constructs the configured BYO Judge provider and validates non-local API keys.
func BuildProvider(cfg *config.Resolved, allowlist *redact.Allowlist) (Provider, error) {
	if cfg == nil {
		return nil, errors.New("judge configuration is nil")
	}
	timeout := time.Duration(max(cfg.TimeoutSeconds, 5)) * time.Second
	client := &http.Client{Timeout: timeout}

	switch cfg.Provider {
	case types.ProviderDecisions:
		endpoint := resolveDecisionsEndpoint(cfg.BaseURL)
		if cfg.APIKey == "" && !isLoopbackURL(endpoint) {
			return nil, fmt.Errorf("missing API key for decisions endpoint %s (set %s, %s, %s, %s, or run `mp-lint judge init`)", endpoint, config.EnvAPIKey, config.EnvKarpo, config.EnvKarpoDecision, config.EnvOpenRouter)
		}
		return &decisionsProvider{
			cfg:       cfg,
			endpoint:  endpoint,
			client:    client,
			allowlist: allowlist,
		}, nil
	case types.ProviderOpenAICompat:
		endpoint := resolveOpenAIEndpoint(cfg.BaseURL)
		if cfg.APIKey == "" && !isLoopbackURL(endpoint) {
			return nil, fmt.Errorf("missing API key for openai-compat endpoint %s (set %s, %s, or run `mp-lint judge init`)", endpoint, config.EnvAPIKey, config.EnvOpenAI)
		}
		return &openAICompatProvider{
			cfg:       cfg,
			endpoint:  endpoint,
			client:    client,
			allowlist: allowlist,
		}, nil
	case types.ProviderHTTPJudge:
		endpoint := strings.TrimSpace(cfg.BaseURL)
		if endpoint == "" {
			return nil, errors.New("http-judge provider requires base_url to be set")
		}
		if cfg.APIKey == "" && !isLoopbackURL(endpoint) {
			return nil, fmt.Errorf("missing API key for http-judge endpoint %s (set %s or run `mp-lint judge init`)", endpoint, config.EnvAPIKey)
		}
		return &httpJudgeProvider{
			cfg:       cfg,
			endpoint:  endpoint,
			client:    client,
			allowlist: allowlist,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported judge provider %q (expected decisions, openai-compat, or http-judge)", cfg.Provider)
	}
}

func resolveDecisionsEndpoint(baseURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	lower := strings.ToLower(trimmed)
	if strings.HasSuffix(lower, DecisionsEndpointPath) || strings.HasSuffix(lower, systemOneSuffix) || strings.HasSuffix(lower, LegacyDecisionsEndpointPath) {
		return trimmed
	}
	if strings.HasSuffix(lower, apiVersionPrefix) {
		return trimmed + systemOneSuffix
	}
	if u, err := url.Parse(trimmed); err == nil {
		host := strings.ToLower(u.Hostname())
		if host == config.OpenRouterHost || strings.HasSuffix(host, domainDotPrefix+config.OpenRouterHost) {
			return trimmed + LegacyDecisionsEndpointPath
		}
	}
	return trimmed + DecisionsEndpointPath
}

func resolveOpenAIEndpoint(baseURL string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.HasSuffix(trimmed, "/chat/completions") {
		return trimmed
	}
	if strings.HasSuffix(trimmed, "/v1") {
		return trimmed + "/chat/completions"
	}
	return trimmed + OpenAIChatEndpointPath
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func redactCandidates(candidates []Candidate, allowlist *redact.Allowlist) ([]Candidate, int) {
	out := make([]Candidate, len(candidates))
	totalAudits := 0
	for i, c := range candidates {
		fields, audits := redact.Fields(c.File, map[string]string{
			"snippet": c.Snippet,
			"context": c.Context,
		}, allowlist)
		totalAudits += len(audits)
		c.Snippet = fields["snippet"]
		c.Context = fields["context"]
		out[i] = c
	}
	return out, totalAudits
}

func applyHeaders(req *http.Request, cfg *config.Resolved) {
	req.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
}

func postJSON(ctx context.Context, client *http.Client, endpoint string, cfg *config.Resolved, payload any) ([]byte, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	totalAttempts := maxTransientRetries + 1
	var lastErr error
	for attempt := 0; attempt < totalAttempts; attempt++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if lastErr != nil {
				return nil, fmt.Errorf("%w (cancelled during retry: %v)", lastErr, ctxErr)
			}
			return nil, ctxErr
		}

		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if reqErr != nil {
			return nil, reqErr
		}
		applyHeaders(req, cfg)

		resp, doErr := client.Do(req)
		if doErr != nil {
			lastErr = fmt.Errorf("judge request to %s failed: %w", endpoint, doErr)
			if attempt < maxTransientRetries && isRetryableTransportError(ctx, doErr) {
				if waitErr := retrySleep(ctx, computeRetryDelay(attempt, "")); waitErr != nil {
					return nil, fmt.Errorf("%w (retry interrupted: %v)", lastErr, waitErr)
				}
				continue
			}
			if attempt > 0 {
				return nil, fmt.Errorf("%w (after %d attempts)", lastErr, attempt+1)
			}
			return nil, lastErr
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxJudgeResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			// Do not retry ambiguous post-send read failures because the upstream may have
			// already processed and billed the non-idempotent judge POST.
			lastErr = fmt.Errorf("failed reading judge response: %w", readErr)
			if attempt > 0 {
				return nil, fmt.Errorf("%w (after %d attempts)", lastErr, attempt+1)
			}
			return nil, lastErr
		}
		if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
			if len(raw) > MaxJudgeResponseBytes {
				return nil, fmt.Errorf("judge response exceeded %d bytes", MaxJudgeResponseBytes)
			}
			return raw, nil
		}

		msg := strings.TrimSpace(string(raw))
		if len(msg) > maxErrorBodySnippet {
			msg = msg[:maxErrorBodySnippet]
		}
		if resp.StatusCode == http.StatusPaymentRequired {
			return nil, fmt.Errorf("judge endpoint %s returned HTTP 402 (insufficient credits — account balance exhausted, not a code defect; top up provider credits or verify %s / %s / %s): %s", endpoint, config.EnvKarpo, config.EnvKarpoDecision, config.EnvAPIKey, msg)
		}

		lastErr = fmt.Errorf("judge endpoint %s returned HTTP %d: %s", endpoint, resp.StatusCode, msg)
		if attempt < maxTransientRetries && isRetryableStatus(resp.StatusCode) {
			delay := computeRetryDelay(attempt, resp.Header.Get(retryAfterHeader))
			if waitErr := retrySleep(ctx, delay); waitErr != nil {
				return nil, fmt.Errorf("%w (retry interrupted: %v)", lastErr, waitErr)
			}
			continue
		}
		if attempt > 0 {
			return nil, fmt.Errorf("%w (after %d attempts)", lastErr, attempt+1)
		}
		return nil, lastErr
	}
	return nil, lastErr
}

// isRetryableStatus limits retries to gateway/rate-limit statuses that indicate the
// upstream rejected or could not route the request before completing inference billing.
func isRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// isRetryableTransportError retries only pre-delivery dial failures (e.g. ECONNREFUSED)
// where the request could not have been processed or billed by the upstream judge.
func isRetryableTransportError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return false
}

func computeRetryDelay(attempt int, retryAfterVal string) time.Duration {
	delay := initialRetryBackoff
	for i := 0; i < attempt; i++ {
		delay *= 2
		if delay >= maxRetryBackoff {
			delay = maxRetryBackoff
			break
		}
	}
	if ra, ok := parseRetryAfter(retryAfterVal, time.Now()); ok && ra > delay {
		delay = ra
	}
	if delay > maxRetryAfterWait {
		delay = maxRetryAfterWait
	}
	return delay
}

func parseRetryAfter(val string, now time.Time) (time.Duration, bool) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs <= 0 {
			return 0, true
		}
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfterWait {
			d = maxRetryAfterWait
		}
		return d, true
	}
	if ts, err := http.ParseTime(trimmed); err == nil {
		d := ts.Sub(now)
		if d < 0 {
			return 0, true
		}
		if d > maxRetryAfterWait {
			d = maxRetryAfterWait
		}
		return d, true
	}
	return 0, false
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// decisionsProvider implements the single-forward-pass `noul` decisions protocol
// (Karpo Platform /v1/systemone, OpenRouter /api/alpha/decisions, and compatible servers).
type decisionsProvider struct {
	cfg       *config.Resolved
	endpoint  string
	client    *http.Client
	allowlist *redact.Allowlist
}

func (p *decisionsProvider) Name() string { return types.ProviderDecisions }

func (p *decisionsProvider) Version() string {
	return ComputeVersion(types.ProviderDecisions, p.endpoint, p.cfg.Model, "noul")
}

func (p *decisionsProvider) Ask(ctx context.Context, candidates []Candidate, maxCostUSD float64) (*AskResult, error) {
	redacted, redCount := redactCandidates(candidates, p.allowlist)
	batches := partitionBatches(redacted)

	res := &AskResult{
		Provider:       types.ProviderDecisions,
		Model:          p.cfg.Model,
		EffectiveMode:  "noul",
		Answers:        make(map[string]float64, len(redacted)),
		RedactionCount: redCount,
	}

	for _, batch := range batches {
		if maxCostUSD > 0 && res.Usage.EstimatedCost >= maxCostUSD {
			return res, fmt.Errorf("judge cost budget exceeded ($%.4f >= $%.4f)", res.Usage.EstimatedCost, maxCostUSD)
		}
		stateCands := make(map[string]any, len(batch))
		questions := make(map[string]any, len(batch))
		for _, c := range batch {
			stateCands[c.Key] = map[string]any{
				"rule":     c.Rule,
				"family":   c.Family,
				"file":     c.File,
				"line":     c.Line,
				"language": c.Language,
				"snippet":  c.Snippet,
				"context":  c.Context,
			}
			questions[c.Key] = map[string]any{
				"type":         "noul",
				"instructions": fmt.Sprintf("An automated static check reported `candidates.%s` under rule `%s` (family `%s`). %s", c.Key, c.Rule, c.Family, c.Question),
				"criteria": map[string]string{
					"true":  "Yes: this candidate is a genuine violation of the rule.",
					"false": "No: this candidate is a false positive or benign exception.",
				},
			}
		}
		payload := map[string]any{
			"model":     p.cfg.Model,
			"state":     map[string]any{"candidates": stateCands},
			"questions": questions,
		}
		if est := estimateUpperBoundCost(payload, len(batch)*8, p.cfg); maxCostUSD > 0 && res.Usage.EstimatedCost+est > maxCostUSD {
			return res, fmt.Errorf("estimated judge batch cost ($%.4f + $%.4f) exceeds budget ($%.4f)", res.Usage.EstimatedCost, est, maxCostUSD)
		}
		raw, err := postJSON(ctx, p.client, p.endpoint, p.cfg, payload)
		if err != nil {
			return res, err
		}
		var parsed struct {
			Answers map[string]struct {
				Type string   `json:"type"`
				Noul *float64 `json:"noul"`
			} `json:"answers"`
			Usage struct {
				InputTokens  int     `json:"input_tokens"`
				OutputTokens int     `json:"output_tokens"`
				Cost         float64 `json:"cost"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return res, fmt.Errorf("failed parsing decisions reply: %w", err)
		}
		res.Usage.Calls++
		res.Usage.InputTokens += parsed.Usage.InputTokens
		res.Usage.OutputTokens += parsed.Usage.OutputTokens
		res.Usage.EstimatedCost += computeCallCost(parsed.Usage.Cost, parsed.Usage.InputTokens, parsed.Usage.OutputTokens, p.cfg)

		for _, c := range batch {
			ans, ok := parsed.Answers[c.Key]
			if !ok || ans.Noul == nil || math.IsNaN(*ans.Noul) || math.IsInf(*ans.Noul, 0) {
				return res, fmt.Errorf("decisions reply missing valid probability for candidate %s", c.Key)
			}
			res.Answers[c.Key] = clamp01(*ans.Noul)
		}
		if maxCostUSD > 0 && res.Usage.EstimatedCost > maxCostUSD {
			return res, fmt.Errorf("judge cost budget exceeded ($%.4f > $%.4f)", res.Usage.EstimatedCost, maxCostUSD)
		}
	}
	return res, nil
}

// httpJudgeProvider implements the batch HTTP code-review judge gateway protocol
// (`POST <base_url>` with `{"rules": ..., "candidates": ...}` -> `{"judgements": [...]}`).
type httpJudgeProvider struct {
	cfg       *config.Resolved
	endpoint  string
	client    *http.Client
	allowlist *redact.Allowlist
}

func (p *httpJudgeProvider) Name() string { return types.ProviderHTTPJudge }

func (p *httpJudgeProvider) Version() string {
	return ComputeVersion(types.ProviderHTTPJudge, p.endpoint, p.cfg.Model, "http-judge")
}

func (p *httpJudgeProvider) Ask(ctx context.Context, candidates []Candidate, maxCostUSD float64) (*AskResult, error) {
	redacted, redCount := redactCandidates(candidates, p.allowlist)
	batches := partitionBatches(redacted)

	res := &AskResult{
		Provider:       types.ProviderHTTPJudge,
		Model:          p.cfg.Model,
		EffectiveMode:  "http-judge",
		Answers:        make(map[string]float64, len(redacted)),
		RedactionCount: redCount,
	}

	for _, batch := range batches {
		if maxCostUSD > 0 && res.Usage.EstimatedCost >= maxCostUSD {
			return res, fmt.Errorf("judge cost budget exceeded ($%.4f >= $%.4f)", res.Usage.EstimatedCost, maxCostUSD)
		}
		rulesMap := make(map[string]map[string]any)
		batchCands := make([]map[string]any, 0, len(batch))
		for _, c := range batch {
			if _, ok := rulesMap[c.Family]; !ok {
				ver := c.FamilyVersion
				if ver == "" {
					ver = "v1"
				}
				txt := strings.TrimSpace(c.FamilyText)
				if txt == "" {
					txt = c.Question
				}
				rulesMap[c.Family] = map[string]any{
					"version":  ver,
					"text":     txt,
					"question": c.Question,
					"needs_pr": false,
				}
			}
			lit := c.Snippet
			if lit == "" {
				lit = c.Rule
			}
			batchCands = append(batchCands, map[string]any{
				"key":      c.Key,
				"rule":     c.Family,
				"kind":     "ast_match",
				"ast_rule": c.Rule,
				"file":     c.File,
				"language": c.Language,
				"line":     max(c.Line, 1),
				"literal":  lit,
				"context":  c.Context,
			})
		}
		payload := map[string]any{
			"rules":      rulesMap,
			"candidates": batchCands,
		}
		raw, err := postJSON(ctx, p.client, p.endpoint, p.cfg, payload)
		if err != nil {
			return res, err
		}
		var parsed struct {
			Model        string `json:"model"`
			JudgeVersion string `json:"judge_version"`
			Judgements   []struct {
				Key                  string   `json:"key"`
				Rule                 string   `json:"rule"`
				ViolationProbability *float64 `json:"violation_probability"`
			} `json:"judgements"`
			Redactions []any `json:"redactions"`
			Calls      int   `json:"calls"`
			Usage      struct {
				InputTokens  int     `json:"input_tokens"`
				OutputTokens int     `json:"output_tokens"`
				Cost         float64 `json:"cost"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return res, fmt.Errorf("failed parsing http-judge reply: %w", err)
		}
		if parsed.Model != "" {
			res.Model = parsed.Model
		}
		if parsed.Calls > 0 {
			res.Usage.Calls += parsed.Calls
		} else {
			res.Usage.Calls++
		}
		res.Usage.InputTokens += parsed.Usage.InputTokens
		res.Usage.OutputTokens += parsed.Usage.OutputTokens
		res.Usage.EstimatedCost += computeCallCost(parsed.Usage.Cost, parsed.Usage.InputTokens, parsed.Usage.OutputTokens, p.cfg)
		res.RedactionCount += len(parsed.Redactions)

		byKey := make(map[string]float64, len(parsed.Judgements))
		for _, j := range parsed.Judgements {
			if j.ViolationProbability == nil || math.IsNaN(*j.ViolationProbability) || math.IsInf(*j.ViolationProbability, 0) {
				return res, fmt.Errorf("http-judge reply has invalid probability for candidate %s", j.Key)
			}
			byKey[j.Key] = clamp01(*j.ViolationProbability)
		}
		for _, c := range batch {
			prob, ok := byKey[c.Key]
			if !ok {
				return res, fmt.Errorf("http-judge reply missing probability for candidate %s", c.Key)
			}
			res.Answers[c.Key] = prob
		}
		if maxCostUSD > 0 && res.Usage.EstimatedCost > maxCostUSD {
			return res, fmt.Errorf("judge cost budget exceeded ($%.4f > $%.4f)", res.Usage.EstimatedCost, maxCostUSD)
		}
	}
	return res, nil
}

// openAICompatProvider calls /v1/chat/completions with logprobs (YES/NO softmax) or structured JSON batch scoring.
type openAICompatProvider struct {
	cfg       *config.Resolved
	endpoint  string
	client    *http.Client
	allowlist *redact.Allowlist
}

func (p *openAICompatProvider) Name() string { return types.ProviderOpenAICompat }

func (p *openAICompatProvider) Version() string {
	return ComputeVersion(types.ProviderOpenAICompat, p.endpoint, p.cfg.Model, p.cfg.Mode)
}

func (p *openAICompatProvider) Ask(ctx context.Context, candidates []Candidate, maxCostUSD float64) (*AskResult, error) {
	redacted, redCount := redactCandidates(candidates, p.allowlist)
	mode := p.cfg.Mode
	if mode == "" {
		mode = types.ModeAuto
	}

	var priorUsage Usage
	if mode == types.ModeLogprobs || mode == types.ModeAuto {
		res, fallback, err := p.askLogprobs(ctx, redacted, redCount, maxCostUSD, mode == types.ModeAuto)
		if err == nil {
			return res, nil
		}
		if !fallback {
			return res, err
		}
		if res != nil {
			priorUsage = res.Usage
		}
	}
	remaining := maxCostUSD
	if maxCostUSD > 0 {
		remaining = maxCostUSD - priorUsage.EstimatedCost
		if remaining <= 0 {
			return &AskResult{
				Provider:       types.ProviderOpenAICompat,
				Model:          p.cfg.Model,
				EffectiveMode:  types.ModeJSON,
				Answers:        make(map[string]float64),
				Usage:          priorUsage,
				RedactionCount: redCount,
			}, fmt.Errorf("judge cost budget exceeded before JSON fallback ($%.4f >= $%.4f)", priorUsage.EstimatedCost, maxCostUSD)
		}
	}
	res, err := p.askJSONBatch(ctx, redacted, redCount, remaining)
	if res != nil {
		res.Usage.Calls += priorUsage.Calls
		res.Usage.InputTokens += priorUsage.InputTokens
		res.Usage.OutputTokens += priorUsage.OutputTokens
		res.Usage.EstimatedCost += priorUsage.EstimatedCost
	}
	return res, err
}

func (p *openAICompatProvider) askLogprobs(ctx context.Context, candidates []Candidate, redCount int, maxCostUSD float64, allowFallback bool) (*AskResult, bool, error) {
	res := &AskResult{
		Provider:       types.ProviderOpenAICompat,
		Model:          p.cfg.Model,
		EffectiveMode:  types.ModeLogprobs,
		Answers:        make(map[string]float64, len(candidates)),
		RedactionCount: redCount,
	}
	for i, c := range candidates {
		if maxCostUSD > 0 && res.Usage.EstimatedCost >= maxCostUSD {
			return res, false, fmt.Errorf("judge cost budget exceeded ($%.4f >= $%.4f)", res.Usage.EstimatedCost, maxCostUSD)
		}
		prompt := fmt.Sprintf(
			"Rule: %s (family: %s)\nQuestion: %s\nFile: %s:%d\nCode context:\n%s\n\nAnswer with a single token: YES if this is a genuine violation, or NO if it is a false positive.",
			c.Rule, c.Family, c.Question, c.File, c.Line, c.Context,
		)
		payload := map[string]any{
			"model":        p.cfg.Model,
			"temperature":  0,
			"max_tokens":   1,
			"logprobs":     true,
			"top_logprobs": 5,
			"messages": []map[string]string{
				{"role": "system", "content": "You are a strict, calibrated static-analysis verifier. Reply only YES or NO."},
				{"role": "user", "content": prompt},
			},
		}
		if est := estimateUpperBoundCost(payload, 8, p.cfg); maxCostUSD > 0 && res.Usage.EstimatedCost+est > maxCostUSD {
			return res, false, fmt.Errorf("estimated judge request cost ($%.4f + $%.4f) exceeds budget ($%.4f)", res.Usage.EstimatedCost, est, maxCostUSD)
		}
		raw, err := postJSON(ctx, p.client, p.endpoint, p.cfg, payload)
		if err != nil {
			if allowFallback && i == 0 {
				return res, true, err
			}
			return res, false, err
		}
		var parsed struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
				Logprobs *struct {
					Content []struct {
						Token       string  `json:"token"`
						Logprob     float64 `json:"logprob"`
						TopLogprobs []struct {
							Token   string  `json:"token"`
							Logprob float64 `json:"logprob"`
						} `json:"top_logprobs"`
					} `json:"content"`
				} `json:"logprobs"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int     `json:"prompt_tokens"`
				CompletionTokens int     `json:"completion_tokens"`
				Cost             float64 `json:"cost"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return res, false, fmt.Errorf("failed parsing openai logprobs response: %w", err)
		}
		res.Usage.Calls++
		res.Usage.InputTokens += parsed.Usage.PromptTokens
		res.Usage.OutputTokens += parsed.Usage.CompletionTokens
		res.Usage.EstimatedCost += computeCallCost(parsed.Usage.Cost, parsed.Usage.PromptTokens, parsed.Usage.CompletionTokens, p.cfg)

		if len(parsed.Choices) == 0 || parsed.Choices[0].Logprobs == nil || len(parsed.Choices[0].Logprobs.Content) == 0 {
			if allowFallback {
				return res, true, errors.New("upstream does not return token logprobs")
			}
			return res, false, errors.New("openai-compat endpoint did not return logprobs; set mode=json or auto")
		}
		prob, ok := extractYesNoProb(parsed.Choices[0].Logprobs.Content[0].TopLogprobs)
		if !ok {
			if allowFallback {
				return res, true, errors.New("logprobs lacked YES/NO tokens")
			}
			return res, false, fmt.Errorf("could not extract YES/NO logprobs for candidate %s", c.Key)
		}
		res.Answers[c.Key] = prob
		if maxCostUSD > 0 && res.Usage.EstimatedCost > maxCostUSD {
			return res, false, fmt.Errorf("judge cost budget exceeded ($%.4f > $%.4f)", res.Usage.EstimatedCost, maxCostUSD)
		}
	}
	return res, false, nil
}

func extractYesNoProb(top []struct {
	Token   string  `json:"token"`
	Logprob float64 `json:"logprob"`
},
) (float64, bool) {
	yesLP := math.Inf(-1)
	noLP := math.Inf(-1)
	for _, entry := range top {
		tok := strings.ToUpper(strings.TrimSpace(entry.Token))
		switch tok {
		case "YES", "TRUE":
			if entry.Logprob > yesLP {
				yesLP = entry.Logprob
			}
		case "NO", "FALSE":
			if entry.Logprob > noLP {
				noLP = entry.Logprob
			}
		}
	}
	if math.IsInf(yesLP, -1) && math.IsInf(noLP, -1) {
		return 0, false
	}
	if math.IsInf(yesLP, -1) {
		return 0.01, true
	}
	if math.IsInf(noLP, -1) {
		return 0.99, true
	}
	m := math.Max(yesLP, noLP)
	ey := math.Exp(yesLP - m)
	en := math.Exp(noLP - m)
	return clamp01(ey / (ey + en)), true
}

func (p *openAICompatProvider) askJSONBatch(ctx context.Context, candidates []Candidate, redCount int, maxCostUSD float64) (*AskResult, error) {
	batches := partitionBatches(candidates)
	res := &AskResult{
		Provider:       types.ProviderOpenAICompat,
		Model:          p.cfg.Model,
		EffectiveMode:  types.ModeJSON,
		Answers:        make(map[string]float64, len(candidates)),
		RedactionCount: redCount,
	}
	for _, batch := range batches {
		if maxCostUSD > 0 && res.Usage.EstimatedCost >= maxCostUSD {
			return res, fmt.Errorf("judge cost budget exceeded ($%.4f >= $%.4f)", res.Usage.EstimatedCost, maxCostUSD)
		}
		stateCands := make(map[string]any, len(batch))
		for _, c := range batch {
			stateCands[c.Key] = c
		}
		userBody, _ := json.Marshal(map[string]any{
			"state": map[string]any{"candidates": stateCands},
		})
		payload := map[string]any{
			"model":       p.cfg.Model,
			"temperature": 0,
			"messages": []map[string]string{
				{
					"role":    "system",
					"content": `You are a calibrated code-review judge. Given JSON candidates, return ONLY a JSON object {"answers": {"<key>": <probability_0_to_1>}} estimating P(genuine violation) for every candidate key.`,
				},
				{"role": "user", "content": string(userBody)},
			},
		}
		if est := estimateUpperBoundCost(payload, len(batch)*16, p.cfg); maxCostUSD > 0 && res.Usage.EstimatedCost+est > maxCostUSD {
			return res, fmt.Errorf("estimated judge batch cost ($%.4f + $%.4f) exceeds budget ($%.4f)", res.Usage.EstimatedCost, est, maxCostUSD)
		}
		raw, err := postJSON(ctx, p.client, p.endpoint, p.cfg, payload)
		if err != nil {
			return res, err
		}
		var parsed struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int     `json:"prompt_tokens"`
				CompletionTokens int     `json:"completion_tokens"`
				Cost             float64 `json:"cost"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return res, fmt.Errorf("failed parsing openai JSON batch response: %w", err)
		}
		res.Usage.Calls++
		res.Usage.InputTokens += parsed.Usage.PromptTokens
		res.Usage.OutputTokens += parsed.Usage.CompletionTokens
		res.Usage.EstimatedCost += computeCallCost(parsed.Usage.Cost, parsed.Usage.PromptTokens, parsed.Usage.CompletionTokens, p.cfg)

		if len(parsed.Choices) == 0 {
			return res, errors.New("empty choices from openai-compat endpoint")
		}
		content := extractJSONObject(parsed.Choices[0].Message.Content)
		var decoded struct {
			Answers map[string]float64 `json:"answers"`
		}
		if err := json.Unmarshal([]byte(content), &decoded); err != nil {
			return res, fmt.Errorf("failed decoding judge JSON answers: %w", err)
		}
		for _, c := range batch {
			prob, ok := decoded.Answers[c.Key]
			if !ok || math.IsNaN(prob) || math.IsInf(prob, 0) {
				return res, fmt.Errorf("judge JSON reply missing valid score for %s", c.Key)
			}
			res.Answers[c.Key] = clamp01(prob)
		}
		if maxCostUSD > 0 && res.Usage.EstimatedCost > maxCostUSD {
			return res, fmt.Errorf("judge cost budget exceeded ($%.4f > $%.4f)", res.Usage.EstimatedCost, maxCostUSD)
		}
	}
	return res, nil
}

func estimateUpperBoundCost(payload any, maxOutputTokens int, cfg *config.Resolved) float64 {
	if cfg == nil || (cfg.InputCostPer1M == nil && cfg.OutputCostPer1M == nil) {
		return 0
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return 0
	}
	// Conservative upper bound: ~3 bytes per token (plus overhead).
	estInputTokens := (len(b)+2)/3 + 32
	return computeCallCost(0, estInputTokens, maxOutputTokens, cfg)
}

func extractJSONObject(text string) string {
	s := strings.TrimSpace(text)
	if start := strings.IndexByte(s, '{'); start >= 0 {
		if end := strings.LastIndexByte(s, '}'); end > start {
			return s[start : end+1]
		}
	}
	return s
}

func partitionBatches(candidates []Candidate) [][]Candidate {
	var batches [][]Candidate
	var cur []Candidate
	curBytes := 0
	for _, c := range candidates {
		b, _ := json.Marshal(c)
		if len(cur) >= MaxQuestionsPerBatch || (len(cur) > 0 && curBytes+len(b) > MaxBatchPayloadBytes) {
			batches = append(batches, cur)
			cur = nil
			curBytes = 0
		}
		cur = append(cur, c)
		curBytes += len(b)
	}
	if len(cur) > 0 {
		batches = append(batches, cur)
	}
	return batches
}

func computeCallCost(reported float64, inTok, outTok int, cfg *config.Resolved) float64 {
	if reported > 0 {
		return reported
	}
	cost := 0.0
	if cfg.InputCostPer1M != nil {
		cost += (float64(inTok) / 1_000_000.0) * (*cfg.InputCostPer1M)
	}
	if cfg.OutputCostPer1M != nil {
		cost += (float64(outTok) / 1_000_000.0) * (*cfg.OutputCostPer1M)
	}
	return cost
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
