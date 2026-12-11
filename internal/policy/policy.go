// Package policy resolves dynamic threshold, gate, and judge family policies
// across 5 clean layers: L0 embedded defaults -> L1 remote HTTP/HTTPS API (with
// ETag/304 & TTL cache) -> L2 repository policy (tighten-only under CI) ->
// L3 local user policy file -> L4 CLI/Env overrides.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	mplint "github.com/machinepulse-ai/mp-lint"
	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/schema"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

const (
	DefaultPolicyTTLSeconds  = 300
	DefaultPolicyTimeoutSec  = 15
	DefaultMaxResponseBytes  = 1048576
	EnvCI                    = "CI"
	EnvGitHubActions         = "GITHUB_ACTIONS"
	EnvAllowRepoPolicyLoosen = "MP_LINT_ALLOW_REPO_POLICY_LOOSEN"
)

var (
	repoPolicyCandidates = []string{
		".mp-lint-policy.json",
		".mp-lint-policy.yml",
		".mp-lint-policy.yaml",
		filepath.Join(".mp-lint", "policy.json"),
		filepath.Join(".mp-lint", "policy.yml"),
		filepath.Join(".mp-lint", "policy.yaml"),
	}
	userPolicyCandidates = []string{"policy.json", "policy.yml", "policy.yaml"}
)

type cachedRemotePolicy struct {
	ETag      string       `json:"etag,omitempty"`
	FetchedAt int64        `json:"fetched_at"`
	Policy    types.Policy `json:"policy"`
}

// DefaultPolicy returns a deep copy of the embedded L0 baseline policy.
func DefaultPolicy() (*types.Policy, error) {
	raw, err := mplint.DefaultsFS.ReadFile("defaults/policy.json")
	if err != nil {
		return nil, fmt.Errorf("failed reading embedded default policy: %w", err)
	}
	return schema.ValidatePolicyRaw(raw, true)
}

// DefaultUserPolicyPath finds an existing user policy file or returns ~/.config/mp-lint/policy.json.
func DefaultUserPolicyPath() string {
	dir := config.UserConfigDir()
	for _, name := range userPolicyCandidates {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

// IsCIEnvironment reports whether CI tighten-only protection is active.
func IsCIEnvironment() bool {
	if isTruthy(os.Getenv(EnvAllowRepoPolicyLoosen)) {
		return false
	}
	return isTruthy(os.Getenv(EnvCI)) || isTruthy(os.Getenv(EnvGitHubActions))
}

func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// Resolve computes the final validated dynamic Policy for a run.
func Resolve(cfg *config.Resolved, repoRoot string) (*types.Policy, error) {
	base, err := DefaultPolicy()
	if err != nil {
		return nil, err
	}
	sources := []string{"defaults:embedded"}

	// L1: Remote HTTP/HTTPS API or explicit policy_source.
	if cfg != nil {
		ps := effectivePolicySource(cfg)
		if ps != nil {
			layer, label, err := loadPolicySource(ps, cfg)
			if err != nil {
				return nil, err
			}
			mergePolicyLayer(base, layer)
			sources = append(sources, label)
		}
	}

	// L2: Repository policy file (tighten-only under CI).
	if repoRoot != "" {
		if repoPolPath := findRepoPolicy(repoRoot); repoPolPath != "" {
			raw, err := os.ReadFile(repoPolPath) // #nosec G304 -- reads repository policy file located inside repoRoot
			if err != nil {
				return nil, fmt.Errorf("failed reading repository policy %s: %w", repoPolPath, err)
			}
			repoLayer, err := schema.ValidatePolicyRaw(raw, false)
			if err != nil {
				return nil, fmt.Errorf("invalid repository policy %s: %w", repoPolPath, err)
			}
			rel, _ := filepath.Rel(repoRoot, repoPolPath)
			if rel == "" {
				rel = filepath.Base(repoPolPath)
			}
			if IsCIEnvironment() {
				mergePolicyTightenOnly(base, repoLayer)
				sources = append(sources, "repo-tighten-only:"+filepath.ToSlash(rel))
			} else {
				mergePolicyLayer(base, repoLayer)
				sources = append(sources, "repo:"+filepath.ToSlash(rel))
			}
		}
	}

	// L3: User local policy file (--policy-file / MP_LINT_JUDGE_POLICY_FILE / ~/.config/mp-lint/policy.json).
	userPolPath := ""
	explicitUserPol := false
	if cfg != nil && cfg.PolicyFile != "" {
		userPolPath = cfg.PolicyFile
		explicitUserPol = true
	} else {
		userPolPath = DefaultUserPolicyPath()
	}
	if userPolPath != "" {
		raw, err := os.ReadFile(userPolPath)
		if err != nil {
			if explicitUserPol {
				return nil, fmt.Errorf("policy file not found: %s (%w)", userPolPath, err)
			}
		} else {
			userLayer, err := schema.ValidatePolicyRaw(raw, false)
			if err != nil {
				return nil, fmt.Errorf("invalid user policy %s: %w", userPolPath, err)
			}
			mergePolicyLayer(base, userLayer)
			sources = append(sources, "user:"+userPolPath)
		}
	}

	// L4: CLI & Environment overrides.
	if cfg != nil && (len(cfg.CLIBounds) > 0 || len(cfg.CLIGates) > 0 || len(cfg.KnownExternalRules) > 0 || cfg.CLIMaxQuestions != nil || cfg.CLIMaxCostUSD != nil) {
		cliLayer := &types.Policy{
			SchemaVersion:      1,
			NoiseBelowPermille: cfg.CLIBounds,
			GateOverrides:      cfg.CLIGates,
			KnownExternalRules: cfg.KnownExternalRules,
		}
		if cfg.CLIMaxQuestions != nil {
			cliLayer.MaxQuestionsPerRequest = *cfg.CLIMaxQuestions
		}
		if cfg.CLIMaxCostUSD != nil {
			cliLayer.MaxCostUSDPerRun = *cfg.CLIMaxCostUSD
			cliLayer.MaxCostUSDSet = true
		}
		mergePolicyLayer(base, cliLayer)
		sources = append(sources, "cli/env")
	}

	if err := schema.ValidatePolicyStruct(base, true); err != nil {
		return nil, err
	}
	base.PolicySources = sources
	if base.CalibratedForModel != "" && cfg != nil && cfg.Model != "" && !strings.HasPrefix(cfg.Model, base.CalibratedForModel) {
		base.CalibrationWarning = fmt.Sprintf(
			"Policy bounds were calibrated for %q, current model is %q; run `mp-lint judge calibrate` to tune thresholds for this model.",
			base.CalibratedForModel, cfg.Model,
		)
	}
	return base, nil
}

func effectivePolicySource(cfg *config.Resolved) *types.PolicySource {
	if cfg.PolicyURL != "" {
		raw := strings.TrimSpace(cfg.PolicyURL)
		if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
			ps := &types.PolicySource{
				Type:             types.PolicySourceHTTP,
				URL:              raw,
				TTLSeconds:       DefaultPolicyTTLSeconds,
				TimeoutSeconds:   DefaultPolicyTimeoutSec,
				MaxResponseBytes: DefaultMaxResponseBytes,
			}
			if cfg.PolicySource != nil && cfg.PolicySource.Type == types.PolicySourceHTTP {
				ps.AuthEnv = cfg.PolicySource.AuthEnv
				ps.AuthToken = cfg.PolicySource.AuthToken
				if cfg.PolicySource.TTLSeconds >= 0 {
					ps.TTLSeconds = cfg.PolicySource.TTLSeconds
				}
				if cfg.PolicySource.TimeoutSeconds > 0 {
					ps.TimeoutSeconds = cfg.PolicySource.TimeoutSeconds
				}
				if cfg.PolicySource.MaxResponseBytes > 0 {
					ps.MaxResponseBytes = cfg.PolicySource.MaxResponseBytes
				}
			}
			return ps
		}
		path := raw
		if strings.HasPrefix(raw, "file://") {
			if u, err := url.Parse(raw); err == nil {
				path = u.Path
			}
		}
		return &types.PolicySource{
			Type: types.PolicySourceFile,
			Path: config.ExpandHome(path),
		}
	}
	if cfg.PolicySource != nil {
		cp := *cfg.PolicySource
		if cp.Path != "" {
			cp.Path = config.ExpandHome(cp.Path)
		}
		return &cp
	}
	return nil
}

func loadPolicySource(ps *types.PolicySource, cfg *config.Resolved) (*types.Policy, string, error) {
	switch ps.Type {
	case types.PolicySourceFile:
		raw, err := os.ReadFile(ps.Path)
		if err != nil {
			return nil, "", fmt.Errorf("failed reading local policy %s: %w", ps.Path, err)
		}
		pol, err := schema.ValidatePolicyRaw(raw, false)
		if err != nil {
			return nil, "", fmt.Errorf("invalid local policy %s: %w", ps.Path, err)
		}
		return pol, "file:" + ps.Path, nil
	case types.PolicySourceHTTP:
		return fetchHTTPPolicy(ps, cfg)
	default:
		return nil, "", fmt.Errorf("unsupported policy_source.type %q", ps.Type)
	}
}

func sameOrigin(urlA, urlB string) bool {
	if strings.TrimSpace(urlA) == "" || strings.TrimSpace(urlB) == "" {
		return false
	}
	a, errA := url.Parse(strings.TrimSpace(urlA))
	b, errB := url.Parse(strings.TrimSpace(urlB))
	if errA != nil || errB != nil || a.Host == "" || b.Host == "" {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func fetchHTTPPolicy(ps *types.PolicySource, cfg *config.Resolved) (*types.Policy, string, error) {
	if err := schema.ValidateHTTPURL("policy_source.url", ps.URL); err != nil {
		return nil, "", err
	}
	ttl := ps.TTLSeconds
	if ttl < 0 {
		ttl = 0
	}
	timeoutSec := ps.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = DefaultPolicyTimeoutSec
	}
	maxBytes := ps.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}

	cacheRoot := filepath.Join(config.CacheDir(), "policy-cache")
	sum := sha256.Sum256([]byte(ps.URL))
	cacheFile := filepath.Join(cacheRoot, hex.EncodeToString(sum[:])+".json")

	var cached *cachedRemotePolicy
	if raw, err := os.ReadFile(cacheFile); err == nil { // #nosec G304 -- reads local hashed policy cache file
		var entry cachedRemotePolicy
		if json.Unmarshal(raw, &entry) == nil {
			cached = &entry
		}
	}

	now := time.Now().Unix()
	if cached != nil && ttl > 0 && (now-cached.FetchedAt) < int64(ttl) {
		pol := cached.Policy
		return &pol, "remote-cache:" + ps.URL, nil
	}

	req, err := http.NewRequest(http.MethodGet, ps.URL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("invalid policy URL %s: %w", ps.URL, err)
	}
	req.Header.Set("Accept", "application/json, application/yaml, text/yaml")
	if cached != nil && cached.ETag != "" {
		req.Header.Set("If-None-Match", cached.ETag)
	}
	authToken := ""
	if ps.AuthEnv != "" {
		authToken = strings.TrimSpace(os.Getenv(ps.AuthEnv))
	} else {
		authToken = strings.TrimSpace(os.Getenv(config.EnvPolicyAuth))
	}
	if authToken == "" && strings.TrimSpace(ps.AuthToken) != "" {
		authToken = strings.TrimSpace(ps.AuthToken)
	}
	if authToken == "" && cfg != nil && cfg.APIKey != "" && sameOrigin(ps.URL, cfg.BaseURL) {
		authToken = cfg.APIKey
	}
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}

	client := &http.Client{Timeout: time.Duration(timeoutSec) * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		if cached != nil {
			pol := cached.Policy
			return &pol, "remote-stale:" + ps.URL, nil
		}
		return nil, "", fmt.Errorf("failed fetching remote policy %s: %w", ps.URL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && cached != nil {
		cached.FetchedAt = now
		if raw, mErr := json.MarshalIndent(cached, "", "  "); mErr == nil {
			_ = config.AtomicWriteFile(cacheFile, raw, 0o644)
		}
		pol := cached.Policy
		return &pol, "remote-304:" + ps.URL, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if cached != nil {
			pol := cached.Policy
			return &pol, "remote-stale:" + ps.URL, nil
		}
		return nil, "", fmt.Errorf("remote policy %s returned HTTP %d", ps.URL, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		if cached != nil {
			pol := cached.Policy
			return &pol, "remote-stale:" + ps.URL, nil
		}
		return nil, "", fmt.Errorf("failed reading remote policy %s: %w", ps.URL, err)
	}
	if int64(len(body)) > maxBytes {
		return nil, "", fmt.Errorf("remote policy at %s exceeded %d bytes", ps.URL, maxBytes)
	}

	pol, err := schema.ValidatePolicyRaw(body, false)
	if err != nil {
		return nil, "", fmt.Errorf("invalid remote policy from %s: %w", ps.URL, err)
	}
	entry := cachedRemotePolicy{
		ETag:      resp.Header.Get("ETag"),
		FetchedAt: now,
		Policy:    *pol,
	}
	if raw, mErr := json.MarshalIndent(entry, "", "  "); mErr == nil {
		_ = config.AtomicWriteFile(cacheFile, raw, 0o644)
	}
	return pol, "remote:" + ps.URL, nil
}

func findRepoPolicy(repoRoot string) string {
	for _, rel := range repoPolicyCandidates {
		p := filepath.Join(repoRoot, rel)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

func mergePolicyLayer(dst, layer *types.Policy) {
	if layer == nil {
		return
	}
	if layer.CalibratedForModel != "" {
		dst.CalibratedForModel = layer.CalibratedForModel
	}
	if layer.JudgeVersion != "" {
		dst.JudgeVersion = layer.JudgeVersion
	}
	if dst.NoiseBelowPermille == nil {
		dst.NoiseBelowPermille = make(map[string]int)
	}
	for k, v := range layer.NoiseBelowPermille {
		dst.NoiseBelowPermille[k] = v
	}
	if dst.GateOverrides == nil {
		dst.GateOverrides = make(map[string]string)
	}
	for k, v := range layer.GateOverrides {
		dst.GateOverrides[k] = v
	}
	if len(layer.KnownExternalRules) > 0 {
		seen := make(map[string]bool, len(dst.KnownExternalRules))
		for _, r := range dst.KnownExternalRules {
			seen[r] = true
		}
		for _, r := range layer.KnownExternalRules {
			trimmed := strings.TrimSpace(r)
			if trimmed != "" && !seen[trimmed] {
				seen[trimmed] = true
				dst.KnownExternalRules = append(dst.KnownExternalRules, trimmed)
			}
		}
	}
	if layer.MaxQuestionsPerRequest > 0 {
		dst.MaxQuestionsPerRequest = layer.MaxQuestionsPerRequest
	}
	if layer.MaxCostUSDSet || layer.MaxCostUSDPerRun > 0 {
		dst.MaxCostUSDPerRun = layer.MaxCostUSDPerRun
		dst.MaxCostUSDSet = true
	}
	if layer.RuleParams.LargeFunctionMaxLines > 0 {
		dst.RuleParams.LargeFunctionMaxLines = layer.RuleParams.LargeFunctionMaxLines
	}
	if layer.RuleParams.ContextLines > 0 {
		dst.RuleParams.ContextLines = layer.RuleParams.ContextLines
	}
	if layer.RuleParams.TestStringsContainsMax > 0 {
		dst.RuleParams.TestStringsContainsMax = layer.RuleParams.TestStringsContainsMax
	}
	if layer.RuleParams.GoPackageMaxFiles > 0 {
		dst.RuleParams.GoPackageMaxFiles = layer.RuleParams.GoPackageMaxFiles
	}
	if layer.RuleParams.LiteralRepeatThreshold > 0 {
		dst.RuleParams.LiteralRepeatThreshold = layer.RuleParams.LiteralRepeatThreshold
	}
	if len(layer.JudgeFamilies) > 0 {
		if dst.JudgeFamilies == nil {
			dst.JudgeFamilies = make(map[string]types.JudgeFamily)
		}
		for k, v := range layer.JudgeFamilies {
			dst.JudgeFamilies[k] = v
		}
	}
}

// mergePolicyTightenOnly enforces that untrusted PR repository policies in CI
// may only lower noise thresholds (more strict) or escalate gates to error.
func mergePolicyTightenOnly(dst, layer *types.Policy) {
	if layer == nil {
		return
	}
	defaultBase := schema.PermilleMax
	if d, ok := dst.NoiseBelowPermille["default"]; ok {
		defaultBase = d
	}
	for family, val := range layer.NoiseBelowPermille {
		existing, ok := dst.NoiseBelowPermille[family]
		if !ok {
			existing = defaultBase
		}
		if val < existing {
			dst.NoiseBelowPermille[family] = val
		}
	}
	if dst.GateOverrides == nil {
		dst.GateOverrides = make(map[string]string)
	}
	for family, gate := range layer.GateOverrides {
		if gate == types.GateError {
			dst.GateOverrides[family] = types.GateError
		}
	}
	// Tightening large_function_max_lines is allowed; loosening is ignored.
	if layer.RuleParams.LargeFunctionMaxLines > 0 && (dst.RuleParams.LargeFunctionMaxLines == 0 || layer.RuleParams.LargeFunctionMaxLines < dst.RuleParams.LargeFunctionMaxLines) {
		dst.RuleParams.LargeFunctionMaxLines = layer.RuleParams.LargeFunctionMaxLines
	}
	if layer.RuleParams.TestStringsContainsMax > 0 && (dst.RuleParams.TestStringsContainsMax == 0 || layer.RuleParams.TestStringsContainsMax < dst.RuleParams.TestStringsContainsMax) {
		dst.RuleParams.TestStringsContainsMax = layer.RuleParams.TestStringsContainsMax
	}
	if layer.RuleParams.GoPackageMaxFiles > 0 && (dst.RuleParams.GoPackageMaxFiles == 0 || layer.RuleParams.GoPackageMaxFiles < dst.RuleParams.GoPackageMaxFiles) {
		dst.RuleParams.GoPackageMaxFiles = layer.RuleParams.GoPackageMaxFiles
	}
	if layer.RuleParams.LiteralRepeatThreshold > 0 && (dst.RuleParams.LiteralRepeatThreshold == 0 || layer.RuleParams.LiteralRepeatThreshold < dst.RuleParams.LiteralRepeatThreshold) {
		dst.RuleParams.LiteralRepeatThreshold = layer.RuleParams.LiteralRepeatThreshold
	}
	// KnownExternalRules and JudgeVersion are intentionally never accepted from untrusted L2 repo policies in CI.
	// Tightening max_cost_usd_per_run to a smaller positive cap is allowed; 0 means unlimited so it is never accepted as tightening.
	if layer.MaxCostUSDPerRun > 0 && (dst.MaxCostUSDPerRun == 0 || layer.MaxCostUSDPerRun < dst.MaxCostUSDPerRun) {
		dst.MaxCostUSDPerRun = layer.MaxCostUSDPerRun
		dst.MaxCostUSDSet = true
	}
}

// WritePolicyFile updates or creates a local policy JSON file conforming to policy.schema.json.
func WritePolicyFile(targetPath string, bounds map[string]int, gates map[string]string, maxQuestions *int, maxCost *float64, calibratedModel string) (*types.Policy, string, error) {
	p := config.ExpandHome(targetPath)
	if p == "" {
		p = filepath.Join(config.UserConfigDir(), "policy.json")
	}
	var pol *types.Policy
	if raw, err := os.ReadFile(p); err == nil { // #nosec G304 -- reads user-specified local policy file before updating
		pol, err = schema.ValidatePolicyRaw(raw, false)
		if err != nil {
			return nil, "", fmt.Errorf("existing policy %s is invalid: %w", p, err)
		}
	} else {
		pol = &types.Policy{
			Schema:             types.PolicySchemaURL,
			SchemaVersion:      1,
			NoiseBelowPermille: map[string]int{"default": 150},
			GateOverrides:      map[string]string{},
		}
	}
	if pol.NoiseBelowPermille == nil {
		pol.NoiseBelowPermille = map[string]int{"default": 150}
	}
	for k, v := range bounds {
		pol.NoiseBelowPermille[k] = v
	}
	if pol.GateOverrides == nil {
		pol.GateOverrides = map[string]string{}
	}
	for k, v := range gates {
		pol.GateOverrides[k] = v
	}
	if maxQuestions != nil {
		pol.MaxQuestionsPerRequest = *maxQuestions
	}
	if maxCost != nil {
		pol.MaxCostUSDPerRun = *maxCost
	}
	if calibratedModel != "" {
		pol.CalibratedForModel = calibratedModel
	}
	if err := schema.ValidatePolicyStruct(pol, true); err != nil {
		return nil, "", err
	}
	raw, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		return nil, "", err
	}
	if err := config.AtomicWriteFile(p, append(raw, '\n'), 0o644); err != nil {
		return nil, "", err
	}
	return pol, p, nil
}
