// Package config loads personal BYO Judge configuration, enforces zero-trust
// guards on untrusted repository configs, and writes 0600 private user files.
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/machinepulse-ai/mp-lint/internal/schema"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

const (
	ConfigDirName = "mp-lint"

	DefaultDecisionsBaseURL = "https://router.karpo.ai"
	DefaultDecisionsModel   = "karpo-decision-31b"
	DefaultOpenAIBaseURL    = "https://api.openai.com/v1"
	DefaultOpenAIModel      = "gpt-5-mini"
	DefaultTimeoutSeconds   = 60

	KarpoHost          = "karpo.ai"
	OpenRouterHost     = "openrouter.ai"
	systemOnePathHint  = "/systemone"
	decisionsPathHint  = "decisions"
	jevModelHint       = "jev"
	karpoModelHint     = "karpo-decision"
	openAIChatPathHint = "/v1/chat/completions"
	envKeySourcePrefix = "env:"
	dotPrefix          = "."
	tomlAuthTokenFmt   = "auth_token = %q\n" // #nosec G101 -- TOML field format string, not a credential

	EnvProvider      = "MP_LINT_JUDGE_PROVIDER"
	EnvBaseURL       = "MP_LINT_JUDGE_BASE_URL"
	EnvAPIKey        = "MP_LINT_JUDGE_API_KEY"     // #nosec G101 -- environment variable name, not a credential
	EnvAPIKeyEnv     = "MP_LINT_JUDGE_API_KEY_ENV" // #nosec G101 -- environment variable name, not a credential
	EnvModel         = "MP_LINT_JUDGE_MODEL"
	EnvMode          = "MP_LINT_JUDGE_MODE"
	EnvProfile       = "MP_LINT_JUDGE_PROFILE"
	EnvConfig        = "MP_LINT_JUDGE_CONFIG"
	EnvPolicyURL     = "MP_LINT_JUDGE_POLICY_URL"
	EnvPolicyFile    = "MP_LINT_JUDGE_POLICY_FILE"
	EnvPolicyAuth    = "MP_LINT_POLICY_AUTH_TOKEN"
	EnvBounds        = "MP_LINT_JUDGE_BOUNDS"
	EnvGates         = "MP_LINT_JUDGE_GATES"
	EnvMaxQuestions  = "MP_LINT_JUDGE_MAX_QUESTIONS"
	EnvMaxCost       = "MP_LINT_JUDGE_MAX_COST_USD"
	EnvPlugins       = "MP_LINT_PLUGINS"
	EnvKnownRules    = "MP_LINT_KNOWN_EXTERNAL_RULES"
	EnvCacheDir      = "MP_LINT_CACHE_DIR"
	EnvAstGrep       = "AST_GREP"
	EnvXDGConfig     = "XDG_CONFIG_HOME"
	EnvXDGCache      = "XDG_CACHE_HOME"
	EnvKarpo         = "KARPO_API_KEY"          // #nosec G101 -- environment variable name, not a credential
	EnvKarpoDecision = "KARPO_DECISION_API_KEY" // #nosec G101 -- environment variable name, not a credential
	EnvOpenRouter    = "OPENROUTER_API_KEY"
	EnvOpenAI        = "OPENAI_API_KEY"

	PrivateFilePerm = 0o600
)

var (
	userConfigCandidates = []string{"config.toml", "config.json", "config.yml", "config.yaml"}
	repoConfigCandidates = []string{".mp-lint.yml", ".mp-lint.yaml", ".mp-lint.json"}

	// RepoForbiddenConfigKeys lists every judge/endpoint/policy/budget key that
	// untrusted repository-committed .mp-lint.* files are forbidden to set.
	RepoForbiddenConfigKeys = []string{
		"api_key",
		"api_key_env",
		"base_url",
		"policy_url",
		"policy_file",
		"policy_source",
		"headers",
		"provider",
		"model",
		"mode",
		"profile",
		"max_questions_per_request",
		"max_cost_usd_per_run",
		"input_cost_per_1m",
		"output_cost_per_1m",
		"timeout_seconds",
		"plugins",
		"known_external_rules",
	}
)

// Overrides carries explicit CLI or caller overrides for judge resolution.
type Overrides struct {
	Provider           string
	BaseURL            string
	Model              string
	Mode               string
	Profile            string
	APIKey             string
	APIKeyEnv          string
	PolicyURL          string
	PolicyFile         string
	ConfigFile         string
	Bounds             map[string]int
	GateOverrides      map[string]string
	MaxQuestions       *int
	MaxCostUSD         *float64
	RulesDirs          []string
	Plugins            []string
	KnownExternalRules []string
}

// Resolved holds the unambiguous effective runtime configuration.
type Resolved struct {
	Provider           string              `json:"provider"`
	BaseURL            string              `json:"base_url"`
	Model              string              `json:"model"`
	Mode               string              `json:"mode"`
	APIKey             string              `json:"-"`
	APIKeyMasked       string              `json:"api_key_masked"`
	APIKeySource       string              `json:"api_key_source"`
	PolicyURL          string              `json:"policy_url,omitempty"`
	PolicyFile         string              `json:"policy_file,omitempty"`
	PolicySource       *types.PolicySource `json:"policy_source,omitempty"`
	Headers            map[string]string   `json:"headers,omitempty"`
	InputCostPer1M     *float64            `json:"input_cost_per_1m,omitempty"`
	OutputCostPer1M    *float64            `json:"output_cost_per_1m,omitempty"`
	TimeoutSeconds     int                 `json:"timeout_seconds"`
	Profile            string              `json:"profile,omitempty"`
	ConfigSources      []string            `json:"config_sources"`
	RulesDirs          []string            `json:"rules_dirs,omitempty"`
	Plugins            []string            `json:"plugins,omitempty"`
	KnownExternalRules []string            `json:"known_external_rules,omitempty"`
	AstGrepBin         string              `json:"ast_grep_bin,omitempty"`
	CLIBounds          map[string]int      `json:"-"`
	CLIGates           map[string]string   `json:"-"`
	CLIMaxQuestions    *int                `json:"-"`
	CLIMaxCostUSD      *float64            `json:"-"`
}

// UserConfigDir returns ~/.config/mp-lint (respecting XDG_CONFIG_HOME).
func UserConfigDir() string {
	if xdg := strings.TrimSpace(os.Getenv(EnvXDGConfig)); xdg != "" {
		return filepath.Join(xdg, ConfigDirName)
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", ConfigDirName)
}

// CacheDir returns ~/.cache/mp-lint (respecting MP_LINT_CACHE_DIR / XDG_CACHE_HOME).
func CacheDir() string {
	if explicit := strings.TrimSpace(os.Getenv(EnvCacheDir)); explicit != "" {
		return explicit
	}
	if xdg := strings.TrimSpace(os.Getenv(EnvXDGCache)); xdg != "" {
		return filepath.Join(xdg, ConfigDirName)
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".cache", ConfigDirName)
}

// DefaultUserConfigPath returns the existing user config path or default config.toml path.
func DefaultUserConfigPath() string {
	if explicit := strings.TrimSpace(os.Getenv(EnvConfig)); explicit != "" {
		return expandHome(explicit)
	}
	dir := UserConfigDir()
	for _, name := range userConfigCandidates {
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return filepath.Join(dir, userConfigCandidates[0])
}

// ExpandHome resolves a leading ~/ to the user's home directory.
func ExpandHome(p string) string { return expandHome(p) }

func expandHome(p string) string {
	if p == "" {
		return ""
	}
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// MaskSecret masks an API key for safe display.
func MaskSecret(secret string) string {
	if secret == "" {
		return "<unset>"
	}
	if len(secret) <= 8 {
		return "***"
	}
	return secret[:4] + "..." + secret[len(secret)-4:]
}

// ParseBoundItems parses `family=permille` comma-separated CLI/env items.
func ParseBoundItems(items []string) (map[string]int, error) {
	out := make(map[string]int)
	for _, entry := range items {
		for _, tok := range strings.Split(entry, ",") {
			piece := strings.TrimSpace(tok)
			if piece == "" {
				continue
			}
			parts := strings.SplitN(piece, "=", 2)
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid bound %q; expected family=permille (0..1000)", piece)
			}
			fam := strings.TrimSpace(parts[0])
			val, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil || fam == "" || val < schema.PermilleMin || val > schema.PermilleMax {
				return nil, fmt.Errorf("invalid bound %q; expected integer in [%d, %d]", piece, schema.PermilleMin, schema.PermilleMax)
			}
			out[fam] = val
		}
	}
	return out, nil
}

// ParseGateItems parses `rule=error|warning|off` comma-separated CLI/env items.
func ParseGateItems(items []string) (map[string]string, error) {
	out := make(map[string]string)
	for _, entry := range items {
		for _, tok := range strings.Split(entry, ",") {
			piece := strings.TrimSpace(tok)
			if piece == "" {
				continue
			}
			parts := strings.SplitN(piece, "=", 2)
			if len(parts) != 2 {
				return nil, fmt.Errorf("invalid gate override %q; expected rule=error|warning|off", piece)
			}
			fam := strings.TrimSpace(parts[0])
			gate := strings.ToLower(strings.TrimSpace(parts[1]))
			if fam == "" || (gate != types.GateError && gate != types.GateWarning && gate != types.GateOff) {
				return nil, fmt.Errorf("invalid gate override %q; expected error, warning, or off", piece)
			}
			out[fam] = gate
		}
	}
	return out, nil
}

// CheckUntrustedRepoConfig rejects any judge/secret/endpoint/policy/budget key in repo .mp-lint.* files.
func CheckUntrustedRepoConfig(repoRoot string) error {
	if repoRoot == "" {
		return nil
	}
	for _, name := range repoConfigCandidates {
		p := filepath.Join(repoRoot, name)
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		raw, err := os.ReadFile(p) // #nosec G304 -- inspects repository config file for untrusted keys
		if err != nil {
			return fmt.Errorf("failed reading repository config %s: %w", p, err)
		}
		doc, err := schema.ParseRawObject(raw)
		if err != nil {
			return fmt.Errorf("invalid repository config %s: %w", p, err)
		}
		var judgeSection map[string]any
		if jb, ok := doc["judge"].(map[string]any); ok {
			judgeSection = jb
		}
		var forbidden []string
		for _, key := range RepoForbiddenConfigKeys {
			if judgeSection != nil {
				if v, exists := judgeSection[key]; exists && v != nil {
					forbidden = append(forbidden, key)
					continue
				}
			}
			if v, exists := doc[key]; exists && v != nil {
				forbidden = append(forbidden, key)
			}
		}
		if len(forbidden) > 0 {
			return fmt.Errorf(
				"refusing untrusted judge config fields %v in repository config %s; configure judge settings via environment variables or %s, and repository thresholds via .mp-lint-policy.json instead",
				forbidden, p, filepath.Join(UserConfigDir(), "config.toml"),
			)
		}
	}
	return nil
}

// LoadUserConfig loads a personal config file in JSON, YAML, or TOML format.
func LoadUserConfig(path string) (*types.UserConfig, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- reads personal config file path
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(path))
	var doc map[string]any
	if ext == ".toml" {
		doc, err = parseSimpleTOML(string(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid TOML in %s: %w", path, err)
		}
	} else {
		doc, err = schema.ParseRawObject(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid config %s: %w", path, err)
		}
	}
	norm, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var cfg types.UserConfig
	if err := json.Unmarshal(norm, &cfg); err != nil {
		return nil, fmt.Errorf("config schema error in %s: %w", path, err)
	}
	if err := schema.ValidateUserConfig(&cfg); err != nil {
		return nil, fmt.Errorf("config validation failed for %s: %w", path, err)
	}
	return &cfg, nil
}

// Resolve merges personal user config, environment variables, and explicit CLI overrides
// while strictly refusing untrusted repository judge configuration.
func Resolve(repoRoot string, ov Overrides) (*Resolved, error) {
	if err := CheckUntrustedRepoConfig(repoRoot); err != nil {
		return nil, err
	}

	var sources []string
	activeProfile := strings.TrimSpace(ov.Profile)
	if activeProfile == "" {
		activeProfile = strings.TrimSpace(os.Getenv(EnvProfile))
	}

	merged := types.JudgeProfileConfig{}
	var rulesDirs []string
	var plugins []string
	var knownExtRules []string
	astGrepBin := strings.TrimSpace(os.Getenv(EnvAstGrep))

	userPath := ov.ConfigFile
	if userPath == "" {
		userPath = DefaultUserConfigPath()
	} else {
		userPath = expandHome(userPath)
	}

	if info, err := os.Stat(userPath); err == nil && !info.IsDir() {
		ucfg, err := LoadUserConfig(userPath)
		if err != nil {
			return nil, err
		}
		if activeProfile == "" && ucfg.Profile != "" {
			activeProfile = ucfg.Profile
		}
		if ucfg.Judge != nil {
			mergeJudgeProfile(&merged, ucfg.Judge)
		}
		if activeProfile != "" {
			p, ok := ucfg.Profiles[activeProfile]
			if !ok {
				return nil, fmt.Errorf("judge profile %q not found in %s", activeProfile, userPath)
			}
			mergeJudgeProfile(&merged, &p)
		}
		for _, rd := range ucfg.RulesDirs {
			rulesDirs = append(rulesDirs, expandHome(rd))
		}
		for _, pl := range ucfg.Plugins {
			if s := strings.TrimSpace(pl); s != "" {
				plugins = append(plugins, s)
			}
		}
		if astGrepBin == "" && ucfg.AstGrepBin != "" {
			astGrepBin = expandHome(ucfg.AstGrepBin)
		}
		sources = append(sources, "user:"+userPath)
	} else if ov.ConfigFile != "" {
		return nil, fmt.Errorf("judge config file not found: %s", ov.ConfigFile)
	}

	// Environment layer.
	envUsed := false
	applyEnv := func(envName string, dst *string) {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			*dst = v
			envUsed = true
		}
	}
	applyEnv(EnvProvider, &merged.Provider)
	applyEnv(EnvBaseURL, &merged.BaseURL)
	applyEnv(EnvModel, &merged.Model)
	applyEnv(EnvMode, &merged.Mode)
	applyEnv(EnvAPIKeyEnv, &merged.APIKeyEnv)
	applyEnv(EnvPolicyURL, &merged.PolicyURL)
	applyEnv(EnvPolicyFile, &merged.PolicyFile)
	if strings.TrimSpace(os.Getenv(EnvAPIKey)) != "" {
		envUsed = true
	}
	if envPl := strings.TrimSpace(os.Getenv(EnvPlugins)); envPl != "" {
		for _, item := range strings.Split(envPl, ",") {
			if s := strings.TrimSpace(item); s != "" {
				plugins = append(plugins, s)
			}
		}
		envUsed = true
	}
	if envKR := strings.TrimSpace(os.Getenv(EnvKnownRules)); envKR != "" {
		for _, item := range strings.Split(envKR, ",") {
			if s := strings.TrimSpace(item); s != "" {
				knownExtRules = append(knownExtRules, s)
			}
		}
		envUsed = true
	}
	if envUsed {
		sources = append(sources, "env")
	}

	// CLI overrides layer.
	if ov.Provider != "" {
		merged.Provider = ov.Provider
	}
	if ov.BaseURL != "" {
		merged.BaseURL = ov.BaseURL
	}
	if ov.Model != "" {
		merged.Model = ov.Model
	}
	if ov.Mode != "" {
		merged.Mode = ov.Mode
	}
	if ov.APIKeyEnv != "" {
		merged.APIKeyEnv = ov.APIKeyEnv
	}
	if ov.PolicyURL != "" {
		merged.PolicyURL = ov.PolicyURL
	}
	if ov.PolicyFile != "" {
		merged.PolicyFile = ov.PolicyFile
	}
	for _, rd := range ov.RulesDirs {
		rulesDirs = append(rulesDirs, expandHome(rd))
	}
	for _, pl := range ov.Plugins {
		if s := strings.TrimSpace(pl); s != "" {
			plugins = append(plugins, s)
		}
	}
	for _, kr := range ov.KnownExternalRules {
		if s := strings.TrimSpace(kr); s != "" {
			knownExtRules = append(knownExtRules, s)
		}
	}

	rawProvider := strings.ToLower(strings.TrimSpace(merged.Provider))
	if rawProvider == "" {
		rawProvider = types.ProviderAuto
	}
	if rawProvider != types.ProviderAuto && rawProvider != types.ProviderDecisions && rawProvider != types.ProviderOpenAICompat && rawProvider != types.ProviderHTTPJudge {
		return nil, fmt.Errorf("unsupported judge provider %q; expected auto, decisions, openai-compat, or http-judge", rawProvider)
	}

	explicitKey := ov.APIKey
	if explicitKey == "" {
		explicitKey = merged.APIKey
	}
	provider := rawProvider
	if provider == types.ProviderAuto {
		provider = inferProvider(merged.BaseURL, merged.Model)
	}

	baseURL := strings.TrimSpace(merged.BaseURL)
	model := strings.TrimSpace(merged.Model)
	switch provider {
	case types.ProviderDecisions:
		if baseURL == "" {
			baseURL = DefaultDecisionsBaseURL
		}
		if model == "" {
			model = DefaultDecisionsModel
		}
	case types.ProviderOpenAICompat:
		if baseURL == "" {
			baseURL = DefaultOpenAIBaseURL
		}
		if model == "" {
			model = DefaultOpenAIModel
		}
	case types.ProviderHTTPJudge:
		// Gateway endpoints define their own base URL and server-side default model.
	}

	mode := strings.ToLower(strings.TrimSpace(merged.Mode))
	if mode == "" {
		mode = types.ModeAuto
	}
	if mode != types.ModeAuto && mode != types.ModeLogprobs && mode != types.ModeJSON {
		return nil, fmt.Errorf("unsupported judge mode %q; expected auto, logprobs, or json", mode)
	}

	apiKey, keySource := resolveAPIKey(explicitKey, ov.APIKey != "", userPath, merged.APIKeyEnv, provider, baseURL)

	// Parse CLI/env dynamic policy overrides.
	cliBounds := make(map[string]int)
	if envB := strings.TrimSpace(os.Getenv(EnvBounds)); envB != "" {
		parsed, err := ParseBoundItems([]string{envB})
		if err != nil {
			return nil, err
		}
		for k, v := range parsed {
			cliBounds[k] = v
		}
	}
	for k, v := range ov.Bounds {
		cliBounds[k] = v
	}

	cliGates := make(map[string]string)
	if envG := strings.TrimSpace(os.Getenv(EnvGates)); envG != "" {
		parsed, err := ParseGateItems([]string{envG})
		if err != nil {
			return nil, err
		}
		for k, v := range parsed {
			cliGates[k] = v
		}
	}
	for k, v := range ov.GateOverrides {
		cliGates[k] = v
	}

	cliMaxQ := ov.MaxQuestions
	if cliMaxQ == nil {
		if raw := strings.TrimSpace(os.Getenv(EnvMaxQuestions)); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 {
				return nil, fmt.Errorf("invalid %s=%q", EnvMaxQuestions, raw)
			}
			cliMaxQ = &v
		} else if merged.MaxQuestionsPerRequest != nil {
			v := *merged.MaxQuestionsPerRequest
			cliMaxQ = &v
		}
	}

	cliMaxCost := ov.MaxCostUSD
	if cliMaxCost == nil {
		if raw := strings.TrimSpace(os.Getenv(EnvMaxCost)); raw != "" {
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || v < 0 {
				return nil, fmt.Errorf("invalid %s=%q", EnvMaxCost, raw)
			}
			cliMaxCost = &v
		} else if merged.MaxCostUSDPerRun != nil {
			v := *merged.MaxCostUSDPerRun
			cliMaxCost = &v
		}
	}

	timeoutSec := DefaultTimeoutSeconds
	if merged.TimeoutSeconds != nil && *merged.TimeoutSeconds > 0 {
		timeoutSec = *merged.TimeoutSeconds
	}

	return &Resolved{
		Provider:           provider,
		BaseURL:            baseURL,
		Model:              model,
		Mode:               mode,
		APIKey:             apiKey,
		APIKeyMasked:       MaskSecret(apiKey),
		APIKeySource:       keySource,
		PolicyURL:          strings.TrimSpace(merged.PolicyURL),
		PolicyFile:         expandHome(strings.TrimSpace(merged.PolicyFile)),
		PolicySource:       merged.PolicySource,
		Headers:            merged.Headers,
		InputCostPer1M:     merged.InputCostPer1M,
		OutputCostPer1M:    merged.OutputCostPer1M,
		TimeoutSeconds:     timeoutSec,
		Profile:            activeProfile,
		ConfigSources:      sources,
		RulesDirs:          rulesDirs,
		Plugins:            plugins,
		KnownExternalRules: knownExtRules,
		AstGrepBin:         astGrepBin,
		CLIBounds:          cliBounds,
		CLIGates:           cliGates,
		CLIMaxQuestions:    cliMaxQ,
		CLIMaxCostUSD:      cliMaxCost,
	}, nil
}

func inferProvider(baseURL, model string) string {
	lu := strings.ToLower(baseURL)
	lm := strings.ToLower(model)
	if strings.Contains(lu, openAIChatPathHint) {
		return types.ProviderOpenAICompat
	}
	if baseURL != "" &&
		!strings.Contains(lu, KarpoHost) &&
		!strings.Contains(lu, systemOnePathHint) &&
		!strings.Contains(lu, OpenRouterHost) &&
		!strings.Contains(lu, decisionsPathHint) &&
		!strings.Contains(lm, jevModelHint) &&
		!strings.Contains(lm, karpoModelHint) {
		return types.ProviderOpenAICompat
	}
	if baseURL == "" && os.Getenv(EnvKarpo) == "" && os.Getenv(EnvKarpoDecision) == "" && os.Getenv(EnvOpenRouter) == "" && os.Getenv(EnvOpenAI) != "" {
		return types.ProviderOpenAICompat
	}
	return types.ProviderDecisions
}

func hostMatches(rawURL, domain string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == domain || strings.HasSuffix(h, dotPrefix+domain)
}

func resolveAPIKey(explicit string, fromOverride bool, userPath, keyEnv, provider, baseURL string) (string, string) {
	if explicit != "" {
		if fromOverride {
			return explicit, "override"
		}
		return explicit, "config:" + userPath
	}
	if v := os.Getenv(EnvAPIKey); v != "" {
		return v, envKeySourcePrefix + EnvAPIKey
	}
	if keyEnv != "" {
		if v := os.Getenv(keyEnv); v != "" {
			return v, envKeySourcePrefix + keyEnv
		}
	}
	if provider == types.ProviderDecisions {
		if hostMatches(baseURL, KarpoHost) {
			if v := os.Getenv(EnvKarpo); v != "" {
				return v, envKeySourcePrefix + EnvKarpo
			}
			if v := os.Getenv(EnvKarpoDecision); v != "" {
				return v, envKeySourcePrefix + EnvKarpoDecision
			}
		} else if hostMatches(baseURL, OpenRouterHost) {
			if v := os.Getenv(EnvOpenRouter); v != "" {
				return v, envKeySourcePrefix + EnvOpenRouter
			}
		}
	}
	if provider == types.ProviderOpenAICompat && os.Getenv(EnvOpenAI) != "" {
		return os.Getenv(EnvOpenAI), envKeySourcePrefix + EnvOpenAI
	}
	return "", "<unset>"
}

func mergeJudgeProfile(dst, src *types.JudgeProfileConfig) {
	if src.Provider != "" {
		dst.Provider = src.Provider
	}
	if src.BaseURL != "" {
		dst.BaseURL = src.BaseURL
	}
	if src.Model != "" {
		dst.Model = src.Model
	}
	if src.Mode != "" {
		dst.Mode = src.Mode
	}
	if src.APIKeyEnv != "" {
		dst.APIKeyEnv = src.APIKeyEnv
	}
	if src.APIKey != "" {
		dst.APIKey = src.APIKey
	}
	if len(src.Headers) > 0 {
		if dst.Headers == nil {
			dst.Headers = make(map[string]string)
		}
		for k, v := range src.Headers {
			dst.Headers[k] = v
		}
	}
	if src.PolicyURL != "" {
		dst.PolicyURL = src.PolicyURL
	}
	if src.PolicyFile != "" {
		dst.PolicyFile = src.PolicyFile
	}
	if src.PolicySource != nil {
		cp := *src.PolicySource
		dst.PolicySource = &cp
	}
	if src.MaxQuestionsPerRequest != nil {
		v := *src.MaxQuestionsPerRequest
		dst.MaxQuestionsPerRequest = &v
	}
	if src.MaxCostUSDPerRun != nil {
		v := *src.MaxCostUSDPerRun
		dst.MaxCostUSDPerRun = &v
	}
	if src.InputCostPer1M != nil {
		v := *src.InputCostPer1M
		dst.InputCostPer1M = &v
	}
	if src.OutputCostPer1M != nil {
		v := *src.OutputCostPer1M
		dst.OutputCostPer1M = &v
	}
	if src.TimeoutSeconds != nil {
		v := *src.TimeoutSeconds
		dst.TimeoutSeconds = &v
	}
}

// WriteUserConfig creates or updates a 0600 private personal configuration file.
func WriteUserConfig(targetPath string, profileName string, setDefault bool, update types.JudgeProfileConfig) (string, error) {
	p := expandHome(targetPath)
	if p == "" {
		p = DefaultUserConfigPath()
	}
	var doc types.UserConfig
	if _, err := os.Stat(p); err == nil {
		existing, err := LoadUserConfig(p)
		if err != nil {
			return "", err
		}
		doc = *existing
	}
	doc.SchemaVersion = 1
	if profileName != "" {
		if doc.Profiles == nil {
			doc.Profiles = make(map[string]types.JudgeProfileConfig)
		}
		cur := doc.Profiles[profileName]
		mergeJudgeProfile(&cur, &update)
		doc.Profiles[profileName] = cur
		if setDefault {
			doc.Profile = profileName
		}
	} else {
		if doc.Judge == nil {
			doc.Judge = &types.JudgeProfileConfig{}
		}
		mergeJudgeProfile(doc.Judge, &update)
	}
	if err := schema.ValidateUserConfig(&doc); err != nil {
		return "", err
	}

	var out string
	ext := strings.ToLower(filepath.Ext(p))
	switch ext {
	case ".json":
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return "", err
		}
		out = string(raw) + "\n"
	case ".yml", ".yaml":
		raw, err := yaml.Marshal(doc)
		if err != nil {
			return "", err
		}
		out = string(raw)
	default:
		out = renderSimpleTOML(&doc)
	}
	if err := AtomicWriteFile(p, []byte(out), PrivateFilePerm); err != nil {
		return "", err
	}
	return p, nil
}

// AtomicWriteFile writes data atomically with explicit permissions.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mp-lint-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// parseSimpleTOML parses the structured TOML subset generated by mp-lint
// (top-level keys, [judge], [judge.policy_source], [judge.headers], [profiles.<name>], etc.).
func parseSimpleTOML(src string) (map[string]any, error) {
	root := make(map[string]any)
	cur := root

	for lineNo, rawLine := range strings.Split(src, "\n") {
		line := strings.TrimSpace(stripTOMLComment(rawLine))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			hdr := strings.TrimSpace(line[1 : len(line)-1])
			parts := strings.Split(hdr, ".")
			cur = root
			for _, part := range parts {
				k := strings.Trim(strings.TrimSpace(part), `"'`)
				if k == "" {
					return nil, fmt.Errorf("line %d: empty table key", lineNo+1)
				}
				next, ok := cur[k].(map[string]any)
				if !ok {
					next = make(map[string]any)
					cur[k] = next
				}
				cur = next
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected key = value", lineNo+1)
		}
		k := strings.Trim(strings.TrimSpace(line[:eq]), `"'`)
		vRaw := strings.TrimSpace(line[eq+1:])
		val, err := parseTOMLValue(vRaw)
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", lineNo+1, k, err)
		}
		cur[k] = val
	}
	return root, nil
}

func stripTOMLComment(line string) string {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inDouble {
			escaped = true
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '#' && !inSingle && !inDouble {
			return line[:i]
		}
	}
	return line
}

func parseTOMLValue(raw string) (any, error) {
	if raw == "true" {
		return true, nil
	}
	if raw == "false" {
		return false, nil
	}
	if strings.HasPrefix(raw, `"`) || strings.HasPrefix(raw, "[") {
		var v any
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			return nil, err
		}
		return v, nil
	}
	if strings.HasPrefix(raw, "'") && strings.HasSuffix(raw, "'") && len(raw) >= 2 {
		return raw[1 : len(raw)-1], nil
	}
	if i, err := strconv.Atoi(raw); err == nil {
		return i, nil
	}
	if f, err := strconv.ParseFloat(raw, 64); err == nil {
		return f, nil
	}
	return nil, fmt.Errorf("unsupported TOML value %q", raw)
}

func renderSimpleTOML(doc *types.UserConfig) string {
	var b strings.Builder
	b.WriteString("# Managed by mp-lint judge init\n\n")
	b.WriteString(fmt.Sprintf("schema_version = %d\n", max(doc.SchemaVersion, 1)))
	if doc.Profile != "" {
		b.WriteString(fmt.Sprintf("profile = %q\n", doc.Profile))
	}
	if doc.AstGrepBin != "" {
		b.WriteString(fmt.Sprintf("ast_grep_bin = %q\n", doc.AstGrepBin))
	}
	if len(doc.RulesDirs) > 0 {
		arr, _ := json.Marshal(doc.RulesDirs)
		b.WriteString(fmt.Sprintf("rules_dirs = %s\n", string(arr)))
	}
	if len(doc.Plugins) > 0 {
		arr, _ := json.Marshal(doc.Plugins)
		b.WriteString(fmt.Sprintf("plugins = %s\n", string(arr)))
	}
	if doc.Judge != nil {
		b.WriteString("\n[judge]\n")
		writeTOMLJudgeProfile(&b, "judge", doc.Judge)
	}
	if len(doc.Profiles) > 0 {
		names := make([]string, 0, len(doc.Profiles))
		for k := range doc.Profiles {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			p := doc.Profiles[name]
			b.WriteString(fmt.Sprintf("\n[profiles.%s]\n", name))
			writeTOMLJudgeProfile(&b, "profiles."+name, &p)
		}
	}
	return b.String()
}

func writeTOMLJudgeProfile(b *strings.Builder, section string, p *types.JudgeProfileConfig) {
	if p.Provider != "" {
		b.WriteString(fmt.Sprintf("provider = %q\n", p.Provider))
	}
	if p.BaseURL != "" {
		b.WriteString(fmt.Sprintf("base_url = %q\n", p.BaseURL))
	}
	if p.Model != "" {
		b.WriteString(fmt.Sprintf("model = %q\n", p.Model))
	}
	if p.Mode != "" {
		b.WriteString(fmt.Sprintf("mode = %q\n", p.Mode))
	}
	if p.APIKeyEnv != "" {
		b.WriteString(fmt.Sprintf("api_key_env = %q\n", p.APIKeyEnv))
	}
	if p.APIKey != "" {
		b.WriteString(fmt.Sprintf("api_key = %q\n", p.APIKey))
	}
	if p.PolicyURL != "" {
		b.WriteString(fmt.Sprintf("policy_url = %q\n", p.PolicyURL))
	}
	if p.PolicyFile != "" {
		b.WriteString(fmt.Sprintf("policy_file = %q\n", p.PolicyFile))
	}
	if p.MaxQuestionsPerRequest != nil {
		b.WriteString(fmt.Sprintf("max_questions_per_request = %d\n", *p.MaxQuestionsPerRequest))
	}
	if p.MaxCostUSDPerRun != nil {
		b.WriteString(fmt.Sprintf("max_cost_usd_per_run = %g\n", *p.MaxCostUSDPerRun))
	}
	if p.InputCostPer1M != nil {
		b.WriteString(fmt.Sprintf("input_cost_per_1m = %g\n", *p.InputCostPer1M))
	}
	if p.OutputCostPer1M != nil {
		b.WriteString(fmt.Sprintf("output_cost_per_1m = %g\n", *p.OutputCostPer1M))
	}
	if p.TimeoutSeconds != nil {
		b.WriteString(fmt.Sprintf("timeout_seconds = %d\n", *p.TimeoutSeconds))
	}
	if p.PolicySource != nil {
		ps := p.PolicySource
		b.WriteString(fmt.Sprintf("\n[%s.policy_source]\n", section))
		b.WriteString(fmt.Sprintf("type = %q\n", ps.Type))
		if ps.Path != "" {
			b.WriteString(fmt.Sprintf("path = %q\n", ps.Path))
		}
		if ps.URL != "" {
			b.WriteString(fmt.Sprintf("url = %q\n", ps.URL))
		}
		if ps.AuthEnv != "" {
			b.WriteString(fmt.Sprintf("auth_env = %q\n", ps.AuthEnv))
		}
		if ps.AuthToken != "" {
			fmt.Fprintf(b, tomlAuthTokenFmt, ps.AuthToken)
		}
		if ps.TTLSeconds > 0 {
			b.WriteString(fmt.Sprintf("ttl_seconds = %d\n", ps.TTLSeconds))
		}
		if ps.TimeoutSeconds > 0 {
			b.WriteString(fmt.Sprintf("timeout_seconds = %d\n", ps.TimeoutSeconds))
		}
		if ps.MaxResponseBytes > 0 {
			b.WriteString(fmt.Sprintf("max_response_bytes = %d\n", ps.MaxResponseBytes))
		}
	}
	if len(p.Headers) > 0 {
		b.WriteString(fmt.Sprintf("\n[%s.headers]\n", section))
		keys := make([]string, 0, len(p.Headers))
		for k := range p.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString(fmt.Sprintf("%q = %q\n", k, p.Headers[k]))
		}
	}
}
