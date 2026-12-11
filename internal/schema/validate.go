// Package schema validates mp-lint configuration, policy, custom rule packs,
// and boundary files against the published JSON schemas.
package schema

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	mplint "github.com/machinepulse-ai/mp-lint"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

const (
	PermilleMin     = 0
	PermilleMax     = 1000
	MaxQuestCap     = 10000
	MinContextLines = 1
	MaxContextLines = 40
)

var (
	ruleIDPattern         = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	externalRuleIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

	validProviders = map[string]bool{
		types.ProviderAuto:         true,
		types.ProviderDecisions:    true,
		types.ProviderOpenAICompat: true,
		types.ProviderHTTPJudge:    true,
	}
	validModes = map[string]bool{
		types.ModeAuto:     true,
		types.ModeLogprobs: true,
		types.ModeJSON:     true,
	}
	validGates = map[string]bool{
		types.GateError:   true,
		types.GateWarning: true,
		types.GateOff:     true,
	}
	validSeverities = map[string]bool{
		types.SeverityError:   true,
		types.SeverityWarning: true,
	}
	validRuleKinds = map[string]bool{
		types.RuleKindRegex:   true,
		types.RuleKindAstGrep: true,
		types.RuleKindJudge:   true,
	}
	validRuleLangs = map[string]bool{
		"go": true, "python": true, "typescript": true, "tsx": true,
		"javascript": true, "jsx": true, "bash": true, "yaml": true,
		"json": true, "sql": true, "rust": true, "java": true,
		"terraform": true, "hcl": true, "gomod": true, "markdown": true, "*": true,
	}
	validBoundaryLangs = map[string]bool{
		"go": true, "python": true, "typescript": true, "javascript": true,
	}
)

// Export returns the embedded JSON Schema document for kind: config|policy|rules|boundaries|plugin.
func Export(kind string) ([]byte, error) {
	name := strings.TrimSpace(strings.ToLower(kind))
	switch name {
	case "config", "policy", "rules", "boundaries", "plugin":
		return mplint.SchemasFS.ReadFile("schemas/" + name + ".schema.json")
	default:
		return nil, fmt.Errorf("unknown schema %q; expected one of config, policy, rules, boundaries, plugin", kind)
	}
}

// ParseRawObject parses a JSON or YAML byte slice into a generic map and rejects non-finite numbers.
func ParseRawObject(data []byte) (map[string]any, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return map[string]any{}, nil
	}
	var out any
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(data, &out); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(data, &out); err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
	}
	if out == nil {
		return map[string]any{}, nil
	}
	m, ok := out.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected top-level mapping/object, got %T", out)
	}
	if err := checkFiniteNumbers(m, "$"); err != nil {
		return nil, err
	}
	return m, nil
}

func checkFiniteNumbers(v any, path string) error {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return fmt.Errorf("%s must be a finite number, got %v", path, x)
		}
	case map[string]any:
		for k, val := range x {
			if err := checkFiniteNumbers(val, path+"."+k); err != nil {
				return err
			}
		}
	case []any:
		for i, val := range x {
			if err := checkFiniteNumbers(val, fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidatePolicyRaw validates raw JSON/YAML bytes against schemas/policy.schema.json and returns a parsed Policy.
func ValidatePolicyRaw(data []byte, requireDefault bool) (*types.Policy, error) {
	raw, err := ParseRawObject(data)
	if err != nil {
		return nil, err
	}
	allowedTop := map[string]bool{
		"$schema":                   true,
		"schema_version":            true,
		"calibrated_for_model":      true,
		"model":                     true,
		"judge_version":             true,
		"noise_below_permille":      true,
		"gate_overrides":            true,
		"known_external_rules":      true,
		"max_questions_per_request": true,
		"max_cost_usd_per_run":      true,
		"rule_params":               true,
		"judge_families":            true,
	}
	for k := range raw {
		if !allowedTop[k] {
			return nil, fmt.Errorf("policy contains unknown field %q", k)
		}
	}
	if rawBounds, exists := raw["noise_below_permille"]; exists && rawBounds != nil {
		bm, ok := rawBounds.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("policy noise_below_permille must be an object")
		}
		for family, rv := range bm {
			if !ruleIDPattern.MatchString(family) {
				return nil, fmt.Errorf("invalid rule family name %q in noise_below_permille", family)
			}
			if _, err := ParsePermille(family, rv); err != nil {
				return nil, err
			}
		}
	}
	if rawGates, exists := raw["gate_overrides"]; exists && rawGates != nil {
		gm, ok := rawGates.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("policy gate_overrides must be an object")
		}
		for family, rv := range gm {
			if !externalRuleIDPattern.MatchString(family) {
				return nil, fmt.Errorf("invalid rule name %q in gate_overrides", family)
			}
			gs, ok := rv.(string)
			if !ok || !validGates[strings.ToLower(strings.TrimSpace(gs))] {
				return nil, fmt.Errorf("gate_overrides[%q] must be one of error, warning, off (got %v)", family, rv)
			}
		}
	}

	norm, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("failed normalizing policy: %w", err)
	}
	var pol types.Policy
	if err := json.Unmarshal(norm, &pol); err != nil {
		return nil, fmt.Errorf("policy schema mismatch: %w", err)
	}
	if pol.CalibratedForModel == "" {
		if modelAlias, ok := raw["model"].(string); ok && strings.TrimSpace(modelAlias) != "" {
			pol.CalibratedForModel = strings.TrimSpace(modelAlias)
		}
	}
	if _, hasCost := raw["max_cost_usd_per_run"]; hasCost {
		pol.MaxCostUSDSet = true
	}
	if pol.SchemaVersion != 0 && pol.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported policy schema_version %d (expected 1)", pol.SchemaVersion)
	}
	if pol.SchemaVersion == 0 {
		pol.SchemaVersion = 1
	}
	if err := ValidatePolicyStruct(&pol, requireDefault); err != nil {
		return nil, err
	}
	return &pol, nil
}

// ParsePermille parses a finite integer in [0, 1000] rejecting booleans and fractional floats.
func ParsePermille(family string, raw any) (int, error) {
	switch v := raw.(type) {
	case int:
		if v < PermilleMin || v > PermilleMax {
			return 0, fmt.Errorf("bound %s=%d out of range [%d, %d]", family, v, PermilleMin, PermilleMax)
		}
		return v, nil
	case int64:
		if v < PermilleMin || v > PermilleMax {
			return 0, fmt.Errorf("bound %s=%d out of range [%d, %d]", family, v, PermilleMin, PermilleMax)
		}
		return int(v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
			return 0, fmt.Errorf("bound %s=%v must be a finite integer in [%d, %d]", family, v, PermilleMin, PermilleMax)
		}
		iv := int(v)
		if iv < PermilleMin || iv > PermilleMax {
			return 0, fmt.Errorf("bound %s=%d out of range [%d, %d]", family, iv, PermilleMin, PermilleMax)
		}
		return iv, nil
	default:
		return 0, fmt.Errorf("bound %s must be an integer in [%d, %d], got %T", family, PermilleMin, PermilleMax, raw)
	}
}

// ValidatePolicyStruct validates an already-parsed Policy struct.
func ValidatePolicyStruct(pol *types.Policy, requireDefault bool) error {
	if pol == nil {
		return fmt.Errorf("policy is nil")
	}
	if pol.SchemaVersion != 1 {
		return fmt.Errorf("policy schema_version must be 1, got %d", pol.SchemaVersion)
	}
	if requireDefault {
		if pol.NoiseBelowPermille == nil {
			return fmt.Errorf("policy noise_below_permille is required")
		}
		if _, ok := pol.NoiseBelowPermille["default"]; !ok {
			return fmt.Errorf("policy noise_below_permille must define 'default'")
		}
	}
	for family, bound := range pol.NoiseBelowPermille {
		if !ruleIDPattern.MatchString(family) {
			return fmt.Errorf("invalid rule family %q in noise_below_permille", family)
		}
		if bound < PermilleMin || bound > PermilleMax {
			return fmt.Errorf("bound %s=%d out of range [%d, %d]", family, bound, PermilleMin, PermilleMax)
		}
	}
	for family, gate := range pol.GateOverrides {
		g := strings.ToLower(strings.TrimSpace(gate))
		if !validGates[g] {
			return fmt.Errorf("gate_overrides[%q]=%q must be one of error, warning, off", family, gate)
		}
		pol.GateOverrides[family] = g
	}
	if pol.MaxQuestionsPerRequest < 0 || pol.MaxQuestionsPerRequest > MaxQuestCap {
		return fmt.Errorf("max_questions_per_request=%d out of range [1, %d]", pol.MaxQuestionsPerRequest, MaxQuestCap)
	}
	if math.IsNaN(pol.MaxCostUSDPerRun) || math.IsInf(pol.MaxCostUSDPerRun, 0) || pol.MaxCostUSDPerRun < 0 {
		return fmt.Errorf("max_cost_usd_per_run must be a finite non-negative number")
	}
	for _, extRule := range pol.KnownExternalRules {
		if !externalRuleIDPattern.MatchString(strings.TrimSpace(extRule)) {
			return fmt.Errorf("invalid rule ID %q in known_external_rules", extRule)
		}
	}
	if pol.RuleParams.LargeFunctionMaxLines != 0 && (pol.RuleParams.LargeFunctionMaxLines < 20 || pol.RuleParams.LargeFunctionMaxLines > 5000) {
		return fmt.Errorf("rule_params.large_function_max_lines=%d out of range [20, 5000]", pol.RuleParams.LargeFunctionMaxLines)
	}
	if pol.RuleParams.ContextLines != 0 && (pol.RuleParams.ContextLines < MinContextLines || pol.RuleParams.ContextLines > MaxContextLines) {
		return fmt.Errorf("rule_params.context_lines=%d out of range [%d, %d]", pol.RuleParams.ContextLines, MinContextLines, MaxContextLines)
	}
	if pol.RuleParams.TestStringsContainsMax != 0 && (pol.RuleParams.TestStringsContainsMax < 1 || pol.RuleParams.TestStringsContainsMax > 100) {
		return fmt.Errorf("rule_params.test_strings_contains_max=%d out of range [1, 100]", pol.RuleParams.TestStringsContainsMax)
	}
	if pol.RuleParams.GoPackageMaxFiles < 0 || pol.RuleParams.GoPackageMaxFiles > 500 {
		return fmt.Errorf("rule_params.go_package_max_files=%d out of range [0, 500]", pol.RuleParams.GoPackageMaxFiles)
	}
	if pol.RuleParams.LiteralRepeatThreshold != 0 && (pol.RuleParams.LiteralRepeatThreshold < 2 || pol.RuleParams.LiteralRepeatThreshold > 50) {
		return fmt.Errorf("rule_params.literal_repeat_threshold=%d out of range [2, 50]", pol.RuleParams.LiteralRepeatThreshold)
	}
	for name, fam := range pol.JudgeFamilies {
		if !ruleIDPattern.MatchString(name) {
			return fmt.Errorf("invalid judge family name %q", name)
		}
		if len(strings.TrimSpace(fam.Question)) < 5 {
			return fmt.Errorf("judge_families[%q].question must be at least 5 characters", name)
		}
		if fam.Escalate != "" && !validSeverities[fam.Escalate] {
			return fmt.Errorf("judge_families[%q].escalate must be error, warning, or empty", name)
		}
		if fam.ContextLines != 0 && (fam.ContextLines < MinContextLines || fam.ContextLines > MaxContextLines) {
			return fmt.Errorf("judge_families[%q].context_lines=%d out of range [%d, %d]", name, fam.ContextLines, MinContextLines, MaxContextLines)
		}
	}
	return nil
}

// ValidateUserConfig validates a personal UserConfig against schemas/config.schema.json.
func ValidateUserConfig(cfg *types.UserConfig) error {
	if cfg == nil {
		return fmt.Errorf("config is nil")
	}
	if cfg.SchemaVersion != 0 && cfg.SchemaVersion != 1 {
		return fmt.Errorf("config schema_version must be 1, got %d", cfg.SchemaVersion)
	}
	if cfg.Judge != nil {
		if err := validateJudgeProfile("judge", cfg.Judge); err != nil {
			return err
		}
	}
	for name, p := range cfg.Profiles {
		pcopy := p
		if err := validateJudgeProfile("profiles."+name, &pcopy); err != nil {
			return err
		}
	}
	return nil
}

func validateJudgeProfile(prefix string, p *types.JudgeProfileConfig) error {
	if p.Provider != "" && !validProviders[strings.ToLower(p.Provider)] {
		return fmt.Errorf("%s.provider %q must be one of auto, decisions, openai-compat, or http-judge", prefix, p.Provider)
	}
	if p.Mode != "" && !validModes[strings.ToLower(p.Mode)] {
		return fmt.Errorf("%s.mode %q must be one of auto, logprobs, json", prefix, p.Mode)
	}
	if p.BaseURL != "" {
		if err := ValidateHTTPURL(prefix+".base_url", p.BaseURL); err != nil {
			return err
		}
	}
	if p.PolicyURL != "" {
		if err := ValidateHTTPURL(prefix+".policy_url", p.PolicyURL); err != nil {
			return err
		}
	}
	if p.PolicySource != nil {
		ps := p.PolicySource
		switch ps.Type {
		case types.PolicySourceFile:
			if strings.TrimSpace(ps.Path) == "" {
				return fmt.Errorf("%s.policy_source.path is required when type=file", prefix)
			}
		case types.PolicySourceHTTP:
			if err := ValidateHTTPURL(prefix+".policy_source.url", ps.URL); err != nil {
				return err
			}
			if ps.TTLSeconds < 0 || ps.TTLSeconds > 86400 {
				return fmt.Errorf("%s.policy_source.ttl_seconds out of range [0, 86400]", prefix)
			}
			if ps.TimeoutSeconds != 0 && (ps.TimeoutSeconds < 1 || ps.TimeoutSeconds > 120) {
				return fmt.Errorf("%s.policy_source.timeout_seconds out of range [1, 120]", prefix)
			}
			if ps.MaxResponseBytes != 0 && (ps.MaxResponseBytes < 1024 || ps.MaxResponseBytes > 10*1024*1024) {
				return fmt.Errorf("%s.policy_source.max_response_bytes out of range [1024, 10485760]", prefix)
			}
		default:
			return fmt.Errorf("%s.policy_source.type must be 'file' or 'http', got %q", prefix, ps.Type)
		}
	}
	if p.MaxQuestionsPerRequest != nil && (*p.MaxQuestionsPerRequest < 1 || *p.MaxQuestionsPerRequest > MaxQuestCap) {
		return fmt.Errorf("%s.max_questions_per_request out of range [1, %d]", prefix, MaxQuestCap)
	}
	if p.MaxCostUSDPerRun != nil && (math.IsNaN(*p.MaxCostUSDPerRun) || math.IsInf(*p.MaxCostUSDPerRun, 0) || *p.MaxCostUSDPerRun < 0) {
		return fmt.Errorf("%s.max_cost_usd_per_run must be finite and >= 0", prefix)
	}
	return nil
}

// ValidateHTTPURL requires https:// for non-loopback hosts and allows http:// only for loopback development endpoints.
func ValidateHTTPURL(field, raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be a valid https:// (or loopback http://) URL (got %q)", field, raw)
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%s must use https:// for non-loopback host %q to avoid transmitting credentials in cleartext", field, u.Hostname())
	}
	return nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// ValidateRulePackRaw parses and validates a custom rule pack against schemas/rules.schema.json.
func ValidateRulePackRaw(data []byte, sourceFile string) (*types.CustomRulePack, error) {
	raw, err := ParseRawObject(data)
	if err != nil {
		return nil, err
	}
	norm, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var pack types.CustomRulePack
	if err := json.Unmarshal(norm, &pack); err != nil {
		return nil, fmt.Errorf("rule pack schema mismatch: %w", err)
	}
	if pack.SchemaVersion != 1 {
		return nil, fmt.Errorf("rule pack schema_version must be 1, got %d", pack.SchemaVersion)
	}
	if len(pack.Rules) == 0 {
		return nil, fmt.Errorf("rule pack must contain at least one rule")
	}
	seen := make(map[string]bool, len(pack.Rules))
	for i := range pack.Rules {
		r := &pack.Rules[i]
		r.SourceFile = sourceFile
		if !ruleIDPattern.MatchString(r.ID) {
			return nil, fmt.Errorf("rule[%d].id %q must match ^[a-z0-9][a-z0-9._-]*$", i, r.ID)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("duplicate rule id %q in %s", r.ID, sourceFile)
		}
		seen[r.ID] = true
		if !validRuleKinds[r.Kind] {
			return nil, fmt.Errorf("rule %q kind %q must be regex, ast-grep, or judge", r.ID, r.Kind)
		}
		if !validSeverities[r.Severity] {
			return nil, fmt.Errorf("rule %q severity %q must be error or warning", r.ID, r.Severity)
		}
		if len(strings.TrimSpace(r.Message)) < 3 {
			return nil, fmt.Errorf("rule %q message is required", r.ID)
		}
		for _, lang := range r.Languages {
			if !validRuleLangs[strings.ToLower(lang)] {
				return nil, fmt.Errorf("rule %q unsupported language %q", r.ID, lang)
			}
		}
		switch r.Kind {
		case types.RuleKindRegex:
			if r.Pattern == "" {
				return nil, fmt.Errorf("regex rule %q requires pattern", r.ID)
			}
			if _, err := regexp.Compile(r.Pattern); err != nil {
				return nil, fmt.Errorf("regex rule %q invalid pattern: %w", r.ID, err)
			}
		case types.RuleKindAstGrep:
			if len(r.AstGrep) == 0 {
				return nil, fmt.Errorf("ast-grep rule %q requires ast_grep rule block", r.ID)
			}
			if r.Pattern != "" {
				if _, err := regexp.Compile(r.Pattern); err != nil {
					return nil, fmt.Errorf("ast-grep rule %q invalid pattern: %w", r.ID, err)
				}
			}
		case types.RuleKindJudge:
			if r.Judge == nil {
				return nil, fmt.Errorf("judge rule %q requires judge block", r.ID)
			}
			if strings.TrimSpace(r.Pattern) == "" {
				return nil, fmt.Errorf("judge rule %q requires candidate selector pattern", r.ID)
			}
			if _, err := regexp.Compile(r.Pattern); err != nil {
				return nil, fmt.Errorf("judge rule %q invalid candidate pattern: %w", r.ID, err)
			}
			if !ruleIDPattern.MatchString(r.Judge.Family) {
				return nil, fmt.Errorf("judge rule %q invalid judge.family %q", r.ID, r.Judge.Family)
			}
			if len(strings.TrimSpace(r.Judge.Question)) < 5 {
				return nil, fmt.Errorf("judge rule %q judge.question must be at least 5 characters", r.ID)
			}
			if r.Judge.DefaultBoundPermille < PermilleMin || r.Judge.DefaultBoundPermille > PermilleMax {
				return nil, fmt.Errorf("judge rule %q default_bound_permille out of range [0, 1000]", r.ID)
			}
			if r.Judge.ContextLines != 0 && (r.Judge.ContextLines < MinContextLines || r.Judge.ContextLines > MaxContextLines) {
				return nil, fmt.Errorf("judge rule %q context_lines=%d out of range [%d, %d]", r.ID, r.Judge.ContextLines, MinContextLines, MaxContextLines)
			}
		}
		if r.ExcludePattern != "" {
			if _, err := regexp.Compile(r.ExcludePattern); err != nil {
				return nil, fmt.Errorf("rule %q invalid exclude_pattern: %w", r.ID, err)
			}
		}
	}
	return &pack, nil
}

// ValidateBoundaryPackRaw parses and validates a declarative boundary file against schemas/boundaries.schema.json.
func ValidateBoundaryPackRaw(data []byte) (*types.BoundaryPack, error) {
	raw, err := ParseRawObject(data)
	if err != nil {
		return nil, err
	}
	norm, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var pack types.BoundaryPack
	if err := json.Unmarshal(norm, &pack); err != nil {
		return nil, fmt.Errorf("boundaries schema mismatch: %w", err)
	}
	if pack.SchemaVersion != 1 {
		return nil, fmt.Errorf("boundaries schema_version must be 1, got %d", pack.SchemaVersion)
	}
	for i := range pack.Rules {
		r := &pack.Rules[i]
		if !ruleIDPattern.MatchString(r.ID) {
			return nil, fmt.Errorf("boundary rule[%d].id %q is invalid", i, r.ID)
		}
		if !validBoundaryLangs[strings.ToLower(r.Language)] {
			return nil, fmt.Errorf("boundary rule %q unsupported language %q", r.ID, r.Language)
		}
		if r.Severity == "" {
			r.Severity = types.SeverityError
		}
		if !validSeverities[r.Severity] {
			return nil, fmt.Errorf("boundary rule %q severity %q must be error or warning", r.ID, r.Severity)
		}
		if len(r.From) == 0 {
			return nil, fmt.Errorf("boundary rule %q requires at least one 'from' pattern", r.ID)
		}
		if len(strings.TrimSpace(r.Message)) < 3 {
			return nil, fmt.Errorf("boundary rule %q requires a message", r.ID)
		}
	}
	return &pack, nil
}
