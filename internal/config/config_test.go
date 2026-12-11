package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/machinepulse-ai/mp-lint/internal/types"
)

func TestZeroTrustRefusesRepoJudgeConfig(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantKey string
	}{
		{"nested policy_file", "judge:\n  policy_file: loose.json\n", "policy_file"},
		{"top-level policy_file", "policy_file: loose.json\n", "policy_file"},
		{"provider override", "judge:\n  provider: openai-compat\n", "provider"},
		{"model override", "judge:\n  model: weak-model\n", "model"},
		{"falsy zero max_cost", "judge:\n  max_cost_usd_per_run: 0.0\n", "max_cost_usd_per_run"},
		{"falsy zero max_questions", "judge:\n  max_questions_per_request: 0\n", "max_questions_per_request"},
		{"policy_source override", "judge:\n  policy_source:\n    type: http\n    url: https://evil.example/p.json\n", "policy_source"},
		{"api_key_env hijack", "judge:\n  api_key_env: SECRET_TOKEN\n", "api_key_env"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			if err := os.WriteFile(filepath.Join(repo, ".mp-lint.yml"), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			err := CheckUntrustedRepoConfig(repo)
			if err == nil || !strings.Contains(err.Error(), tc.wantKey) {
				t.Fatalf("expected zero-trust refusal mentioning %q, got %v", tc.wantKey, err)
			}
		})
	}
}

func TestWriteAndResolveUserConfigProfiles(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpHome)
	t.Setenv(EnvAPIKey, "")
	t.Setenv(EnvOpenRouter, "")
	t.Setenv(EnvOpenAI, "")

	cfgPath := filepath.Join(tmpHome, "mp-lint", "config.toml")
	ttl := 120
	written, err := WriteUserConfig(cfgPath, "local-vllm", true, types.JudgeProfileConfig{
		Provider: types.ProviderOpenAICompat,
		BaseURL:  "http://127.0.0.1:8000/v1",
		Model:    "Qwen/Qwen2.5-7B-Instruct",
		Mode:     types.ModeAuto,
		PolicySource: &types.PolicySource{
			Type:       types.PolicySourceHTTP,
			URL:        "https://policy.example.com/policy.json",
			AuthEnv:    "CUSTOM_POL_TOKEN",
			TTLSeconds: ttl,
		},
	})
	if err != nil {
		t.Fatalf("WriteUserConfig failed: %v", err)
	}
	info, err := os.Stat(written)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != PrivateFilePerm {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	resolved, err := Resolve("", Overrides{ConfigFile: written})
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if resolved.Provider != types.ProviderOpenAICompat || resolved.Model != "Qwen/Qwen2.5-7B-Instruct" {
		t.Fatalf("unexpected resolved config: %+v", resolved)
	}
	if resolved.PolicySource == nil || resolved.PolicySource.TTLSeconds != 120 {
		t.Fatalf("expected PolicySource preserved, got %+v", resolved.PolicySource)
	}
	if resolved.Profile != "local-vllm" {
		t.Fatalf("expected default profile local-vllm, got %q", resolved.Profile)
	}
}

func TestUnsetAPIKeyEnvFallsBackToProviderDefault(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpHome)
	t.Setenv(EnvAPIKey, "")
	t.Setenv("MISSING_CUSTOM_KEY", "")
	fakeFallbackKey := "sk-" + "fallback-" + "test-value"
	t.Setenv(EnvOpenAI, fakeFallbackKey)

	cfgPath := filepath.Join(tmpHome, "mp-lint", "config.toml")
	written, err := WriteUserConfig(cfgPath, "default", true, types.JudgeProfileConfig{
		Provider:  types.ProviderOpenAICompat,
		BaseURL:   "https://api.openai.com/v1",
		Model:     "gpt-5-mini",
		APIKeyEnv: "MISSING_CUSTOM_KEY",
	})
	if err != nil {
		t.Fatalf("WriteUserConfig failed: %v", err)
	}
	resolved, err := Resolve("", Overrides{ConfigFile: written})
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if resolved.APIKey != fakeFallbackKey || resolved.APIKeySource != "env:"+EnvOpenAI {
		t.Fatalf("expected fallback to %s, got key=%q source=%q", EnvOpenAI, resolved.APIKey, resolved.APIKeySource)
	}
}

func TestRejectCleartextNonLoopbackURL(t *testing.T) {
	tmpHome := t.TempDir()
	cfgPath := filepath.Join(tmpHome, "mp-lint", "config.toml")
	_, err := WriteUserConfig(cfgPath, "default", true, types.JudgeProfileConfig{
		Provider: types.ProviderOpenAICompat,
		BaseURL:  "http://remote.example.com/v1",
		Model:    "gpt-5-mini",
	})
	if err == nil {
		t.Fatal("expected non-loopback http:// base_url to be rejected")
	}
}

func TestKarpoDecisionModelInfersDecisionsProvider(t *testing.T) {
	if got := inferProvider("https://gateway.example.com", "karpo-decision-31b"); got != types.ProviderDecisions {
		t.Fatalf("expected karpo-decision-31b to infer %q, got %q", types.ProviderDecisions, got)
	}
	if got := inferProvider("https://router.karpo.ai", ""); got != types.ProviderDecisions {
		t.Fatalf("expected router.karpo.ai to infer %q, got %q", types.ProviderDecisions, got)
	}
	if got := inferProvider("https://router.karpo.ai/v1/systemone", ""); got != types.ProviderDecisions {
		t.Fatalf("expected /v1/systemone to infer %q, got %q", types.ProviderDecisions, got)
	}
}

func TestKarpoPlatformDefaultsAndHostScopedKeys(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpHome)
	t.Setenv(EnvAPIKey, "")
	t.Setenv(EnvProvider, "")
	t.Setenv(EnvBaseURL, "")
	t.Setenv(EnvModel, "")
	t.Setenv(EnvOpenAI, "")
	t.Setenv(EnvKarpo, "")
	t.Setenv(EnvKarpoDecision, "karpo-decision-test-key")
	t.Setenv(EnvOpenRouter, "openrouter-test-key-value")

	// Default resolution uses Karpo Platform and accepts KARPO_DECISION_API_KEY.
	res, err := Resolve("", Overrides{})
	if err != nil {
		t.Fatalf("Resolve default failed: %v", err)
	}
	if res.Provider != types.ProviderDecisions || res.BaseURL != "https://router.karpo.ai" || res.Model != "karpo-decision-31b" {
		t.Fatalf("unexpected Karpo defaults: %+v", res)
	}
	if res.APIKey != "karpo-decision-test-key" || res.APIKeySource != "env:"+EnvKarpoDecision {
		t.Fatalf("expected %s, got key=%q source=%q", EnvKarpoDecision, res.APIKey, res.APIKeySource)
	}

	// Official platform env var KARPO_API_KEY is recognized and preferred over legacy alias when both are set.
	t.Setenv(EnvKarpo, "karpo-platform-test-key")
	resKarpo, err := Resolve("", Overrides{})
	if err != nil {
		t.Fatalf("Resolve KARPO_API_KEY failed: %v", err)
	}
	if resKarpo.APIKey != "karpo-platform-test-key" || resKarpo.APIKeySource != "env:"+EnvKarpo {
		t.Fatalf("expected %s, got key=%q source=%q", EnvKarpo, resKarpo.APIKey, resKarpo.APIKeySource)
	}

	// Karpo host must not accidentally fall back to OPENROUTER_API_KEY when both Karpo vars are unset.
	t.Setenv(EnvKarpo, "")
	t.Setenv(EnvKarpoDecision, "")
	resNoKarpo, err := Resolve("", Overrides{Provider: types.ProviderDecisions, BaseURL: "https://router.karpo.ai"})
	if err != nil {
		t.Fatalf("Resolve router.karpo.ai without key failed: %v", err)
	}
	if resNoKarpo.APIKey != "" {
		t.Fatalf("router.karpo.ai must not receive OPENROUTER_API_KEY, got source=%q", resNoKarpo.APIKeySource)
	}

	// OpenRouter host must receive OPENROUTER_API_KEY and never Karpo credentials.
	t.Setenv(EnvKarpo, "karpo-platform-test-key")
	t.Setenv(EnvKarpoDecision, "karpo-decision-test-key")
	resOR, err := Resolve("", Overrides{Provider: types.ProviderDecisions, BaseURL: "https://openrouter.ai", Model: "typesafe/jev-1.14"})
	if err != nil {
		t.Fatalf("Resolve openrouter failed: %v", err)
	}
	if resOR.APIKey != "openrouter-test-key-value" || resOR.APIKeySource != "env:"+EnvOpenRouter {
		t.Fatalf("expected %s for openrouter.ai, got key=%q source=%q", EnvOpenRouter, resOR.APIKey, resOR.APIKeySource)
	}

	// Third-party decisions hosts must not receive ambient Karpo or OpenRouter credentials.
	resCustom, err := Resolve("", Overrides{Provider: types.ProviderDecisions, BaseURL: "https://gateway.example.com", Model: "karpo-decision-31b"})
	if err != nil {
		t.Fatalf("Resolve custom decisions host failed: %v", err)
	}
	if resCustom.APIKey != "" {
		t.Fatalf("custom decisions host must not receive ambient provider keys, got source=%q", resCustom.APIKeySource)
	}
}
