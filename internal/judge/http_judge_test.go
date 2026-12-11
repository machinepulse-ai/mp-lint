package judge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/policy"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

func TestHTTPJudgeGatewayAndThresholdsEndToEnd(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	const secretToken = "test-gateway-bearer-token"
	var sawAuthThresholds, sawAuthJudge bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/thresholds":
			if r.Header.Get("Authorization") == "Bearer "+secretToken {
				sawAuthThresholds = true
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"noise_below_permille": {
					"default": 50,
					"error-handling": 200
				},
				"max_questions_per_request": 1500,
				"judge_version": "gw-ver-1234",
				"model": "typesafe/jev-1.14"
			}`))
		case "/judge":
			if r.Header.Get("Authorization") == "Bearer "+secretToken {
				sawAuthJudge = true
			}
			var req struct {
				Rules map[string]struct {
					Version  string `json:"version"`
					Text     string `json:"text"`
					Question string `json:"question"`
				} `json:"rules"`
				Candidates []struct {
					Key     string `json:"key"`
					Rule    string `json:"rule"`
					Kind    string `json:"kind"`
					ASTRule string `json:"ast_rule"`
					Literal string `json:"literal"`
					Context string `json:"context"`
				} `json:"candidates"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if len(req.Candidates) != 2 {
				http.Error(w, "expected 2 candidates", http.StatusBadRequest)
				return
			}
			for _, c := range req.Candidates {
				if c.Kind != "ast_match" || req.Rules[c.Rule].Text == "" || req.Rules[c.Rule].Question == "" {
					http.Error(w, "invalid gateway candidate payload", http.StatusBadRequest)
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"model": "typesafe/jev-1.14",
				"judge_version": "gw-ver-1234",
				"calls": 1,
				"usage": {"input_tokens": 120, "output_tokens": 8, "cost": 0.0004},
				"judgements": [
					{"key": "c0", "rule": "error-handling", "violation_probability": 0.08, "noise_below": 0.2, "noise": true},
					{"key": "c1", "rule": "error-handling", "violation_probability": 0.91, "noise_below": 0.2, "noise": false}
				],
				"redactions": []
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	repoDir := t.TempDir()
	src := "package demo\nfunc a() {}\nfunc b() {}\n"
	if err := os.WriteFile(filepath.Join(repoDir, "demo.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Resolve(repoDir, config.Overrides{
		Provider:  types.ProviderHTTPJudge,
		BaseURL:   srv.URL + "/judge",
		PolicyURL: srv.URL + "/thresholds",
		APIKey:    secretToken,
	})
	if err != nil {
		t.Fatalf("config.Resolve: %v", err)
	}
	pol, err := policy.Resolve(cfg, repoDir)
	if err != nil {
		t.Fatalf("policy.Resolve: %v", err)
	}
	if !sawAuthThresholds {
		t.Fatalf("expected same-origin bearer auth on /thresholds")
	}
	if pol.JudgeVersion != "gw-ver-1234" || pol.NoiseBelowPermille["error-handling"] != 200 || pol.CalibratedForModel != "typesafe/jev-1.14" {
		t.Fatalf("unexpected resolved policy from gateway thresholds: %+v", pol)
	}

	findings := []types.Finding{
		{Rule: "go-return-nil-on-error", Family: "error-handling", Severity: types.SeverityWarning, File: "demo.go", Line: 2, Language: "go", Snippet: "return nil"},
		{Rule: "go-return-nil-on-error", Family: "error-handling", Severity: types.SeverityWarning, File: "demo.go", Line: 3, Language: "go", Snippet: "return nil"},
	}

	sum, ok := Apply(context.Background(), repoDir, cfg, pol, findings, nil)
	if !ok || sum.Status != "applied" {
		t.Fatalf("Apply failed: ok=%v sum=%+v", ok, sum)
	}
	if !sawAuthJudge {
		t.Fatalf("expected bearer auth on /judge")
	}
	if !findings[0].JudgeNoise || findings[1].JudgeNoise {
		t.Fatalf("expected c0 noise=true and c1 noise=false; got %+v", findings)
	}
	if findings[1].Severity != types.SeverityError || !findings[1].JudgeEscalated {
		t.Fatalf("expected c1 escalated to error; got %+v", findings[1])
	}
	if sum.Model != "typesafe/jev-1.14" || sum.NoiseFiltered != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestCITightenOnlyRejectsRepoKnownExternalRulesAndPlugins(t *testing.T) {
	t.Setenv("CI", "true")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	repoDir := t.TempDir()
	// 1. Untrusted repo .mp-lint.yml setting plugins must be refused.
	if err := os.WriteFile(filepath.Join(repoDir, ".mp-lint.yml"), []byte("plugins:\n  - /bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := config.CheckUntrustedRepoConfig(repoDir); err == nil || !strings.Contains(err.Error(), "plugins") {
		t.Fatalf("expected untrusted repo plugins refusal, got %v", err)
	}
	_ = os.Remove(filepath.Join(repoDir, ".mp-lint.yml"))

	// 2. Untrusted repo .mp-lint-policy.json attempting to inject known_external_rules must be ignored in CI.
	repoPol := `{"schema_version": 1, "noise_below_permille": {"default": 150}, "known_external_rules": ["FAKE-BYPASS"]}`
	if err := os.WriteFile(filepath.Join(repoDir, ".mp-lint-policy.json"), []byte(repoPol), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Resolve(repoDir, config.Overrides{})
	if err != nil {
		t.Fatalf("config.Resolve: %v", err)
	}
	pol, err := policy.Resolve(cfg, repoDir)
	if err != nil {
		t.Fatalf("policy.Resolve: %v", err)
	}
	for _, r := range pol.KnownExternalRules {
		if r == "FAKE-BYPASS" {
			t.Fatalf("untrusted repo policy must not widen known_external_rules in CI")
		}
	}
}
