package policy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

func TestRemoteHTTPPolicyETagAndAuth(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv(config.EnvXDGConfig, t.TempDir())
	t.Setenv(config.EnvCacheDir, cacheDir)
	t.Setenv("TEST_POLICY_TOKEN", "bearer-secret-token")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer bearer-secret-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schema_version": 1,
			"noise_below_permille": {"default": 180, "error-handling": 260},
			"gate_overrides": {"large-linear-function": "off"}
		}`))
	}))
	defer srv.Close()

	cfg := &config.Resolved{
		PolicySource: &types.PolicySource{
			Type:       types.PolicySourceHTTP,
			URL:        srv.URL + "/policy.json",
			AuthEnv:    "TEST_POLICY_TOKEN",
			TTLSeconds: 0, // force conditional ETag revalidation
		},
	}

	pol1, err := Resolve(cfg, "")
	if err != nil {
		t.Fatalf("first remote resolve failed: %v", err)
	}
	if pol1.NoiseBelowPermille["error-handling"] != 260 {
		t.Fatalf("expected remote bound 260, got %d", pol1.NoiseBelowPermille["error-handling"])
	}
	if !strings.Contains(strings.Join(pol1.PolicySources, ","), "remote:") {
		t.Fatalf("expected remote source tag, got %v", pol1.PolicySources)
	}

	// Second resolve should send If-None-Match and receive 304.
	pol2, err := Resolve(cfg, "")
	if err != nil {
		t.Fatalf("second remote resolve failed: %v", err)
	}
	if !strings.Contains(strings.Join(pol2.PolicySources, ","), "remote-304:") {
		t.Fatalf("expected remote-304 source tag, got %v", pol2.PolicySources)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 server hits, got %d", hits.Load())
	}
}

func TestRepoPolicyCITightenOnly(t *testing.T) {
	repo := t.TempDir()
	// Attempt to loosen error-handling (200 -> 900) and disable failure-as-success,
	// while legitimately tightening ai-test-slop (150 -> 80) and escalating a warning rule.
	repoPol := `{
		"schema_version": 1,
		"noise_below_permille": {
			"error-handling": 900,
			"ai-test-slop": 80
		},
		"gate_overrides": {
			"failure-as-success": "off",
			"large-linear-function": "error"
		},
		"max_cost_usd_per_run": 0
	}`
	if err := os.WriteFile(filepath.Join(repo, ".mp-lint-policy.json"), []byte(repoPol), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv(EnvCI, "true")
	t.Setenv(EnvAllowRepoPolicyLoosen, "")
	t.Setenv(config.EnvXDGConfig, t.TempDir())

	polCI, err := Resolve(&config.Resolved{}, repo)
	if err != nil {
		t.Fatalf("CI Resolve failed: %v", err)
	}
	if polCI.NoiseBelowPermille["error-handling"] != 150 {
		t.Fatalf("CI should ignore loosening error-handling (want 150, got %d)", polCI.NoiseBelowPermille["error-handling"])
	}
	if polCI.NoiseBelowPermille["ai-test-slop"] != 80 {
		t.Fatalf("CI should allow tightening ai-test-slop (want 80, got %d)", polCI.NoiseBelowPermille["ai-test-slop"])
	}
	if polCI.GateOverrides["failure-as-success"] == types.GateOff {
		t.Fatal("CI must block repo attempt to disable failure-as-success")
	}
	if polCI.GateOverrides["large-linear-function"] != types.GateError {
		t.Fatalf("CI should allow escalating gate to error, got %q", polCI.GateOverrides["large-linear-function"])
	}
	if polCI.MaxCostUSDPerRun <= 0 {
		t.Fatalf("CI must ignore untrusted repo max_cost_usd_per_run=0 (unlimited), got %v", polCI.MaxCostUSDPerRun)
	}
}

func TestExplicitZeroCostCapOverridesDefault(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("CI", "")
	t.Setenv("GITHUB_ACTIONS", "")
	zero := 0.0
	pol, err := Resolve(&config.Resolved{CLIMaxCostUSD: &zero}, "")
	if err != nil {
		t.Fatalf("Resolve with zero cost cap failed: %v", err)
	}
	if pol.MaxCostUSDPerRun != 0 {
		t.Fatalf("expected MaxCostUSDPerRun=0 when explicitly overridden, got %v", pol.MaxCostUSDPerRun)
	}
}

func TestRemoteHTTPPolicyInlineAuthToken(t *testing.T) {
	t.Setenv(config.EnvXDGConfig, t.TempDir())
	t.Setenv(config.EnvCacheDir, t.TempDir())
	t.Setenv(config.EnvPolicyAuth, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer inline-pol-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"schema_version":1,"noise_below_permille":{"default":120}}`))
	}))
	defer srv.Close()

	cfg := &config.Resolved{
		BaseURL: "https://router.karpo.ai",
		APIKey:  "different-judge-key",
		PolicySource: &types.PolicySource{
			Type:       types.PolicySourceHTTP,
			URL:        srv.URL + "/policy.json",
			AuthToken:  "inline-pol-tok",
			TTLSeconds: 0,
		},
	}
	pol, err := Resolve(cfg, "")
	if err != nil {
		t.Fatalf("Resolve with inline auth_token failed: %v", err)
	}
	if pol.NoiseBelowPermille["default"] != 120 {
		t.Fatalf("expected remote bound 120, got %d", pol.NoiseBelowPermille["default"])
	}
}
