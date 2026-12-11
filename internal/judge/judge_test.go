package judge

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/machinepulse-ai/mp-lint/internal/analyzer"
	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

func TestDecisionsProviderRedactsFiltersAndCaches(t *testing.T) {
	repo := t.TempDir()
	t.Setenv(config.EnvCacheDir, t.TempDir())

	// Include a dynamically constructed JWT to confirm client-side redaction before HTTP POST.
	fakeJWT := strings.Join([]string{"eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ1MSJ9", "sigPart1234567890abcdef"}, ".")
	src := "try:\n    send(token='Bearer " + fakeJWT + "')\nexcept Exception:\n    pass\n"
	if err := os.WriteFile(filepath.Join(repo, "job.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), fakeJWT) {
			t.Errorf("unredacted secret sent to judge endpoint!")
		}
		var req struct {
			Questions map[string]any `json:"questions"`
		}
		_ = json.Unmarshal(body, &req)
		answers := map[string]any{}
		for k := range req.Questions {
			answers[k] = map[string]any{"type": "noul", "noul": 0.05}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"answers": answers,
			"usage":   map[string]any{"input_tokens": 120, "output_tokens": 10, "cost": 0.0004},
		})
	}))
	defer srv.Close()

	cfg := &config.Resolved{
		Provider:       types.ProviderDecisions,
		BaseURL:        srv.URL,
		Model:          "mock/decision-1",
		Mode:           types.ModeAuto,
		TimeoutSeconds: 10,
	}
	pol := &types.Policy{
		SchemaVersion:          1,
		NoiseBelowPermille:     map[string]int{"default": 150, "error-handling": 200},
		MaxQuestionsPerRequest: 50,
		MaxCostUSDPerRun:       0.5,
		JudgeFamilies: map[string]types.JudgeFamily{
			"error-handling": {
				Version:  "v1",
				Question: "Is this a real error swallowing bug?",
				Rules:    []string{"py-swallowed-except"},
			},
		},
	}
	findings := []types.Finding{
		{Rule: "py-swallowed-except", Family: "error-handling", Severity: types.SeverityError, File: "job.py", Line: 3, Language: "python", Snippet: "except Exception:"},
	}

	sum1, ok := Apply(context.Background(), repo, cfg, pol, findings, nil)
	if !ok || sum1.NoiseFiltered != 1 || !findings[0].JudgeNoise {
		t.Fatalf("expected noise filtered on first run, ok=%t sum=%+v finding=%+v", ok, sum1, findings[0])
	}
	if sum1.RedactionCount == 0 {
		t.Fatalf("expected redaction count > 0, got %d", sum1.RedactionCount)
	}

	// Second run should hit local cache with zero extra HTTP calls.
	findings2 := []types.Finding{
		{Rule: "py-swallowed-except", Family: "error-handling", Severity: types.SeverityError, File: "job.py", Line: 3, Language: "python", Snippet: "except Exception:"},
	}
	sum2, ok := Apply(context.Background(), repo, cfg, pol, findings2, nil)
	if !ok || sum2.Cached != 1 || calls != 1 {
		t.Fatalf("expected cache hit with 1 total HTTP call, got cached=%d calls=%d", sum2.Cached, calls)
	}
}

func TestOpenAICompatAutoFallbackAndFailClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		if _, hasLP := req["logprobs"]; hasLP {
			// Simulate provider without logprobs support to verify automatic JSON fallback.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"message": map[string]string{"content": "YES"}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"content": `{"answers":{"cal_0":0.92,"cal_1":0.08}}`}},
			},
			"usage": map[string]any{"prompt_tokens": 200, "completion_tokens": 20},
		})
	}))
	defer srv.Close()

	cfg := &config.Resolved{
		Provider:       types.ProviderOpenAICompat,
		BaseURL:        srv.URL + "/v1",
		Model:          "mock-gpt",
		Mode:           types.ModeAuto,
		TimeoutSeconds: 10,
	}
	pol := &types.Policy{SchemaVersion: 1, NoiseBelowPermille: map[string]int{"default": 150}, MaxCostUSDPerRun: 1.0}
	calRep, err := Calibrate(context.Background(), cfg, pol, []CalibrationCase{
		{ID: "p1", Family: "error-handling", Rule: "py-swallowed-except", Label: "positive", File: "a.py", Line: 1, Snippet: "except: pass"},
		{ID: "n1", Family: "error-handling", Rule: "py-swallowed-except", Label: "negative", File: "b.py", Line: 1, Snippet: "except FileNotFoundError: pass"},
	}, 1.0)
	if err != nil {
		t.Fatalf("Calibrate failed: %v", err)
	}
	if calRep.EffectiveMode != types.ModeJSON {
		t.Fatalf("expected fallback to json mode, got %q", calRep.EffectiveMode)
	}
	fc := calRep.Families["error-handling"]
	if fc.RecommendedBound < 100 || fc.RecommendedBound > 920 || fc.NoiseFiltered != 1 {
		t.Fatalf("unexpected calibration result: %+v", fc)
	}

	// Verify fail-closed on HTTP 500.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("upstream down"))
	}))
	defer failSrv.Close()
	failCfg := &config.Resolved{
		Provider:       types.ProviderDecisions,
		BaseURL:        failSrv.URL,
		Model:          "mock/fail",
		TimeoutSeconds: 5,
	}
	fPol := &types.Policy{
		SchemaVersion:      1,
		NoiseBelowPermille: map[string]int{"default": 150},
		JudgeFamilies: map[string]types.JudgeFamily{
			"error-handling": {Version: "v1", Question: "Real bug?"},
		},
	}
	fList := []types.Finding{{Rule: "r1", Family: "error-handling", Severity: types.SeverityError, File: "a.go", Line: 1}}
	sum, ok := Apply(context.Background(), t.TempDir(), failCfg, fPol, fList, nil)
	if ok || sum.Status != "incomplete" || !fList[0].IsBlocking() {
		t.Fatalf("expected fail-closed incomplete blocking state, ok=%t sum=%+v", ok, sum)
	}
}

func TestResolveDecisionsEndpoint(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://router.karpo.ai", "https://router.karpo.ai/v1/systemone"},
		{"https://router.karpo.ai/", "https://router.karpo.ai/v1/systemone"},
		{"https://router.karpo.ai/v1", "https://router.karpo.ai/v1/systemone"},
		{"https://router.karpo.ai/v1/systemone", "https://router.karpo.ai/v1/systemone"},
		{"https://router.karpo.ai/api/alpha/decisions", "https://router.karpo.ai/api/alpha/decisions"},
		{"https://openrouter.ai", "https://openrouter.ai/api/alpha/decisions"},
		{"https://openrouter.ai/api/alpha/decisions", "https://openrouter.ai/api/alpha/decisions"},
	}
	for _, tc := range cases {
		if got := resolveDecisionsEndpoint(tc.in); got != tc.want {
			t.Errorf("resolveDecisionsEndpoint(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPerFamilyContextLinesAndCustomDefaultBound(t *testing.T) {
	repo := t.TempDir()
	t.Setenv(config.EnvCacheDir, t.TempDir())
	var lines []string
	for i := 1; i <= 30; i++ {
		lines = append(lines, "line_marker_"+string(rune('a'+(i%26))))
	}
	if err := os.WriteFile(filepath.Join(repo, "big.py"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	gotCtxLines := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			t.Errorf("expected default path /v1/systemone, got %s", r.URL.Path)
		}
		var req struct {
			State struct {
				Candidates map[string]struct {
					Context string `json:"context"`
				} `json:"candidates"`
			} `json:"state"`
			Questions map[string]json.RawMessage `json:"questions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, c := range req.State.Candidates {
			gotCtxLines = len(strings.Split(strings.TrimSpace(c.Context), "\n"))
		}
		type noulAnswer struct {
			Type string  `json:"type"`
			Noul float64 `json:"noul"`
		}
		type noulUsage struct {
			InputTokens  int     `json:"input_tokens"`
			OutputTokens int     `json:"output_tokens"`
			Cost         float64 `json:"cost"`
		}
		type noulReply struct {
			Answers map[string]noulAnswer `json:"answers"`
			Usage   noulUsage             `json:"usage"`
		}
		answers := make(map[string]noulAnswer, len(req.Questions))
		for k := range req.Questions {
			answers[k] = noulAnswer{Type: "noul", Noul: 0.35}
		}
		_ = json.NewEncoder(w).Encode(noulReply{
			Answers: answers,
			Usage:   noulUsage{InputTokens: 100, OutputTokens: 0, Cost: 0.0000042},
		})
	}))
	defer srv.Close()

	cfg := &config.Resolved{
		Provider:       types.ProviderDecisions,
		BaseURL:        srv.URL,
		Model:          "karpo-decision-31b",
		Mode:           types.ModeAuto,
		TimeoutSeconds: 10,
	}
	pol := &types.Policy{
		SchemaVersion:      1,
		NoiseBelowPermille: map[string]int{"default": 100},
		RuleParams:         types.RuleParams{ContextLines: 3},
	}
	custom := []analyzer.CompiledCustomRule{
		{
			Rule: types.CustomRule{
				ID:       "semantic-test-rule",
				Kind:     types.RuleKindJudge,
				Severity: types.SeverityError,
				Judge: &types.CustomRuleJudgeSpec{
					Family:               "semantic-wide-ctx",
					Question:             "Is this a semantic bug?",
					DefaultBoundPermille: 400,
					ContextLines:         10,
				},
			},
		},
	}
	findings := []types.Finding{
		{Rule: "semantic-test-rule", Family: "semantic-wide-ctx", Severity: types.SeverityError, File: "big.py", Line: 15, Language: "python", Snippet: "line_marker_p"},
	}
	sum, ok := Apply(context.Background(), repo, cfg, pol, findings, custom)
	if !ok {
		t.Fatalf("Apply failed: %+v", sum)
	}
	if gotCtxLines < 19 {
		t.Fatalf("expected wide context window (>=19 lines for radius=10), got %d", gotCtxLines)
	}
	if !findings[0].JudgeNoise || sum.NoiseFiltered != 1 {
		t.Fatalf("expected custom default_bound_permille=400 to filter P=0.35 as noise, got finding=%+v", findings[0])
	}
}

func TestPostJSONRetriesTransient503And429WithRetryAfter(t *testing.T) {
	origSleep := retrySleep
	var sleeps []time.Duration
	retrySleep = func(ctx context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		return ctx.Err()
	}
	t.Cleanup(func() { retrySleep = origSleep })

	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		body, _ := io.ReadAll(r.Body)
		if len(body) == 0 {
			t.Errorf("attempt %d received empty request body", attempts)
		}
		switch attempts {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("transient 503"))
		case 2:
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("rate limited"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	raw, err := postJSON(context.Background(), srv.Client(), srv.URL, &config.Resolved{}, map[string]string{"k": "v"})
	if err != nil {
		t.Fatalf("expected transient retry to recover, got error: %v", err)
	}
	if string(raw) != `{"ok":true}` {
		t.Fatalf("unexpected body: %s", string(raw))
	}
	if attempts != 3 {
		t.Fatalf("expected 3 total attempts, got %d", attempts)
	}
	if len(sleeps) != 2 || sleeps[0] != 500*time.Millisecond || sleeps[1] != 2*time.Second {
		t.Fatalf("unexpected backoff sequence: %v", sleeps)
	}
}

func TestPostJSONExhaustsTransientRetriesFailClosed(t *testing.T) {
	origSleep := retrySleep
	retrySleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	t.Cleanup(func() { retrySleep = origSleep })

	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("gateway overloaded"))
	}))
	defer srv.Close()

	_, err := postJSON(context.Background(), srv.Client(), srv.URL, &config.Resolved{}, map[string]string{"k": "v"})
	if err == nil {
		t.Fatal("expected error after exhausting transient retries")
	}
	if attempts != maxTransientRetries+1 {
		t.Fatalf("expected %d attempts, got %d", maxTransientRetries+1, attempts)
	}
	if !strings.Contains(err.Error(), "after 4 attempts") {
		t.Fatalf("expected attempt count in error, got: %v", err)
	}
}

func TestPostJSONDoesNotRetryHTTP402AndEmitsActionableDiagnostic(t *testing.T) {
	origSleep := retrySleep
	sleepCalled := false
	retrySleep = func(ctx context.Context, _ time.Duration) error {
		sleepCalled = true
		return ctx.Err()
	}
	t.Cleanup(func() { retrySleep = origSleep })

	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"code":402,"message":"The account has no credits left."}}`))
	}))
	defer srv.Close()

	_, err := postJSON(context.Background(), srv.Client(), srv.URL, &config.Resolved{}, map[string]string{"k": "v"})
	if err == nil {
		t.Fatal("expected HTTP 402 error")
	}
	if attempts != 1 || sleepCalled {
		t.Fatalf("expected immediate fail without retry on HTTP 402, attempts=%d sleepCalled=%t", attempts, sleepCalled)
	}
	if !strings.Contains(err.Error(), "insufficient credits") || !strings.Contains(err.Error(), "not a code defect") {
		t.Fatalf("expected actionable 402 diagnostic, got: %v", err)
	}
}

func TestPostJSONRespectsContextCancellationDuringRetry(t *testing.T) {
	origSleep := retrySleep
	ctx, cancel := context.WithCancel(context.Background())
	retrySleep = func(c context.Context, _ time.Duration) error {
		cancel()
		return c.Err()
	}
	t.Cleanup(func() { retrySleep = origSleep })

	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	_, err := postJSON(ctx, srv.Client(), srv.URL, &config.Resolved{}, map[string]string{"k": "v"})
	if err == nil || attempts != 1 {
		t.Fatalf("expected cancellation after first attempt, attempts=%d err=%v", attempts, err)
	}
}

func TestPostJSONRetriesOversized503ErrorPageAndDoesNotRetry500(t *testing.T) {
	origSleep := retrySleep
	retrySleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	t.Cleanup(func() { retrySleep = origSleep })

	// 1) Oversized (>4 MiB) 503 error page must still retry rather than failing size guard.
	attempts503 := 0
	bigPage := strings.Repeat("x", MaxJudgeResponseBytes+1024)
	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts503++
		if attempts503 == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, bigPage)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"recovered":true}`)
	}))
	defer srv503.Close()

	raw, err := postJSON(context.Background(), srv503.Client(), srv503.URL, &config.Resolved{}, map[string]string{"k": "v"})
	if err != nil || attempts503 != 2 || string(raw) != `{"recovered":true}` {
		t.Fatalf("expected oversized 503 to retry and recover, attempts=%d raw=%q err=%v", attempts503, string(raw), err)
	}

	// 2) HTTP 500 must fail immediately without retry to prevent duplicate billing.
	attempts500 := 0
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts500++
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "internal error")
	}))
	defer srv500.Close()

	_, err = postJSON(context.Background(), srv500.Client(), srv500.URL, &config.Resolved{}, map[string]string{"k": "v"})
	if err == nil || attempts500 != 1 {
		t.Fatalf("expected HTTP 500 not to retry, attempts=%d err=%v", attempts500, err)
	}
}
