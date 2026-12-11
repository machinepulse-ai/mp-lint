package stats

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

func TestRecordSummarizeAndPrivacyBoundaries(t *testing.T) {
	cacheDir := t.TempDir()
	t.Setenv(config.EnvCacheDir, cacheDir)
	t.Setenv(EnvForceEnable, "1")

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	secretSnippet := "api_key = '" + strings.Join([]string{"sk", "kp", "testfixture123456"}, "-") + "'"

	rep1 := &types.Report{
		Version:       "0.2.3",
		Mode:          "incremental",
		Root:          "/private/home/alice/my-service",
		Complete:      true,
		Timestamp:     now.Add(-2 * time.Hour),
		DurationMS:    420,
		FilesChecked:  5,
		BlockingCount: 2,
		WarningCount:  1,
		Findings: []types.Finding{
			{Rule: "hardcoded-limit", Severity: types.SeverityError, File: "secret/path/handler.go", Snippet: secretSnippet},
			{Rule: "go-return-nil-on-error", Severity: types.SeverityError, File: "secret/path/handler.go", Snippet: secretSnippet},
		},
		Judge: &types.JudgeSummary{
			Enabled:       true,
			Provider:      "decisions",
			Model:         "karpo-decision-31b",
			Status:        "applied",
			Asked:         10,
			NoiseFiltered: 8,
			Calls:         1,
			EstimatedCost: 0.00042,
		},
	}
	RecordReport(SourceCheck, "", "/private/home/alice/my-service", rep1, true, BlockKindCode)

	// Record an older event outside the 7-day window.
	oldEv := Event{
		Timestamp:     now.Add(-10 * 24 * time.Hour),
		Source:        SourceCheck,
		Repo:          "my-service",
		FilesChecked:  1,
		DurationMS:    100,
		BlockingCount: 1,
		Complete:      true,
		Blocked:       true,
		BlockKind:     BlockKindCode,
		BlockedRules:  map[string]int{"old-rule": 1},
	}
	if err := AppendEvent(DefaultPath(), oldEv); err != nil {
		t.Fatalf("AppendEvent oldEv failed: %v", err)
	}

	RecordPrePushGuard("agy", "/private/home/alice/my-service", BlockKindCompound, true)
	RecordPrePushGuard("agy", "/private/home/alice/my-service", BlockKindCompound, false)

	// Append one malformed line to verify resilient parsing.
	f, err := os.OpenFile(DefaultPath(), os.O_WRONLY|os.O_APPEND, statsFilePerm)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("{corrupted-json\n")
	_ = f.Close()

	// Verify file permissions are private (0600) and zero snippets/full paths leaked.
	info, err := os.Stat(DefaultPath())
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if perm := info.Mode().Perm(); perm != statsFilePerm {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}
	rawBytes, err := os.ReadFile(DefaultPath())
	if err != nil {
		t.Fatal(err)
	}
	rawStr := string(rawBytes)
	for _, forbidden := range []string{secretSnippet, "handler.go", "/private/home/alice"} {
		if strings.Contains(rawStr, forbidden) {
			t.Fatalf("privacy boundary violated: stats.jsonl leaked %q: %s", forbidden, rawStr)
		}
	}

	sum7, err := Summarize(DefaultPath(), 7, "", now)
	if err != nil {
		t.Fatalf("Summarize failed: %v", err)
	}
	if sum7.TotalRuns != 3 || sum7.TotalBlocked != 2 || sum7.TotalFindings != 2 {
		t.Fatalf("unexpected 7d totals: %+v", sum7)
	}
	if sum7.PrePush.CompoundBlocks != 1 || sum7.PrePush.Allowed != 1 || sum7.PrePush.Total != 2 {
		t.Fatalf("unexpected pre-push breakdown: %+v", sum7.PrePush)
	}
	if sum7.Judge.NoiseFiltered != 8 || sum7.Judge.Asked != 10 || sum7.Judge.NoiseRatePct < 79.9 || sum7.Judge.NoiseRatePct > 80.1 {
		t.Fatalf("unexpected judge stats: %+v", sum7.Judge)
	}
	if sum7.SkippedLines != 1 {
		t.Fatalf("expected 1 skipped malformed line, got %d", sum7.SkippedLines)
	}
	rendered := RenderText(sum7)
	for _, expected := range []string{"hardcoded-limit", "80.0%"} {
		if !strings.Contains(rendered, expected) {
			t.Fatalf("expected %q in rendered text:\n%s", expected, rendered)
		}
	}

	// All-time window should include the 10-day-old event as well.
	sumAll, err := Summarize(DefaultPath(), 0, "", now)
	if err != nil {
		t.Fatalf("Summarize all-time failed: %v", err)
	}
	if sumAll.TotalRuns != 4 {
		t.Fatalf("expected 4 total all-time runs, got %d", sumAll.TotalRuns)
	}

	// Reset should cleanly remove stats file.
	if err := Reset(DefaultPath()); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheDir, statsFileName)); !os.IsNotExist(err) {
		t.Fatalf("expected stats file removed after Reset, err=%v", err)
	}
}

func TestStatsDisabledInCIByDefault(t *testing.T) {
	t.Setenv(EnvDisable, "")
	t.Setenv(EnvForceEnable, "")
	t.Setenv("CI", "true")
	if Enabled() {
		t.Fatal("expected local stats disabled by default when CI=true")
	}
	t.Setenv(EnvForceEnable, "1")
	if !Enabled() {
		t.Fatal("expected MP_LINT_LOCAL_STATS=1 to override CI default")
	}
	t.Setenv(EnvDisable, "1")
	if Enabled() {
		t.Fatal("expected MP_LINT_NO_LOCAL_STATS=1 to always disable stats")
	}
}
