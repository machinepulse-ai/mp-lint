// Package stats provides strictly local, privacy-preserving usage and ROI
// telemetry stored under the user's private mp-lint cache directory (0600).
// No code snippets, file paths, credentials, or URLs are ever recorded, and
// nothing is ever transmitted over the network.
package stats

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

const (
	EnvDisable     = "MP_LINT_NO_LOCAL_STATS"
	EnvForceEnable = "MP_LINT_LOCAL_STATS"

	SourceCheck    = "check"
	SourceHookRun  = "hook-run"
	SourceHookStop = "hook-stop"
	SourcePrePush  = "pre-push"

	BlockKindCode     = "code"
	BlockKindCompound = "compound"
	BlockKindDirty    = "dirty"
	BlockKindRefspec  = "refspec"
	BlockKindPushAll  = "push-all"
	BlockKindError    = "error"

	statsFileName   = "stats.jsonl"
	statsDirPerm    = 0o700
	statsFilePerm   = 0o600
	maxScannerBytes = 1024 * 1024
	topRulesLimit   = 10
	topReposLimit   = 8
)

// Event is one privacy-safe aggregate record appended locally to stats.jsonl.
type Event struct {
	Timestamp      time.Time      `json:"ts"`
	Source         string         `json:"source"`
	Agent          string         `json:"agent,omitempty"`
	Repo           string         `json:"repo,omitempty"`
	Mode           string         `json:"mode,omitempty"`
	FilesChecked   int            `json:"files_checked"`
	DurationMS     int64          `json:"duration_ms"`
	BlockingCount  int            `json:"blocking_count"`
	WarningCount   int            `json:"warning_count"`
	NoiseCount     int            `json:"noise_count"`
	ExceptionCount int            `json:"exception_count"`
	Complete       bool           `json:"complete"`
	Blocked        bool           `json:"blocked"`
	BlockKind      string         `json:"block_kind,omitempty"`
	JudgeProvider  string         `json:"judge_provider,omitempty"`
	JudgeModel     string         `json:"judge_model,omitempty"`
	JudgeStatus    string         `json:"judge_status,omitempty"`
	JudgeAsked     int            `json:"judge_asked,omitempty"`
	JudgeCached    int            `json:"judge_cached,omitempty"`
	JudgeNoise     int            `json:"judge_noise,omitempty"`
	JudgeCalls     int            `json:"judge_calls,omitempty"`
	JudgeCostUSD   float64        `json:"judge_cost_usd,omitempty"`
	BlockedRules   map[string]int `json:"blocked_rules,omitempty"`
}

// RuleCount pairs a rule identifier with how many blocking occurrences were recorded.
type RuleCount struct {
	Rule  string `json:"rule"`
	Count int    `json:"count"`
}

// RepoCount pairs a repository basename with its local run and block counts.
type RepoCount struct {
	Repo    string `json:"repo"`
	Runs    int    `json:"runs"`
	Blocked int    `json:"blocked"`
}

// PrePushSummary breaks down PreToolUse git-push gate activity.
type PrePushSummary struct {
	Total          int `json:"total"`
	Allowed        int `json:"allowed"`
	CodeBlocked    int `json:"code_blocked"`
	CompoundBlocks int `json:"compound_blocks"`
	OtherBlocks    int `json:"other_blocks"`
}

// JudgeStats aggregates semantic judge filtering efficiency and spend.
type JudgeStats struct {
	Runs          int     `json:"runs"`
	Asked         int     `json:"asked"`
	Cached        int     `json:"cached"`
	NoiseFiltered int     `json:"noise_filtered"`
	NoiseRatePct  float64 `json:"noise_rate_pct"`
	Calls         int     `json:"calls"`
	TotalCostUSD  float64 `json:"total_cost_usd"`
	Incomplete    int     `json:"incomplete"`
}

// Summary is the aggregated report rendered by `mp-lint stats`.
type Summary struct {
	Path            string         `json:"path"`
	Days            int            `json:"days"`
	RepoFilter      string         `json:"repo_filter,omitempty"`
	GeneratedAt     time.Time      `json:"generated_at"`
	TotalRuns       int            `json:"total_runs"`
	TotalBlocked    int            `json:"total_blocked"`
	BlockRatePct    float64        `json:"block_rate_pct"`
	TotalFindings   int            `json:"total_blocking_findings"`
	FilesChecked    int            `json:"files_checked"`
	AvgDurationMS   float64        `json:"avg_duration_ms"`
	BySource        map[string]int `json:"by_source"`
	PrePush         PrePushSummary `json:"pre_push"`
	Judge           JudgeStats     `json:"judge"`
	TopBlockedRules []RuleCount    `json:"top_blocked_rules,omitempty"`
	TopRepos        []RepoCount    `json:"top_repos,omitempty"`
	SkippedLines    int            `json:"skipped_lines,omitempty"`
}

// DefaultPath returns the private local JSONL stats path inside the mp-lint cache dir.
func DefaultPath() string {
	return filepath.Join(config.CacheDir(), statsFileName)
}

// Enabled reports whether local stats recording is active in the current environment.
func Enabled() bool {
	if isTruthyEnv(os.Getenv(EnvDisable)) {
		return false
	}
	if isTruthyEnv(os.Getenv(EnvForceEnable)) {
		return true
	}
	if isTruthyEnv(os.Getenv("CI")) || isTruthyEnv(os.Getenv("GITHUB_ACTIONS")) {
		return false
	}
	return true
}

func isTruthyEnv(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// RecordReport appends one privacy-safe aggregate event derived from rep.
// Errors are silently ignored so stats recording never affects lint exit codes.
func RecordReport(source, agentName, repoRoot string, rep *types.Report, blocked bool, blockKind string) {
	if !Enabled() || rep == nil {
		return
	}
	ev := Event{
		Timestamp:      rep.Timestamp.UTC(),
		Source:         source,
		Agent:          strings.TrimSpace(agentName),
		Repo:           repoBasename(repoRoot),
		Mode:           rep.Mode,
		FilesChecked:   rep.FilesChecked,
		DurationMS:     rep.DurationMS,
		BlockingCount:  rep.BlockingCount,
		WarningCount:   rep.WarningCount,
		NoiseCount:     rep.NoiseCount,
		ExceptionCount: rep.ExceptionCount,
		Complete:       rep.Complete,
		Blocked:        blocked,
		BlockKind:      blockKind,
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if blocked && ev.BlockKind == "" {
		if rep.BlockingCount > 0 {
			ev.BlockKind = BlockKindCode
		} else if !rep.Complete {
			ev.BlockKind = BlockKindError
		}
	}
	if rep.Judge != nil && rep.Judge.Enabled {
		ev.JudgeProvider = rep.Judge.Provider
		ev.JudgeModel = rep.Judge.Model
		ev.JudgeStatus = rep.Judge.Status
		ev.JudgeAsked = rep.Judge.Asked
		ev.JudgeCached = rep.Judge.Cached
		ev.JudgeNoise = rep.Judge.NoiseFiltered
		ev.JudgeCalls = rep.Judge.Calls
		ev.JudgeCostUSD = rep.Judge.EstimatedCost
	}
	if rep.BlockingCount > 0 {
		rules := make(map[string]int)
		for _, f := range rep.Findings {
			if f.IsBlocking() && f.Rule != "" {
				rules[f.Rule]++
			}
		}
		if len(rules) > 0 {
			ev.BlockedRules = rules
		}
	}
	_ = AppendEvent(DefaultPath(), ev)
}

// RecordPrePushGuard appends a pre-push guard evaluation (e.g. compound command or dirty tree).
// Pass blocked=false when the hook is running in report-only mode (--no-block-on-error) and allows the push.
func RecordPrePushGuard(agentName, repoRoot, blockKind string, blocked bool) {
	if !Enabled() {
		return
	}
	ev := Event{
		Timestamp: time.Now().UTC(),
		Source:    SourcePrePush,
		Agent:     strings.TrimSpace(agentName),
		Repo:      repoBasename(repoRoot),
		Complete:  true,
		Blocked:   blocked,
		BlockKind: blockKind,
	}
	if !blocked {
		ev.BlockKind = ""
	}
	_ = AppendEvent(DefaultPath(), ev)
}

// AppendEvent writes one JSONL event line to path with private 0600 permissions.
func AppendEvent(path string, ev Event) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), statsDirPerm); err != nil {
		return err
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, statsFilePerm) // #nosec G304 -- local private stats file inside user cache dir
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(line)
	return err
}

// Reset deletes the local stats file if it exists.
func Reset(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Summarize reads path and computes aggregated ROI metrics over the last `days`
// (days <= 0 includes all recorded history) optionally filtered by repo basename.
func Summarize(path string, days int, repoFilter string, now time.Time) (*Summary, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	repoFilter = strings.TrimSpace(repoFilter)
	sum := &Summary{
		Path:        path,
		Days:        days,
		RepoFilter:  repoFilter,
		GeneratedAt: now.UTC(),
		BySource:    make(map[string]int),
	}

	f, err := os.Open(path) // #nosec G304 -- local private stats file inside user cache dir
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sum, nil
		}
		return nil, err
	}
	defer f.Close()

	var cutoff time.Time
	if days > 0 {
		cutoff = now.UTC().Add(-time.Duration(days) * 24 * time.Hour)
	}

	ruleCounts := make(map[string]int)
	repoRuns := make(map[string]int)
	repoBlocked := make(map[string]int)
	var totalDurationMS int64
	var timedRuns int

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), maxScannerBytes)
	for sc.Scan() {
		raw := strings.TrimSpace(sc.Text())
		if raw == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			sum.SkippedLines++
			continue
		}
		if !cutoff.IsZero() && !ev.Timestamp.IsZero() && ev.Timestamp.Before(cutoff) {
			continue
		}
		if repoFilter != "" && !strings.EqualFold(ev.Repo, repoFilter) {
			continue
		}

		sum.TotalRuns++
		if ev.Blocked {
			sum.TotalBlocked++
		}
		sum.TotalFindings += ev.BlockingCount
		sum.FilesChecked += ev.FilesChecked
		if ev.DurationMS > 0 {
			totalDurationMS += ev.DurationMS
			timedRuns++
		}
		if ev.Source != "" {
			sum.BySource[ev.Source]++
		}
		if ev.Repo != "" {
			repoRuns[ev.Repo]++
			if ev.Blocked {
				repoBlocked[ev.Repo]++
			}
		}

		if ev.Source == SourcePrePush {
			sum.PrePush.Total++
			if !ev.Blocked {
				sum.PrePush.Allowed++
			} else {
				switch ev.BlockKind {
				case BlockKindCode:
					sum.PrePush.CodeBlocked++
				case BlockKindCompound:
					sum.PrePush.CompoundBlocks++
				default:
					sum.PrePush.OtherBlocks++
				}
			}
		}

		if ev.JudgeStatus != "" || ev.JudgeAsked > 0 || ev.JudgeCached > 0 || ev.JudgeCalls > 0 {
			sum.Judge.Runs++
			sum.Judge.Asked += ev.JudgeAsked
			sum.Judge.Cached += ev.JudgeCached
			sum.Judge.NoiseFiltered += ev.JudgeNoise
			sum.Judge.Calls += ev.JudgeCalls
			sum.Judge.TotalCostUSD += ev.JudgeCostUSD
			if ev.JudgeStatus == "incomplete" || ev.JudgeStatus == "failed" {
				sum.Judge.Incomplete++
			}
		}

		for rule, cnt := range ev.BlockedRules {
			ruleCounts[rule] += cnt
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	if sum.TotalRuns > 0 {
		sum.BlockRatePct = float64(sum.TotalBlocked) * 100.0 / float64(sum.TotalRuns)
	}
	if timedRuns > 0 {
		sum.AvgDurationMS = float64(totalDurationMS) / float64(timedRuns)
	}
	judgeEvaluated := sum.Judge.Asked + sum.Judge.Cached
	if judgeEvaluated > 0 {
		sum.Judge.NoiseRatePct = float64(sum.Judge.NoiseFiltered) * 100.0 / float64(judgeEvaluated)
	}

	sum.TopBlockedRules = topRules(ruleCounts, topRulesLimit)
	sum.TopRepos = topRepos(repoRuns, repoBlocked, topReposLimit)
	return sum, nil
}

// RenderText formats a human-readable local ROI summary.
func RenderText(s *Summary) string {
	var b strings.Builder
	windowLabel := "all time"
	if s.Days > 0 {
		windowLabel = fmt.Sprintf("last %d days", s.Days)
	}
	fmt.Fprintf(&b, "mp-lint local stats (%s)\n", windowLabel)
	fmt.Fprintf(&b, "store: %s (strictly local, 0600)\n", s.Path)
	if s.RepoFilter != "" {
		fmt.Fprintf(&b, "repo filter: %s\n", s.RepoFilter)
	}
	if s.TotalRuns == 0 {
		b.WriteString("\nNo local events recorded in this window yet.\n")
		b.WriteString("Run `mp-lint check` or enable agent hooks (`mp-lint setup`) to start collecting local ROI metrics.\n")
		return b.String()
	}

	fmt.Fprintf(&b, "\nRuns: %d total | %d blocked (%.1f%%) | %d blocking findings | %d files scanned | avg %.0fms\n",
		s.TotalRuns, s.TotalBlocked, s.BlockRatePct, s.TotalFindings, s.FilesChecked, s.AvgDurationMS)

	sources := []string{SourceCheck, SourceHookRun, SourceHookStop, SourcePrePush}
	var srcParts []string
	for _, src := range sources {
		if cnt := s.BySource[src]; cnt > 0 {
			srcParts = append(srcParts, fmt.Sprintf("%s=%d", src, cnt))
		}
	}
	if len(srcParts) > 0 {
		fmt.Fprintf(&b, "By source: %s\n", strings.Join(srcParts, ", "))
	}

	if s.PrePush.Total > 0 {
		fmt.Fprintf(&b, "Pre-push gate: %d checks (%d allowed, %d code-blocked, %d compound-blocked, %d other-blocked)\n",
			s.PrePush.Total, s.PrePush.Allowed, s.PrePush.CodeBlocked, s.PrePush.CompoundBlocks, s.PrePush.OtherBlocks)
	}

	if s.Judge.Runs > 0 {
		fmt.Fprintf(&b, "Judge: %d runs | asked=%d cached=%d | noise filtered=%d (%.1f%%) | calls=%d | cost=$%.5f",
			s.Judge.Runs, s.Judge.Asked, s.Judge.Cached, s.Judge.NoiseFiltered, s.Judge.NoiseRatePct, s.Judge.Calls, s.Judge.TotalCostUSD)
		if s.Judge.Incomplete > 0 {
			fmt.Fprintf(&b, " | incomplete=%d", s.Judge.Incomplete)
		}
		b.WriteByte('\n')
	}

	if len(s.TopBlockedRules) > 0 {
		b.WriteString("\nTop blocked rules:\n")
		for _, rc := range s.TopBlockedRules {
			fmt.Fprintf(&b, "  %-32s %d\n", rc.Rule, rc.Count)
		}
	}

	if len(s.TopRepos) > 0 {
		b.WriteString("\nTop repositories:\n")
		for _, rep := range s.TopRepos {
			fmt.Fprintf(&b, "  %-32s %d runs (%d blocked)\n", rep.Repo, rep.Runs, rep.Blocked)
		}
	}
	return b.String()
}

func repoBasename(root string) string {
	cleaned := strings.TrimSpace(root)
	if cleaned == "" {
		return ""
	}
	base := filepath.Base(cleaned)
	if base == "." || base == string(filepath.Separator) {
		return ""
	}
	return base
}

func topRules(counts map[string]int, limit int) []RuleCount {
	if len(counts) == 0 {
		return nil
	}
	out := make([]RuleCount, 0, len(counts))
	for k, v := range counts {
		out = append(out, RuleCount{Rule: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Rule < out[j].Rule
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func topRepos(runs, blocked map[string]int, limit int) []RepoCount {
	if len(runs) == 0 {
		return nil
	}
	out := make([]RepoCount, 0, len(runs))
	for k, r := range runs {
		out = append(out, RepoCount{Repo: k, Runs: r, Blocked: blocked[k]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Runs != out[j].Runs {
			return out[i].Runs > out[j].Runs
		}
		return out[i].Repo < out[j].Repo
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
