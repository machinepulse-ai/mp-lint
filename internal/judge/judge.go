package judge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/machinepulse-ai/mp-lint/internal/analyzer"
	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/gitdiff"
	"github.com/machinepulse-ai/mp-lint/internal/redact"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

const customFamilyVersion = "custom-v1"

type cacheStore struct {
	Entries map[string]float64 `json:"entries"`
}

// Apply runs fail-closed semantic judging over eligible findings, updating findings in-place
// and returning a JudgeSummary plus a boolean indicating whether judging completed cleanly.
func Apply(
	ctx context.Context,
	repoRoot string,
	cfg *config.Resolved,
	pol *types.Policy,
	findings []types.Finding,
	customRules []analyzer.CompiledCustomRule,
) (*types.JudgeSummary, bool) {
	summary := &types.JudgeSummary{
		Enabled:       true,
		Status:        "skipped",
		Provider:      cfg.Provider,
		Model:         cfg.Model,
		PolicySources: pol.PolicySources,
		Warning:       pol.CalibrationWarning,
	}

	// Build family question and custom default bound lookups from policy + custom judge rules.
	families := make(map[string]types.JudgeFamily)
	customDefaultBounds := make(map[string]int)
	for k, v := range pol.JudgeFamilies {
		families[k] = v
	}
	for _, cr := range customRules {
		if cr.Rule.Judge != nil {
			famName := cr.Rule.Judge.Family
			if cr.Rule.Judge.DefaultBoundPermille > 0 {
				if _, exists := customDefaultBounds[famName]; !exists {
					customDefaultBounds[famName] = cr.Rule.Judge.DefaultBoundPermille
				}
			}
			if _, exists := families[famName]; !exists {
				families[famName] = types.JudgeFamily{
					Version:      customFamilyVersion,
					Question:     cr.Rule.Judge.Question,
					Rules:        []string{cr.Rule.ID},
					Escalate:     cr.Rule.Severity,
					ContextLines: cr.Rule.Judge.ContextLines,
				}
			}
		}
	}

	contextLines := pol.RuleParams.ContextLines
	if contextLines <= 0 {
		contextLines = 3
	}

	// Short-circuit cleanly before building a provider when no findings are judge-eligible.
	hasEligible := false
	for i := range findings {
		f := findings[i]
		if f.Exception != "" || f.Family == "" {
			continue
		}
		if fam, ok := families[f.Family]; ok && strings.TrimSpace(fam.Question) != "" {
			hasEligible = true
			break
		}
	}
	if !hasEligible {
		summary.Status = "applied"
		return summary, true
	}

	// Identify judge-eligible findings (non-exempted findings whose family has a question).
	type targetRef struct {
		findingIdx int
		candidate  Candidate
		cacheKey   string
		family     types.JudgeFamily
	}

	// Ignore repository-controlled .gitleaks.toml allowlists to prevent untrusted PRs
	// from disabling outbound secret redaction; load only an optional user-level allowlist.
	allowlist := loadTrustedUserRedactionAllowlist()
	provider, err := BuildProvider(cfg, allowlist)
	if err != nil {
		summary.Status = "failed"
		summary.Error = err.Error()
		return summary, false
	}

	cachePath := judgeCachePath(repoRoot)
	cache := loadCache(cachePath)

	maxQ := pol.MaxQuestionsPerRequest
	if maxQ <= 0 {
		maxQ = 500
	}

	var refs []targetRef
	var toAsk []Candidate
	for i := range findings {
		f := findings[i]
		if f.Exception != "" || f.Family == "" {
			continue
		}
		fam, ok := families[f.Family]
		if !ok || strings.TrimSpace(fam.Question) == "" {
			continue
		}
		famRadius := contextLines
		if fam.ContextLines > 0 {
			famRadius = fam.ContextLines
		}
		snippet, ctxText := readContextWindow(repoRoot, f.File, f.Line, famRadius, f.Snippet)
		candKey := fmt.Sprintf("c%d", len(refs))
		famVer := fam.Version
		if famVer == "" {
			famVer = "v1"
		}
		famText := strings.TrimSpace(fam.Description)
		if famText == "" {
			famText = fam.Question
		}
		cand := Candidate{
			Key:           candKey,
			Rule:          f.Rule,
			Family:        f.Family,
			FamilyVersion: famVer,
			FamilyText:    famText,
			File:          f.File,
			Line:          f.Line,
			Language:      f.Language,
			Snippet:       snippet,
			Context:       ctxText,
			Question:      fam.Question,
		}
		cacheProvVer := provider.Version()
		allowCacheRead := true
		if cfg.Provider == types.ProviderHTTPJudge {
			if pol.JudgeVersion != "" {
				cacheProvVer = cacheProvVer + ":" + pol.JudgeVersion
			} else {
				// Without a server-supplied judge_version before lookup, bypass local cache reuse
				// so gateway prompt/model upgrades can never serve stale cached probabilities.
				allowCacheRead = false
			}
		} else if pol.JudgeVersion != "" {
			cacheProvVer = cacheProvVer + ":" + pol.JudgeVersion
		}
		ck := candidateCacheKey(cacheProvVer, famVer, cand)
		refs = append(refs, targetRef{findingIdx: i, candidate: cand, cacheKey: ck, family: fam})
		if allowCacheRead {
			if _, hit := cache.Entries[ck]; hit {
				summary.Cached++
				continue
			}
		}
		if len(toAsk) >= maxQ {
			summary.OverCap++
			continue
		}
		toAsk = append(toAsk, cand)
	}

	if len(refs) == 0 {
		summary.Status = "applied"
		return summary, true
	}

	complete := true
	if len(toAsk) > 0 {
		summary.Asked = len(toAsk)
		askRes, askErr := provider.Ask(ctx, toAsk, pol.MaxCostUSDPerRun)
		if askRes != nil {
			if askRes.Model != "" {
				summary.Model = askRes.Model
			}
			summary.EffectiveMode = askRes.EffectiveMode
			summary.Calls = askRes.Usage.Calls
			summary.InputTokens = askRes.Usage.InputTokens
			summary.OutputTokens = askRes.Usage.OutputTokens
			summary.EstimatedCost = askRes.Usage.EstimatedCost
			summary.RedactionCount = askRes.RedactionCount
			for _, ref := range refs {
				if prob, ok := askRes.Answers[ref.candidate.Key]; ok {
					cache.Entries[ref.cacheKey] = prob
				}
			}
			saveCache(cachePath, cache)
		}
		if askErr != nil {
			// Fail-closed: preserve all unanswered candidates as blocking and mark incomplete.
			summary.Status = "incomplete"
			summary.Error = askErr.Error()
			complete = false
		}
	}

	// Apply probabilities and per-family bounds.
	defaultBound := pol.NoiseBelowPermille["default"]
	for _, ref := range refs {
		prob, ok := cache.Entries[ref.cacheKey]
		if !ok {
			continue
		}
		pCopy := prob
		f := &findings[ref.findingIdx]
		f.JudgeProbability = &pCopy

		bound, hasBound := pol.NoiseBelowPermille[f.Family]
		if !hasBound {
			if customBound, ok := customDefaultBounds[f.Family]; ok {
				bound = customBound
			} else {
				bound = defaultBound
			}
		}
		threshold := float64(bound) / 1000.0
		if prob < threshold {
			f.JudgeNoise = true
			summary.NoiseFiltered++
		} else if ref.family.Escalate == types.SeverityError && f.Severity == types.SeverityWarning {
			if _, overridden := pol.GateOverrides[f.Rule]; !overridden {
				if _, famOverridden := pol.GateOverrides[f.Family]; !famOverridden {
					f.Severity = types.SeverityError
					f.JudgeEscalated = true
				}
			}
		}
	}

	if complete {
		summary.Status = "applied"
	}
	return summary, complete
}

func readContextWindow(repoRoot, relFile string, line, radius int, fallbackSnippet string) (string, string) {
	full := filepath.Join(repoRoot, filepath.FromSlash(relFile))
	raw, err := os.ReadFile(full) // #nosec G304 -- reads analyzed repository file for judge context window
	if err != nil {
		return fallbackSnippet, fmt.Sprintf("> %4d| %s", line, fallbackSnippet)
	}
	lines := strings.Split(string(raw), "\n")
	start := max(line-radius-1, 0)
	end := min(line+radius, len(lines))
	var b strings.Builder
	for i := start; i < end; i++ {
		prefix := " "
		if i+1 == line {
			prefix = ">"
		}
		fmt.Fprintf(&b, "%s %4d| %s\n", prefix, i+1, lines[i])
	}
	snippet := fallbackSnippet
	if line >= 1 && line <= len(lines) && snippet == "" {
		snippet = strings.TrimSpace(lines[line-1])
	}
	return snippet, strings.TrimRight(b.String(), "\n")
}

func judgeCachePath(repoRoot string) string {
	if common := gitdiff.GitCommonDir(repoRoot); common != "" {
		return filepath.Join(common, "mp-lint", "judge-cache.json")
	}
	return filepath.Join(config.CacheDir(), "judge-cache.json")
}

func candidateCacheKey(judgeVer, famVer string, c Candidate) string {
	raw, _ := json.Marshal([]any{judgeVer, famVer, c.Rule, c.Family, c.File, c.Snippet, c.Context, c.Question})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func loadCache(path string) *cacheStore {
	cs := &cacheStore{Entries: make(map[string]float64)}
	raw, err := os.ReadFile(path) // #nosec G304 -- reads local judge probability cache file
	if err != nil {
		return cs
	}
	var loaded cacheStore
	if json.Unmarshal(raw, &loaded) == nil && loaded.Entries != nil {
		cs.Entries = loaded.Entries
	}
	return cs
}

func saveCache(path string, cs *cacheStore) {
	raw, err := json.MarshalIndent(cs, "", "  ")
	if err != nil {
		return
	}
	_ = config.AtomicWriteFile(path, append(raw, '\n'), 0o600)
}

// CalibrationCase represents one labeled positive or negative sample for `mp-lint judge calibrate`.
type CalibrationCase struct {
	ID       string `json:"id"`
	Family   string `json:"family"`
	Rule     string `json:"rule"`
	Label    string `json:"label"` // "positive" (true violation) or "negative" (false positive noise)
	File     string `json:"file"`
	Line     int    `json:"line"`
	Snippet  string `json:"snippet"`
	Context  string `json:"context"`
	Question string `json:"question,omitempty"`
}

// FamilyCalibration summarizes threshold tuning metrics for one rule family.
type FamilyCalibration struct {
	Family           string  `json:"family"`
	Positives        int     `json:"positives"`
	Negatives        int     `json:"negatives"`
	RecommendedBound int     `json:"recommended_bound_permille"`
	PrecisionBefore  float64 `json:"precision_before"`
	PrecisionAfter   float64 `json:"precision_after"`
	RecallAtBound    float64 `json:"recall_at_bound"`
	NoiseFiltered    int     `json:"noise_filtered"`
	MinPositiveProb  float64 `json:"min_positive_prob"`
}

// CalibrationReport is emitted by `mp-lint judge calibrate`.
type CalibrationReport struct {
	Provider      string                       `json:"provider"`
	Model         string                       `json:"model"`
	EffectiveMode string                       `json:"effective_mode"`
	TargetRecall  float64                      `json:"target_recall"`
	Usage         Usage                        `json:"usage"`
	Families      map[string]FamilyCalibration `json:"families"`
	Policy        *types.Policy                `json:"recommended_policy"`
}

// Calibrate scores labeled positive/negative cases through the configured BYO Judge provider
// and computes the highest noise threshold per family that preserves targetRecall.
func Calibrate(ctx context.Context, cfg *config.Resolved, basePol *types.Policy, cases []CalibrationCase, targetRecall float64) (*CalibrationReport, error) {
	if len(cases) == 0 {
		return nil, fmt.Errorf("calibration dataset contains no cases")
	}
	if targetRecall <= 0 || targetRecall > 1 {
		targetRecall = 1.0
	}
	provider, err := BuildProvider(cfg, nil)
	if err != nil {
		return nil, err
	}

	cands := make([]Candidate, len(cases))
	for i, c := range cases {
		q := c.Question
		if q == "" && basePol != nil {
			if fam, ok := basePol.JudgeFamilies[c.Family]; ok {
				q = fam.Question
			}
		}
		if q == "" {
			q = "Does this code snippet violate rule " + c.Rule + "?"
		}
		cands[i] = Candidate{
			Key:      fmt.Sprintf("cal_%d", i),
			Rule:     c.Rule,
			Family:   c.Family,
			File:     c.File,
			Line:     max(c.Line, 1),
			Snippet:  c.Snippet,
			Context:  c.Context,
			Question: q,
		}
	}

	askRes, err := provider.Ask(ctx, cands, basePol.MaxCostUSDPerRun)
	if err != nil {
		return nil, err
	}

	type scored struct {
		positive bool
		prob     float64
	}
	byFamily := make(map[string][]scored)
	for i, c := range cases {
		prob := askRes.Answers[cands[i].Key]
		byFamily[c.Family] = append(byFamily[c.Family], scored{
			positive: strings.ToLower(c.Label) == "positive",
			prob:     prob,
		})
	}

	report := &CalibrationReport{
		Provider:      askRes.Provider,
		Model:         askRes.Model,
		EffectiveMode: askRes.EffectiveMode,
		TargetRecall:  targetRecall,
		Usage:         askRes.Usage,
		Families:      make(map[string]FamilyCalibration),
		Policy: &types.Policy{
			Schema:             types.PolicySchemaURL,
			SchemaVersion:      1,
			CalibratedForModel: askRes.Model,
			NoiseBelowPermille: map[string]int{"default": 150},
			GateOverrides:      map[string]string{},
		},
	}

	famNames := make([]string, 0, len(byFamily))
	for f := range byFamily {
		famNames = append(famNames, f)
	}
	sort.Strings(famNames)

	for _, fam := range famNames {
		items := byFamily[fam]
		pos, neg := 0, 0
		minPos := 1.0
		for _, it := range items {
			if it.positive {
				pos++
				if it.prob < minPos {
					minPos = it.prob
				}
			} else {
				neg++
			}
		}
		bestBound := 0
		bestFiltered := 0
		bestRecall := 1.0
		bestPrec := 1.0
		if pos+neg > 0 {
			bestPrec = float64(pos) / float64(pos+neg)
		}

		for bound := 0; bound <= 1000; bound += 10 {
			th := float64(bound) / 1000.0
			keptPos, keptNeg := 0, 0
			for _, it := range items {
				if it.prob >= th {
					if it.positive {
						keptPos++
					} else {
						keptNeg++
					}
				}
			}
			recall := 1.0
			if pos > 0 {
				recall = float64(keptPos) / float64(pos)
			}
			if recall+1e-9 >= targetRecall {
				bestBound = bound
				bestFiltered = neg - keptNeg
				bestRecall = recall
				if keptPos+keptNeg > 0 {
					bestPrec = float64(keptPos) / float64(keptPos+keptNeg)
				} else {
					bestPrec = 1.0
				}
			}
		}

		precBefore := 1.0
		if pos+neg > 0 {
			precBefore = float64(pos) / float64(pos+neg)
		}
		report.Families[fam] = FamilyCalibration{
			Family:           fam,
			Positives:        pos,
			Negatives:        neg,
			RecommendedBound: bestBound,
			PrecisionBefore:  precBefore,
			PrecisionAfter:   bestPrec,
			RecallAtBound:    bestRecall,
			NoiseFiltered:    bestFiltered,
			MinPositiveProb:  minPos,
		}
		report.Policy.NoiseBelowPermille[fam] = bestBound
	}
	return report, nil
}

// loadTrustedUserRedactionAllowlist loads an optional user-level .gitleaks.toml
// from ~/.config/mp-lint/ (never from the checked-out repository) so untrusted PRs
// cannot weaken secret redaction before sending code context to an external judge.
func loadTrustedUserRedactionAllowlist() *redact.Allowlist {
	dir := config.UserConfigDir()
	if dir == "" {
		return nil
	}
	return redact.LoadGitleaksAllowlist(dir)
}
