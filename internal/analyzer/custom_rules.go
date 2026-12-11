package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/schema"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

// CompiledCustomRule pairs a validated CustomRule with its compiled regular expressions.
type CompiledCustomRule struct {
	Rule      types.CustomRule
	PatternRE *regexp.Regexp
	ExcludeRE *regexp.Regexp
}

// DiscoverCustomRuleDirs returns default repo + user + extra custom rules directories.
func DiscoverCustomRuleDirs(repoRoot string, extraDirs []string) []string {
	var dirs []string
	seen := make(map[string]bool)
	add := func(d string) {
		if d == "" {
			return
		}
		clean := filepath.Clean(config.ExpandHome(d))
		if !seen[clean] {
			seen[clean] = true
			dirs = append(dirs, clean)
		}
	}
	if repoRoot != "" {
		add(filepath.Join(repoRoot, ".mp-lint", "rules"))
	}
	add(filepath.Join(config.UserConfigDir(), "rules"))
	for _, d := range extraDirs {
		add(d)
	}
	return dirs
}

// LoadCustomRules loads and schema-validates all custom rule packs from dirs.
func LoadCustomRules(dirs []string) ([]CompiledCustomRule, error) {
	var out []CompiledCustomRule
	seenIDs := make(map[string]string)

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("failed reading custom rules dir %s: %w", dir, err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext == ".yml" || ext == ".yaml" || ext == ".json" {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			full := filepath.Join(dir, name)
			raw, err := os.ReadFile(full) // #nosec G304 -- reads custom rule pack from configured directory
			if err != nil {
				return nil, fmt.Errorf("failed reading rule pack %s: %w", full, err)
			}
			pack, err := schema.ValidateRulePackRaw(raw, full)
			if err != nil {
				return nil, fmt.Errorf("invalid custom rule pack %s: %w", full, err)
			}
			for _, r := range pack.Rules {
				if prev, dup := seenIDs[r.ID]; dup {
					return nil, fmt.Errorf("duplicate custom rule id %q in %s and %s", r.ID, prev, full)
				}
				seenIDs[r.ID] = full
				compiled := CompiledCustomRule{Rule: r}
				if r.Pattern != "" {
					re, err := regexp.Compile(r.Pattern)
					if err != nil {
						return nil, fmt.Errorf("invalid pattern in rule %q (%s): %w", r.ID, full, err)
					}
					compiled.PatternRE = re
				}
				if r.ExcludePattern != "" {
					re, err := regexp.Compile(r.ExcludePattern)
					if err != nil {
						return nil, fmt.Errorf("invalid exclude_pattern in rule %q (%s): %w", r.ID, full, err)
					}
					compiled.ExcludeRE = re
				}
				out = append(out, compiled)
			}
		}
	}
	return out, nil
}

// RunCustomRules evaluates all custom regex and judge-candidate rules against one source file.
func RunCustomRules(rules []CompiledCustomRule, relPath, lang, content string) []types.Finding {
	return runCustomRules(rules, relPath, lang, content, false)
}

func runCustomRules(rules []CompiledCustomRule, relPath, lang, content string, skipPathFilters bool) []types.Finding {
	if len(rules) == 0 {
		return nil
	}
	lines := strings.Split(content, "\n")
	var findings []types.Finding

	for _, cr := range rules {
		r := cr.Rule
		if r.Kind != types.RuleKindRegex && r.Kind != types.RuleKindJudge {
			continue
		}
		if cr.PatternRE == nil {
			continue
		}
		if !ruleMatchesLang(r.Languages, lang) {
			continue
		}
		if !skipPathFilters {
			if len(r.Paths) > 0 && !matchesAnyGlob(relPath, r.Paths) {
				continue
			}
			if len(r.ExcludePaths) > 0 && matchesAnyGlob(relPath, r.ExcludePaths) {
				continue
			}
		}
		skipComments := r.SkipComments == nil || *r.SkipComments
		family := ""
		if r.Judge != nil {
			family = r.Judge.Family
		}
		for i, line := range lines {
			tr := strings.TrimSpace(line)
			if skipComments && isFullLineComment(tr, lang) {
				continue
			}
			if !cr.PatternRE.MatchString(line) {
				continue
			}
			if cr.ExcludeRE != nil && cr.ExcludeRE.MatchString(line) {
				continue
			}
			findings = append(findings, types.Finding{
				Rule:     r.ID,
				Family:   family,
				Severity: r.Severity,
				File:     relPath,
				Line:     i + 1,
				Language: lang,
				Message:  r.Message,
				FixHint:  r.FixHint,
				Snippet:  tr,
				Engine:   "custom-" + r.Kind,
			})
		}
	}
	return findings
}

func ruleMatchesLang(allowed []string, lang string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		la := strings.ToLower(strings.TrimSpace(a))
		if la == "*" || la == lang {
			return true
		}
		if la == "typescript" && lang == "tsx" {
			return true
		}
		if la == "javascript" && lang == "jsx" {
			return true
		}
	}
	return false
}

func isFullLineComment(trimmed, lang string) bool {
	if trimmed == "" {
		return false
	}
	switch lang {
	case "python", "bash", "yaml":
		return strings.HasPrefix(trimmed, "#")
	case "sql":
		return strings.HasPrefix(trimmed, "--")
	default:
		return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*")
	}
}

// RuleTestResult summarizes `mp-lint rule test` outcomes for one custom rule.
type RuleTestResult struct {
	RuleID   string   `json:"rule_id"`
	Passed   bool     `json:"passed"`
	Failures []string `json:"failures,omitempty"`
}

// TestCustomRules runs embedded examples.valid and examples.invalid fixtures for custom regex/judge rules.
func TestCustomRules(rules []CompiledCustomRule) []RuleTestResult {
	var results []RuleTestResult
	for _, cr := range rules {
		r := cr.Rule
		if r.Examples == nil || cr.PatternRE == nil {
			continue
		}
		res := RuleTestResult{RuleID: r.ID, Passed: true}
		lang := "*"
		if len(r.Languages) > 0 {
			lang = r.Languages[0]
		}
		for idx, sample := range r.Examples.Valid {
			hits := runCustomRules([]CompiledCustomRule{cr}, "example_valid", lang, sample, true)
			if len(hits) > 0 {
				res.Passed = false
				res.Failures = append(res.Failures, fmt.Sprintf("valid[%d] unexpectedly matched: %q", idx, sample))
			}
		}
		for idx, sample := range r.Examples.Invalid {
			hits := runCustomRules([]CompiledCustomRule{cr}, "example_invalid", lang, sample, true)
			if len(hits) == 0 {
				res.Passed = false
				res.Failures = append(res.Failures, fmt.Sprintf("invalid[%d] did not match: %q", idx, sample))
			}
		}
		results = append(results, res)
	}
	return results
}
