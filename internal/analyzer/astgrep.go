package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	mplint "github.com/machinepulse-ai/mp-lint"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

// AstGrepMatch matches the JSON output emitted by `ast-grep scan --json=compact`.
type astGrepMatch struct {
	RuleID   string `json:"ruleId"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	File     string `json:"file"`
	Text     string `json:"text"`
	Language string `json:"language"`
	Range    struct {
		Start struct {
			Line   int `json:"line"`
			Column int `json:"column"`
		} `json:"start"`
	} `json:"range"`
}

// ResolveAstGrep locates an installed ast-grep or sg binary.
func ResolveAstGrep(explicit string) (string, string) {
	candidates := []string{}
	if explicit != "" {
		candidates = append(candidates, explicit)
	}
	candidates = append(candidates, "ast-grep", "sg")
	for _, bin := range candidates {
		p, err := exec.LookPath(bin)
		if err != nil {
			continue
		}
		out, err := exec.Command(p, "--version").Output() // #nosec G204 -- executes user-configured or PATH-resolved ast-grep binary with fixed --version flag
		if err != nil {
			continue
		}
		ver := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(ver), "ast-grep") {
			return p, ver
		}
	}
	return "", ""
}

// BuiltinAstGrepRuleMetas parses metadata from embedded rules/*.yml files.
func BuiltinAstGrepRuleMetas() []types.RuleMeta {
	var metas []types.RuleMeta
	_ = fs.WalkDir(mplint.BuiltinRulesFS, "rules", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yml") {
			return nil
		}
		raw, err := mplint.BuiltinRulesFS.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, doc := range strings.Split(string(raw), "\n---") {
			var parsed struct {
				ID       string `yaml:"id"`
				Language string `yaml:"language"`
				Severity string `yaml:"severity"`
				Message  string `yaml:"message"`
			}
			if yaml.Unmarshal([]byte(doc), &parsed) == nil && parsed.ID != "" {
				metas = append(metas, types.RuleMeta{
					ID:        parsed.ID,
					Kind:      types.RuleKindAstGrep,
					Severity:  strings.ToLower(parsed.Severity),
					Languages: []string{strings.ToLower(parsed.Language)},
					Source:    "builtin:" + filepath.Base(path),
					Message:   parsed.Message,
				})
			}
		}
		return nil
	})
	return metas
}

// RunAstGrep executes embedded universal ast-grep rules plus any custom kind=ast-grep rules on targetFiles.
func RunAstGrep(ctx context.Context, binary, repoRoot string, targetFiles []string, customRules []CompiledCustomRule, timeout time.Duration) ([]types.Finding, error) {
	if binary == "" || len(targetFiles) == 0 {
		return nil, nil
	}
	tmpDir, err := os.MkdirTemp("", "mp-lint-sg-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	rulesDir := filepath.Join(tmpDir, "rules")
	if err := os.MkdirAll(rulesDir, 0o750); err != nil {
		return nil, err
	}

	// Materialize embedded rules/*.yml.
	entries, err := mplint.BuiltinRulesFS.ReadDir("rules")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		raw, err := mplint.BuiltinRulesFS.ReadFile("rules/" + e.Name())
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(rulesDir, e.Name()), raw, 0o600); err != nil {
			return nil, err
		}
	}

	// Materialize custom ast-grep rules.
	customIndex := make(map[string]types.CustomRule)
	for i, cr := range customRules {
		if cr.Rule.Kind != types.RuleKindAstGrep || len(cr.Rule.AstGrep) == 0 {
			continue
		}
		customIndex[cr.Rule.ID] = cr.Rule
		langs := cr.Rule.Languages
		if len(langs) == 0 {
			langs = []string{"go"}
		}
		for li, lang := range langs {
			sgDoc := map[string]any{
				"id":       cr.Rule.ID,
				"language": mapAstGrepLanguage(lang),
				"severity": cr.Rule.Severity,
				"message":  cr.Rule.Message,
			}
			// Support either a raw `rule` body or a full ast-grep config object containing
			// `rule` alongside optional `utils`, `constraints`, or `transform` blocks.
			if _, hasRule := cr.Rule.AstGrep["rule"]; hasRule {
				for k, v := range cr.Rule.AstGrep {
					switch k {
					case "id", "language", "severity", "message":
						// Keep authoritative top-level metadata from CustomRule.
					default:
						sgDoc[k] = v
					}
				}
			} else {
				sgDoc["rule"] = cr.Rule.AstGrep
			}
			if len(cr.Rule.Paths) > 0 {
				sgDoc["files"] = cr.Rule.Paths
			}
			if len(cr.Rule.ExcludePaths) > 0 {
				sgDoc["ignores"] = cr.Rule.ExcludePaths
			}
			raw, err := yaml.Marshal(sgDoc)
			if err != nil {
				return nil, err
			}
			fname := fmt.Sprintf("custom-%03d-%d-%s.yml", i, li, cr.Rule.ID)
			if err := os.WriteFile(filepath.Join(rulesDir, fname), raw, 0o600); err != nil {
				return nil, err
			}
		}
	}

	sgConfig := fmt.Sprintf("ruleDirs:\n  - %q\n", rulesDir)
	cfgPath := filepath.Join(tmpDir, "sgconfig.yml")
	if err := os.WriteFile(cfgPath, []byte(sgConfig), 0o600); err != nil {
		return nil, err
	}

	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Filter to languages handled by embedded or custom ast-grep rules.
	enabledLangs := map[string]bool{
		"go": true, "python": true,
		"typescript": true, "tsx": true,
		"javascript": true, "jsx": true,
	}
	for _, cr := range customRules {
		if cr.Rule.Kind != types.RuleKindAstGrep {
			continue
		}
		for _, l := range cr.Rule.Languages {
			enabledLangs[strings.ToLower(strings.TrimSpace(l))] = true
		}
	}
	var scanPaths []string
	for _, rel := range targetFiles {
		lang := DetectLanguage(rel)
		if enabledLangs[lang] || enabledLangs["*"] {
			scanPaths = append(scanPaths, rel)
		}
	}
	if len(scanPaths) == 0 {
		return nil, nil
	}

	const batchSize = 200
	var findings []types.Finding
	for start := 0; start < len(scanPaths); start += batchSize {
		end := min(start+batchSize, len(scanPaths))
		args := append([]string{"scan", "--config", cfgPath, "--json=compact", "--"}, scanPaths[start:end]...)
		cmd := exec.CommandContext(runCtx, binary, args...) // #nosec G204 -- invokes validated ast-grep binary with fixed scan subcommand and repo-relative paths
		cmd.Dir = repoRoot
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		if runErr != nil {
			// ast-grep exits 1 when findings are present and valid JSON is on stdout.
			if stdout.Len() == 0 {
				return nil, fmt.Errorf("ast-grep scan failed: %w (%s)", runErr, strings.TrimSpace(stderr.String()))
			}
		}
		rawOut := bytes.TrimSpace(stdout.Bytes())
		if len(rawOut) == 0 {
			continue
		}
		var matches []astGrepMatch
		if err := json.Unmarshal(rawOut, &matches); err != nil {
			return nil, fmt.Errorf("failed parsing ast-grep JSON: %w", err)
		}
		for _, m := range matches {
			rel := filepath.ToSlash(m.File)
			sev := strings.ToLower(strings.TrimSpace(m.Severity))
			if sev != types.SeverityError {
				sev = types.SeverityWarning
			}
			fixHint := ""
			family := ""
			if cr, ok := customIndex[m.RuleID]; ok {
				fixHint = cr.FixHint
				if cr.Judge != nil {
					family = cr.Judge.Family
				}
			}
			firstLine := strings.TrimSpace(strings.SplitN(m.Text, "\n", 2)[0])
			findings = append(findings, types.Finding{
				Rule:     m.RuleID,
				Family:   family,
				Severity: sev,
				File:     rel,
				Line:     m.Range.Start.Line + 1,
				Column:   m.Range.Start.Column + 1,
				Language: strings.ToLower(m.Language),
				Message:  m.Message,
				FixHint:  fixHint,
				Snippet:  firstLine,
				Engine:   types.RuleKindAstGrep,
			})
		}
	}
	return findings, nil
}

func mapAstGrepLanguage(lang string) string {
	switch strings.ToLower(lang) {
	case "typescript", "ts":
		return "TypeScript"
	case "tsx":
		return "Tsx"
	case "javascript", "js":
		return "JavaScript"
	case "jsx":
		return "Jsx"
	default:
		return strings.ToLower(lang)
	}
}
