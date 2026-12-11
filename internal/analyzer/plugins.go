package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

var pluginRuleIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

const (
	// DefaultPluginTimeout bounds execution time per external checker plugin.
	DefaultPluginTimeout = 120 * time.Second
	// MaxPluginOutputBytes limits stdout/stderr buffered from a single plugin process.
	MaxPluginOutputBytes = 16 * 1024 * 1024
)

// ParsePluginSpec tokenizes a trusted plugin command string without invoking a shell.
// Supports quoted arguments (single or double quotes) and leading ~/ expansion.
func ParsePluginSpec(spec string) ([]string, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, fmt.Errorf("empty plugin specification")
	}
	var argv []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	tokenStarted := false

	for _, r := range trimmed {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			tokenStarted = true
			continue
		}
		if r == '\\' && !inSingle {
			escaped = true
			continue
		}
		if r == '\'' && !inDouble {
			inSingle = !inSingle
			tokenStarted = true
			continue
		}
		if r == '"' && !inSingle {
			inDouble = !inDouble
			tokenStarted = true
			continue
		}
		if unicode.IsSpace(r) && !inSingle && !inDouble {
			if tokenStarted {
				argv = append(argv, config.ExpandHome(cur.String()))
				cur.Reset()
				tokenStarted = false
			}
			continue
		}
		cur.WriteRune(r)
		tokenStarted = true
	}
	if inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote in plugin spec %q", spec)
	}
	if escaped {
		return nil, fmt.Errorf("dangling escape in plugin spec %q", spec)
	}
	if tokenStarted {
		argv = append(argv, config.ExpandHome(cur.String()))
	}
	if len(argv) == 0 {
		return nil, fmt.Errorf("empty plugin specification")
	}
	return argv, nil
}

// PluginRunOutcome aggregates normalized findings, declared rule IDs, and fail-closed errors
// produced by all configured external checker plugins.
type PluginRunOutcome struct {
	RegularFindings      []types.Finding
	SelfFilteredFindings []types.Finding
	DeclaredRules        []string
	PluginsUsed          []string
	Errors               []string
}

// RunPlugins invokes trusted external checker plugins conforming to mp-lint-plugin/1.
// Any process crash, timeout, or schema violation is recorded fail-closed in Outcome.Errors.
func RunPlugins(ctx context.Context, specs []string, repoRoot string, req types.PluginRequest, timeout time.Duration) PluginRunOutcome {
	var outcome PluginRunOutcome
	if len(specs) == 0 {
		return outcome
	}
	if timeout <= 0 {
		timeout = DefaultPluginTimeout
	}
	req.SchemaVersion = 1
	reqBytes, err := json.Marshal(req)
	if err != nil {
		outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin request marshal error: %v", err))
		return outcome
	}

	seenRules := make(map[string]bool)
	addDeclared := func(ruleID string) {
		r := strings.TrimSpace(ruleID)
		if r != "" && !seenRules[r] {
			seenRules[r] = true
			outcome.DeclaredRules = append(outcome.DeclaredRules, r)
		}
	}

	canonRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		canonRoot = filepath.Clean(repoRoot)
	}

	for _, rawSpec := range specs {
		argv, parseErr := ParsePluginSpec(rawSpec)
		if parseErr != nil {
			outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %q: %v", rawSpec, parseErr))
			continue
		}
		pluginLabel := filepath.Base(argv[len(argv)-1])
		runCtx, cancel := context.WithTimeout(ctx, timeout)
		cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...) // #nosec G204 -- invokes explicitly trusted CLI/user-configured plugin argv without shell
		cmd.Dir = repoRoot
		cmd.Stdin = bytes.NewReader(reqBytes)
		var stdout, stderr limitedBuffer
		stdout.limit = MaxPluginOutputBytes
		stderr.limit = 64 * 1024
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		runErr := cmd.Run()
		cancel()
		if stdout.exceeded {
			outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s exceeded %d byte stdout limit", pluginLabel, MaxPluginOutputBytes))
			continue
		}
		if runErr != nil {
			msg := strings.TrimSpace(stderr.String())
			if len(msg) > 400 {
				msg = msg[:400]
			}
			if msg != "" {
				outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s failed: %v (%s)", pluginLabel, runErr, msg))
			} else {
				outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s failed: %v", pluginLabel, runErr))
			}
			continue
		}

		rawOut := bytes.TrimSpace(stdout.Bytes())
		if len(rawOut) == 0 {
			outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s produced empty output (expected mp-lint-plugin/1 JSON)", pluginLabel))
			continue
		}
		var resp types.PluginResponse
		if err := json.Unmarshal(rawOut, &resp); err != nil {
			outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s emitted invalid JSON: %v", pluginLabel, err))
			continue
		}
		if resp.SchemaVersion != 1 {
			outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s returned unsupported schema_version %d (expected 1)", pluginLabel, resp.SchemaVersion))
			continue
		}
		name := strings.TrimSpace(resp.Plugin)
		if name == "" {
			outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s response missing required non-empty 'plugin' name", pluginLabel))
			continue
		}
		if resp.Findings == nil {
			outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s response missing required 'findings' array", name))
			continue
		}
		outcome.PluginsUsed = append(outcome.PluginsUsed, name)

		for _, dr := range resp.DeclaredRules {
			trimmedDR := strings.TrimSpace(dr)
			if !pluginRuleIDRE.MatchString(trimmedDR) {
				outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s declared invalid rule ID %q", name, dr))
				continue
			}
			addDeclared(trimmedDR)
		}
		for _, pe := range resp.Errors {
			if s := strings.TrimSpace(pe); s != "" {
				outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s: %s", name, s))
			}
		}

		for idx, f := range resp.Findings {
			rule := strings.TrimSpace(f.Rule)
			if !pluginRuleIDRE.MatchString(rule) {
				outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s finding[%d] has invalid or missing rule ID %q", name, idx, f.Rule))
				continue
			}
			if strings.TrimSpace(f.Message) == "" {
				outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s finding[%d] (%s) missing required message", name, idx, rule))
				continue
			}
			sev := strings.ToLower(strings.TrimSpace(f.Severity))
			if sev != types.SeverityError && sev != types.SeverityWarning {
				outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s finding[%d] (%s) has invalid severity %q (expected error or warning)", name, idx, rule, f.Severity))
				continue
			}
			if f.Line < 1 {
				outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s finding[%d] (%s) has invalid line %d (must be >= 1)", name, idx, rule, f.Line))
				continue
			}
			normRel, ok := normalizePluginFindingPath(repoRoot, canonRoot, f.File)
			if !ok {
				outcome.Errors = append(outcome.Errors, fmt.Sprintf("plugin %s finding[%d] (%s) has invalid or out-of-root file path %q", name, idx, rule, f.File))
				continue
			}
			f.Rule = rule
			f.File = normRel
			f.Severity = sev
			if f.Language == "" {
				f.Language = DetectLanguage(normRel)
			}
			if f.Engine == "" {
				f.Engine = "plugin:" + name
			}
			addDeclared(rule)
			if resp.SelfFiltered {
				outcome.SelfFilteredFindings = append(outcome.SelfFilteredFindings, f)
			} else {
				outcome.RegularFindings = append(outcome.RegularFindings, f)
			}
		}
	}
	return outcome
}

func normalizePluginFindingPath(repoRoot, canonRoot, rawPath string) (string, bool) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "", false
	}
	if filepath.IsAbs(p) {
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			rel, err = filepath.Rel(canonRoot, p)
			if err != nil {
				return "", false
			}
		}
		p = rel
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || clean == "" || strings.HasPrefix(clean, "../") || clean == ".." || filepath.IsAbs(clean) {
		return "", false
	}
	return clean, true
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.limit > 0 && l.buf.Len()+len(p) > l.limit {
		l.exceeded = true
		rem := l.limit - l.buf.Len()
		if rem > 0 {
			_, _ = l.buf.Write(p[:rem])
		}
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) Bytes() []byte  { return l.buf.Bytes() }
func (l *limitedBuffer) String() string { return l.buf.String() }
