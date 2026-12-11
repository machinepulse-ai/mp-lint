// Package redact implements client-side secret redaction with optional
// .gitleaks.toml allowlist compatibility before sending code snippets to
// external semantic judge APIs.
package redact

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Rule defines a named secret redaction pattern.
type Rule struct {
	ID      string
	Pattern *regexp.Regexp
	Group   int
}

// AuditEntry records one redaction occurrence without leaking the secret value.
type AuditEntry struct {
	Rule  string `json:"rule"`
	Field string `json:"field"`
	File  string `json:"file,omitempty"`
}

// Allowlist holds path and regex exemptions parsed from .gitleaks.toml.
type Allowlist struct {
	Paths   []*regexp.Regexp
	Regexes []*regexp.Regexp
}

const (
	karpoAPIKeyRuleID  = "karpo-api-key"                // #nosec G101 -- redaction rule identifier, not a credential
	karpoAPIKeyPattern = `\bsk-kp-[A-Za-z0-9_-]{16,}\b` // #nosec G101 -- secret redaction regex pattern, not a credential
)

var defaultRules = []Rule{
	{ID: "private-key-block", Pattern: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), Group: 0},
	{ID: karpoAPIKeyRuleID, Pattern: regexp.MustCompile(karpoAPIKeyPattern), Group: 0},
	{ID: "openrouter-api-key", Pattern: regexp.MustCompile(`\bsk-or-v1-[A-Za-z0-9_-]{16,}\b`), Group: 0},
	{ID: "anthropic-api-key", Pattern: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{16,}\b`), Group: 0},
	{ID: "openai-api-key", Pattern: regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`), Group: 0},
	{ID: "github-pat", Pattern: regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`), Group: 0},
	{ID: "github-fine-grained-pat", Pattern: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`), Group: 0},
	{ID: "aws-access-key", Pattern: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), Group: 0},
	{ID: "slack-token", Pattern: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), Group: 0},
	{ID: "stripe-secret-key", Pattern: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b`), Group: 0},
	{ID: "jwt-token", Pattern: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`), Group: 0},
	{ID: "url-basic-auth", Pattern: regexp.MustCompile(`https?://[^/\s:@]+:([^/\s@]{6,})@`), Group: 1},
	{ID: "generic-secret-assignment", Pattern: regexp.MustCompile(`(?i)\b(?:api_?key|secret_?key|access_?token|auth_?token|client_?secret|private_?key|password|passwd)\b\s*[:=]\s*["']([^"'\s]{12,})["']`), Group: 1},
}

var tomlArrayStringRE = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|'([^']*)'`)

const gitleaksConfigFile = ".gitleaks.toml"

// LoadGitleaksAllowlist reads an optional .gitleaks.toml from dir if present.
// In judge execution, dir is the trusted user config directory (~/.config/mp-lint),
// never the untrusted repository root.
func LoadGitleaksAllowlist(dir string) *Allowlist {
	if dir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, gitleaksConfigFile)) // #nosec G304 -- reads trusted user-level .gitleaks.toml allowlist
	if err != nil {
		return nil
	}
	return ParseGitleaksAllowlist(string(raw))
}

// ParseGitleaksAllowlist extracts path and regex allowlist patterns from a .gitleaks.toml document.
func ParseGitleaksAllowlist(content string) *Allowlist {
	al := &Allowlist{}
	lines := strings.Split(content, "\n")
	inAllowlist := false
	inField := ""

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			lower := strings.ToLower(line)
			inAllowlist = strings.Contains(lower, "allowlist")
			inField = ""
			continue
		}
		if !inAllowlist {
			continue
		}
		if strings.HasPrefix(line, "paths") || strings.HasPrefix(line, "regexes") {
			if strings.HasPrefix(line, "paths") {
				inField = "paths"
			} else {
				inField = "regexes"
			}
		}
		if inField == "" {
			continue
		}
		for _, m := range tomlArrayStringRE.FindAllStringSubmatch(line, -1) {
			pat := m[1]
			if pat == "" {
				pat = m[2]
			} else {
				pat = strings.ReplaceAll(pat, `\\`, `\`)
			}
			if pat == "" {
				continue
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				continue
			}
			if inField == "paths" {
				al.Paths = append(al.Paths, re)
			} else {
				al.Regexes = append(al.Regexes, re)
			}
		}
		if strings.Contains(line, "]") {
			inField = ""
		}
	}
	return al
}

func (a *Allowlist) pathAllowed(path string) bool {
	if a == nil || path == "" {
		return false
	}
	norm := filepath.ToSlash(path)
	for _, re := range a.Paths {
		if re.MatchString(norm) {
			return true
		}
	}
	return false
}

func (a *Allowlist) valueAllowed(val string) bool {
	if a == nil || val == "" {
		return false
	}
	for _, re := range a.Regexes {
		if re.MatchString(val) {
			return true
		}
	}
	return false
}

// Text redacts secrets in a single text string and returns the redacted text, audit entries, and captured secret values.
func Text(input, file, field string, allowlist *Allowlist) (string, []AuditEntry, map[string]string) {
	if input == "" || allowlist.pathAllowed(file) {
		return input, nil, nil
	}
	out := input
	var audits []AuditEntry
	foundSecrets := make(map[string]string)

	for _, rule := range defaultRules {
		matches := rule.Pattern.FindAllStringSubmatchIndex(out, -1)
		if len(matches) == 0 {
			continue
		}
		// Replace from right to left to preserve offsets.
		var builder strings.Builder
		last := 0
		for _, idx := range matches {
			gStart, gEnd := idx[0], idx[1]
			if rule.Group > 0 && len(idx) >= (rule.Group+1)*2 && idx[rule.Group*2] >= 0 {
				gStart, gEnd = idx[rule.Group*2], idx[rule.Group*2+1]
			}
			secretVal := out[gStart:gEnd]
			if secretVal == "" || strings.HasPrefix(secretVal, "[REDACTED:") || allowlist.valueAllowed(secretVal) {
				continue
			}
			placeholder := fmt.Sprintf("[REDACTED:%s]", rule.ID)
			builder.WriteString(out[last:gStart])
			builder.WriteString(placeholder)
			last = gEnd
			foundSecrets[secretVal] = placeholder
			audits = append(audits, AuditEntry{Rule: rule.ID, Field: field, File: file})
		}
		if last > 0 {
			builder.WriteString(out[last:])
			out = builder.String()
		}
	}
	return out, audits, foundSecrets
}

// Fields redacts a map of named string fields for one file and cross-scrubs any secret
// discovered in one field (e.g., context) from all sibling fields (e.g., snippet/literal).
func Fields(file string, fields map[string]string, allowlist *Allowlist) (map[string]string, []AuditEntry) {
	res := make(map[string]string, len(fields))
	var audits []AuditEntry
	allSecrets := make(map[string]string)

	for k, v := range fields {
		redacted, a, secrets := Text(v, file, k, allowlist)
		res[k] = redacted
		audits = append(audits, a...)
		for sv, ph := range secrets {
			allSecrets[sv] = ph
		}
	}
	if len(allSecrets) > 0 && !allowlist.pathAllowed(file) {
		for k, v := range res {
			updated := v
			for sv, ph := range allSecrets {
				if strings.Contains(updated, sv) {
					updated = strings.ReplaceAll(updated, sv, ph)
					audits = append(audits, AuditEntry{Rule: "cross-field-scrub", Field: k, File: file})
				}
			}
			res[k] = updated
		}
	}
	return res, audits
}
