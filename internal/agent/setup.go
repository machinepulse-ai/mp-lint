// Package agent provides one-click idempotent Skill and Lifecycle Hook
// installation/removal plus fast PostToolUse/Stop hook execution for
// Claude Code, Codex, and Antigravity (AGY).
package agent

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	mplint "github.com/machinepulse-ai/mp-lint"
	"github.com/machinepulse-ai/mp-lint/internal/config"
)

const (
	AgentClaude = "claude"
	AgentCodex  = "codex"
	AgentAGY    = "agy"
	AgentAll    = "all"

	ScopeProject = "project"
	ScopeUser    = "user"

	ManagedMarker = "mp-lint hook run"
	AGYHookName   = "mp-lint"

	ClaudeMatcher = "Edit|Write|MultiEdit"
	CodexMatcher  = "apply_patch|Write|Edit"
	AGYMatcher    = "edit_file|write_file"
)

// SetupOptions controls `mp-lint setup` / `mp-lint hook install`.
type SetupOptions struct {
	Agent         string
	Scope         string
	Root          string
	Home          string
	CLIBin        string
	InstallSkills bool
	InstallHooks  bool
	BlockOnError  bool
	Strict        bool
	TimeoutSec    int
	Uninstall     bool
}

// ActionRecord records one file or config updated by Setup.
type ActionRecord struct {
	Agent  string `json:"agent"`
	Kind   string `json:"kind"` // "skill" or "hook"
	Path   string `json:"path"`
	Action string `json:"action"` // "installed", "updated", "uninstalled", "unchanged"
}

// SetupResult summarizes all installed/removed skills and hooks across agents.
type SetupResult struct {
	Agent     string         `json:"agent"`
	Scope     string         `json:"scope"`
	Uninstall bool           `json:"uninstall"`
	Actions   []ActionRecord `json:"actions"`
}

// RunSetup installs or uninstalls Skills and Hooks for Claude Code, Codex, and/or Antigravity (AGY).
func RunSetup(opts SetupOptions) (*SetupResult, error) {
	agentName := strings.ToLower(strings.TrimSpace(opts.Agent))
	if agentName == "" {
		agentName = AgentAll
	}
	if agentName != AgentAll && agentName != AgentClaude && agentName != AgentCodex && agentName != AgentAGY {
		return nil, fmt.Errorf("unsupported --agent %q; expected claude, codex, agy, or all", opts.Agent)
	}
	scope := strings.ToLower(strings.TrimSpace(opts.Scope))
	if scope == "" {
		scope = ScopeUser
	}
	if scope != ScopeUser && scope != ScopeProject {
		return nil, fmt.Errorf("unsupported --scope %q; expected user or project", opts.Scope)
	}
	home := opts.Home
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return nil, err
		}
	}
	root := opts.Root
	if root == "" {
		root, _ = os.Getwd()
	}
	cliBin := strings.TrimSpace(opts.CLIBin)
	if cliBin == "" {
		cliBin = "mp-lint"
	}
	timeout := opts.TimeoutSec
	if timeout <= 0 {
		timeout = 15
	}

	targets := []string{agentName}
	if agentName == AgentAll {
		targets = []string{AgentClaude, AgentCodex, AgentAGY}
	}

	res := &SetupResult{
		Agent:     agentName,
		Scope:     scope,
		Uninstall: opts.Uninstall,
	}

	for _, target := range targets {
		if opts.InstallSkills {
			skillDirs := skillTargetDirs(target, scope, root, home)
			base := home
			if scope == ScopeProject {
				base = root
			}
			for _, dir := range skillDirs {
				rec, err := syncEmbeddedSkill(target, scope, base, dir, opts.Uninstall)
				if err != nil {
					return nil, err
				}
				res.Actions = append(res.Actions, rec)
			}
		}
		if opts.InstallHooks {
			rec, err := syncAgentHook(target, scope, root, home, cliBin, timeout, opts.BlockOnError, opts.Strict, opts.Uninstall)
			if err != nil {
				return nil, err
			}
			res.Actions = append(res.Actions, rec)
		}
	}
	return res, nil
}

func skillTargetDirs(target, scope, root, home string) []string {
	if scope == ScopeProject {
		switch target {
		case AgentClaude:
			return []string{filepath.Join(root, ".claude", "skills", "mp-lint")}
		case AgentCodex:
			return []string{filepath.Join(root, ".codex", "skills", "mp-lint")}
		case AgentAGY:
			return []string{filepath.Join(root, ".agents", "skills", "mp-lint")}
		}
	}
	switch target {
	case AgentClaude:
		return []string{filepath.Join(home, ".claude", "skills", "mp-lint")}
	case AgentCodex:
		return []string{filepath.Join(home, ".codex", "skills", "mp-lint")}
	case AgentAGY:
		// Install in both ~/.agents/skills/mp-lint and ~/.gemini/config/skills/mp-lint for AGY discovery.
		return []string{
			filepath.Join(home, ".agents", "skills", "mp-lint"),
			filepath.Join(home, ".gemini", "config", "skills", "mp-lint"),
		}
	}
	return nil
}

func ensureNoSymlinkPath(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to traverse or modify symlink %s", path)
	}
	return nil
}

// ensureNoSymlinkUnderBase rejects any symlink component strictly below baseDir up to targetPath.
// This prevents untrusted repositories under --scope project from redirecting writes or removals
// outside the repository via pre-existing symlinks (e.g., .codex/skills/mp-lint -> ~/.ssh).
func ensureNoSymlinkUnderBase(baseDir, targetPath string) error {
	rel, err := filepath.Rel(baseDir, targetPath)
	if err != nil {
		return fmt.Errorf("invalid target path %s relative to %s: %w", targetPath, baseDir, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("refusing target path %s outside base %s", targetPath, baseDir)
	}
	if rel == "." || rel == "" {
		return nil
	}
	cur := baseDir
	for _, part := range strings.Split(filepath.Clean(rel), string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return nil
			}
			return lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to traverse or modify symlink %s", cur)
		}
	}
	return nil
}

func syncEmbeddedSkill(agentName, scope, baseDir, destDir string, uninstall bool) (ActionRecord, error) {
	if scope == ScopeProject {
		if err := ensureNoSymlinkUnderBase(baseDir, destDir); err != nil {
			return ActionRecord{}, err
		}
	} else {
		if err := ensureNoSymlinkPath(destDir); err != nil {
			return ActionRecord{}, err
		}
	}

	if uninstall {
		fi, err := os.Lstat(destDir)
		if err != nil {
			if os.IsNotExist(err) {
				return ActionRecord{Agent: agentName, Kind: "skill", Path: destDir, Action: "unchanged"}, nil
			}
			return ActionRecord{}, fmt.Errorf("failed inspecting skill dir %s: %w", destDir, err)
		}
		if !fi.IsDir() {
			return ActionRecord{Agent: agentName, Kind: "skill", Path: destDir, Action: "unchanged"}, nil
		}

		var managedFiles []string
		var managedDirs []string
		walkErr := fs.WalkDir(mplint.SkillsFS, "skills/mp-lint", func(path string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			rel := strings.TrimPrefix(strings.TrimPrefix(path, "skills/mp-lint"), "/")
			if rel == "" {
				return nil
			}
			targetPath := filepath.Join(destDir, filepath.FromSlash(rel))
			if d.IsDir() {
				managedDirs = append(managedDirs, targetPath)
			} else {
				managedFiles = append(managedFiles, targetPath)
			}
			return nil
		})
		if walkErr != nil {
			return ActionRecord{}, fmt.Errorf("failed enumerating embedded skill files: %w", walkErr)
		}

		removedAny := false
		for _, targetPath := range managedFiles {
			if scope == ScopeProject {
				if serr := ensureNoSymlinkUnderBase(baseDir, targetPath); serr != nil {
					return ActionRecord{}, serr
				}
			} else if serr := ensureNoSymlinkUnderBase(destDir, targetPath); serr != nil {
				return ActionRecord{}, serr
			}
			tfi, lerr := os.Lstat(targetPath)
			if lerr != nil {
				if os.IsNotExist(lerr) {
					continue
				}
				return ActionRecord{}, fmt.Errorf("failed inspecting managed skill file %s: %w", targetPath, lerr)
			}
			if tfi.IsDir() {
				continue
			}
			if rerr := os.Remove(targetPath); rerr != nil && !os.IsNotExist(rerr) {
				return ActionRecord{}, fmt.Errorf("failed removing managed skill file %s: %w", targetPath, rerr)
			}
			removedAny = true
		}

		if !removedAny {
			return ActionRecord{Agent: agentName, Kind: "skill", Path: destDir, Action: "unchanged"}, nil
		}

		// Prune managed subdirectories (deepest-first) and destDir only if completely empty.
		// os.Remove refuses non-empty directories, preserving any user-created files.
		for i := len(managedDirs) - 1; i >= 0; i-- {
			_ = os.Remove(managedDirs[i])
		}
		_ = os.Remove(destDir)
		return ActionRecord{Agent: agentName, Kind: "skill", Path: destDir, Action: "uninstalled"}, nil
	}

	_, existedErr := os.Lstat(filepath.Join(destDir, "SKILL.md"))
	existed := existedErr == nil

	err := fs.WalkDir(mplint.SkillsFS, "skills/mp-lint", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(path, "skills/mp-lint")
		rel = strings.TrimPrefix(rel, "/")
		targetPath := destDir
		if rel != "" {
			targetPath = filepath.Join(destDir, filepath.FromSlash(rel))
		}
		if scope == ScopeProject {
			if serr := ensureNoSymlinkUnderBase(baseDir, targetPath); serr != nil {
				return serr
			}
		} else if serr := ensureNoSymlinkUnderBase(destDir, targetPath); serr != nil {
			return serr
		}
		if d.IsDir() {
			return os.MkdirAll(targetPath, 0o750)
		}
		raw, err := mplint.SkillsFS.ReadFile(path)
		if err != nil {
			return err
		}
		return config.AtomicWriteFile(targetPath, raw, 0o644)
	})
	if err != nil {
		return ActionRecord{}, fmt.Errorf("failed writing embedded skill to %s: %w", destDir, err)
	}
	action := "installed"
	if existed {
		action = "updated"
	}
	return ActionRecord{Agent: agentName, Kind: "skill", Path: destDir, Action: action}, nil
}

func syncAgentHook(target, scope, root, home, cliBin string, timeout int, blockOnError, strict, uninstall bool) (ActionRecord, error) {
	base := home
	if scope == ScopeProject {
		base = root
	}
	var cfgPath string
	switch target {
	case AgentClaude:
		cfgPath = filepath.Join(base, ".claude", "settings.json")
	case AgentCodex:
		cfgPath = filepath.Join(base, ".codex", "hooks.json")
	case AgentAGY:
		if scope == ScopeProject {
			cfgPath = filepath.Join(root, ".agents", "hooks.json")
		} else {
			cfgPath = filepath.Join(home, ".gemini", "config", "hooks.json")
		}
	default:
		return ActionRecord{}, fmt.Errorf("unsupported hook target %q", target)
	}
	if scope == ScopeProject {
		if err := ensureNoSymlinkUnderBase(root, cfgPath); err != nil {
			return ActionRecord{}, err
		}
	}
	switch target {
	case AgentClaude:
		postCmd := buildHookCommand(cliBin, AgentClaude, blockOnError, strict)
		preCmd := buildPrePushHookCommand(cliBin, AgentClaude, blockOnError, strict)
		return upsertClaudeCodexHook(target, cfgPath, ClaudeMatcher, postCmd, ClaudePrePushMatcher, preCmd, timeout, uninstall)
	case AgentCodex:
		postCmd := buildHookCommand(cliBin, AgentCodex, blockOnError, strict)
		preCmd := buildPrePushHookCommand(cliBin, AgentCodex, blockOnError, strict)
		return upsertClaudeCodexHook(target, cfgPath, CodexMatcher, postCmd, CodexPrePushMatcher, preCmd, timeout, uninstall)
	case AgentAGY:
		return upsertAGYHook(cfgPath, cliBin, timeout, blockOnError, strict, uninstall)
	default:
		return ActionRecord{}, fmt.Errorf("unsupported hook target %q", target)
	}
}

func shellQuoteArg(arg string) string {
	if arg == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		isSafe := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '/' || c == ':' || c == '@' || c == '+'
		if !isSafe {
			safe = false
			break
		}
	}
	if safe {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

func formatShellCommand(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = shellQuoteArg(a)
	}
	return strings.Join(quoted, " ")
}

func buildHookCommand(cliBin, agentName string, blockOnError, strict bool) string {
	parts := []string{cliBin, "hook", "run", "--agent", agentName, "--format", "agent-md"}
	if !blockOnError {
		parts = append(parts, "--no-block-on-error")
	}
	if strict {
		parts = append(parts, "--strict")
	}
	return formatShellCommand(parts)
}

func hookConfigFilePerm(cfgPath string) (os.FileMode, error) {
	fi, err := os.Lstat(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return config.PrivateFilePerm, nil
		}
		return 0, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		targetInfo, serr := os.Stat(cfgPath)
		if serr != nil {
			if os.IsNotExist(serr) {
				return config.PrivateFilePerm, nil
			}
			return 0, serr
		}
		return targetInfo.Mode().Perm(), nil
	}
	return fi.Mode().Perm(), nil
}

func upsertClaudeCodexHook(agentName, cfgPath, postMatcher, postCommand, preMatcher, preCommand string, timeout int, uninstall bool) (ActionRecord, error) {
	perm, err := hookConfigFilePerm(cfgPath)
	if err != nil {
		return ActionRecord{}, fmt.Errorf("failed inspecting %s: %w", cfgPath, err)
	}
	doc := make(map[string]any)
	if raw, err := os.ReadFile(cfgPath); err == nil { // #nosec G304 -- user/project agent hook settings path
		if err := json.Unmarshal(raw, &doc); err != nil {
			return ActionRecord{}, fmt.Errorf("invalid JSON in %s: %w", cfgPath, err)
		}
	} else if !os.IsNotExist(err) {
		return ActionRecord{}, fmt.Errorf("failed reading %s: %w", cfgPath, err)
	}
	hooksMap, _ := doc["hooks"].(map[string]any)
	if hooksMap == nil {
		hooksMap = make(map[string]any)
	}

	postEntries, _ := hooksMap[eventPostToolUse].([]any)
	var keptPost []any
	removed := 0
	for _, entry := range postEntries {
		cleaned, keep, n := stripManagedHooksFromEntry(entry)
		removed += n
		if keep {
			keptPost = append(keptPost, cleaned)
		}
	}

	preEntries, _ := hooksMap[eventPreToolUse].([]any)
	var keptPre []any
	for _, entry := range preEntries {
		cleaned, keep, n := stripManagedHooksFromEntry(entry)
		removed += n
		if keep {
			keptPre = append(keptPre, cleaned)
		}
	}

	if uninstall {
		if removed == 0 {
			return ActionRecord{Agent: agentName, Kind: "hook", Path: cfgPath, Action: "unchanged"}, nil
		}
		if len(keptPost) > 0 {
			hooksMap[eventPostToolUse] = keptPost
		} else {
			delete(hooksMap, eventPostToolUse)
		}
		if len(keptPre) > 0 {
			hooksMap[eventPreToolUse] = keptPre
		} else {
			delete(hooksMap, eventPreToolUse)
		}
		if len(hooksMap) > 0 {
			doc["hooks"] = hooksMap
		} else {
			delete(doc, "hooks")
		}
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return ActionRecord{}, err
		}
		if err := config.AtomicWriteFile(cfgPath, append(raw, '\n'), perm); err != nil {
			return ActionRecord{}, err
		}
		return ActionRecord{Agent: agentName, Kind: "hook", Path: cfgPath, Action: "uninstalled"}, nil
	}

	prePushTimeout := timeout
	if prePushTimeout < DefaultPrePushTimeoutSec {
		prePushTimeout = DefaultPrePushTimeoutSec
	}

	managedPost := buildHookMatcherGroup(postMatcher, postCommand, timeout)
	managedPre := buildHookMatcherGroup(preMatcher, preCommand, prePushTimeout)
	keptPost = append(keptPost, managedPost)
	keptPre = append(keptPre, managedPre)
	hooksMap[eventPostToolUse] = keptPost
	hooksMap[eventPreToolUse] = keptPre
	doc["hooks"] = hooksMap
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return ActionRecord{}, err
	}
	if err := config.AtomicWriteFile(cfgPath, append(raw, '\n'), perm); err != nil {
		return ActionRecord{}, err
	}
	action := "installed"
	if removed > 0 {
		action = "updated"
	}
	return ActionRecord{Agent: agentName, Kind: "hook", Path: cfgPath, Action: action}, nil
}

func buildHookMatcherGroup(matcher, command string, timeout int) map[string]any {
	return map[string]any{
		hookFieldMatcher: matcher,
		hookFieldHooks: []map[string]any{
			{
				hookFieldType:    hookFieldCommand,
				hookFieldCommand: command,
				hookFieldTimeout: timeout,
			},
		},
	}
}

func isManagedHookItem(item any) bool {
	im, ok := item.(map[string]any)
	if !ok {
		return false
	}
	cmd, _ := im[hookFieldCommand].(string)
	return strings.Contains(cmd, ManagedMarker) ||
		strings.Contains(cmd, PrePushMarker) ||
		(strings.Contains(cmd, AGYHookName) && (strings.Contains(cmd, hookRunSubcmd) || strings.Contains(cmd, hookPrePushSubcmd)))
}

// stripManagedHooksFromEntry removes only mp-lint-managed commands from a matcher entry's
// "hooks" array, keeping any sibling user hooks in the same matcher group intact.
func stripManagedHooksFromEntry(entry any) (cleaned any, keep bool, removed int) {
	m, ok := entry.(map[string]any)
	if !ok {
		return entry, true, 0
	}
	inner, ok := m["hooks"].([]any)
	if !ok {
		return entry, true, 0
	}
	var remaining []any
	for _, item := range inner {
		if isManagedHookItem(item) {
			removed++
			continue
		}
		remaining = append(remaining, item)
	}
	if removed == 0 {
		return entry, true, 0
	}
	if len(remaining) == 0 {
		return nil, false, removed
	}
	clone := make(map[string]any, len(m))
	for k, v := range m {
		clone[k] = v
	}
	clone["hooks"] = remaining
	return clone, true, removed
}

// upsertAGYHook manages the top-level "mp-lint" entry in Antigravity's hooks.json
// following AGY's official lifecycle contract (PostToolUse records findings + outputs {},
// Stop re-checks edited files once when continuationActive is false).
func upsertAGYHook(cfgPath, cliBin string, timeout int, blockOnError, strict, uninstall bool) (ActionRecord, error) {
	perm, err := hookConfigFilePerm(cfgPath)
	if err != nil {
		return ActionRecord{}, fmt.Errorf("failed inspecting %s: %w", cfgPath, err)
	}
	doc := make(map[string]any)
	if raw, err := os.ReadFile(cfgPath); err == nil { // #nosec G304 -- user/project agent hook settings path
		if err := json.Unmarshal(raw, &doc); err != nil {
			return ActionRecord{}, fmt.Errorf("invalid JSON in %s: %w", cfgPath, err)
		}
	} else if !os.IsNotExist(err) {
		return ActionRecord{}, fmt.Errorf("failed reading %s: %w", cfgPath, err)
	}
	_, existed := doc[AGYHookName]
	if uninstall {
		if !existed {
			return ActionRecord{Agent: AgentAGY, Kind: "hook", Path: cfgPath, Action: "unchanged"}, nil
		}
		delete(doc, AGYHookName)
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return ActionRecord{}, err
		}
		if err := config.AtomicWriteFile(cfgPath, append(raw, '\n'), perm); err != nil {
			return ActionRecord{}, err
		}
		return ActionRecord{Agent: AgentAGY, Kind: "hook", Path: cfgPath, Action: "uninstalled"}, nil
	}

	postCmd := buildHookCommand(cliBin, AgentAGY, blockOnError, strict)
	prePushCmd := buildPrePushHookCommand(cliBin, AgentAGY, blockOnError, strict)
	prePushTimeout := timeout
	if prePushTimeout < DefaultPrePushTimeoutSec {
		prePushTimeout = DefaultPrePushTimeoutSec
	}
	stopParts := []string{cliBin, "hook", "stop", "--agent", AgentAGY}
	if !blockOnError {
		stopParts = append(stopParts, "--no-block-on-error")
	}
	if strict {
		stopParts = append(stopParts, "--strict")
	}
	stopCmd := formatShellCommand(stopParts)

	doc[AGYHookName] = map[string]any{
		"enabled": true,
		eventPreToolUse: []map[string]any{
			buildHookMatcherGroup(AGYPrePushMatcher, prePushCmd, prePushTimeout),
		},
		eventPostToolUse: []map[string]any{
			buildHookMatcherGroup(AGYMatcher, postCmd, timeout),
		},
		"Stop": []map[string]any{
			{
				hookFieldType:    hookFieldCommand,
				hookFieldCommand: stopCmd,
				hookFieldTimeout: timeout,
			},
		},
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return ActionRecord{}, err
	}
	if err := config.AtomicWriteFile(cfgPath, append(raw, '\n'), perm); err != nil {
		return ActionRecord{}, err
	}
	action := "installed"
	if existed {
		action = "updated"
	}
	return ActionRecord{Agent: AgentAGY, Kind: "hook", Path: cfgPath, Action: action}, nil
}
