package analyzer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/machinepulse-ai/mp-lint/internal/types"
)

// Options controls a single Engine.Run / RunDetailed invocation.
type Options struct {
	Root               string
	BaseRef            string
	Mode               string
	Files              []string
	All                bool
	Fast               bool
	AstGrepBin         string
	RequireAstGrep     bool
	ExtraRuleDirs      []string
	Plugins            []string
	KnownExternalRules []string
	Policy             *types.Policy
	AddedLines         map[string]map[int]bool
}

// RunResult captures deterministic findings plus metadata from ast-grep and external plugins.
type RunResult struct {
	Findings       []types.Finding
	AstGrepUsed    bool
	AstGrepVersion string
	CustomRules    []CompiledCustomRule
	PluginsUsed    []string
	PluginErrors   []string
}

// BuiltinRuleCatalog returns all built-in Go analyzer rules.
func BuiltinRuleCatalog() []types.RuleMeta {
	return []types.RuleMeta{
		{ID: "test-empty-body", Kind: types.RuleKindBuiltin, Severity: types.SeverityError, Languages: []string{"go", "python", "typescript", "javascript"}, Family: "ai-test-slop", Source: "builtin:ai_quality", Message: "Empty or assertion-free test function."},
		{ID: "test-tautological-assertion", Kind: types.RuleKindBuiltin, Severity: types.SeverityError, Languages: []string{"go", "python", "typescript", "javascript"}, Family: "ai-test-slop", Source: "builtin:ai_quality", Message: "Tautological assertion (e.g. assert True, x == x)."},
		{ID: "test-sleepy-wait", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"go", "python", "typescript", "javascript"}, Family: "ai-test-slop", Source: "builtin:ai_quality", Message: "Hardcoded positive sleep inside a test."},
		{ID: "test-conditional-logic", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"go"}, Family: "ai-test-slop", Source: "builtin:ai_quality", Message: "Silent conditional early return in test body."},
		{ID: "hollow-stub-body", Kind: types.RuleKindBuiltin, Severity: types.SeverityError, Languages: []string{"go", "python", "typescript", "javascript"}, Family: "hollow-implementation", Source: "builtin:ai_quality", Message: "Hollow production stub (pass / NotImplementedError / TODO panic)."},
		{ID: "failure-as-success", Kind: types.RuleKindBuiltin, Severity: types.SeverityError, Languages: []string{"go", "python", "typescript", "javascript"}, Family: "error-handling", Source: "builtin:ai_quality", Message: "Error/catch handler returning fake success (true / nil / ok:true)."},
		{ID: "go-return-nil-on-error", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"go"}, Family: "error-handling", Source: "builtin:ai_quality", Message: "Returning nil error inside an `if err != nil` branch of an error-returning function."},
		{ID: "go-errorf-without-wrap", Kind: types.RuleKindBuiltin, Severity: types.SeverityError, Languages: []string{"go"}, Family: "error-handling", Source: "builtin:ai_quality", Message: "fmt.Errorf formats an error argument without %w, breaking errors.Is/errors.As unwrapping."},
		{ID: "unknown-lint-directive", Kind: types.RuleKindBuiltin, Severity: types.SeverityError, Languages: []string{"*"}, Family: "hollow-implementation", Source: "builtin:directives", Message: "Misspelled, unregistered, or reason-less lint suppression directive."},
		{ID: "large-linear-function", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"go", "python"}, Source: "builtin:ai_quality", Message: "Oversized linear function exceeding configured line limit."},
		{ID: "layer-import-boundary", Kind: types.RuleKindBuiltin, Severity: types.SeverityError, Languages: []string{"go", "python", "typescript", "javascript"}, Source: "builtin:boundaries", Message: "Import violates declarative architecture layer boundary."},
		{ID: "hallucinated-import", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"python", "typescript", "javascript"}, Source: "builtin:imports", Message: "Third-party import not declared in repository dependency manifest."},
		{ID: "go-mod-local-replace", Kind: types.RuleKindBuiltin, Severity: types.SeverityError, Languages: []string{"gomod"}, Source: "builtin:engineering", Message: "go.mod contains a local filesystem replace directive."},
		{ID: "go-import-alias-case", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"go"}, Source: "builtin:engineering", Message: "Go import alias is not lowerCamelCase."},
		{ID: "go-test-strings-contains-chain", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"go"}, Family: "ai-test-slop", Source: "builtin:engineering", Message: "Test function stacks excessive strings.Contains checks."},
		{ID: "go-package-file-count", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"go"}, Source: "builtin:engineering", Message: "Go package directory exceeds configured non-test file count limit."},
		{ID: "literal-duplicates-constant", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"go"}, Source: "builtin:engineering", Message: "String literal duplicates an existing named constant in the same package."},
		{ID: "literal-repeated-in-change", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"go", "python", "typescript", "tsx", "javascript", "jsx"}, Source: "builtin:engineering", Message: "Non-trivial string literal repeated across added production lines."},
		{ID: "identifier-v2-beside-original", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"go"}, Source: "builtin:engineering", Message: "Versioned/legacy identifier declared alongside the original symbol in the same package."},
		{ID: "sql-table-primary-key", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"sql"}, Source: "builtin:engineering", Message: "CREATE TABLE statement defines no PRIMARY KEY."},
		{ID: "sql-table-timestamps", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"sql"}, Source: "builtin:engineering", Message: "CREATE TABLE statement lacks created_at / updated_at columns."},
		{ID: "sql-foreign-key", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"sql"}, Source: "builtin:engineering", Message: "SQL DDL defines a FOREIGN KEY / REFERENCES constraint."},
		{ID: "sql-business-check", Kind: types.RuleKindBuiltin, Severity: types.SeverityWarning, Languages: []string{"sql"}, Source: "builtin:engineering", Message: "SQL DDL defines a CHECK constraint."},
	}
}

// ListAllRules returns the merged list of built-in, embedded ast-grep, and custom rules.
func ListAllRules(repoRoot string, extraRuleDirs []string, pol *types.Policy) ([]types.RuleMeta, error) {
	metas := BuiltinRuleCatalog()
	metas = append(metas, BuiltinAstGrepRuleMetas()...)
	customs, err := LoadCustomRules(DiscoverCustomRuleDirs(repoRoot, extraRuleDirs))
	if err != nil {
		return nil, err
	}
	for _, cr := range customs {
		fam := ""
		if cr.Rule.Judge != nil {
			fam = cr.Rule.Judge.Family
		}
		langs := cr.Rule.Languages
		if len(langs) == 0 {
			langs = []string{"*"}
		}
		metas = append(metas, types.RuleMeta{
			ID:        cr.Rule.ID,
			Kind:      "custom-" + cr.Rule.Kind,
			Severity:  cr.Rule.Severity,
			Languages: langs,
			Family:    fam,
			Source:    cr.Rule.SourceFile,
			Message:   cr.Rule.Message,
			FixHint:   cr.Rule.FixHint,
		})
	}

	// Map judge families from policy.
	ruleToFam := buildRuleFamilyMap(pol)
	for i := range metas {
		if metas[i].Family == "" {
			if fam, ok := ruleToFam[metas[i].ID]; ok {
				metas[i].Family = fam
			}
		}
		if pol != nil {
			if g, ok := pol.GateOverrides[metas[i].ID]; ok {
				metas[i].Severity = g
			} else if metas[i].Family != "" {
				if g, ok := pol.GateOverrides[metas[i].Family]; ok {
					metas[i].Severity = g
				}
			}
		}
	}
	sort.Slice(metas, func(i, j int) bool { return metas[i].ID < metas[j].ID })
	return metas, nil
}

// Run executes deterministic analysis over target files and returns findings, ast-grep metadata, and custom rules.
func Run(ctx context.Context, opts Options) ([]types.Finding, bool, string, []CompiledCustomRule, error) {
	res, err := RunDetailed(ctx, opts)
	if err != nil {
		return nil, false, "", nil, err
	}
	return res.Findings, res.AstGrepUsed, res.AstGrepVersion, res.CustomRules, nil
}

// RunDetailed executes built-in analyzers, custom rules, optional ast-grep, and optional external checker plugins.
func RunDetailed(ctx context.Context, opts Options) (*RunResult, error) {
	customDirs := DiscoverCustomRuleDirs(opts.Root, opts.ExtraRuleDirs)
	customRules, err := LoadCustomRules(customDirs)
	if err != nil {
		return nil, err
	}

	boundaries, _, err := LoadBoundaries(opts.Root)
	if err != nil {
		return nil, err
	}

	knownRules := make(map[string]bool)
	for _, m := range BuiltinRuleCatalog() {
		knownRules[m.ID] = true
	}
	for _, m := range BuiltinAstGrepRuleMetas() {
		knownRules[m.ID] = true
	}
	for _, cr := range customRules {
		knownRules[cr.Rule.ID] = true
	}
	if opts.Policy != nil {
		for _, kr := range opts.Policy.KnownExternalRules {
			if s := strings.TrimSpace(kr); s != "" {
				knownRules[s] = true
			}
		}
	}
	for _, kr := range opts.KnownExternalRules {
		if s := strings.TrimSpace(kr); s != "" {
			knownRules[s] = true
		}
	}

	canonRoot, err := filepath.EvalSymlinks(opts.Root)
	if err != nil {
		canonRoot = filepath.Clean(opts.Root)
	}

	var validTargets []string
	var allSafeFiles []string
	for _, rel := range opts.Files {
		normRel := filepath.ToSlash(filepath.Clean(rel))
		if normRel == "." || strings.HasPrefix(normRel, "..") {
			continue
		}
		if !isSafeRepoPath(opts.Root, canonRoot, normRel) {
			continue
		}
		allSafeFiles = append(allSafeFiles, normRel)
		if DetectLanguage(normRel) != "" {
			validTargets = append(validTargets, normRel)
		}
	}

	// Execute trusted external checker plugins first so plugin-declared rules join knownRules
	// before ParseDirectives validates inline lint-exception comments.
	var pluginOut PluginRunOutcome
	if len(opts.Plugins) > 0 {
		mode := opts.Mode
		if mode == "" {
			if opts.All {
				mode = "all"
			} else if opts.BaseRef != "" {
				mode = "incremental"
			} else {
				mode = "files"
			}
		}
		addedMap := make(map[string][]int, len(opts.AddedLines))
		for f, lineSet := range opts.AddedLines {
			if lineSet == nil {
				addedMap[f] = nil
				continue
			}
			nums := make([]int, 0, len(lineSet))
			for ln := range lineSet {
				nums = append(nums, ln)
			}
			sort.Ints(nums)
			addedMap[f] = nums
		}
		pluginOut = RunPlugins(ctx, opts.Plugins, opts.Root, types.PluginRequest{
			SchemaVersion: 1,
			Root:          opts.Root,
			BaseRef:       opts.BaseRef,
			Mode:          mode,
			Files:         allSafeFiles,
			AddedLines:    addedMap,
		}, DefaultPluginTimeout)
		for _, dr := range pluginOut.DeclaredRules {
			knownRules[dr] = true
		}
	}

	importCat := BuildImportCatalog(opts.Root)
	maxFuncLines := 150
	if opts.Policy != nil && opts.Policy.RuleParams.LargeFunctionMaxLines > 0 {
		maxFuncLines = opts.Policy.RuleParams.LargeFunctionMaxLines
	}

	var mu sync.Mutex
	var allFindings []types.Finding
	fileExceptions := make(map[string][]ExceptionEntry)
	fileContents := make(map[string]string, len(validTargets))

	// Parallel native Go analyzers.
	workers := min(max(len(validTargets), 1), 8)
	ch := make(chan string, len(validTargets))
	for _, f := range validTargets {
		ch <- f
	}
	close(ch)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for rel := range ch {
				raw, rErr := readSafeRepoFile(opts.Root, canonRoot, rel)
				if rErr != nil {
					continue
				}
				content := string(raw)
				if IsGenerated(content) {
					continue
				}
				lang := DetectLanguage(rel)
				ex, dirFindings := ParseDirectives(rel, lang, content, knownRules)
				var local []types.Finding
				local = append(local, dirFindings...)
				local = append(local, AnalyzeAIQuality(rel, lang, content, maxFuncLines)...)
				local = append(local, AnalyzeEngineeringFile(rel, lang, content, opts.Policy)...)
				local = append(local, CheckBoundaries(boundaries, rel, lang, content)...)
				if !opts.Fast {
					local = append(local, CheckHallucinatedImports(importCat, rel, lang, content)...)
				}
				local = append(local, RunCustomRules(customRules, rel, lang, content)...)

				mu.Lock()
				fileExceptions[rel] = ex
				fileContents[rel] = content
				allFindings = append(allFindings, local...)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	// Cross-file / package-scoped universal engineering checks.
	if !opts.Fast && len(validTargets) > 0 {
		allFindings = append(allFindings, AnalyzeEngineeringBatch(opts.Root, canonRoot, validTargets, fileContents, opts.AddedLines, opts.Policy)...)
	}

	// Optional ast-grep pass.
	sgBin, sgVer := ResolveAstGrep(opts.AstGrepBin)
	sgUsed := false
	if sgBin == "" && opts.RequireAstGrep {
		return nil, fmt.Errorf("ast-grep binary not found (--require-ast-grep set); install ast-grep or unset --require-ast-grep")
	}
	if sgBin != "" && len(fileContents) > 0 {
		// Native analysis only caches readable files that passed IsGenerated.
		astGrepTargets := make([]string, 0, len(fileContents))
		for _, rel := range validTargets {
			if _, ok := fileContents[rel]; ok {
				astGrepTargets = append(astGrepTargets, rel)
			}
		}
		sgFindings, sgErr := RunAstGrep(ctx, sgBin, opts.Root, astGrepTargets, customRules, 0)
		if sgErr != nil {
			return nil, sgErr
		}
		sgUsed = true
		allFindings = append(allFindings, sgFindings...)
	}

	// Merge non-self-filtered plugin findings before line-level git diff filtering.
	allFindings = append(allFindings, pluginOut.RegularFindings...)

	// Filter to added lines when running incremental diff mode.
	if len(opts.AddedLines) > 0 {
		var filtered []types.Finding
		for _, f := range allFindings {
			lineSet, tracked := opts.AddedLines[f.File]
			if !tracked {
				continue
			}
			// nil lineSet means entire untracked new file.
			if lineSet == nil || lineSet[f.Line] {
				filtered = append(filtered, f)
			}
		}
		allFindings = filtered
	}

	// Merge self-filtered plugin findings (e.g., baseline-aware numeric-debt gates) after diff filtering,
	// ensuring inline lint-exception comments in referenced files are still parsed and honored.
	if len(pluginOut.SelfFilteredFindings) > 0 {
		for _, f := range pluginOut.SelfFilteredFindings {
			if _, ok := fileExceptions[f.File]; !ok {
				if raw, rErr := readSafeRepoFile(opts.Root, canonRoot, f.File); rErr == nil {
					ex, _ := ParseDirectives(f.File, DetectLanguage(f.File), string(raw), knownRules)
					fileExceptions[f.File] = ex
				}
			}
		}
		allFindings = append(allFindings, pluginOut.SelfFilteredFindings...)
	}

	// Assign families from policy & apply inline lint-exception comments + gate overrides.
	ruleToFam := buildRuleFamilyMap(opts.Policy)
	finalFindings := make([]types.Finding, 0)
	for i := range allFindings {
		f := allFindings[i]
		if f.Family == "" {
			if fam, ok := ruleToFam[f.Rule]; ok {
				f.Family = fam
			}
		}
		if exs := fileExceptions[f.File]; len(exs) > 0 {
			tmp := []types.Finding{f}
			ApplyExceptions(tmp, exs)
			f = tmp[0]
		}
		if (f.Rule == "ts-empty-catch" || f.Rule == "tsx-empty-catch") && IsTestFile(f.File) && f.Severity == types.SeverityError {
			f.Severity = types.SeverityWarning
		}
		if opts.Policy != nil {
			gate := ""
			if g, ok := opts.Policy.GateOverrides[f.Rule]; ok {
				gate = g
			} else if f.Family != "" {
				if g, ok := opts.Policy.GateOverrides[f.Family]; ok {
					gate = g
				}
			}
			if gate == types.GateOff {
				continue
			}
			if gate == types.GateError || gate == types.GateWarning {
				f.Severity = gate
			}
		}
		finalFindings = append(finalFindings, f)
	}

	sort.Slice(finalFindings, func(i, j int) bool {
		if finalFindings[i].File != finalFindings[j].File {
			return finalFindings[i].File < finalFindings[j].File
		}
		if finalFindings[i].Line != finalFindings[j].Line {
			return finalFindings[i].Line < finalFindings[j].Line
		}
		return finalFindings[i].Rule < finalFindings[j].Rule
	})

	return &RunResult{
		Findings:       finalFindings,
		AstGrepUsed:    sgUsed,
		AstGrepVersion: sgVer,
		CustomRules:    customRules,
		PluginsUsed:    pluginOut.PluginsUsed,
		PluginErrors:   pluginOut.Errors,
	}, nil
}

func isSafeRepoPath(repoRoot, canonRoot, rel string) bool {
	full := filepath.Join(repoRoot, filepath.FromSlash(rel))
	fi, err := os.Lstat(full)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return false
	}
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return false
	}
	r, err := filepath.Rel(canonRoot, resolved)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(r) {
		return false
	}
	return true
}

func readSafeRepoFile(repoRoot, canonRoot, rel string) ([]byte, error) {
	if !isSafeRepoPath(repoRoot, canonRoot, rel) {
		return nil, fmt.Errorf("refusing symlink or out-of-root path %s", rel)
	}
	full := filepath.Join(repoRoot, filepath.FromSlash(rel))
	return os.ReadFile(full) // #nosec G304 -- validated regular file whose canonical path stays within repoRoot
}

func buildRuleFamilyMap(pol *types.Policy) map[string]string {
	m := make(map[string]string)
	if pol == nil {
		return m
	}
	for famName, fam := range pol.JudgeFamilies {
		for _, r := range fam.Rules {
			m[r] = famName
		}
	}
	return m
}
