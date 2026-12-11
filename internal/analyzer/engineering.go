package analyzer

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/machinepulse-ai/mp-lint/internal/types"
)

var (
	goImportAliasCamelRE = regexp.MustCompile(`^[a-z][a-zA-Z0-9]*$`)
	goModLocalTargetRE   = regexp.MustCompile(`=>\s*(?:\.{1,2}/|/|~|[A-Za-z]:\\)`)
	versionedNameRE      = regexp.MustCompile(`^(?:(?:Legacy|Compat|Deprecated)([A-Z][A-Za-z0-9_]*)|([A-Za-z][A-Za-z0-9_]*?)(?:V2|_v2|_V2|Legacy|Compat|_legacy|_compat))$`)
	sqlCreateTableRE     = regexp.MustCompile(`(?is)\bCREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."]+)\s*\(`)
	sqlTempTableRE       = regexp.MustCompile(`(?is)\bCREATE\s+(?:TEMP|TEMPORARY)\s+TABLE\b`)
	sqlAlterPKRE         = regexp.MustCompile(`(?is)\bALTER\s+TABLE\s+(?:ONLY\s+)?([A-Za-z0-9_."]+)\s+ADD\b[^;]*\bPRIMARY\s+KEY\b`)
	sqlPrimaryKeyRE      = regexp.MustCompile(`(?i)\bPRIMARY\s+KEY\b`)
	sqlCreatedAtRE       = regexp.MustCompile(`(?i)\bcreated_at\b`)
	sqlUpdatedAtRE       = regexp.MustCompile(`(?i)\bupdated_at\b`)
	sqlForeignKeyRE      = regexp.MustCompile(`(?i)\b(?:FOREIGN\s+KEY\b|REFERENCES\s+[A-Za-z0-9_."]+\s*\()`)
	sqlCheckConstraintRE = regexp.MustCompile(`(?i)\bCHECK\s*\(`)
	genericStringLitRE   = regexp.MustCompile(`"([^"\\\n]{6,80})"|'([^'\\\n]{6,80})'`)
	hasAlphaNumRE        = regexp.MustCompile(`[A-Za-z0-9]`)
	jsModuleStmtPrefixRE = regexp.MustCompile(`^(?:import\b|export\b|\}\s*from\b|\*\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*\s+from\b|from\b)`)
	jsFromModuleSpecRE   = regexp.MustCompile(`(?:^|[\s}*])from\s+(?:"[^"\\\n]*"|'[^'\\\n]*')\s*(?:(?:assert|with)\s*\{[^}]*\}\s*)?;?\s*(?://.*)?$`)
	jsSideEffectImportRE = regexp.MustCompile(`^(?:import|export)\s+(?:"[^"\\\n]*"|'[^'\\\n]*')\s*;?\s*(?://.*)?$`)
	jsDynamicImportRE    = regexp.MustCompile(`\b(?:import|require(?:\.resolve)?)\s*\(\s*(?:"[^"\\\n]*"|'[^'\\\n]*')\s*\)`)
)

// AnalyzeEngineeringFile runs per-file universal engineering rules (go.mod, Go import aliases,
// Go test strings.Contains stacking, and SQL DDL hygiene).
func AnalyzeEngineeringFile(relPath, lang, content string, pol *types.Policy) []types.Finding {
	maxContains := 4
	if pol != nil && pol.RuleParams.TestStringsContainsMax > 0 {
		maxContains = pol.RuleParams.TestStringsContainsMax
	}
	switch lang {
	case "gomod":
		return analyzeGoMod(relPath, content)
	case "go":
		return analyzeGoEngineeringFile(relPath, content, IsTestFile(relPath), maxContains)
	case "sql":
		return analyzeSQLDDL(relPath, content)
	default:
		return nil
	}
}

func analyzeGoMod(relPath, content string) []types.Finding {
	var findings []types.Finding
	lines := strings.Split(content, "\n")
	inReplaceBlock := false
	for idx, raw := range lines {
		line := raw
		if cut := strings.Index(line, "//"); cut >= 0 {
			line = line[:cut]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "replace") && strings.HasSuffix(trimmed, "(") {
			inReplaceBlock = true
			continue
		}
		if inReplaceBlock && strings.HasPrefix(trimmed, ")") {
			inReplaceBlock = false
			continue
		}
		if (strings.HasPrefix(trimmed, "replace ") || inReplaceBlock) && goModLocalTargetRE.MatchString(trimmed) {
			findings = append(findings, types.Finding{
				Rule:     "go-mod-local-replace",
				Severity: types.SeverityError,
				File:     relPath,
				Line:     idx + 1,
				Language: "gomod",
				Message:  "go.mod contains a local filesystem replace directive, which breaks reproducible builds and CI.",
				FixHint:  "Remove the local replace directive and depend on a published module version or commit.",
				Snippet:  strings.TrimSpace(raw),
				Engine:   types.RuleKindBuiltin,
			})
		}
	}
	return findings
}

func analyzeGoEngineeringFile(relPath, content string, isTest bool, maxContains int) []types.Finding {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, content, 0)
	if err != nil {
		return nil
	}
	lines := strings.Split(content, "\n")
	snippetAt := func(line int) string {
		if line >= 1 && line <= len(lines) {
			return strings.TrimSpace(lines[line-1])
		}
		return ""
	}
	var findings []types.Finding

	// 1. Go import alias casing (lowerCamelCase, no underscores or leading capitals).
	for _, imp := range file.Imports {
		if imp.Name == nil {
			continue
		}
		alias := imp.Name.Name
		if alias == "_" || alias == "." {
			continue
		}
		if !goImportAliasCamelRE.MatchString(alias) {
			ln := fset.Position(imp.Name.Pos()).Line
			findings = append(findings, types.Finding{
				Rule:     "go-import-alias-case",
				Severity: types.SeverityWarning,
				File:     relPath,
				Line:     ln,
				Language: "go",
				Message:  fmt.Sprintf("Go import alias %q is not lowerCamelCase.", alias),
				FixHint:  "Use a concise lowerCamelCase import alias without underscores or leading uppercase letters.",
				Snippet:  snippetAt(ln),
				Engine:   types.RuleKindBuiltin,
			})
		}
	}

	// 2. Brittle test assertions stacking strings.Contains / bytes.Contains.
	if isTest && maxContains > 0 {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			var callLines []int
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := exprName(call.Fun)
				if name == "strings.Contains" || name == "bytes.Contains" {
					callLines = append(callLines, fset.Position(call.Pos()).Line)
				}
				return true
			})
			if len(callLines) >= maxContains {
				ln := callLines[0]
				findings = append(findings, types.Finding{
					Rule:     "go-test-strings-contains-chain",
					Family:   "ai-test-slop",
					Severity: types.SeverityWarning,
					File:     relPath,
					Line:     ln,
					Language: "go",
					Message:  fmt.Sprintf("Test %s chains %d strings.Contains/bytes.Contains checks (limit %d); assert structured fields or exact contracts instead.", fn.Name.Name, len(callLines), maxContains),
					FixHint:  "Assert structured response fields, error types, or exact golden outputs instead of stacking substring checks.",
					Snippet:  snippetAt(ln),
					Engine:   types.RuleKindBuiltin,
				})
			}
		}
	}

	return findings
}

func analyzeSQLDDL(relPath, content string) []types.Finding {
	var findings []types.Finding
	cleaned := stripSQLCommentsPreserveLines(content)
	lines := strings.Split(content, "\n")
	snippetAt := func(line int) string {
		if line >= 1 && line <= len(lines) {
			return strings.TrimSpace(lines[line-1])
		}
		return ""
	}

	// Collect tables given a PRIMARY KEY via ALTER TABLE in the same migration file.
	alterPKTables := make(map[string]bool)
	for _, m := range sqlAlterPKRE.FindAllStringSubmatch(cleaned, -1) {
		alterPKTables[normalizeSQLIdent(m[1])] = true
	}

	// Check CREATE TABLE blocks for PRIMARY KEY and timestamps.
	for _, loc := range sqlCreateTableRE.FindAllStringSubmatchIndex(cleaned, -1) {
		stmtStart := loc[0]
		openParen := loc[1] - 1
		// Skip temporary tables.
		prefixStart := max(stmtStart-32, 0)
		if sqlTempTableRE.MatchString(cleaned[prefixStart:loc[1]]) {
			continue
		}
		tableName := cleaned[loc[2]:loc[3]]
		body, ok := extractBalancedParens(cleaned, openParen)
		if !ok {
			continue
		}
		lineNo := 1 + strings.Count(cleaned[:stmtStart], "\n")
		if !sqlPrimaryKeyRE.MatchString(body) && !alterPKTables[normalizeSQLIdent(tableName)] {
			findings = append(findings, types.Finding{
				Rule:     "sql-table-primary-key",
				Severity: types.SeverityWarning,
				File:     relPath,
				Line:     lineNo,
				Language: "sql",
				Message:  fmt.Sprintf("CREATE TABLE %s defines no PRIMARY KEY.", tableName),
				FixHint:  "Declare an explicit PRIMARY KEY column or table constraint.",
				Snippet:  snippetAt(lineNo),
				Engine:   types.RuleKindBuiltin,
			})
		}
		if !sqlCreatedAtRE.MatchString(body) || !sqlUpdatedAtRE.MatchString(body) {
			findings = append(findings, types.Finding{
				Rule:     "sql-table-timestamps",
				Severity: types.SeverityWarning,
				File:     relPath,
				Line:     lineNo,
				Language: "sql",
				Message:  fmt.Sprintf("CREATE TABLE %s is missing standard created_at / updated_at timestamp columns.", tableName),
				FixHint:  "Include created_at and updated_at TIMESTAMPTZ columns on persistent tables.",
				Snippet:  snippetAt(lineNo),
				Engine:   types.RuleKindBuiltin,
			})
		}
	}

	// Line-level checks for FOREIGN KEY / REFERENCES and CHECK constraints (opt-in via policy).
	cleanedLines := strings.Split(cleaned, "\n")
	for i, cl := range cleanedLines {
		if sqlForeignKeyRE.MatchString(cl) {
			findings = append(findings, types.Finding{
				Rule:     "sql-foreign-key",
				Severity: types.SeverityWarning,
				File:     relPath,
				Line:     i + 1,
				Language: "sql",
				Message:  "SQL DDL introduces a FOREIGN KEY / REFERENCES constraint.",
				FixHint:  "Enforce referential relationships at the service boundary or document an explicit lint-exception.",
				Snippet:  snippetAt(i + 1),
				Engine:   types.RuleKindBuiltin,
			})
		}
		if sqlCheckConstraintRE.MatchString(cl) {
			findings = append(findings, types.Finding{
				Rule:     "sql-business-check",
				Severity: types.SeverityWarning,
				File:     relPath,
				Line:     i + 1,
				Language: "sql",
				Message:  "SQL DDL introduces a CHECK constraint for validation.",
				FixHint:  "Keep business validation in application code unless a structural storage invariant requires CHECK.",
				Snippet:  snippetAt(i + 1),
				Engine:   types.RuleKindBuiltin,
			})
		}
	}
	return findings
}

func normalizeSQLIdent(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), `"`, "")
	return strings.ToLower(s)
}

func stripSQLCommentsPreserveLines(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	inSingle, inLine, inBlock := false, false, false
	for i := 0; i < len(src); i++ {
		ch := src[i]
		if inLine {
			if ch == '\n' {
				inLine = false
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
			continue
		}
		if inBlock {
			if ch == '*' && i+1 < len(src) && src[i+1] == '/' {
				b.WriteString("  ")
				i++
				inBlock = false
			} else if ch == '\n' {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
			continue
		}
		if ch == '\'' {
			inSingle = !inSingle
			b.WriteByte(ch)
			continue
		}
		if !inSingle && i+1 < len(src) {
			if ch == '-' && src[i+1] == '-' {
				b.WriteString("  ")
				i++
				inLine = true
				continue
			}
			if ch == '/' && src[i+1] == '*' {
				b.WriteString("  ")
				i++
				inBlock = true
				continue
			}
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func extractBalancedParens(src string, openIdx int) (string, bool) {
	if openIdx < 0 || openIdx >= len(src) || src[openIdx] != '(' {
		return "", false
	}
	depth := 0
	inSingle := false
	for i := openIdx; i < len(src); i++ {
		ch := src[i]
		if ch == '\'' {
			inSingle = !inSingle
			continue
		}
		if inSingle {
			continue
		}
		if ch == '(' {
			depth++
		} else if ch == ')' {
			depth--
			if depth == 0 {
				return src[openIdx+1 : i], true
			}
		}
	}
	return "", false
}

// AnalyzeEngineeringBatch runs cross-file / package-scoped universal engineering rules:
// go-package-file-count, literal-duplicates-constant, literal-repeated-in-change, and identifier-v2-beside-original.
func AnalyzeEngineeringBatch(repoRoot, canonRoot string, validTargets []string, fileContents map[string]string, addedLines map[string]map[int]bool, pol *types.Policy) []types.Finding {
	var findings []types.Finding

	pkgLimit := 0
	repeatThreshold := 3
	if pol != nil {
		if pol.RuleParams.GoPackageMaxFiles > 0 {
			pkgLimit = pol.RuleParams.GoPackageMaxFiles
		}
		if pol.RuleParams.LiteralRepeatThreshold >= 2 {
			repeatThreshold = pol.RuleParams.LiteralRepeatThreshold
		}
	}

	// Collect touched Go production directories.
	goDirs := make(map[string][]string)
	for _, rel := range validTargets {
		if DetectLanguage(rel) == "go" && !IsTestFile(rel) {
			dir := filepath.ToSlash(filepath.Dir(rel))
			goDirs[dir] = append(goDirs[dir], rel)
		}
	}

	sortedDirs := make([]string, 0, len(goDirs))
	for d := range goDirs {
		sortedDirs = append(sortedDirs, d)
	}
	sort.Strings(sortedDirs)

	for _, dir := range sortedDirs {
		findings = append(findings, analyzeGoPackageDir(repoRoot, canonRoot, dir, goDirs[dir], fileContents, addedLines, pkgLimit)...)
	}

	// Cross-change repeated string literals (only in incremental mode where addedLines is non-empty).
	if len(addedLines) > 0 {
		findings = append(findings, analyzeRepeatedLiteralsInChange(validTargets, fileContents, addedLines, repeatThreshold)...)
	}

	return findings
}

func analyzeGoPackageDir(repoRoot, canonRoot, dir string, touchedFiles []string, fileContents map[string]string, addedLines map[string]map[int]bool, pkgLimit int) []types.Finding {
	var findings []types.Finding
	absDir := repoRoot
	if dir != "." && dir != "" {
		absDir = filepath.Join(repoRoot, filepath.FromSlash(dir))
	}
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return nil
	}

	var nonTestGo []string
	pkgConsts := make(map[string]string) // literal value -> constant name
	pkgDecls := make(map[string]bool)    // top-level func/type names across package

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		rel := e.Name()
		if dir != "." && dir != "" {
			rel = dir + "/" + e.Name()
		}
		content, ok := fileContents[rel]
		if !ok {
			raw, rErr := readSafeRepoFile(repoRoot, canonRoot, rel)
			if rErr != nil {
				continue
			}
			content = string(raw)
		}
		if IsGenerated(content) {
			continue
		}
		nonTestGo = append(nonTestGo, rel)

		fset := token.NewFileSet()
		pf, pErr := parser.ParseFile(fset, rel, content, 0)
		if pErr != nil {
			continue
		}
		for _, decl := range pf.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name != nil {
					pkgDecls[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name != nil {
							pkgDecls[s.Name.Name] = true
						}
					case *ast.ValueSpec:
						if d.Tok == token.CONST {
							for i, name := range s.Names {
								if i >= len(s.Values) || name == nil || name.Name == "_" {
									continue
								}
								if lit, ok := s.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
									if val, uErr := strconv.Unquote(lit.Value); uErr == nil && isMeaningfulConstantLiteral(val) {
										if _, exists := pkgConsts[val]; !exists {
											pkgConsts[val] = name.Name
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}

	// Rule: go-package-file-count (opt-in via rule_params.go_package_max_files > 0).
	// Anchor to the package declaration line so in incremental diff mode only newly
	// added files joining an oversized package trigger the gate, without blocking
	// unrelated edits to existing files in legacy packages.
	if pkgLimit > 0 && len(nonTestGo) > pkgLimit {
		for _, rel := range touchedFiles {
			content := fileContents[rel]
			pkgLine := findGoPackageClauseLine(content)
			if len(addedLines) > 0 {
				if ls, ok := addedLines[rel]; ok && ls != nil && !ls[pkgLine] {
					continue
				}
			}
			findings = append(findings, types.Finding{
				Rule:     "go-package-file-count",
				Severity: types.SeverityWarning,
				File:     rel,
				Line:     pkgLine,
				Language: "go",
				Message:  fmt.Sprintf("Go package directory %s contains %d non-test .go files (limit %d); split cohesive subpackages.", dir, len(nonTestGo), pkgLimit),
				FixHint:  "Decompose oversized packages along clear domain boundaries.",
				Snippet:  firstLineAt(content, pkgLine),
				Engine:   types.RuleKindBuiltin,
			})
		}
	}

	// Per touched file: check literal-duplicates-constant and identifier-v2-beside-original.
	for _, rel := range touchedFiles {
		content := fileContents[rel]
		if content == "" {
			continue
		}
		fset := token.NewFileSet()
		pf, pErr := parser.ParseFile(fset, rel, content, 0)
		if pErr != nil {
			continue
		}

		// identifier-v2-beside-original
		for _, decl := range pf.Decls {
			var declName string
			var declLine int
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name != nil {
					declName = d.Name.Name
					declLine = fset.Position(d.Name.Pos()).Line
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name != nil {
						if base := extractOriginalIdent(ts.Name.Name); base != "" && pkgDecls[base] {
							ln := fset.Position(ts.Name.Pos()).Line
							findings = append(findings, types.Finding{
								Rule:     "identifier-v2-beside-original",
								Severity: types.SeverityWarning,
								File:     rel,
								Line:     ln,
								Language: "go",
								Message:  fmt.Sprintf("Type %q duplicates versioned/legacy naming alongside existing %q in the same package.", ts.Name.Name, base),
								FixHint:  "Replace the original declaration directly or give the new concept a domain-specific name.",
								Snippet:  firstLineAt(content, ln),
								Engine:   types.RuleKindBuiltin,
							})
						}
					}
				}
			}
			if declName != "" {
				if base := extractOriginalIdent(declName); base != "" && pkgDecls[base] {
					findings = append(findings, types.Finding{
						Rule:     "identifier-v2-beside-original",
						Severity: types.SeverityWarning,
						File:     rel,
						Line:     declLine,
						Language: "go",
						Message:  fmt.Sprintf("Function %q duplicates versioned/legacy naming alongside existing %q in the same package.", declName, base),
						FixHint:  "Evolve the original function or use a descriptive name instead of V2/Legacy/Compat suffixes.",
						Snippet:  firstLineAt(content, declLine),
						Engine:   types.RuleKindBuiltin,
					})
				}
			}
		}

		// literal-duplicates-constant (inside function bodies only; excludes const/import/struct tags/format strings).
		if len(pkgConsts) > 0 {
			for _, decl := range pf.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok {
						// Skip format string argument of real Printf/Errorf/Logf-family formatters.
						cn := exprName(call.Fun)
						if isFormatCall(cn) && len(call.Args) > 0 {
							fmtArgIdx := 0
							if strings.HasSuffix(cn, "Fprintf") && len(call.Args) > 1 {
								fmtArgIdx = 1
							}
							if lit, isLit := call.Args[fmtArgIdx].(*ast.BasicLit); isLit && lit.Kind == token.STRING && strings.Contains(lit.Value, "%") {
								for i, arg := range call.Args {
									if i == fmtArgIdx {
										continue
									}
									inspectLiteralDups(fset, rel, content, arg, pkgConsts, &findings)
								}
								return false
							}
						}
					}
					if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if val, uErr := strconv.Unquote(lit.Value); uErr == nil {
							if constName, matched := pkgConsts[val]; matched {
								ln := fset.Position(lit.Pos()).Line
								findings = append(findings, types.Finding{
									Rule:     "literal-duplicates-constant",
									Severity: types.SeverityWarning,
									File:     rel,
									Line:     ln,
									Language: "go",
									Message:  fmt.Sprintf("String literal %s duplicates package constant %s.", lit.Value, constName),
									FixHint:  fmt.Sprintf("Reference constant %s instead of repeating the bare literal.", constName),
									Snippet:  firstLineAt(content, ln),
									Engine:   types.RuleKindBuiltin,
								})
							}
						}
					}
					return true
				})
			}
		}
	}

	return findings
}

func isFormatCall(callName string) bool {
	short := callName
	if dot := strings.LastIndexByte(callName, '.'); dot >= 0 {
		short = callName[dot+1:]
	}
	for _, suf := range []string{"Printf", "Sprintf", "Fprintf", "Errorf", "Fatalf", "Logf", "Debugf", "Infof", "Warnf", "Warningf", "Panicf", "Skipf"} {
		if short == suf || strings.HasSuffix(short, suf) {
			return true
		}
	}
	return false
}

func inspectLiteralDups(fset *token.FileSet, rel, content string, node ast.Node, pkgConsts map[string]string, findings *[]types.Finding) {
	ast.Inspect(node, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if val, uErr := strconv.Unquote(lit.Value); uErr == nil {
			if constName, matched := pkgConsts[val]; matched {
				ln := fset.Position(lit.Pos()).Line
				*findings = append(*findings, types.Finding{
					Rule:     "literal-duplicates-constant",
					Severity: types.SeverityWarning,
					File:     rel,
					Line:     ln,
					Language: "go",
					Message:  fmt.Sprintf("String literal %s duplicates package constant %s.", lit.Value, constName),
					FixHint:  fmt.Sprintf("Reference constant %s instead of repeating the bare literal.", constName),
					Snippet:  firstLineAt(content, ln),
					Engine:   types.RuleKindBuiltin,
				})
			}
		}
		return true
	})
}

func analyzeRepeatedLiteralsInChange(validTargets []string, fileContents map[string]string, addedLines map[string]map[int]bool, threshold int) []types.Finding {
	type hit struct {
		file string
		line int
		lang string
		snip string
	}
	byValue := make(map[string][]hit)

	for _, rel := range validTargets {
		if IsTestFile(rel) {
			continue
		}
		lang := DetectLanguage(rel)
		switch lang {
		case "go", "python", "typescript", "tsx", "javascript", "jsx":
		default:
			continue
		}
		content := fileContents[rel]
		if content == "" {
			continue
		}
		lineSet, tracked := addedLines[rel]
		if !tracked {
			continue
		}
		goImportLines := collectGoImportLines(rel, lang, content)
		lines := strings.Split(content, "\n")
		for idx, line := range lines {
			lineNo := idx + 1
			if lineSet != nil && !lineSet[lineNo] {
				continue
			}
			if goImportLines[lineNo] {
				continue
			}
			trimmed := strings.TrimSpace(line)
			if isFullLineComment(trimmed, lang) || strings.HasPrefix(trimmed, "import ") || strings.HasPrefix(trimmed, "from ") {
				continue
			}
			if isJSModuleImportOrExportLine(trimmed, lang) {
				continue
			}
			// Skip struct tags & constant declarations.
			if strings.Contains(trimmed, "`json:") || strings.HasPrefix(trimmed, "const ") {
				continue
			}
			scanLine := stripJSDynamicImportLiterals(line, lang)
			for _, m := range genericStringLitRE.FindAllStringSubmatch(scanLine, -1) {
				val := m[1]
				if val == "" {
					val = m[2]
				}
				if !isMeaningfulConstantLiteral(val) {
					continue
				}
				byValue[val] = append(byValue[val], hit{file: rel, line: lineNo, lang: lang, snip: trimmed})
			}
		}
	}

	vals := make([]string, 0, len(byValue))
	for v := range byValue {
		vals = append(vals, v)
	}
	sort.Strings(vals)

	var findings []types.Finding
	for _, val := range vals {
		hits := byValue[val]
		if len(hits) < threshold {
			continue
		}
		first := hits[0]
		findings = append(findings, types.Finding{
			Rule:     "literal-repeated-in-change",
			Severity: types.SeverityWarning,
			File:     first.file,
			Line:     first.line,
			Language: first.lang,
			Message:  fmt.Sprintf("String literal %q is repeated %d times in added production code (limit %d); extract a shared constant.", val, len(hits), threshold),
			FixHint:  "Promote the repeated string literal into a single named constant.",
			Snippet:  first.snip,
			Engine:   types.RuleKindBuiltin,
		})
	}
	return findings
}

func isJSLikeLang(lang string) bool {
	switch lang {
	case "typescript", "tsx", "javascript", "jsx":
		return true
	default:
		return false
	}
}

func isJSModuleImportOrExportLine(trimmed, lang string) bool {
	if !isJSLikeLang(lang) {
		return false
	}
	if jsSideEffectImportRE.MatchString(trimmed) {
		return true
	}
	return jsModuleStmtPrefixRE.MatchString(trimmed) && jsFromModuleSpecRE.MatchString(trimmed)
}

func stripJSDynamicImportLiterals(line, lang string) string {
	if !isJSLikeLang(lang) {
		return line
	}
	return jsDynamicImportRE.ReplaceAllString(line, "")
}

func collectGoImportLines(rel, lang, content string) map[int]bool {
	if lang != "go" {
		return nil
	}
	fset := token.NewFileSet()
	pf, err := parser.ParseFile(fset, rel, content, parser.ImportsOnly)
	if err != nil || len(pf.Imports) == 0 {
		return nil
	}
	skip := make(map[int]bool, len(pf.Imports))
	for _, imp := range pf.Imports {
		start := fset.Position(imp.Pos()).Line
		end := fset.Position(imp.End()).Line
		for ln := start; ln <= end; ln++ {
			skip[ln] = true
		}
	}
	return skip
}

func isMeaningfulConstantLiteral(val string) bool {
	if len(val) < 6 || len(val) > 80 {
		return false
	}
	if strings.ContainsAny(val, " \t\n\r%") {
		return false
	}
	if !hasAlphaNumRE.MatchString(val) {
		return false
	}
	low := strings.ToLower(val)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return false
	}
	return true
}

func extractOriginalIdent(name string) string {
	m := versionedNameRE.FindStringSubmatch(name)
	if m == nil {
		return ""
	}
	if m[1] != "" {
		return m[1]
	}
	return m[2]
}

func findGoPackageClauseLine(content string) int {
	for i, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "package ") {
			return i + 1
		}
	}
	return 1
}

func firstLineAt(content string, line int) string {
	lines := strings.Split(content, "\n")
	if line >= 1 && line <= len(lines) {
		return strings.TrimSpace(lines[line-1])
	}
	return ""
}
