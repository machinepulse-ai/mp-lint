package analyzer

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"

	"github.com/machinepulse-ai/mp-lint/internal/types"
)

var (
	// Python / TS / JS heuristic patterns for AI quality & test-slop detection.
	pyDefRE         = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	pyTestDefRE     = regexp.MustCompile(`^(\s*)(?:async\s+)?def\s+(test_[A-Za-z0-9_]*)\s*\(`)
	pyAbstractDecRE = regexp.MustCompile(`^\s*@(?:abc\.)?(?:abstractmethod|overload)\b`)
	pyStubStmtRE    = regexp.MustCompile(`^\s*(?:pass|\.\.\.|raise\s+NotImplementedError\b.*)$`)
	pyTautologyRE   = regexp.MustCompile(`^\s*assert\s+(?:True|1\s*==\s*1)\s*(?:#.*)?$`)
	pyAssertEqRE    = regexp.MustCompile(`^\s*assert\s+([A-Za-z_][A-Za-z0-9_]*|"[^"]*")\s*==\s*([A-Za-z_][A-Za-z0-9_]*|"[^"]*")\s*(?:#.*)?$`)
	pySleepRE       = regexp.MustCompile(`\b(?:time\.sleep|asyncio\.sleep)\s*\(\s*([0-9]*\.?[0-9]+)\s*\)`)
	pyAssertLikeRE  = regexp.MustCompile(`\b(?:assert\b|assertEqual|assertTrue|assertFalse|assertRaises|pytest\.raises|assert_called|verify\b)`)
	pyExceptRE      = regexp.MustCompile(`^(\s*)except\b.*:`)
	pyFailAsSuccRE  = regexp.MustCompile(`^\s*return\s+(?:True|\{\s*["']ok["']\s*:\s*True\b|\{\s*["']success["']\s*:\s*True\b)`)
	tsTestStartRE   = regexp.MustCompile(`^\s*(?:it|test)\s*\(\s*['"` + "`" + `][^'"` + "`" + `]+['"` + "`" + `]\s*,\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>\s*\{`)
	tsExpectLikeRE  = regexp.MustCompile(`\b(?:expect\s*\(|expectTypeOf\b|assertType\b|assert[A-Z]\w*\s*[<(]|assert\b|should\.|toThrow|rejects\.|resolves\.|toMatch(?:Inline)?Snapshot|Expect<|Equal<)|@ts-expect-error`)
	tsTautologyRE   = regexp.MustCompile(`expect\s*\(\s*(?:true|1)\s*\)\s*\.to(?:Be|Equal)\s*\(\s*(?:true|1)\s*\)`)
	tsSleepRE       = regexp.MustCompile(`new\s+Promise\s*\(\s*(?:\(\s*resolve\s*\)|resolve)\s*=>\s*setTimeout\s*\(\s*resolve\s*,\s*([1-9][0-9]*)\s*\)\s*\)`)
	tsHollowStubRE  = regexp.MustCompile(`(?:throw\s+new\s+Error\s*\(\s*['"](?:TODO|not implemented|unimplemented)['"]\s*\))`)
	tsCatchStartRE  = regexp.MustCompile(`\bcatch\s*(?:\([^)]*\))?\s*\{`)
	tsFailAsSuccRE  = regexp.MustCompile(`\breturn\s+(?:true|\{\s*ok\s*:\s*true\b|\{\s*success\s*:\s*true\b)`)
)

func isGoTestAssertionCall(callName, tParam string) bool {
	if callName == "" {
		return false
	}
	// Methods directly on the *testing.T / *testing.B / *testing.TB receiver.
	if dot := strings.LastIndexByte(callName, '.'); dot > 0 {
		recv := callName[:dot]
		method := callName[dot+1:]
		if tParam != "" && (recv == tParam || strings.HasSuffix(recv, "."+tParam)) {
			switch method {
			case "Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow", "Run":
				return true
			}
		}
		// Standard Go test assertion libraries & comparison helpers.
		lowRecv := strings.ToLower(recv)
		if lowRecv == "assert" || lowRecv == "require" || lowRecv == "is" ||
			lowRecv == "gomega" || lowRecv == "expect" || lowRecv == "should" ||
			strings.HasSuffix(lowRecv, ".assert") || strings.HasSuffix(lowRecv, ".require") ||
			callName == "cmp.Diff" || callName == "cmp.Equal" || callName == "reflect.DeepEqual" {
			return true
		}
		if method == "Run" && (lowRecv == "t" || lowRecv == "b" || lowRecv == "tb" || lowRecv == "suite") {
			return true
		}
		return false
	}
	// Bare assertion helper functions (e.g., Gomega Expect/Eventually/Consistently or custom assert*/require*/expect*).
	switch callName {
	case "Expect", "Eventually", "Consistently":
		return true
	}
	low := strings.ToLower(callName)
	return strings.HasPrefix(low, "assert") || strings.HasPrefix(low, "require") || strings.HasPrefix(low, "expect")
}

// AnalyzeAIQuality runs native deterministic AI code quality and test-slop checks on one source file.
func AnalyzeAIQuality(relPath, lang, content string, maxFuncLines int) []types.Finding {
	if maxFuncLines <= 0 {
		maxFuncLines = 150
	}
	isTest := IsTestFile(relPath)
	switch lang {
	case "go":
		return analyzeGoQuality(relPath, content, isTest, maxFuncLines)
	case "python":
		return analyzePythonQuality(relPath, content, isTest, maxFuncLines)
	case "typescript", "tsx", "javascript", "jsx":
		return analyzeTSJSQuality(relPath, lang, content, isTest, maxFuncLines)
	default:
		return nil
	}
}

func analyzeGoQuality(relPath, content string, isTest bool, maxFuncLines int) []types.Finding {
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
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		startLine := fset.Position(fn.Pos()).Line
		endLine := fset.Position(fn.End()).Line
		span := endLine - startLine + 1

		if !isTest && span > maxFuncLines {
			findings = append(findings, types.Finding{
				Rule:     "large-linear-function",
				Severity: types.SeverityWarning,
				File:     relPath,
				Line:     startLine,
				Language: "go",
				Message:  fmt.Sprintf("Function %s spans %d lines (limit %d); decompose cohesive sub-steps for readability and testability.", fn.Name.Name, span, maxFuncLines),
				FixHint:  "Extract logically self-contained helpers with clear signatures.",
				Snippet:  snippetAt(startLine),
				Engine:   types.RuleKindBuiltin,
			})
		}

		if isTest && strings.HasPrefix(fn.Name.Name, "Test") {
			findings = append(findings, analyzeGoTestFunc(fset, relPath, fn, snippetAt)...)
			continue
		}
		if !isTest {
			findings = append(findings, analyzeGoProdFunc(fset, relPath, fn, snippetAt)...)
		}
	}
	return findings
}

func analyzeGoTestFunc(fset *token.FileSet, relPath string, fn *ast.FuncDecl, snippetAt func(int) string) []types.Finding {
	var findings []types.Finding
	startLine := fset.Position(fn.Pos()).Line

	if len(fn.Body.List) == 0 {
		findings = append(findings, types.Finding{
			Rule:     "test-empty-body",
			Family:   "ai-test-slop",
			Severity: types.SeverityError,
			File:     relPath,
			Line:     startLine,
			Language: "go",
			Message:  fmt.Sprintf("Test function %s has an empty body with no behavioral assertions.", fn.Name.Name),
			FixHint:  "Implement real behavior assertions or remove the placeholder test.",
			Snippet:  snippetAt(startLine),
			Engine:   types.RuleKindBuiltin,
		})
		return findings
	}

	tParam := ""
	if fn.Type != nil && fn.Type.Params != nil && len(fn.Type.Params.List) > 0 && len(fn.Type.Params.List[0].Names) > 0 {
		tParam = fn.Type.Params.List[0].Names[0].Name
	}

	hasAssertion := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			callName := exprName(node.Fun)
			if isGoTestAssertionCall(callName, tParam) {
				hasAssertion = true
			}
			// Passing testing.T (e.g. `t`) to a test helper delegates assertions to that helper.
			if tParam != "" && !hasAssertion {
				for _, arg := range node.Args {
					if id, ok := arg.(*ast.Ident); ok && id.Name == tParam {
						hasAssertion = true
						break
					}
				}
			}
			if callName == "time.Sleep" {
				ln := fset.Position(node.Pos()).Line
				findings = append(findings, types.Finding{
					Rule:     "test-sleepy-wait",
					Family:   "ai-test-slop",
					Severity: types.SeverityWarning,
					File:     relPath,
					Line:     ln,
					Language: "go",
					Message:  "Hardcoded time.Sleep inside a test creates slow, flaky tests; synchronize with channels or polling with timeout.",
					FixHint:  "Replace time.Sleep with a channel signal or bounded condition check.",
					Snippet:  snippetAt(ln),
					Engine:   types.RuleKindBuiltin,
				})
			}
		case *ast.BinaryExpr:
			if node.Op == token.EQL || node.Op == token.NEQ {
				if isIdenticalSimpleExpr(node.X, node.Y) {
					ln := fset.Position(node.Pos()).Line
					findings = append(findings, types.Finding{
						Rule:     "test-tautological-assertion",
						Family:   "ai-test-slop",
						Severity: types.SeverityError,
						File:     relPath,
						Line:     ln,
						Language: "go",
						Message:  "Tautological self-comparison inside test always evaluates trivially.",
						FixHint:  "Compare the actual output against an independent expected value.",
						Snippet:  snippetAt(ln),
						Engine:   types.RuleKindBuiltin,
					})
				}
			}
		}
		return true
	})

	// Check top-level conditional silent early returns (explicitly NOT entering func_literal closures like httptest/t.Run).
	for _, stmt := range fn.Body.List {
		ifStmt, ok := stmt.(*ast.IfStmt)
		if !ok {
			continue
		}
		if hasBareSilentReturn(ifStmt.Body) {
			ln := fset.Position(ifStmt.Pos()).Line
			findings = append(findings, types.Finding{
				Rule:     "test-conditional-logic",
				Family:   "ai-test-slop",
				Severity: types.SeverityWarning,
				File:     relPath,
				Line:     ln,
				Language: "go",
				Message:  "Conditional silent return in test body can quietly skip assertions instead of failing or calling t.Skip.",
				FixHint:  "Use t.Fatalf / t.Errorf on unexpected conditions, or explicit t.Skip with a reason.",
				Snippet:  snippetAt(ln),
				Engine:   types.RuleKindBuiltin,
			})
		}
	}

	if !hasAssertion {
		findings = append(findings, types.Finding{
			Rule:     "test-empty-body",
			Family:   "ai-test-slop",
			Severity: types.SeverityWarning,
			File:     relPath,
			Line:     startLine,
			Language: "go",
			Message:  fmt.Sprintf("Test function %s contains no recognizable assertion or failure check.", fn.Name.Name),
			FixHint:  "Assert expected behavior using t.Errorf/t.Fatalf or an assertion helper.",
			Snippet:  snippetAt(startLine),
			Engine:   types.RuleKindBuiltin,
		})
	}
	return findings
}

func hasBareSilentReturn(block *ast.BlockStmt) bool {
	if block == nil || len(block.List) != 1 {
		return false
	}
	ret, ok := block.List[0].(*ast.ReturnStmt)
	return ok && len(ret.Results) == 0
}

func analyzeGoProdFunc(fset *token.FileSet, relPath string, fn *ast.FuncDecl, snippetAt func(int) string) []types.Finding {
	var findings []types.Finding
	startLine := fset.Position(fn.Pos()).Line

	// Hollow stub: single panic("not implemented" / "TODO") statement.
	if len(fn.Body.List) == 1 {
		if exprStmt, ok := fn.Body.List[0].(*ast.ExprStmt); ok {
			if call, ok := exprStmt.X.(*ast.CallExpr); ok && exprName(call.Fun) == "panic" && len(call.Args) == 1 {
				if lit, ok := call.Args[0].(*ast.BasicLit); ok {
					lower := strings.ToLower(lit.Value)
					if strings.Contains(lower, "not implemented") || strings.Contains(lower, "todo") || strings.Contains(lower, "unimplemented") {
						findings = append(findings, types.Finding{
							Rule:     "hollow-stub-body",
							Family:   "hollow-implementation",
							Severity: types.SeverityError,
							File:     relPath,
							Line:     startLine,
							Language: "go",
							Message:  fmt.Sprintf("Production function %s is a hollow panic stub (%s).", fn.Name.Name, lit.Value),
							FixHint:  "Replace the stub with real implementation logic or return a documented domain error.",
							Snippet:  snippetAt(startLine),
							Engine:   types.RuleKindBuiltin,
						})
					}
				}
			}
		}
	}

	// Failure-as-success, signature-aware swallowed error (`go-return-nil-on-error`),
	// and `fmt.Errorf` without `%w` (`go-errorf-without-wrap`).
	returnsErr := funcReturnsError(fn.Type)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		// Check fmt.Errorf formatting an error arg without %w anywhere inside production code.
		if call, ok := n.(*ast.CallExpr); ok && exprName(call.Fun) == "fmt.Errorf" && len(call.Args) >= 2 {
			if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				fmtStr := lit.Value
				if (strings.Contains(fmtStr, "%v") || strings.Contains(fmtStr, "%s")) && !strings.Contains(fmtStr, "%w") {
					if hasErrorArg(call.Args[1:]) {
						ln := fset.Position(call.Pos()).Line
						findings = append(findings, types.Finding{
							Rule:     "go-errorf-without-wrap",
							Family:   "error-handling",
							Severity: types.SeverityError,
							File:     relPath,
							Line:     ln,
							Language: "go",
							Message:  "fmt.Errorf formats an error argument without %w, breaking errors.Is/errors.As unwrapping; use %w instead of %v/%s.",
							FixHint:  "Replace %v/%s with %w (and pass `err` directly rather than `err.Error()`).",
							Snippet:  snippetAt(ln),
							Engine:   types.RuleKindBuiltin,
						})
					}
				}
			}
		}
		// Do not bleed outer function return signature into nested closures.
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		bin, ok := ifStmt.Cond.(*ast.BinaryExpr)
		if !ok || bin.Op != token.NEQ {
			return true
		}
		if !isErrNilCheck(bin) || ifStmt.Body == nil {
			return true
		}
		for _, s := range ifStmt.Body.List {
			ret, ok := s.(*ast.ReturnStmt)
			if !ok || len(ret.Results) == 0 {
				continue
			}
			returnsTrue := false
			lastIsNil := false
			if id, ok := ret.Results[len(ret.Results)-1].(*ast.Ident); ok && id.Name == "nil" {
				lastIsNil = true
			}
			for _, r := range ret.Results {
				if id, ok := r.(*ast.Ident); ok && id.Name == "true" {
					returnsTrue = true
				}
			}
			if returnsTrue && (len(ret.Results) == 1 || lastIsNil) {
				ln := fset.Position(ret.Pos()).Line
				findings = append(findings, types.Finding{
					Rule:     "failure-as-success",
					Family:   "error-handling",
					Severity: types.SeverityError,
					File:     relPath,
					Line:     ln,
					Language: "go",
					Message:  "Error branch masks a non-nil error by returning true/nil success.",
					FixHint:  "Propagate the error to the caller instead of returning a false success signal.",
					Snippet:  snippetAt(ln),
					Engine:   types.RuleKindBuiltin,
				})
				continue
			}
			if returnsErr && lastIsNil {
				ln := fset.Position(ret.Pos()).Line
				findings = append(findings, types.Finding{
					Rule:     "go-return-nil-on-error",
					Family:   "error-handling",
					Severity: types.SeverityWarning,
					File:     relPath,
					Line:     ln,
					Language: "go",
					Message:  "Swallowed error: returning a nil error inside an `if err != nil` branch hides failure from callers.",
					FixHint:  "Propagate `err` (or wrap with `fmt.Errorf(\"...: %w\", err)`) or document an explicit lint-exception.",
					Snippet:  snippetAt(ln),
					Engine:   types.RuleKindBuiltin,
				})
			}
		}
		return true
	})

	return findings
}

func hasErrorArg(args []ast.Expr) bool {
	for _, a := range args {
		switch x := a.(type) {
		case *ast.Ident:
			if x.Name == "err" || x.Name == "e" || strings.HasSuffix(x.Name, "Err") {
				return true
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Error" {
				if id, ok := sel.X.(*ast.Ident); ok && (id.Name == "err" || id.Name == "e" || strings.HasSuffix(id.Name, "Err")) {
					return true
				}
			}
		}
	}
	return false
}

func funcReturnsError(ft *ast.FuncType) bool {
	if ft == nil || ft.Results == nil || len(ft.Results.List) == 0 {
		return false
	}
	last := ft.Results.List[len(ft.Results.List)-1]
	id, ok := last.Type.(*ast.Ident)
	return ok && id.Name == "error"
}

func isErrNilCheck(bin *ast.BinaryExpr) bool {
	left, ok1 := bin.X.(*ast.Ident)
	right, ok2 := bin.Y.(*ast.Ident)
	if !ok1 || !ok2 {
		return false
	}
	return (left.Name == "err" && right.Name == "nil") || (left.Name == "nil" && right.Name == "err")
}

func exprName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprName(x.X) + "." + x.Sel.Name
	default:
		return ""
	}
}

func isIdenticalSimpleExpr(a, b ast.Expr) bool {
	switch x := a.(type) {
	case *ast.Ident:
		y, ok := b.(*ast.Ident)
		return ok && x.Name == y.Name
	case *ast.BasicLit:
		y, ok := b.(*ast.BasicLit)
		return ok && x.Kind == y.Kind && x.Value == y.Value
	default:
		return false
	}
}

func isPyTautology(line string) bool {
	if pyTautologyRE.MatchString(line) {
		return true
	}
	if m := pyAssertEqRE.FindStringSubmatch(line); m != nil && m[1] == m[2] {
		return true
	}
	return false
}

func analyzePythonQuality(relPath, content string, isTest bool, maxFuncLines int) []types.Finding {
	lines := strings.Split(content, "\n")
	var findings []types.Finding

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		m := pyDefRE.FindStringSubmatch(line)
		if m == nil {
			// Check except blocks returning failure-as-success.
			if !isTest && pyExceptRE.MatchString(line) {
				indent := len(pyExceptRE.FindStringSubmatch(line)[1])
				for j := i + 1; j < len(lines); j++ {
					tr := strings.TrimSpace(lines[j])
					if tr == "" || strings.HasPrefix(tr, "#") {
						continue
					}
					if countLeadingSpaces(lines[j]) <= indent {
						break
					}
					if pyFailAsSuccRE.MatchString(lines[j]) {
						findings = append(findings, types.Finding{
							Rule:     "failure-as-success",
							Family:   "error-handling",
							Severity: types.SeverityError,
							File:     relPath,
							Line:     j + 1,
							Language: "python",
							Message:  "Exception handler masks failure by explicitly returning True or {ok/success: True}.",
							FixHint:  "Re-raise with context or return an explicit failure result.",
							Snippet:  tr,
							Engine:   types.RuleKindBuiltin,
						})
					}
				}
			}
			continue
		}

		indent := countLeadingSpaces(m[1])
		fnName := m[2]
		isAbstract := i > 0 && pyAbstractDecRE.MatchString(lines[i-1])

		// Advance past multiline `def foo(\n  ...\n) -> T:` header before collecting body lines.
		headerEnd := i
		parenDepth := strings.Count(line, "(") - strings.Count(line, ")")
		for headerEnd < len(lines)-1 && (parenDepth > 0 || !strings.HasSuffix(strings.TrimSpace(stripPyComment(lines[headerEnd])), ":")) {
			headerEnd++
			parenDepth += strings.Count(lines[headerEnd], "(") - strings.Count(lines[headerEnd], ")")
			if headerEnd-i > 40 {
				break
			}
		}

		// Collect function body lines.
		bodyLines := []int{}
		endIdx := headerEnd
		for j := headerEnd + 1; j < len(lines); j++ {
			tr := strings.TrimSpace(lines[j])
			if tr == "" || strings.HasPrefix(tr, "#") {
				continue
			}
			if countLeadingSpaces(lines[j]) <= indent {
				break
			}
			bodyLines = append(bodyLines, j)
			endIdx = j
		}
		span := endIdx - i + 1

		if !isTest && span > maxFuncLines {
			findings = append(findings, types.Finding{
				Rule:     "large-linear-function",
				Severity: types.SeverityWarning,
				File:     relPath,
				Line:     i + 1,
				Language: "python",
				Message:  fmt.Sprintf("Function %s spans %d lines (limit %d); split into smaller helpers.", fnName, span, maxFuncLines),
				FixHint:  "Decompose into focused helper functions.",
				Snippet:  strings.TrimSpace(line),
				Engine:   types.RuleKindBuiltin,
			})
		}

		// Filter out single-line docstring for stub detection.
		codeLines := filterPyDocstring(lines, bodyLines)

		isNoOpDunder := fnName == "__enter__" || fnName == "__exit__" || fnName == "__aenter__" || fnName == "__aexit__" || fnName == "__del__"
		if !isTest && !isAbstract && !isNoOpDunder && len(codeLines) == 1 && pyStubStmtRE.MatchString(lines[codeLines[0]]) {
			findings = append(findings, types.Finding{
				Rule:     "hollow-stub-body",
				Family:   "hollow-implementation",
				Severity: types.SeverityError,
				File:     relPath,
				Line:     i + 1,
				Language: "python",
				Message:  fmt.Sprintf("Production function %s has a hollow stub body (%s).", fnName, strings.TrimSpace(lines[codeLines[0]])),
				FixHint:  "Implement real business logic or mark the method @abstractmethod if part of an interface.",
				Snippet:  strings.TrimSpace(line),
				Engine:   types.RuleKindBuiltin,
			})
		}

		if isTest && pyTestDefRE.MatchString(line) {
			hasAssert := false
			for _, idx := range codeLines {
				bl := lines[idx]
				if isPyTautology(bl) {
					findings = append(findings, types.Finding{
						Rule:     "test-tautological-assertion",
						Family:   "ai-test-slop",
						Severity: types.SeverityError,
						File:     relPath,
						Line:     idx + 1,
						Language: "python",
						Message:  "Tautological assertion in test always passes regardless of behavior.",
						FixHint:  "Replace with a meaningful behavioral assertion.",
						Snippet:  strings.TrimSpace(bl),
						Engine:   types.RuleKindBuiltin,
					})
					continue
				}
				if sm := pySleepRE.FindStringSubmatch(bl); sm != nil && sm[1] != "0" && sm[1] != "0.0" {
					findings = append(findings, types.Finding{
						Rule:     "test-sleepy-wait",
						Family:   "ai-test-slop",
						Severity: types.SeverityWarning,
						File:     relPath,
						Line:     idx + 1,
						Language: "python",
						Message:  "Hardcoded sleep inside test causes slow and flaky runs.",
						FixHint:  "Use event synchronization, mock clocks, or bounded condition polling.",
						Snippet:  strings.TrimSpace(bl),
						Engine:   types.RuleKindBuiltin,
					})
				}
				if pyAssertLikeRE.MatchString(bl) {
					hasAssert = true
				}
			}
			if len(codeLines) == 0 || (len(codeLines) == 1 && pyStubStmtRE.MatchString(lines[codeLines[0]])) || !hasAssert {
				sev := types.SeverityWarning
				if len(codeLines) == 0 || (len(codeLines) == 1 && pyStubStmtRE.MatchString(lines[codeLines[0]])) {
					sev = types.SeverityError
				}
				findings = append(findings, types.Finding{
					Rule:     "test-empty-body",
					Family:   "ai-test-slop",
					Severity: sev,
					File:     relPath,
					Line:     i + 1,
					Language: "python",
					Message:  fmt.Sprintf("Test function %s lacks meaningful assertions.", fnName),
					FixHint:  "Add behavioral assertions verifying expected outputs or state changes.",
					Snippet:  strings.TrimSpace(line),
					Engine:   types.RuleKindBuiltin,
				})
			}
		}
	}
	return findings
}

func filterPyDocstring(lines []string, indices []int) []int {
	if len(indices) == 0 {
		return nil
	}
	first := strings.TrimSpace(lines[indices[0]])
	if strings.HasPrefix(first, `"""`) || strings.HasPrefix(first, `'''`) {
		quote := first[:3]
		if len(first) >= 6 && strings.HasSuffix(first, quote) {
			return indices[1:]
		}
		for k := 1; k < len(indices); k++ {
			if strings.Contains(lines[indices[k]], quote) {
				return indices[k+1:]
			}
		}
		return nil
	}
	return indices
}

func stripPyComment(s string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '#' && !inSingle && !inDouble {
			return s[:i]
		}
	}
	return s
}

func countLeadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 4
		} else {
			break
		}
	}
	return n
}

func analyzeTSJSQuality(relPath, lang, content string, isTest bool, _ int) []types.Finding {
	lines := strings.Split(content, "\n")
	var findings []types.Finding

	for i, line := range lines {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "//") {
			continue
		}
		if !isTest {
			if tsHollowStubRE.MatchString(line) {
				findings = append(findings, types.Finding{
					Rule:     "hollow-stub-body",
					Family:   "hollow-implementation",
					Severity: types.SeverityError,
					File:     relPath,
					Line:     i + 1,
					Language: lang,
					Message:  "Hollow TODO/not-implemented placeholder in production code.",
					FixHint:  "Implement the required logic before merging.",
					Snippet:  tr,
					Engine:   types.RuleKindBuiltin,
				})
			}
			if tsCatchStartRE.MatchString(line) {
				end := min(i+6, len(lines))
				for j := i; j < end; j++ {
					if tsFailAsSuccRE.MatchString(lines[j]) {
						findings = append(findings, types.Finding{
							Rule:     "failure-as-success",
							Family:   "error-handling",
							Severity: types.SeverityError,
							File:     relPath,
							Line:     j + 1,
							Language: lang,
							Message:  "Catch block masks failure by returning true / { ok: true }.",
							FixHint:  "Rethrow the error or return an explicit failure object.",
							Snippet:  strings.TrimSpace(lines[j]),
							Engine:   types.RuleKindBuiltin,
						})
						break
					}
					if j > i && strings.Contains(lines[j], "}") {
						break
					}
				}
			}
			continue
		}

		if tsTautologyRE.MatchString(line) {
			findings = append(findings, types.Finding{
				Rule:     "test-tautological-assertion",
				Family:   "ai-test-slop",
				Severity: types.SeverityError,
				File:     relPath,
				Line:     i + 1,
				Language: lang,
				Message:  "Tautological test assertion always evaluates true.",
				FixHint:  "Assert actual behavior instead of constant tautologies.",
				Snippet:  tr,
				Engine:   types.RuleKindBuiltin,
			})
		}
		if tsSleepRE.MatchString(line) {
			findings = append(findings, types.Finding{
				Rule:     "test-sleepy-wait",
				Family:   "ai-test-slop",
				Severity: types.SeverityWarning,
				File:     relPath,
				Line:     i + 1,
				Language: lang,
				Message:  "Hardcoded setTimeout sleep inside a test causes flaky and slow runs.",
				FixHint:  "Use fake timers, explicit events, or waitFor assertions.",
				Snippet:  tr,
				Engine:   types.RuleKindBuiltin,
			})
		}
		if tsTestStartRE.MatchString(line) {
			// Scan forward to matching closing brace on shallow block.
			depth := strings.Count(line, "{") - strings.Count(line, "}")
			hasExpect := tsExpectLikeRE.MatchString(line)
			bodyNonEmpty := false
			for j := i + 1; j < len(lines) && depth > 0; j++ {
				depth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
				bt := strings.TrimSpace(lines[j])
				if bt != "" && bt != "});" && bt != "}" && !strings.HasPrefix(bt, "//") {
					bodyNonEmpty = true
				}
				if tsExpectLikeRE.MatchString(lines[j]) {
					hasExpect = true
				}
			}
			if !bodyNonEmpty || !hasExpect {
				sev := types.SeverityWarning
				if !bodyNonEmpty {
					sev = types.SeverityError
				}
				findings = append(findings, types.Finding{
					Rule:     "test-empty-body",
					Family:   "ai-test-slop",
					Severity: sev,
					File:     relPath,
					Line:     i + 1,
					Language: lang,
					Message:  "Test block contains no meaningful assertions.",
					FixHint:  "Add expect()/assert checks verifying real behavior.",
					Snippet:  tr,
					Engine:   types.RuleKindBuiltin,
				})
			}
		}
	}
	return findings
}
