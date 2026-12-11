// Package cli implements the all-in-one mp-lint command-line interface.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	mplint "github.com/machinepulse-ai/mp-lint"
	"github.com/machinepulse-ai/mp-lint/internal/agent"
	"github.com/machinepulse-ai/mp-lint/internal/analyzer"
	"github.com/machinepulse-ai/mp-lint/internal/config"
	"github.com/machinepulse-ai/mp-lint/internal/gitdiff"
	"github.com/machinepulse-ai/mp-lint/internal/judge"
	"github.com/machinepulse-ai/mp-lint/internal/policy"
	"github.com/machinepulse-ai/mp-lint/internal/redact"
	"github.com/machinepulse-ai/mp-lint/internal/report"
	"github.com/machinepulse-ai/mp-lint/internal/schema"
	"github.com/machinepulse-ai/mp-lint/internal/stats"
	"github.com/machinepulse-ai/mp-lint/internal/types"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// Run dispatches CLI arguments and returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stdout)
		return 0
	}
	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch cmd {
	case "check", "scan":
		return runCheck(rest, stdout, stderr)
	case "setup", "install":
		return runSetup(rest, false, stdout, stderr)
	case "hook":
		return runHook(rest, stdin, stdout, stderr)
	case "rule", "rules":
		return runRule(rest, stdout, stderr)
	case "policy":
		return runPolicy(rest, stdout, stderr)
	case "boundary", "boundaries":
		return runBoundary(rest, stdout, stderr)
	case "judge":
		return runJudge(rest, stdout, stderr)
	case "schema", "schemas":
		return runSchema(rest, stdout, stderr)
	case "doctor":
		return runDoctor(rest, stdout, stderr)
	case "stats":
		return runStats(rest, stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "mp-lint v%s\n", mplint.Version)
		return 0
	case "help", "-h", "--help":
		printRootUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", cmd)
		printRootUsage(stderr)
		return 2
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprintf(w, `mp-lint v%s — Fast AST + AI Code Quality Gate & Multi-Agent Skill CLI

Usage:
  mp-lint <command> [flags]

Core Commands:
  check      Run deterministic AST, AI-quality, boundary, custom rules & optional BYO judge
  setup      One-click install/uninstall embedded Skill + Hooks for Claude Code, Codex & AGY
  hook       Execute agent lifecycle hooks (run | stop | pre-push | install)
  rule       Manage custom code review rules (list | init | add | test | validate)
  policy     Inspect, edit & validate local/remote dynamic threshold policies (show | init | set | validate)
  boundary   Scaffold & validate declarative architecture layer boundaries (init | validate)
  judge      Configure, test & calibrate BYO semantic judges (init | show | test | calibrate)
  schema     Export & validate formal JSON Schemas (export | validate)
  stats      Show strictly local usage, block rate, judge noise-filter & spend stats
  doctor     Check CLI, Git, ast-grep, agent skills/hooks, user config & policy health
  version    Print CLI version

Run 'mp-lint <command> --help' for subcommand flags.
`, mplint.Version)
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		root           string
		baseRef        string
		allFiles       bool
		fast           bool
		format         string
		reportOut      string
		maxItems       int
		astGrepBin     string
		requireAstGrep bool
		enableJudge    bool
		provider       string
		baseURL        string
		model          string
		mode           string
		profile        string
		configFile     string
		policyURL      string
		policyFile     string
		maxQuestions   int
		maxCostUSD     float64
		strict         bool
		filesFlag      multiFlag
		rulesDirs      multiFlag
		pluginsFlag    multiFlag
		knownRulesFlag multiFlag
		boundsFlag     multiFlag
		gatesFlag      multiFlag
	)

	fs.StringVar(&root, "root", "", "Repository root directory (default: auto-detect Git root)")
	fs.StringVar(&baseRef, "base", "", "Git base ref for incremental added-line diff mode (e.g. origin/main)")
	fs.Var(&filesFlag, "files", "Explicit repo-relative files to scan (repeatable or comma-separated)")
	fs.BoolVar(&allFiles, "all", false, "Scan all tracked/untracked source files in the repository")
	fs.BoolVar(&fast, "fast", false, "Skip slower cross-repository dependency catalog checks")
	fs.StringVar(&format, "format", report.FormatText, "Output format: text | json | sarif | agent-md")
	fs.StringVar(&reportOut, "report", "", "Optional path to write rendered report")
	fs.IntVar(&maxItems, "max-items", 15, "Maximum findings shown in agent-md work orders")
	fs.Var(&rulesDirs, "rules-dir", "Extra directory containing custom rule packs (repeatable)")
	fs.Var(&pluginsFlag, "plugin", "Trusted external checker plugin command conforming to mp-lint-plugin/1 (repeatable)")
	fs.Var(&knownRulesFlag, "known-rule", "Trusted external rule ID accepted in inline lint-exception comments (repeatable)")
	fs.StringVar(&astGrepBin, "ast-grep-bin", "", "Path to ast-grep / sg binary")
	fs.BoolVar(&requireAstGrep, "require-ast-grep", false, "Fail if ast-grep binary is unavailable")
	fs.BoolVar(&enableJudge, "judge", false, "Enable BYO semantic judge filtering on ambiguous findings")
	fs.StringVar(&provider, "provider", "", "Judge provider override: auto | decisions | openai-compat | http-judge")
	fs.StringVar(&baseURL, "base-url", "", "Judge API base URL override")
	fs.StringVar(&model, "model", "", "Judge model override")
	fs.StringVar(&mode, "mode", "", "Judge scoring mode override: auto | logprobs | json")
	fs.StringVar(&profile, "profile", "", "Named profile from ~/.config/mp-lint/config.toml")
	fs.StringVar(&configFile, "config", "", "Explicit personal user config path")
	fs.StringVar(&policyURL, "policy-url", "", "Remote HTTP/HTTPS or file:// dynamic policy URL")
	fs.StringVar(&policyFile, "policy-file", "", "Local user dynamic policy JSON/YAML file")
	fs.Var(&boundsFlag, "bound", "Override family noise bound: family=permille (repeatable)")
	fs.Var(&gatesFlag, "gate", "Override rule/family gate: rule=error|warning|off (repeatable)")
	fs.IntVar(&maxQuestions, "max-questions", 0, "Override max judge questions per run")
	fs.Float64Var(&maxCostUSD, "max-cost-usd", -1, "Override max judge USD cost cap per run")
	fs.BoolVar(&strict, "strict", false, "Treat warnings as non-zero exit failures")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	bounds, err := config.ParseBoundItems(boundsFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	gates, err := config.ParseGateItems(gatesFlag)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	repoRoot := resolveRoot(root)
	ov := config.Overrides{
		Provider:           provider,
		BaseURL:            baseURL,
		Model:              model,
		Mode:               mode,
		Profile:            profile,
		PolicyURL:          policyURL,
		PolicyFile:         policyFile,
		ConfigFile:         configFile,
		Bounds:             bounds,
		GateOverrides:      gates,
		RulesDirs:          rulesDirs,
		Plugins:            pluginsFlag,
		KnownExternalRules: splitCSV(knownRulesFlag),
	}
	if maxQuestions > 0 {
		ov.MaxQuestions = &maxQuestions
	}
	if maxCostUSD >= 0 {
		ov.MaxCostUSD = &maxCostUSD
	}

	cfg, err := config.Resolve(repoRoot, ov)
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 2
	}
	if astGrepBin != "" {
		cfg.AstGrepBin = astGrepBin
	}

	pol, err := policy.Resolve(cfg, repoRoot)
	if err != nil {
		fmt.Fprintf(stderr, "policy error: %v\n", err)
		return 2
	}

	start := time.Now()
	var (
		scanMode   string
		targetList []string
		addedLines map[string]map[int]bool
	)

	explicitFiles := splitMultiFiles(filesFlag, fs.Args(), repoRoot)
	switch {
	case len(explicitFiles) > 0:
		scanMode = "files"
		targetList = explicitFiles
	case allFiles:
		scanMode = "all"
		targetList, err = gitdiff.ListRepoFiles(repoRoot)
		if err != nil {
			fmt.Fprintf(stderr, "file discovery error: %v\n", err)
			return 2
		}
	default:
		if baseRef == "" {
			baseRef = detectDefaultBaseRef(repoRoot)
		}
		if baseRef != "" {
			scanMode = "incremental"
			changes, diffErr := gitdiff.ChangedAgainstBase(repoRoot, baseRef)
			if diffErr != nil {
				fmt.Fprintf(stderr, "git diff error: %v\n", diffErr)
				return 2
			}
			targetList = changes.Files
			addedLines = changes.AddedLines
		} else {
			scanMode = "all"
			targetList, err = gitdiff.ListRepoFiles(repoRoot)
			if err != nil {
				fmt.Fprintf(stderr, "file discovery error: %v\n", err)
				return 2
			}
		}
	}

	ctx := context.Background()
	var (
		findings     []types.Finding
		sgUsed       bool
		sgVer        string
		customRules  []analyzer.CompiledCustomRule
		pluginsUsed  []string
		pluginErrors []string
	)
	if len(targetList) > 0 || len(cfg.Plugins) > 0 {
		runRes, runErr := analyzer.RunDetailed(ctx, analyzer.Options{
			Root:               repoRoot,
			BaseRef:            baseRef,
			Mode:               scanMode,
			Files:              targetList,
			All:                allFiles,
			Fast:               fast,
			AstGrepBin:         cfg.AstGrepBin,
			RequireAstGrep:     requireAstGrep,
			ExtraRuleDirs:      cfg.RulesDirs,
			Plugins:            cfg.Plugins,
			KnownExternalRules: cfg.KnownExternalRules,
			Policy:             pol,
			AddedLines:         addedLines,
		})
		if runErr != nil {
			fmt.Fprintf(stderr, "scan error: %v\n", runErr)
			return 2
		}
		findings = runRes.Findings
		sgUsed = runRes.AstGrepUsed
		sgVer = runRes.AstGrepVersion
		customRules = runRes.CustomRules
		pluginsUsed = runRes.PluginsUsed
		pluginErrors = runRes.PluginErrors
	}

	rep := &types.Report{
		Version:        mplint.Version,
		Mode:           scanMode,
		Root:           repoRoot,
		BaseRef:        baseRef,
		Complete:       len(pluginErrors) == 0,
		Timestamp:      time.Now().UTC(),
		FilesChecked:   len(targetList),
		AstGrepUsed:    sgUsed,
		AstGrepVersion: sgVer,
		PluginsUsed:    pluginsUsed,
		Findings:       findings,
		Errors:         pluginErrors,
	}

	if enableJudge {
		jSum, jOK := judge.Apply(ctx, repoRoot, cfg, pol, rep.Findings, customRules)
		rep.Judge = jSum
		if !jOK {
			rep.Complete = false
			if jSum.Error != "" {
				rep.Errors = append(rep.Errors, "judge: "+jSum.Error)
			}
		}
	}

	rep.DurationMS = time.Since(start).Milliseconds()
	for _, f := range rep.Findings {
		switch {
		case f.Exception != "":
			rep.ExceptionCount++
		case f.JudgeNoise:
			rep.NoiseCount++
		case f.Severity == types.SeverityError:
			rep.BlockingCount++
		default:
			rep.WarningCount++
		}
	}

	rendered, err := report.Render(rep, format, maxItems)
	if err != nil {
		fmt.Fprintf(stderr, "report error: %v\n", err)
		return 2
	}
	if reportOut != "" {
		if err := config.AtomicWriteFile(reportOut, []byte(rendered), 0o644); err != nil {
			fmt.Fprintf(stderr, "failed writing report %s: %v\n", reportOut, err)
			return 2
		}
	}
	_, _ = io.WriteString(stdout, rendered)

	blocked := !rep.Complete || rep.BlockingCount > 0 || (strict && rep.WarningCount > 0)
	blockKind := ""
	if blocked {
		if rep.BlockingCount > 0 || (strict && rep.WarningCount > 0) {
			blockKind = stats.BlockKindCode
		} else {
			blockKind = stats.BlockKindError
		}
	}
	stats.RecordReport(stats.SourceCheck, "", repoRoot, rep, blocked, blockKind)

	if blocked {
		return 1
	}
	return 0
}

func runSetup(args []string, hooksOnlyDefault bool, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		agentName      string
		scope          string
		root           string
		cliBin         string
		skillsOnly     bool
		hooksOnly      bool
		noBlockOnError bool
		strict         bool
		timeoutSec     int
		uninstall      bool
		format         string
	)
	fs.StringVar(&agentName, "agent", agent.AgentAll, "Target agent: claude | codex | agy | all")
	fs.StringVar(&scope, "scope", agent.ScopeUser, "Installation scope: user | project")
	fs.StringVar(&root, "root", "", "Project root when --scope=project")
	fs.StringVar(&cliBin, "cli-bin", "mp-lint", "Command/path to mp-lint binary invoked by hooks")
	fs.BoolVar(&skillsOnly, "skills-only", false, "Install/uninstall only skills (skip hooks)")
	fs.BoolVar(&hooksOnly, "hooks-only", hooksOnlyDefault, "Install/uninstall only hooks (skip skills)")
	fs.BoolVar(&noBlockOnError, "no-block-on-error", false, "Emit hook feedback without blocking agent turn")
	fs.BoolVar(&strict, "strict", false, "Also block on warnings in agent hooks")
	fs.IntVar(&timeoutSec, "timeout", 15, "Hook execution timeout in seconds")
	fs.BoolVar(&uninstall, "uninstall", false, "Remove mp-lint skills and hooks")
	fs.StringVar(&format, "format", "text", "Output format: text | json")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if skillsOnly && hooksOnly {
		fmt.Fprintln(stderr, "error: --skills-only and --hooks-only are mutually exclusive")
		return 2
	}

	installSkills := !hooksOnly
	installHooks := !skillsOnly
	res, err := agent.RunSetup(agent.SetupOptions{
		Agent:         agentName,
		Scope:         scope,
		Root:          resolveRoot(root),
		CLIBin:        cliBin,
		InstallSkills: installSkills,
		InstallHooks:  installHooks,
		BlockOnError:  !noBlockOnError,
		Strict:        strict,
		TimeoutSec:    timeoutSec,
		Uninstall:     uninstall,
	})
	if err != nil {
		fmt.Fprintf(stderr, "setup error: %v\n", err)
		return 2
	}

	if format == "json" {
		raw, _ := json.MarshalIndent(res, "", "  ")
		_, _ = stdout.Write(append(raw, '\n'))
		return 0
	}
	verb := "Setup"
	if uninstall {
		verb = "Uninstall"
	}
	fmt.Fprintf(stdout, "%s complete (agent=%s, scope=%s):\n", verb, res.Agent, res.Scope)
	for _, a := range res.Actions {
		fmt.Fprintf(stdout, "  [%s] %-6s %-5s %s\n", a.Action, a.Agent, a.Kind, a.Path)
	}
	return 0
}

const (
	hookSubcmdPrePush   = "pre-push"
	hookFlagSetPrePush  = "hook pre-push"
	defaultHookMaxItems = 15
	exitCodeUsageError  = 2
)

func runHook(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: mp-lint hook <run|stop|pre-push|install> [flags]")
		return exitCodeUsageError
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch sub {
	case "install":
		return runSetup(rest, true, stdout, stderr)
	case hookSubcmdPrePush:
		fs := flag.NewFlagSet(hookFlagSetPrePush, flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			agentName      string
			format         string
			baseRef        string
			noBlockOnError bool
			strict         bool
			noJudge        bool
			maxItems       int
			root           string
		)
		fs.StringVar(&agentName, "agent", agent.AgentClaude, "Agent dialect: claude | codex | agy")
		fs.StringVar(&format, "format", report.FormatAgentMD, "Report format: agent-md | text | json")
		fs.StringVar(&baseRef, "base", "", "Override Git base ref (auto-detected from nearest origin/dev or origin/main when omitted)")
		fs.BoolVar(&noBlockOnError, "no-block-on-error", false, "Warn on stderr without denying git push")
		fs.BoolVar(&strict, "strict", false, "Deny git push on warnings too")
		fs.BoolVar(&noJudge, "no-judge", false, "Disable configured semantic judge during pre-push check")
		fs.IntVar(&maxItems, "max-items", defaultHookMaxItems, "Maximum findings rendered")
		fs.StringVar(&root, "root", "", "Override repository root")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return exitCodeUsageError
		}
		return agent.RunPrePushHook(context.Background(), stdin, stdout, stderr, agent.PrePushOptions{
			Agent:        agentName,
			Format:       format,
			BaseRef:      baseRef,
			BlockOnError: !noBlockOnError,
			Strict:       strict,
			EnableJudge:  !noJudge,
			MaxItems:     maxItems,
			RootOverride: root,
		})
	case "run":
		fs := flag.NewFlagSet("hook run", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			agentName      string
			format         string
			noBlockOnError bool
			strict         bool
			maxItems       int
			root           string
		)
		fs.StringVar(&agentName, "agent", agent.AgentClaude, "Agent dialect: claude | codex | agy")
		fs.StringVar(&format, "format", report.FormatAgentMD, "Report format: agent-md | text | json")
		fs.BoolVar(&noBlockOnError, "no-block-on-error", false, "Never exit 2 on blocking errors")
		fs.BoolVar(&strict, "strict", false, "Block on warnings too")
		fs.IntVar(&maxItems, "max-items", 15, "Maximum findings rendered")
		fs.StringVar(&root, "root", "", "Override repository root")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		return agent.RunPostToolUse(context.Background(), stdin, stdout, stderr, agent.HookRunOptions{
			Agent:        agentName,
			Format:       format,
			BlockOnError: !noBlockOnError,
			Strict:       strict,
			MaxItems:     maxItems,
			RootOverride: root,
		})
	case "stop":
		fs := flag.NewFlagSet("hook stop", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			agentName      string
			noBlockOnError bool
			strict         bool
			maxItems       int
		)
		fs.StringVar(&agentName, "agent", agent.AgentAGY, "Agent dialect: agy")
		fs.BoolVar(&noBlockOnError, "no-block-on-error", false, "Always allow without requesting continuation")
		fs.BoolVar(&strict, "strict", false, "Request continuation on warnings too")
		fs.IntVar(&maxItems, "max-items", 15, "Maximum findings rendered")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		return agent.RunAGYStop(context.Background(), stdin, stdout, agent.HookRunOptions{
			Agent:        agentName,
			Format:       report.FormatAgentMD,
			BlockOnError: !noBlockOnError,
			Strict:       strict,
			MaxItems:     maxItems,
		})
	default:
		fmt.Fprintf(stderr, "unknown hook subcommand %q; expected run, stop, pre-push, or install\n", sub)
		return 2
	}
}

func runRule(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: mp-lint rule <list|init|add|test|validate> [flags]")
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch sub {
	case "list":
		fs := flag.NewFlagSet("rule list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			root      string
			format    string
			rulesDirs multiFlag
		)
		fs.StringVar(&root, "root", "", "Repository root")
		fs.StringVar(&format, "format", "text", "Output format: text | json")
		fs.Var(&rulesDirs, "rules-dir", "Extra custom rule directory")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		repoRoot := resolveRoot(root)
		cfg, err := config.Resolve(repoRoot, config.Overrides{RulesDirs: rulesDirs})
		if err != nil {
			fmt.Fprintf(stderr, "config error: %v\n", err)
			return 2
		}
		pol, err := policy.Resolve(cfg, repoRoot)
		if err != nil {
			fmt.Fprintf(stderr, "policy error: %v\n", err)
			return 2
		}
		metas, err := analyzer.ListAllRules(repoRoot, cfg.RulesDirs, pol)
		if err != nil {
			fmt.Fprintf(stderr, "rule load error: %v\n", err)
			return 2
		}
		if format == "json" {
			raw, _ := json.MarshalIndent(metas, "", "  ")
			_, _ = stdout.Write(append(raw, '\n'))
			return 0
		}
		fmt.Fprintf(stdout, "%-32s %-14s %-8s %-20s %s\n", "RULE ID", "KIND", "SEVERITY", "FAMILY", "SOURCE")
		for _, m := range metas {
			fam := m.Family
			if fam == "" {
				fam = "-"
			}
			fmt.Fprintf(stdout, "%-32s %-14s %-8s %-20s %s\n", m.ID, m.Kind, m.Severity, fam, m.Source)
		}
		fmt.Fprintf(stdout, "\ntotal: %d rules\n", len(metas))
		return 0

	case "init":
		fs := flag.NewFlagSet("rule init", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var scope, root, outFile string
		fs.StringVar(&scope, "scope", "project", "Target scope: project | user")
		fs.StringVar(&root, "root", "", "Repository root")
		fs.StringVar(&outFile, "file", "", "Explicit output YAML path")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		target := outFile
		if target == "" {
			if scope == "user" {
				target = filepath.Join(config.UserConfigDir(), "rules", "custom-rules.yml")
			} else {
				target = filepath.Join(resolveRoot(root), ".mp-lint", "rules", "custom-rules.yml")
			}
		}
		starter := `# yaml-language-server: $schema=https://raw.githubusercontent.com/machinepulse-ai/mp-lint/main/schemas/rules.schema.json
schema_version: 1
rules:
  - id: team-no-debug-print
    kind: regex
    severity: warning
    languages: [go, python, typescript]
    exclude_paths: ["**/*_test.go", "**/tests/**", "**/*.test.ts"]
    pattern: '\b(fmt\.Print(?:ln|f)?|console\.log|print)\s*\('
    message: "Avoid ad-hoc stdout debug prints in production code; use structured logging."
    fix_hint: "Replace with your project's structured logger."
    examples:
      valid:
        - 'logger.info("request completed")'
      invalid:
        - 'console.log("debug payload")'
`
		if _, err := os.Stat(target); err == nil {
			fmt.Fprintf(stderr, "rule file already exists: %s (edit it or use `mp-lint rule add`)\n", target)
			return 1
		}
		if err := config.AtomicWriteFile(target, []byte(starter), 0o644); err != nil {
			fmt.Fprintf(stderr, "failed writing %s: %v\n", target, err)
			return 2
		}
		fmt.Fprintf(stdout, "Created starter custom rule pack: %s\nRun `mp-lint rule test` to verify its examples.\n", target)
		return 0

	case "add":
		fs := flag.NewFlagSet("rule add", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			id, kind, severity, pattern, excludePattern, message, fixHint  string
			family, question, scope, root, filePath                        string
			defaultBound                                                   int
			langsFlag, pathsFlag, excludePathsFlag, validFlag, invalidFlag multiFlag
		)
		fs.StringVar(&id, "id", "", "Unique kebab-case rule ID (required)")
		fs.StringVar(&kind, "kind", types.RuleKindRegex, "Rule kind: regex | judge")
		fs.StringVar(&severity, "severity", types.SeverityWarning, "Severity: error | warning")
		fs.Var(&langsFlag, "languages", "Languages (repeatable or comma-separated, e.g. go,python)")
		fs.Var(&pathsFlag, "paths", "Include file globs (repeatable)")
		fs.Var(&excludePathsFlag, "exclude-paths", "Exclude file globs (repeatable)")
		fs.StringVar(&pattern, "pattern", "", "Regex pattern matching candidate lines (required)")
		fs.StringVar(&excludePattern, "exclude-pattern", "", "Optional regex excluding benign lines")
		fs.StringVar(&message, "message", "", "Human/agent diagnostic message (required)")
		fs.StringVar(&fixHint, "fix-hint", "", "Actionable fix instruction")
		fs.StringVar(&family, "family", "", "Judge family name (required when kind=judge)")
		fs.StringVar(&question, "question", "", "Yes/no semantic judge question (required when kind=judge)")
		fs.IntVar(&defaultBound, "default-bound", 200, "Default noise_below_permille for judge rule")
		fs.Var(&validFlag, "valid", "Valid non-matching code sample for rule test (repeatable)")
		fs.Var(&invalidFlag, "invalid", "Invalid matching code sample for rule test (repeatable)")
		fs.StringVar(&scope, "scope", "project", "Target scope: project | user")
		fs.StringVar(&root, "root", "", "Repository root")
		fs.StringVar(&filePath, "file", "", "Target rule pack YAML path")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}

		target := filePath
		if target == "" {
			if scope == "user" {
				target = filepath.Join(config.UserConfigDir(), "rules", "custom-rules.yml")
			} else {
				target = filepath.Join(resolveRoot(root), ".mp-lint", "rules", "custom-rules.yml")
			}
		}

		var pack types.CustomRulePack
		if raw, err := os.ReadFile(target); err == nil { // #nosec G304 -- reads CLI-specified local rule pack path
			existing, err := schema.ValidateRulePackRaw(raw, target)
			if err != nil {
				fmt.Fprintf(stderr, "existing rule pack invalid (%s): %v\n", target, err)
				return 2
			}
			pack = *existing
		} else {
			pack = types.CustomRulePack{SchemaVersion: 1}
		}

		newRule := types.CustomRule{
			ID:             strings.TrimSpace(id),
			Kind:           strings.ToLower(strings.TrimSpace(kind)),
			Severity:       strings.ToLower(strings.TrimSpace(severity)),
			Languages:      splitCSV(langsFlag),
			Paths:          splitCSV(pathsFlag),
			ExcludePaths:   splitCSV(excludePathsFlag),
			Pattern:        pattern,
			ExcludePattern: excludePattern,
			Message:        strings.TrimSpace(message),
			FixHint:        strings.TrimSpace(fixHint),
		}
		if newRule.Kind == types.RuleKindJudge {
			newRule.Judge = &types.CustomRuleJudgeSpec{
				Family:               strings.TrimSpace(family),
				Question:             strings.TrimSpace(question),
				DefaultBoundPermille: defaultBound,
			}
		}
		if len(validFlag) > 0 || len(invalidFlag) > 0 {
			newRule.Examples = &types.RuleExamples{
				Valid:   validFlag,
				Invalid: invalidFlag,
			}
		}

		replaced := false
		for i := range pack.Rules {
			if pack.Rules[i].ID == newRule.ID {
				pack.Rules[i] = newRule
				replaced = true
				break
			}
		}
		if !replaced {
			pack.Rules = append(pack.Rules, newRule)
		}

		rawYAML, err := yaml.Marshal(pack)
		if err != nil {
			fmt.Fprintf(stderr, "marshal error: %v\n", err)
			return 2
		}
		if _, err := schema.ValidateRulePackRaw(rawYAML, target); err != nil {
			fmt.Fprintf(stderr, "validation error: %v\n", err)
			return 2
		}
		if err := config.AtomicWriteFile(target, rawYAML, 0o644); err != nil {
			fmt.Fprintf(stderr, "write error: %v\n", err)
			return 2
		}
		verb := "Added"
		if replaced {
			verb = "Updated"
		}
		fmt.Fprintf(stdout, "%s rule %q in %s\n", verb, newRule.ID, target)
		return 0

	case "test":
		fs := flag.NewFlagSet("rule test", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			root      string
			format    string
			rulesDirs multiFlag
		)
		fs.StringVar(&root, "root", "", "Repository root")
		fs.StringVar(&format, "format", "text", "Output format: text | json")
		fs.Var(&rulesDirs, "rules-dir", "Extra custom rule directory")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		repoRoot := resolveRoot(root)
		cfg, err := config.Resolve(repoRoot, config.Overrides{RulesDirs: rulesDirs})
		if err != nil {
			fmt.Fprintf(stderr, "config error: %v\n", err)
			return 2
		}
		customs, err := analyzer.LoadCustomRules(analyzer.DiscoverCustomRuleDirs(repoRoot, cfg.RulesDirs))
		if err != nil {
			fmt.Fprintf(stderr, "rule load error: %v\n", err)
			return 2
		}
		results := analyzer.TestCustomRules(customs)
		failed := 0
		for _, r := range results {
			if !r.Passed {
				failed++
			}
		}
		if format == "json" {
			raw, _ := json.MarshalIndent(results, "", "  ")
			_, _ = stdout.Write(append(raw, '\n'))
		} else {
			if len(results) == 0 {
				fmt.Fprintln(stdout, "No custom rules with examples found.")
			}
			for _, r := range results {
				status := "PASS"
				if !r.Passed {
					status = "FAIL"
				}
				fmt.Fprintf(stdout, "[%s] %s\n", status, r.RuleID)
				for _, fl := range r.Failures {
					fmt.Fprintf(stdout, "  - %s\n", fl)
				}
			}
		}
		if failed > 0 {
			return 1
		}
		return 0

	case "validate":
		if len(rest) == 0 {
			fmt.Fprintln(stderr, "Usage: mp-lint rule validate <path>")
			return 2
		}
		raw, err := os.ReadFile(rest[0])
		if err != nil {
			fmt.Fprintf(stderr, "read error: %v\n", err)
			return 2
		}
		pack, err := schema.ValidateRulePackRaw(raw, rest[0])
		if err != nil {
			fmt.Fprintf(stderr, "invalid rule pack: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "OK: %s (%d rules validated against rules.schema.json)\n", rest[0], len(pack.Rules))
		return 0

	default:
		fmt.Fprintf(stderr, "unknown rule subcommand %q; expected list, init, add, test, or validate\n", sub)
		return 2
	}
}

func runPolicy(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: mp-lint policy <show|init|set|validate> [flags]")
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch sub {
	case "show":
		fs := flag.NewFlagSet("policy show", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var root, cfgPath, profile, polURL, polFile, format string
		fs.StringVar(&root, "root", "", "Repository root")
		fs.StringVar(&cfgPath, "config", "", "Personal config file path")
		fs.StringVar(&profile, "profile", "", "Judge profile name")
		fs.StringVar(&polURL, "policy-url", "", "Remote or file:// policy URL override")
		fs.StringVar(&polFile, "policy-file", "", "Local user policy file override")
		fs.StringVar(&format, "format", "json", "Output format: json | text")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		repoRoot := resolveRoot(root)
		cfg, err := config.Resolve(repoRoot, config.Overrides{
			ConfigFile: cfgPath,
			Profile:    profile,
			PolicyURL:  polURL,
			PolicyFile: polFile,
		})
		if err != nil {
			fmt.Fprintf(stderr, "config error: %v\n", err)
			return 2
		}
		pol, err := policy.Resolve(cfg, repoRoot)
		if err != nil {
			fmt.Fprintf(stderr, "policy error: %v\n", err)
			return 2
		}
		if format == "text" {
			fmt.Fprintf(stdout, "Policy sources: %s\n", strings.Join(pol.PolicySources, " -> "))
			fmt.Fprintf(stdout, "CI tighten-only: %t\n", policy.IsCIEnvironment())
			fmt.Fprintf(stdout, "Max questions: %d | Max cost: $%.4f | Large func max lines: %d\n",
				pol.MaxQuestionsPerRequest, pol.MaxCostUSDPerRun, pol.RuleParams.LargeFunctionMaxLines)
			fams := make([]string, 0, len(pol.NoiseBelowPermille))
			for k := range pol.NoiseBelowPermille {
				fams = append(fams, k)
			}
			sort.Strings(fams)
			fmt.Fprintln(stdout, "\nNoise bounds (permille, 0..1000):")
			for _, f := range fams {
				fmt.Fprintf(stdout, "  %-28s %d (%.3f)\n", f, pol.NoiseBelowPermille[f], float64(pol.NoiseBelowPermille[f])/1000.0)
			}
			if len(pol.GateOverrides) > 0 {
				keys := make([]string, 0, len(pol.GateOverrides))
				for k := range pol.GateOverrides {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				fmt.Fprintln(stdout, "\nGate overrides:")
				for _, k := range keys {
					fmt.Fprintf(stdout, "  %-28s %s\n", k, pol.GateOverrides[k])
				}
			}
			return 0
		}
		raw, _ := json.MarshalIndent(pol, "", "  ")
		_, _ = stdout.Write(append(raw, '\n'))
		return 0

	case "init":
		fs := flag.NewFlagSet("policy init", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var scope, root, filePath string
		fs.StringVar(&scope, "scope", "project", "Target scope: project | user")
		fs.StringVar(&root, "root", "", "Repository root")
		fs.StringVar(&filePath, "file", "", "Explicit output policy JSON path")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		target := filePath
		if target == "" {
			if scope == "user" {
				target = filepath.Join(config.UserConfigDir(), "policy.json")
			} else {
				target = filepath.Join(resolveRoot(root), ".mp-lint-policy.json")
			}
		}
		if _, err := os.Stat(target); err == nil {
			fmt.Fprintf(stderr, "policy file already exists: %s (use `mp-lint policy set` to modify)\n", target)
			return 1
		}
		def, err := policy.DefaultPolicy()
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		starter := &types.Policy{
			Schema:                 "https://raw.githubusercontent.com/machinepulse-ai/mp-lint/main/schemas/policy.schema.json",
			SchemaVersion:          1,
			CalibratedForModel:     def.CalibratedForModel,
			NoiseBelowPermille:     def.NoiseBelowPermille,
			GateOverrides:          map[string]string{},
			MaxQuestionsPerRequest: def.MaxQuestionsPerRequest,
			MaxCostUSDPerRun:       def.MaxCostUSDPerRun,
			RuleParams:             def.RuleParams,
		}
		raw, _ := json.MarshalIndent(starter, "", "  ")
		if err := config.AtomicWriteFile(target, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(stderr, "write error: %v\n", err)
			return 2
		}
		fmt.Fprintf(stdout, "Created policy file: %s\n", target)
		return 0

	case "set":
		fs := flag.NewFlagSet("policy set", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			scope, root, filePath, calModel string
			maxQ                            int
			maxCost                         float64
			boundsFlag, gatesFlag           multiFlag
		)
		fs.StringVar(&scope, "scope", "user", "Target scope: user | project")
		fs.StringVar(&root, "root", "", "Repository root when --scope=project")
		fs.StringVar(&filePath, "file", "", "Explicit policy file path")
		fs.Var(&boundsFlag, "bound", "Set family=permille threshold (repeatable)")
		fs.Var(&gatesFlag, "gate", "Set rule=error|warning|off gate override (repeatable)")
		fs.IntVar(&maxQ, "max-questions", 0, "Set max_questions_per_request")
		fs.Float64Var(&maxCost, "max-cost-usd", -1, "Set max_cost_usd_per_run")
		fs.StringVar(&calModel, "calibrated-model", "", "Set calibrated_for_model")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		bounds, err := config.ParseBoundItems(boundsFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		gates, err := config.ParseGateItems(gatesFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		target := filePath
		if target == "" {
			if scope == "project" {
				target = filepath.Join(resolveRoot(root), ".mp-lint-policy.json")
			} else {
				target = filepath.Join(config.UserConfigDir(), "policy.json")
			}
		}
		var maxQPtr *int
		if maxQ > 0 {
			maxQPtr = &maxQ
		}
		var maxCostPtr *float64
		if maxCost >= 0 {
			maxCostPtr = &maxCost
		}
		pol, written, err := policy.WritePolicyFile(target, bounds, gates, maxQPtr, maxCostPtr, calModel)
		if err != nil {
			fmt.Fprintf(stderr, "policy update error: %v\n", err)
			return 2
		}
		raw, _ := json.MarshalIndent(pol, "", "  ")
		fmt.Fprintf(stdout, "Updated %s:\n%s\n", written, string(raw))
		return 0

	case "validate":
		fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var authEnv string
		fs.StringVar(&authEnv, "auth-env", "", "Environment variable holding bearer token for HTTP policy URL")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() == 0 {
			fmt.Fprintln(stderr, "Usage: mp-lint policy validate [--auth-env ENV] <file-or-url>")
			return 2
		}
		target := fs.Arg(0)
		var raw []byte
		if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
			req, err := http.NewRequest(http.MethodGet, target, nil)
			if err != nil {
				fmt.Fprintf(stderr, "invalid URL: %v\n", err)
				return 2
			}
			tok := ""
			if authEnv != "" {
				tok = strings.TrimSpace(os.Getenv(authEnv))
			}
			if tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
			if err != nil {
				fmt.Fprintf(stderr, "fetch error: %v\n", err)
				return 1
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				fmt.Fprintf(stderr, "HTTP %d fetching %s\n", resp.StatusCode, target)
				return 1
			}
			raw, err = io.ReadAll(io.LimitReader(resp.Body, policy.DefaultMaxResponseBytes+1))
			if err != nil {
				fmt.Fprintf(stderr, "read error: %v\n", err)
				return 1
			}
		} else {
			var err error
			raw, err = os.ReadFile(target) // #nosec G304 -- reads CLI-specified local policy path
			if err != nil {
				fmt.Fprintf(stderr, "read error: %v\n", err)
				return 2
			}
		}
		pol, err := schema.ValidatePolicyRaw(raw, false)
		if err != nil {
			fmt.Fprintf(stderr, "invalid policy: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "OK: %s validated against policy.schema.json (%d bounds, %d gate overrides)\n",
			target, len(pol.NoiseBelowPermille), len(pol.GateOverrides))
		return 0

	default:
		fmt.Fprintf(stderr, "unknown policy subcommand %q; expected show, init, set, or validate\n", sub)
		return 2
	}
}

func runBoundary(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: mp-lint boundary <init|validate> [flags]")
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch sub {
	case "init":
		fs := flag.NewFlagSet("boundary init", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var root, filePath string
		fs.StringVar(&root, "root", "", "Repository root")
		fs.StringVar(&filePath, "file", "", "Output path (default: .mp-lint-boundaries.yml)")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		target := filePath
		if target == "" {
			target = filepath.Join(resolveRoot(root), ".mp-lint-boundaries.yml")
		}
		if _, err := os.Stat(target); err == nil {
			fmt.Fprintf(stderr, "boundary file already exists: %s\n", target)
			return 1
		}
		starter := `# yaml-language-server: $schema=https://raw.githubusercontent.com/machinepulse-ai/mp-lint/main/schemas/boundaries.schema.json
schema_version: 1
rules:
  - id: domain-no-transport-import
    language: go
    severity: error
    from: ["internal/domain/**"]
    exclude_from: ["**/*_test.go"]
    forbid_imports: ["internal/api", "internal/handler", "net/http"]
    message: "Domain layer must stay decoupled from HTTP transport packages."
`
		if err := config.AtomicWriteFile(target, []byte(starter), 0o644); err != nil {
			fmt.Fprintf(stderr, "write error: %v\n", err)
			return 2
		}
		fmt.Fprintf(stdout, "Created boundary config: %s\n", target)
		return 0

	case "validate":
		if len(rest) == 0 {
			fmt.Fprintln(stderr, "Usage: mp-lint boundary validate <path>")
			return 2
		}
		raw, err := os.ReadFile(rest[0])
		if err != nil {
			fmt.Fprintf(stderr, "read error: %v\n", err)
			return 2
		}
		pack, err := schema.ValidateBoundaryPackRaw(raw)
		if err != nil {
			fmt.Fprintf(stderr, "invalid boundaries: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "OK: %s (%d boundary rules validated against boundaries.schema.json)\n", rest[0], len(pack.Rules))
		return 0

	default:
		fmt.Fprintf(stderr, "unknown boundary subcommand %q; expected init or validate\n", sub)
		return 2
	}
}

func runJudge(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: mp-lint judge <init|show|test|calibrate> [flags]")
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch sub {
	case "init":
		fs := flag.NewFlagSet("judge init", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			provider, baseURL, model, mode, apiKeyEnv, apiKey string
			policyURL, policyFile, policyAuthEnv              string
			policyAuthToken                                   string
			profile, configPath                               string
			policyTTL, maxQ, timeoutSec                       int
			maxCost                                           float64
			setDefault                                        bool
		)
		fs.StringVar(&provider, "provider", "", "Judge provider: auto | decisions | openai-compat | http-judge")
		fs.StringVar(&baseURL, "base-url", "", "Judge API base URL (default for decisions: https://router.karpo.ai)")
		fs.StringVar(&model, "model", "", "Judge model ID (default for decisions: karpo-decision-31b)")
		fs.StringVar(&mode, "mode", "", "Scoring mode: auto | logprobs | json")
		fs.StringVar(&apiKeyEnv, "api-key-env", "", "Env var name holding API key (recommended over inline key)")
		fs.StringVar(&apiKey, "api-key", "", "Inline API key (stored in 0600 personal config)")
		fs.StringVar(&policyURL, "policy-url", "", "Remote HTTP/HTTPS dynamic policy URL")
		fs.StringVar(&policyFile, "policy-file", "", "Local dynamic policy JSON/YAML path")
		fs.StringVar(&policyAuthEnv, "policy-auth-env", "", "Env var name holding Bearer token for remote policy URL")
		fs.StringVar(&policyAuthToken, "policy-auth-token", "", "Inline Bearer token for remote policy URL (stored in 0600 personal config)")
		fs.IntVar(&policyTTL, "policy-ttl", 300, "Remote policy cache TTL in seconds")
		fs.IntVar(&maxQ, "max-questions", 0, "Max questions per run")
		fs.Float64Var(&maxCost, "max-cost-usd", -1, "Max USD cost cap per run")
		fs.IntVar(&timeoutSec, "timeout", 0, "HTTP request timeout in seconds")
		fs.StringVar(&profile, "profile", "", "Named profile to create/update")
		fs.BoolVar(&setDefault, "set-default", false, "Set --profile as active default")
		fs.StringVar(&configPath, "config", "", "Personal config file path (default: ~/.config/mp-lint/config.toml)")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}

		update := types.JudgeProfileConfig{
			Provider:   provider,
			BaseURL:    baseURL,
			Model:      model,
			Mode:       mode,
			APIKeyEnv:  apiKeyEnv,
			APIKey:     apiKey,
			PolicyURL:  policyURL,
			PolicyFile: policyFile,
		}
		if policyURL != "" && (strings.HasPrefix(policyURL, "http://") || strings.HasPrefix(policyURL, "https://")) {
			update.PolicySource = &types.PolicySource{
				Type:       types.PolicySourceHTTP,
				URL:        policyURL,
				AuthEnv:    policyAuthEnv,
				AuthToken:  policyAuthToken,
				TTLSeconds: policyTTL,
			}
		} else if policyFile != "" {
			update.PolicySource = &types.PolicySource{
				Type: types.PolicySourceFile,
				Path: policyFile,
			}
		}
		if maxQ > 0 {
			update.MaxQuestionsPerRequest = &maxQ
		}
		if maxCost >= 0 {
			update.MaxCostUSDPerRun = &maxCost
		}
		if timeoutSec > 0 {
			update.TimeoutSeconds = &timeoutSec
		}

		written, err := config.WriteUserConfig(configPath, profile, setDefault, update)
		if err != nil {
			fmt.Fprintf(stderr, "judge init error: %v\n", err)
			return 2
		}
		fmt.Fprintf(stdout, "Saved personal judge config (0600): %s\n", written)
		return 0

	case "show":
		fs := flag.NewFlagSet("judge show", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var root, cfgPath, profile, format string
		fs.StringVar(&root, "root", "", "Repository root")
		fs.StringVar(&cfgPath, "config", "", "Personal config path")
		fs.StringVar(&profile, "profile", "", "Profile name")
		fs.StringVar(&format, "format", "json", "Output format: json | text")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		repoRoot := resolveRoot(root)
		cfg, err := config.Resolve(repoRoot, config.Overrides{ConfigFile: cfgPath, Profile: profile})
		if err != nil {
			fmt.Fprintf(stderr, "config error: %v\n", err)
			return 2
		}
		pol, err := policy.Resolve(cfg, repoRoot)
		if err != nil {
			fmt.Fprintf(stderr, "policy error: %v\n", err)
			return 2
		}
		displayCfg := *cfg
		if cfg.PolicySource != nil {
			psCopy := *cfg.PolicySource
			if psCopy.AuthToken != "" {
				psCopy.AuthToken = config.MaskSecret(psCopy.AuthToken)
			}
			displayCfg.PolicySource = &psCopy
		}
		if len(cfg.Headers) > 0 {
			safeHeaders := make(map[string]string, len(cfg.Headers))
			for k, v := range cfg.Headers {
				lk := strings.ToLower(k)
				if strings.Contains(lk, "auth") || strings.Contains(lk, "key") || strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "cookie") || strings.Contains(lk, "password") || strings.Contains(lk, "credential") {
					safeHeaders[k] = "(redacted)"
				} else {
					safeHeaders[k] = v
				}
			}
			displayCfg.Headers = safeHeaders
		}
		out := map[string]any{
			"config": &displayCfg,
			"policy": pol,
		}
		if format == "text" {
			fmt.Fprintf(stdout, "Provider: %s | Model: %s | Mode: %s\n", cfg.Provider, cfg.Model, cfg.Mode)
			fmt.Fprintf(stdout, "Base URL: %s\n", cfg.BaseURL)
			fmt.Fprintf(stdout, "API Key:  %s (source=%s)\n", cfg.APIKeyMasked, cfg.APIKeySource)
			fmt.Fprintf(stdout, "Sources:  %s\n", strings.Join(cfg.ConfigSources, ", "))
			fmt.Fprintf(stdout, "Policy:   %s\n", strings.Join(pol.PolicySources, " -> "))
			return 0
		}
		raw, _ := json.MarshalIndent(out, "", "  ")
		_, _ = stdout.Write(append(raw, '\n'))
		return 0

	case "test":
		fs := flag.NewFlagSet("judge test", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var root, cfgPath, profile, provider, baseURL, model, mode string
		fs.StringVar(&root, "root", "", "Repository root")
		fs.StringVar(&cfgPath, "config", "", "Personal config path")
		fs.StringVar(&profile, "profile", "", "Profile name")
		fs.StringVar(&provider, "provider", "", "Provider override")
		fs.StringVar(&baseURL, "base-url", "", "Base URL override")
		fs.StringVar(&model, "model", "", "Model override")
		fs.StringVar(&mode, "mode", "", "Mode override")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		repoRoot := resolveRoot(root)
		cfg, err := config.Resolve(repoRoot, config.Overrides{
			ConfigFile: cfgPath,
			Profile:    profile,
			Provider:   provider,
			BaseURL:    baseURL,
			Model:      model,
			Mode:       mode,
		})
		if err != nil {
			fmt.Fprintf(stderr, "config error: %v\n", err)
			return 2
		}
		// Local secret-redaction smoke test (construct synthetic sample dynamically from non-token fragments).
		syntheticSecret := strings.Join([]string{
			"Bearer ", "eyJhbGci", "OiJIUzI1NiJ9.", "eyJzdWIi", "OiIxMjM0NTY3ODkwIn0.", "abcDEF1234567890",
		}, "")
		scrubbed, audits, _ := redact.Text(syntheticSecret, "smoke.go", "snippet", nil)
		if strings.Contains(scrubbed, "eyJhbGci") || len(audits) == 0 {
			fmt.Fprintln(stderr, "redaction self-test failed")
			return 1
		}
		prov, err := judge.BuildProvider(cfg, nil)
		if err != nil {
			fmt.Fprintf(stderr, "provider error: %v\n", err)
			return 1
		}
		res, err := prov.Ask(context.Background(), []judge.Candidate{
			{
				Key:      "smoke_0",
				Rule:     "py-swallowed-except",
				Family:   "error-handling",
				File:     "smoke.py",
				Line:     2,
				Language: "python",
				Snippet:  "except Exception: pass",
				Context:  "try:\n    charge_card()\nexcept Exception:\n    pass",
				Question: "Does this snippet silently swallow an exception without propagating or logging it?",
			},
		}, 0.05)
		if err != nil {
			fmt.Fprintf(stderr, "judge connectivity test failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "OK: provider=%s model=%s mode=%s prob=%.3f calls=%d cost=$%.5f (redaction self-test passed)\n",
			res.Provider, res.Model, res.EffectiveMode, res.Answers["smoke_0"], res.Usage.Calls, res.Usage.EstimatedCost)
		return 0

	case "calibrate":
		fs := flag.NewFlagSet("judge calibrate", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var (
			casesPath, writePolicy, root, cfgPath, profile string
			targetRecall                                   float64
		)
		fs.StringVar(&casesPath, "cases", "", "Path to labeled calibration cases JSON (required)")
		fs.Float64Var(&targetRecall, "target-recall", 1.0, "Minimum positive recall to preserve (0..1)")
		fs.StringVar(&writePolicy, "write-policy", "", "Optional policy JSON file path to write calibrated bounds")
		fs.StringVar(&root, "root", "", "Repository root")
		fs.StringVar(&cfgPath, "config", "", "Personal config path")
		fs.StringVar(&profile, "profile", "", "Profile name")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if casesPath == "" {
			fmt.Fprintln(stderr, "error: --cases <path.json> is required")
			return 2
		}
		raw, err := os.ReadFile(casesPath) // #nosec G304 -- reads CLI-specified calibration cases file
		if err != nil {
			fmt.Fprintf(stderr, "read cases error: %v\n", err)
			return 2
		}
		var cases []judge.CalibrationCase
		if err := json.Unmarshal(raw, &cases); err != nil {
			var wrapped struct {
				Cases []judge.CalibrationCase `json:"cases"`
			}
			if wErr := json.Unmarshal(raw, &wrapped); wErr != nil || len(wrapped.Cases) == 0 {
				fmt.Fprintf(stderr, "invalid calibration JSON: %v\n", err)
				return 2
			}
			cases = wrapped.Cases
		}
		repoRoot := resolveRoot(root)
		cfg, err := config.Resolve(repoRoot, config.Overrides{ConfigFile: cfgPath, Profile: profile})
		if err != nil {
			fmt.Fprintf(stderr, "config error: %v\n", err)
			return 2
		}
		pol, err := policy.Resolve(cfg, repoRoot)
		if err != nil {
			fmt.Fprintf(stderr, "policy error: %v\n", err)
			return 2
		}
		calRep, err := judge.Calibrate(context.Background(), cfg, pol, cases, targetRecall)
		if err != nil {
			fmt.Fprintf(stderr, "calibration error: %v\n", err)
			return 1
		}
		if writePolicy != "" {
			_, written, err := policy.WritePolicyFile(writePolicy, calRep.Policy.NoiseBelowPermille, nil, nil, nil, calRep.Model)
			if err != nil {
				fmt.Fprintf(stderr, "failed writing calibrated policy: %v\n", err)
				return 1
			}
			fmt.Fprintf(stderr, "Wrote calibrated policy to %s\n", written)
		}
		out, _ := json.MarshalIndent(calRep, "", "  ")
		_, _ = stdout.Write(append(out, '\n'))
		return 0

	default:
		fmt.Fprintf(stderr, "unknown judge subcommand %q; expected init, show, test, or calibrate\n", sub)
		return 2
	}
}

func runSchema(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: mp-lint schema <export|validate> <config|policy|rules|boundaries|plugin> [file]")
		return 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch sub {
	case "export":
		fs := flag.NewFlagSet("schema export", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var outPath string
		fs.StringVar(&outPath, "out", "", "Write schema JSON to file instead of stdout")
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() == 0 {
			fmt.Fprintln(stderr, "Usage: mp-lint schema export <config|policy|rules|boundaries|plugin> [--out file]")
			return 2
		}
		raw, err := schema.Export(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		if outPath != "" {
			if err := config.AtomicWriteFile(outPath, raw, 0o644); err != nil {
				fmt.Fprintf(stderr, "write error: %v\n", err)
				return 2
			}
			fmt.Fprintf(stdout, "Exported schema to %s\n", outPath)
			return 0
		}
		_, _ = stdout.Write(raw)
		return 0

	case "validate":
		if len(rest) < 2 {
			fmt.Fprintln(stderr, "Usage: mp-lint schema validate <config|policy|rules|boundaries> <file>")
			return 2
		}
		kind := strings.ToLower(strings.TrimSpace(rest[0]))
		filePath := rest[1]
		var err error
		switch kind {
		case "config":
			_, err = config.LoadUserConfig(filePath)
		case "policy":
			raw, rErr := os.ReadFile(filePath) // #nosec G304 -- reads CLI-specified policy file for schema validation
			if rErr != nil {
				err = rErr
			} else {
				_, err = schema.ValidatePolicyRaw(raw, false)
			}
		case "rules":
			raw, rErr := os.ReadFile(filePath) // #nosec G304 -- reads CLI-specified rules file for schema validation
			if rErr != nil {
				err = rErr
			} else {
				_, err = schema.ValidateRulePackRaw(raw, filePath)
			}
		case "boundaries":
			raw, rErr := os.ReadFile(filePath) // #nosec G304 -- reads CLI-specified boundaries file for schema validation
			if rErr != nil {
				err = rErr
			} else {
				_, err = schema.ValidateBoundaryPackRaw(raw)
			}
		default:
			fmt.Fprintf(stderr, "unknown schema kind %q\n", kind)
			return 2
		}
		if err != nil {
			fmt.Fprintf(stderr, "schema validation failed (%s): %v\n", kind, err)
			return 1
		}
		fmt.Fprintf(stdout, "OK: %s conforms to %s.schema.json\n", filePath, kind)
		return 0

	default:
		fmt.Fprintf(stderr, "unknown schema subcommand %q; expected export or validate\n", sub)
		return 2
	}
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var root, format string
	fs.StringVar(&root, "root", "", "Repository root")
	fs.StringVar(&format, "format", "text", "Output format: text | json")
	if err := fs.Parse(restArgs(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	repoRoot := resolveRoot(root)
	home, _ := os.UserHomeDir()
	sgBin, sgVer := analyzer.ResolveAstGrep("")
	cfg, cfgErr := config.Resolve(repoRoot, config.Overrides{})
	var pol *types.Policy
	var polErr error
	if cfgErr == nil {
		pol, polErr = policy.Resolve(cfg, repoRoot)
	}
	var extraDirs []string
	if cfg != nil {
		extraDirs = cfg.RulesDirs
	}
	customs, ruleErr := analyzer.LoadCustomRules(analyzer.DiscoverCustomRuleDirs(repoRoot, extraDirs))
	_, bPath, bErr := analyzer.LoadBoundaries(repoRoot)

	checkExist := func(p string) bool {
		_, err := os.Stat(p)
		return err == nil
	}

	status := map[string]any{
		"version":          mplint.Version,
		"repo_root":        repoRoot,
		"ast_grep_bin":     sgBin,
		"ast_grep_version": sgVer,
		"config_ok":        cfgErr == nil,
		"policy_ok":        polErr == nil,
		"custom_rules":     len(customs),
		"boundaries_file":  bPath,
		"agents_user": map[string]bool{
			"claude_skill": checkExist(filepath.Join(home, ".claude", "skills", "mp-lint", "SKILL.md")),
			"claude_hook":  checkExist(filepath.Join(home, ".claude", "settings.json")),
			"codex_skill":  checkExist(filepath.Join(home, ".codex", "skills", "mp-lint", "SKILL.md")),
			"codex_hook":   checkExist(filepath.Join(home, ".codex", "hooks.json")),
			"agy_skill":    checkExist(filepath.Join(home, ".agents", "skills", "mp-lint", "SKILL.md")),
			"agy_hook":     checkExist(filepath.Join(home, ".gemini", "config", "hooks.json")),
		},
	}
	if cfg != nil {
		status["judge_provider"] = cfg.Provider
		status["judge_model"] = cfg.Model
		status["judge_key"] = cfg.APIKeyMasked
		status["rules_dirs"] = cfg.RulesDirs
		status["plugins"] = cfg.Plugins
	}
	if pol != nil {
		status["policy_sources"] = pol.PolicySources
	}
	if cfgErr != nil {
		status["config_error"] = cfgErr.Error()
	}
	if polErr != nil {
		status["policy_error"] = polErr.Error()
	}
	if ruleErr != nil {
		status["rules_error"] = ruleErr.Error()
	}
	if bErr != nil {
		status["boundaries_error"] = bErr.Error()
	}

	if format == "json" {
		raw, _ := json.MarshalIndent(status, "", "  ")
		_, _ = stdout.Write(append(raw, '\n'))
	} else {
		fmt.Fprintf(stdout, "mp-lint doctor (v%s)\n", mplint.Version)
		fmt.Fprintf(stdout, "  repo root:     %s\n", repoRoot)
		if sgBin != "" {
			fmt.Fprintf(stdout, "  ast-grep:      OK (%s @ %s)\n", sgVer, sgBin)
		} else {
			fmt.Fprintf(stdout, "  ast-grep:      optional (not found; built-in Go/Python/TS analyzers active)\n")
		}
		if cfgErr != nil {
			fmt.Fprintf(stdout, "  config:        FAIL (%v)\n", cfgErr)
		} else {
			fmt.Fprintf(stdout, "  config:        OK (provider=%s model=%s key=%s)\n", cfg.Provider, cfg.Model, cfg.APIKeyMasked)
		}
		if polErr != nil {
			fmt.Fprintf(stdout, "  policy:        FAIL (%v)\n", polErr)
		} else if pol != nil {
			fmt.Fprintf(stdout, "  policy:        OK (%s)\n", strings.Join(pol.PolicySources, " -> "))
		}
		if ruleErr != nil {
			fmt.Fprintf(stdout, "  custom rules:  FAIL (%v)\n", ruleErr)
		} else {
			fmt.Fprintf(stdout, "  custom rules:  OK (%d loaded)\n", len(customs))
		}
		if bErr != nil {
			fmt.Fprintf(stdout, "  boundaries:    FAIL (%v)\n", bErr)
		} else if bPath != "" {
			fmt.Fprintf(stdout, "  boundaries:    OK (%s)\n", bPath)
		} else {
			fmt.Fprintf(stdout, "  boundaries:    none configured\n")
		}
		au := status["agents_user"].(map[string]bool)
		fmt.Fprintf(stdout, "  agent skills:  claude=%t codex=%t agy=%t\n", au["claude_skill"], au["codex_skill"], au["agy_skill"])
	}
	if cfgErr != nil || polErr != nil || ruleErr != nil || bErr != nil {
		return 1
	}
	return 0
}

func runStats(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		days   int
		repo   string
		format string
		reset  bool
	)
	fs.IntVar(&days, "days", 7, "Lookback window in days (0 = all recorded history)")
	fs.StringVar(&repo, "repo", "", "Filter by repository basename")
	fs.StringVar(&format, "format", "text", "Output format: text | json")
	fs.BoolVar(&reset, "reset", false, "Clear the local stats history file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	path := stats.DefaultPath()
	if reset {
		if err := stats.Reset(path); err != nil {
			fmt.Fprintf(stderr, "error resetting local stats: %v\n", err)
			return 2
		}
		fmt.Fprintf(stdout, "Cleared local stats at %s\n", path)
		return 0
	}

	sum, err := stats.Summarize(path, days, repo, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "error reading local stats: %v\n", err)
		return 2
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sum); err != nil {
			fmt.Fprintf(stderr, "error encoding stats JSON: %v\n", err)
			return 2
		}
	case "text", "":
		_, _ = io.WriteString(stdout, stats.RenderText(sum))
	default:
		fmt.Fprintf(stderr, "unsupported format %q (expected text or json)\n", format)
		return 2
	}
	return 0
}

func restArgs(args []string) []string {
	if args == nil {
		return []string{}
	}
	return args
}

func resolveRoot(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		abs, err := filepath.Abs(config.ExpandHome(explicit))
		if err == nil {
			return abs
		}
		return explicit
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return gitdiff.DetectRoot(cwd)
}

func splitCSV(items []string) []string {
	var out []string
	for _, entry := range items {
		for _, tok := range strings.Split(entry, ",") {
			s := strings.TrimSpace(tok)
			if s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func splitMultiFiles(flagItems, positional []string, repoRoot string) []string {
	all := append(splitCSV(flagItems), positional...)
	var out []string
	seen := make(map[string]bool)
	for _, p := range all {
		rel := p
		if filepath.IsAbs(p) {
			if r, err := filepath.Rel(repoRoot, p); err == nil && !strings.HasPrefix(r, "..") {
				rel = r
			}
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if rel != "" && !seen[rel] {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	return out
}

func detectDefaultBaseRef(repoRoot string) string {
	for _, candidate := range []string{"origin/main", "origin/master", "main", "master"} {
		cmd := exec.Command("git", "rev-parse", "--verify", "--quiet", candidate) // #nosec G204 -- candidate comes from fixed static allowlist
		cmd.Dir = repoRoot
		if cmd.Run() == nil {
			return candidate
		}
	}
	return ""
}
