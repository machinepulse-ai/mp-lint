package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/machinepulse-ai/mp-lint/internal/config"
)

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestEndToEndCLIIncrementalRulePolicyAndSARIF(t *testing.T) {
	repo := t.TempDir()
	t.Setenv(config.EnvXDGConfig, t.TempDir())
	t.Setenv(config.EnvCacheDir, t.TempDir())

	runGit(t, repo, "init", "-b", "main")
	// Commit a legacy baseline file containing a pre-existing hollow stub that incremental check must ignore.
	if err := os.WriteFile(filepath.Join(repo, "legacy.py"), []byte("def old_stub():\n    pass\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "baseline")

	// Add a custom review rule via CLI and verify self-tests pass.
	var out, errBuf bytes.Buffer
	code := Run([]string{
		"rule", "add",
		"--root", repo,
		"--id", "no-eval-call",
		"--kind", "regex",
		"--severity", "error",
		"--languages", "python",
		"--pattern", `\beval\(`,
		"--message", "Do not call eval.",
		"--valid", "int(x)",
		"--invalid", "eval(user_input)",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("rule add failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"rule", "test", "--root", repo}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("rule test failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	// Tune policy via CLI and inspect resolved JSON.
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"policy", "set", "--scope", "project", "--root", repo, "--bound", "error-handling=240"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("policy set failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	// Introduce a new PR file violating our custom rule.
	if err := os.WriteFile(filepath.Join(repo, "feature.py"), []byte("def parse(v):\n    return eval(v)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Incremental check against main must flag feature.py (exit 1) and IGNORE legacy.py!
	out.Reset()
	errBuf.Reset()
	code = Run([]string{"check", "--root", repo, "--base", "main", "--format", "json"}, nil, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected blocking exit=1 on new violation, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var rep map[string]any
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON report: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "legacy.py") {
		t.Fatalf("incremental diff check leaked untouched baseline legacy.py: %s", out.String())
	}
	if !strings.Contains(out.String(), "no-eval-call") {
		t.Fatalf("expected custom rule no-eval-call finding: %s", out.String())
	}

	// Verify SARIF 2.1.0 output.
	out.Reset()
	errBuf.Reset()
	Run([]string{"check", "--root", repo, "--base", "main", "--format", "sarif"}, nil, &out, &errBuf)
	if !strings.Contains(out.String(), `"version": "2.1.0"`) {
		t.Fatalf("expected valid SARIF 2.1.0 output, got: %s", out.String())
	}

	// Clean fix passes incremental check with exit 0.
	if err := os.WriteFile(filepath.Join(repo, "feature.py"), []byte("def parse(v):\n    return int(v)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"check", "--root", repo, "--base", "main"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("expected clean code to pass with exit=0, got %d (%s)", code, out.String())
	}

	// Verify local stats CLI records the prior runs and supports json + reset.
	t.Setenv("MP_LINT_LOCAL_STATS", "1")
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"check", "--root", repo, "--base", "main"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("expected clean check with local stats enabled to exit 0, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"stats", "--days", "7", "--format", "json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("stats json failed (%d): %s", code, errBuf.String())
	}
	var sum map[string]any
	if err := json.Unmarshal(out.Bytes(), &sum); err != nil {
		t.Fatalf("invalid stats JSON: %v\n%s", err, out.String())
	}
	if sum["total_runs"].(float64) < 1 {
		t.Fatalf("expected >=1 recorded local run, got %+v", sum)
	}
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"stats", "--reset"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("stats reset failed (%d): %s", code, errBuf.String())
	}
}
