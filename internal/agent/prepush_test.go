package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/machinepulse-ai/mp-lint/internal/config"
)

func TestExtractGitPushTargets(t *testing.T) {
	baseCWD := "/workspace/default"

	cases := []struct {
		name       string
		cmd        string
		wantCount  int
		wantDir    string
		wantBranch string
	}{
		{
			name:      "simple git push",
			cmd:       "git push -u origin HEAD",
			wantCount: 1,
			wantDir:   baseCWD,
		},
		{
			name:       "chained cd commit and push",
			cmd:        "cd /workspace/repo-a && git add -A && git commit -m \"feat: update\" && git push -u origin HEAD:dev",
			wantCount:  1,
			wantDir:    "/workspace/repo-a",
			wantBranch: "dev",
		},
		{
			name:      "git -C worktree push with env prefix",
			cmd:       "GIT_SSH_COMMAND='ssh -i key' git -C /workspace/wt push --force-with-lease origin feature/x",
			wantCount: 1,
			wantDir:   "/workspace/wt",
		},
		{
			name:      "ignore quoted echo mentioning git push",
			cmd:       `echo "please run git push origin main"`,
			wantCount: 0,
		},
		{
			name:      "ignore git commit message mentioning git push",
			cmd:       `git commit -m "add git push hard block hook"`,
			wantCount: 0,
		},
		{
			name:      "ignore heredoc body mentioning git push",
			cmd:       "cat <<'EOF'\ngit push origin main\nEOF\necho done",
			wantCount: 0,
		},
		{
			name:      "ignore shell comment mentioning git push",
			cmd:       "# git push origin dev\ngit status",
			wantCount: 0,
		},
		{
			name:      "ignore dry-run push",
			cmd:       "git push --dry-run origin HEAD",
			wantCount: 0,
		},
		{
			name:      "ignore branch deletion with --delete",
			cmd:       "git push --delete origin old-branch",
			wantCount: 0,
		},
		{
			name:      "ignore branch deletion with colon refspec",
			cmd:       "git push origin :old-branch",
			wantCount: 0,
		},
		{
			name:      "ignore tags-only push",
			cmd:       "git push --tags origin",
			wantCount: 0,
		},
		{
			name:       "do not bypass when --tags combined with explicit refspec",
			cmd:        "git push --tags origin HEAD:main",
			wantCount:  1,
			wantDir:    baseCWD,
			wantBranch: "main",
		},
		{
			name:       "detect nested bash -lc git push",
			cmd:        `bash -lc 'cd /workspace/nested && git push origin HEAD:dev'`,
			wantCount:  1,
			wantDir:    "/workspace/nested",
			wantBranch: "dev",
		},
		{
			name:       "detect nested sh -c git push",
			cmd:        `sh -c "git push origin main"`,
			wantCount:  1,
			wantDir:    baseCWD,
			wantBranch: "main",
		},
		{
			name:      "detect eval git push",
			cmd:       `eval "git push origin HEAD"`,
			wantCount: 1,
			wantDir:   baseCWD,
		},
		{
			name:       "detect bash -O extglob -c git push",
			cmd:        `bash -O extglob -o errexit -c 'git push origin HEAD:main'`,
			wantCount:  1,
			wantDir:    baseCWD,
			wantBranch: "main",
		},
		{
			name: "detect deeply nested 7-level sh -c wrappers without fail-open",
			cmd: func() string {
				s := "git push origin HEAD"
				for i := 0; i < 7; i++ {
					s = "sh -c " + shellQuoteArg(s)
				}
				return s
			}(),
			wantCount: 1,
			wantDir:   baseCWD,
		},
		{
			name:      "same nested sh -c script across two different cwds yields both targets",
			cmd:       `cd /workspace/clean && sh -c 'git push origin HEAD' && cd /workspace/dirty && sh -c 'git push origin HEAD'`,
			wantCount: 2,
			wantDir:   "/workspace/clean",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractGitPushTargets(tc.cmd, baseCWD)
			if len(got) != tc.wantCount {
				t.Fatalf("got %d targets (%+v), want %d", len(got), got, tc.wantCount)
			}
			if tc.wantCount > 0 {
				if got[0].Dir != tc.wantDir {
					t.Fatalf("got dir %q, want %q", got[0].Dir, tc.wantDir)
				}
				if tc.wantBranch != "" && got[0].TargetBranch != tc.wantBranch {
					t.Fatalf("got targetBranch %q, want %q", got[0].TargetBranch, tc.wantBranch)
				}
			}
		})
	}
}

func runGitTest(t *testing.T, dir string, args ...string) {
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

func TestDetectPushBaseRefPrefersNearestRemoteBranch(t *testing.T) {
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "a.txt")
	runGitTest(t, repo, "commit", "-m", "initial")
	runGitTest(t, repo, "update-ref", "refs/remotes/origin/main", "HEAD")

	// Advance dev 3 commits ahead of main.
	runGitTest(t, repo, "checkout", "-b", "dev")
	for _, v := range []string{"d1", "d2", "d3"} {
		if err := os.WriteFile(filepath.Join(repo, "dev.txt"), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repo, "add", "dev.txt")
		runGitTest(t, repo, "commit", "-m", v)
	}
	runGitTest(t, repo, "update-ref", "refs/remotes/origin/dev", "HEAD")

	// Branch off dev -> must select origin/dev.
	runGitTest(t, repo, "checkout", "-b", "feat/dev-work")
	if err := os.WriteFile(filepath.Join(repo, "feat.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "feat.txt")
	runGitTest(t, repo, "commit", "-m", "feat")
	if got := DetectPushBaseRef(repo, ""); got != "origin/dev" {
		t.Fatalf("branch off dev selected %q, want origin/dev", got)
	}

	// Branch off main -> must select origin/main.
	runGitTest(t, repo, "checkout", "-b", "hotfix/main-work", "origin/main")
	if err := os.WriteFile(filepath.Join(repo, "fix.txt"), []byte("y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "fix.txt")
	runGitTest(t, repo, "commit", "-m", "fix")
	if got := DetectPushBaseRef(repo, ""); got != "origin/main" {
		t.Fatalf("branch off main selected %q, want origin/main", got)
	}
}

func TestRunPrePushHookBlocksBadAndAllowsCleanAcrossAllThreeAgents(t *testing.T) {
	t.Setenv(config.EnvCacheDir, t.TempDir())
	t.Setenv(config.EnvXDGConfig, t.TempDir())

	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "dev")
	if err := os.WriteFile(filepath.Join(repo, "ok.go"), []byte("package demo\n\nfunc Ok() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "ok.go")
	runGitTest(t, repo, "commit", "-m", "init")
	runGitTest(t, repo, "update-ref", "refs/remotes/origin/dev", "HEAD")
	runGitTest(t, repo, "checkout", "-b", "feat/prepush-test")

	// Commit a blocking violation (empty test function -> error severity in built-in AI quality rules).
	badPath := filepath.Join(repo, "empty_test.go")
	if err := os.WriteFile(badPath, []byte("package demo\n\nimport \"testing\"\n\nfunc TestEmpty(t *testing.T) {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "empty_test.go")
	runGitTest(t, repo, "commit", "-m", "add empty test")

	// 1. Claude PreToolUse must emit permissionDecision=deny on git push.
	claudeIn, _ := json.Marshal(map[string]any{
		"cwd":        repo,
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "git push -u origin HEAD"},
	})
	var out, errBuf bytes.Buffer
	code := RunPrePushHook(context.Background(), bytes.NewReader(claudeIn), &out, &errBuf, PrePushOptions{
		Agent:        AgentClaude,
		BlockOnError: true,
		EnableJudge:  false,
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), "empty_test.go") {
		t.Fatalf("expected Claude PreToolUse deny referencing empty_test.go, got code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 2. Codex PreToolUse must emit permissionDecision=deny on git push.
	out.Reset()
	errBuf.Reset()
	codexIn, _ := json.Marshal(map[string]any{
		"cwd":        repo,
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "git push origin HEAD"},
	})
	code = RunPrePushHook(context.Background(), bytes.NewReader(codexIn), &out, &errBuf, PrePushOptions{
		Agent:        AgentCodex,
		BlockOnError: true,
		EnableJudge:  false,
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) {
		t.Fatalf("expected Codex PreToolUse deny, got code=%d out=%s", code, out.String())
	}

	// 3. AGY PreToolUse must emit {"decision":"deny","reason":...} on git push.
	out.Reset()
	errBuf.Reset()
	agyIn, _ := json.Marshal(map[string]any{
		"cwd":      repo,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push -u origin HEAD"}},
	})
	code = RunPrePushHook(context.Background(), bytes.NewReader(agyIn), &out, &errBuf, PrePushOptions{
		Agent:        AgentAGY,
		BlockOnError: true,
		EnableJudge:  false,
	})
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) || !strings.Contains(out.String(), "empty_test.go") {
		t.Fatalf("expected AGY PreToolUse deny, got code=%d out=%s", code, out.String())
	}

	// 4. Non-push shell command must be allowed immediately even while bad commit exists.
	out.Reset()
	agyNonPush, _ := json.Marshal(map[string]any{
		"cwd":      repo,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "go test ./..."}},
	})
	code = RunPrePushHook(context.Background(), bytes.NewReader(agyNonPush), &out, &errBuf, PrePushOptions{
		Agent:        AgentAGY,
		BlockOnError: true,
		EnableJudge:  false,
	})
	if code != 0 || strings.TrimSpace(out.String()) != `{"decision":"allow"}` {
		t.Fatalf("expected AGY allow on non-push command, got code=%d out=%s", code, out.String())
	}

	// 5. Fix and commit the bad file -> git push must now be ALLOWED across all 3 agents!
	if err := os.WriteFile(badPath, []byte("package demo\n\nimport \"testing\"\n\nfunc TestOk(t *testing.T) {\n\tif Ok() != 1 {\n\t\tt.Fatal(\"unexpected\")\n\t}\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "empty_test.go")
	runGitTest(t, repo, "commit", "-m", "fix empty test")
	out.Reset()
	code = RunPrePushHook(context.Background(), bytes.NewReader(agyIn), &out, &errBuf, PrePushOptions{
		Agent:        AgentAGY,
		BlockOnError: true,
		EnableJudge:  false,
	})
	if code != 0 || strings.TrimSpace(out.String()) != `{"decision":"allow"}` {
		t.Fatalf("expected AGY allow after fix, got code=%d out=%s", code, out.String())
	}
	out.Reset()
	code = RunPrePushHook(context.Background(), bytes.NewReader(claudeIn), &out, &errBuf, PrePushOptions{
		Agent:        AgentClaude,
		BlockOnError: true,
		EnableJudge:  false,
	})
	if code != 0 || strings.TrimSpace(out.String()) != "" {
		t.Fatalf("expected Claude allow (empty stdout) after fix, got code=%d out=%s", code, out.String())
	}
}

func TestRunPrePushHookScansCommittedHEADNotWorktree(t *testing.T) {
	t.Setenv(config.EnvCacheDir, t.TempDir())
	t.Setenv(config.EnvXDGConfig, t.TempDir())

	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "dev")
	if err := os.WriteFile(filepath.Join(repo, "ok.go"), []byte("package demo\n\nfunc Ok() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "ok.go")
	runGitTest(t, repo, "commit", "-m", "init")
	runGitTest(t, repo, "update-ref", "refs/remotes/origin/dev", "HEAD")
	runGitTest(t, repo, "checkout", "-b", "feat/head-only-check")

	// Commit a blocking violation into HEAD.
	badPath := filepath.Join(repo, "empty_test.go")
	if err := os.WriteFile(badPath, []byte("package demo\n\nimport \"testing\"\n\nfunc TestEmpty(t *testing.T) {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "empty_test.go")
	runGitTest(t, repo, "commit", "-m", "bad commit")

	pushPayload := func(cmd string) []byte {
		b, _ := json.Marshal(map[string]any{
			"cwd":        repo,
			"tool_name":  "Bash",
			"tool_input": map[string]any{"command": cmd},
		})
		return b
	}

	// 1. Editing the committed bad file in worktree WITHOUT committing must NOT bypass the gate.
	if err := os.WriteFile(badPath, []byte("package demo\n\nimport \"testing\"\n\nfunc TestOk(t *testing.T) {\n\tif Ok() != 1 {\n\t\tt.Fatal(\"unexpected\")\n\t}\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := RunPrePushHook(context.Background(), bytes.NewReader(pushPayload("git push origin HEAD")), &out, &errBuf, PrePushOptions{
		Agent:        AgentClaude,
		BlockOnError: true,
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), "uncommitted changes to tracked files") {
		t.Fatalf("expected deny when tracked worktree differs from committed HEAD, got code=%d out=%s", code, out.String())
	}

	// 2. Deleting the committed bad file in worktree (`rm bad.go && git push`) must NOT bypass the gate.
	if err := os.Remove(badPath); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code = RunPrePushHook(context.Background(), bytes.NewReader(pushPayload("git push origin HEAD")), &out, &errBuf, PrePushOptions{
		Agent:        AgentCodex,
		BlockOnError: true,
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), "uncommitted changes to tracked files") {
		t.Fatalf("expected deny when committed bad file is deleted in worktree, got code=%d out=%s", code, out.String())
	}

	// 3. Compound `git add -A && git commit && git push` must be DENIED so HEAD is committed before pre-push scans it.
	runGitTest(t, repo, "checkout", "--", "empty_test.go")
	if err := os.WriteFile(badPath, []byte("package demo\n\nimport \"testing\"\n\nfunc TestOk(t *testing.T) {\n\tif Ok() != 1 {\n\t\tt.Fatal(\"unexpected\")\n\t}\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code = RunPrePushHook(context.Background(), bytes.NewReader(pushPayload("git add -A && git commit -m 'fix' && git push origin HEAD")), &out, &errBuf, PrePushOptions{
		Agent:        AgentClaude,
		BlockOnError: true,
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), "HEAD is modified before") {
		t.Fatalf("expected deny on compound git commit && git push, got code=%d out=%s", code, out.String())
	}

	// 3b. Nested shell HEAD mutation before outer push (`sh -c 'git commit ...' && git push`) must ALSO be DENIED.
	out.Reset()
	code = RunPrePushHook(context.Background(), bytes.NewReader(pushPayload("sh -c \"git add -A && git commit -m 'fix'\" && git push origin HEAD")), &out, &errBuf, PrePushOptions{
		Agent:        AgentCodex,
		BlockOnError: true,
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), "HEAD is modified before") {
		t.Fatalf("expected deny on nested sh -c commit followed by outer git push, got code=%d out=%s", code, out.String())
	}

	// 3c. Repeated identical nested push script AFTER an intervening HEAD mutation must NOT be deduplicated away.
	out.Reset()
	code = RunPrePushHook(context.Background(), bytes.NewReader(pushPayload("sh -c 'git push origin HEAD' && git commit --allow-empty -m 'mutate' && sh -c 'git push origin HEAD'")), &out, &errBuf, PrePushOptions{
		Agent:        AgentCodex,
		BlockOnError: true,
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), "HEAD is modified before") {
		t.Fatalf("expected deny on repeated nested push after intervening HEAD mutation, got code=%d out=%s", code, out.String())
	}

	// 4. Commit the clean fix, then create an UNTRACKED scratch file containing a blocking issue:
	// pushing the clean committed HEAD must be ALLOWED (untracked scratch files must not cause false blocks).
	runGitTest(t, repo, "add", "empty_test.go")
	runGitTest(t, repo, "commit", "-m", "clean fix")
	scratchPath := filepath.Join(repo, "scratch_empty_test.go")
	if err := os.WriteFile(scratchPath, []byte("package demo\n\nimport \"testing\"\n\nfunc TestScratchEmpty(t *testing.T) {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	agyPush, _ := json.Marshal(map[string]any{
		"cwd":      repo,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push origin HEAD"}},
	})
	code = RunPrePushHook(context.Background(), bytes.NewReader(agyPush), &out, &errBuf, PrePushOptions{
		Agent:        AgentAGY,
		BlockOnError: true,
	})
	if code != 0 || strings.TrimSpace(out.String()) != `{"decision":"allow"}` {
		t.Fatalf("expected clean committed HEAD to be allowed despite untracked scratch file, got code=%d out=%s", code, out.String())
	}
}

func TestSetupInstallsAndUninstallsPreToolUseForAllThreeAgents(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()

	if _, err := RunSetup(SetupOptions{
		Agent:         AgentAll,
		Scope:         ScopeUser,
		Home:          home,
		Root:          project,
		CLIBin:        "mp-lint",
		InstallSkills: false,
		InstallHooks:  true,
		BlockOnError:  true,
	}); err != nil {
		t.Fatalf("RunSetup failed: %v", err)
	}

	checks := []struct {
		path    string
		wantSub []string
	}{
		{
			path:    filepath.Join(home, ".claude", "settings.json"),
			wantSub: []string{`"PreToolUse"`, `"Bash"`, `mp-lint hook pre-push --agent claude --format agent-md`, `"PostToolUse"`},
		},
		{
			path:    filepath.Join(home, ".codex", "hooks.json"),
			wantSub: []string{`"PreToolUse"`, `"Bash|shell_command|exec_command"`, `mp-lint hook pre-push --agent codex --format agent-md`, `"PostToolUse"`},
		},
		{
			path:    filepath.Join(home, ".gemini", "config", "hooks.json"),
			wantSub: []string{`"PreToolUse"`, `"run_command"`, `mp-lint hook pre-push --agent agy --format agent-md`, `"PostToolUse"`, `"Stop"`},
		},
	}
	for _, c := range checks {
		raw, err := os.ReadFile(c.path)
		if err != nil {
			t.Fatalf("read %s failed: %v", c.path, err)
		}
		for _, sub := range c.wantSub {
			if !strings.Contains(string(raw), sub) {
				t.Fatalf("expected %s in %s, got:\n%s", sub, c.path, string(raw))
			}
		}
	}

	// Uninstall must strip both PostToolUse and PreToolUse cleanly.
	if _, err := RunSetup(SetupOptions{
		Agent:        AgentAll,
		Scope:        ScopeUser,
		Home:         home,
		Root:         project,
		InstallHooks: true,
		Uninstall:    true,
	}); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	for _, c := range checks {
		raw, _ := os.ReadFile(c.path)
		if strings.Contains(string(raw), PrePushMarker) || strings.Contains(string(raw), ManagedMarker) {
			t.Fatalf("expected all mp-lint hooks stripped from %s, got:\n%s", c.path, string(raw))
		}
	}
}

func TestRunPrePushHookHardeningEdgeCases(t *testing.T) {
	t.Setenv(config.EnvCacheDir, t.TempDir())
	t.Setenv(config.EnvXDGConfig, t.TempDir())

	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "dev")
	if err := os.WriteFile(filepath.Join(repo, "ok.go"), []byte("package demo\n\nfunc Ok() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "ok.go")
	runGitTest(t, repo, "commit", "-m", "init")
	runGitTest(t, repo, "update-ref", "refs/remotes/origin/dev", "HEAD")
	runGitTest(t, repo, "tag", "v1.0")

	// Create another branch with a blocking violation and commit it, then switch back to clean dev.
	runGitTest(t, repo, "checkout", "-b", "other-bad")
	if err := os.WriteFile(filepath.Join(repo, "empty_test.go"), []byte("package demo\n\nimport \"testing\"\n\nfunc TestEmpty(t *testing.T) {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "empty_test.go")
	runGitTest(t, repo, "commit", "-m", "bad commit on other branch")
	runGitTest(t, repo, "checkout", "dev")

	// 1. Pushing an unchecked-out branch (`other-bad:dev`) while on clean `dev` must be DENIED.
	var out, errBuf bytes.Buffer
	inOther, _ := json.Marshal(map[string]any{
		"cwd":        repo,
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "git push origin other-bad:dev"},
	})
	code := RunPrePushHook(context.Background(), bytes.NewReader(inOther), &out, &errBuf, PrePushOptions{
		Agent:        AgentCodex,
		BlockOnError: true,
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), "other-bad") {
		t.Fatalf("expected deny when pushing non-HEAD source branch, got code=%d out=%s", code, out.String())
	}

	// 2. Pushing `--all` must be DENIED.
	out.Reset()
	inAll, _ := json.Marshal(map[string]any{
		"cwd":      repo,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push --all origin"}},
	})
	code = RunPrePushHook(context.Background(), bytes.NewReader(inAll), &out, &errBuf, PrePushOptions{
		Agent:        AgentAGY,
		BlockOnError: true,
	})
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) {
		t.Fatalf("expected AGY deny on --all push, got code=%d out=%s", code, out.String())
	}

	// 3. `git push origin v1.0 && git push origin HEAD:dev` on bad branch must NOT skip the second push!
	runGitTest(t, repo, "checkout", "other-bad")
	out.Reset()
	inTagThenBranch, _ := json.Marshal(map[string]any{
		"cwd":      repo,
		"toolCall": map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": "git push origin v1.0 && git push origin HEAD:dev"}},
	})
	code = RunPrePushHook(context.Background(), bytes.NewReader(inTagThenBranch), &out, &errBuf, PrePushOptions{
		Agent:        AgentAGY,
		BlockOnError: true,
	})
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) || !strings.Contains(out.String(), "empty_test.go") {
		t.Fatalf("expected tag-then-branch push to still deny bad branch, got code=%d out=%s", code, out.String())
	}

	// 4. Nested `bash -lc 'git push --tags origin HEAD:dev'` must still catch and deny the bad branch!
	out.Reset()
	inNested, _ := json.Marshal(map[string]any{
		"cwd":        repo,
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "bash -lc 'git push --tags origin HEAD:dev'"},
	})
	code = RunPrePushHook(context.Background(), bytes.NewReader(inNested), &out, &errBuf, PrePushOptions{
		Agent:        AgentClaude,
		BlockOnError: true,
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), "empty_test.go") {
		t.Fatalf("expected nested bash -lc --tags + branch push to deny, got code=%d out=%s", code, out.String())
	}

	// 5. Pushing an old tag directly to a branch (`v1.0:refs/heads/main`) must be DENIED, not skipped as tag-only!
	out.Reset()
	inTagToBranch, _ := json.Marshal(map[string]any{
		"cwd":        repo,
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": "git push origin v1.0:refs/heads/main"},
	})
	code = RunPrePushHook(context.Background(), bytes.NewReader(inTagToBranch), &out, &errBuf, PrePushOptions{
		Agent:        AgentCodex,
		BlockOnError: true,
	})
	if code != 0 || !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), "v1.0:refs/heads/main") {
		t.Fatalf("expected pushing tag to branch refspec to deny, got code=%d out=%s", code, out.String())
	}
}
