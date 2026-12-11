// Command mp-lint is a single-binary AST + AI code quality gate and
// multi-agent skill CLI for Claude Code, Codex, and Antigravity (AGY).
package main

import (
	"os"

	"github.com/machinepulse-ai/mp-lint/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
