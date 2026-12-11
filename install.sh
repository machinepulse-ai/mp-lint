#!/usr/bin/env bash
set -euo pipefail

# One-click installer for mp-lint (Go all-in-one CLI + Claude Code / Codex / Antigravity Skill & Hooks)
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/machinepulse-ai/mp-lint/main/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/machinepulse-ai/mp-lint/main/install.sh | bash -s -- --setup all --scope user
#
# Environment overrides:
#   MP_LINT_INSTALL_DIR   Destination directory for the binary (default: $HOME/.local/bin)
#   MP_LINT_REPO          Go module path (default: github.com/machinepulse-ai/mp-lint)
#   MP_LINT_VERSION       Git tag/branch/version (default: latest)

INSTALL_DIR="${MP_LINT_INSTALL_DIR:-$HOME/.local/bin}"
REPO="${MP_LINT_REPO:-github.com/machinepulse-ai/mp-lint}"
VERSION="${MP_LINT_VERSION:-latest}"
SETUP_AGENT=""
SETUP_SCOPE="user"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    --setup)
      SETUP_AGENT="$2"
      shift 2
      ;;
    --scope)
      SETUP_SCOPE="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
mp-lint one-click installer

Options:
  --dir <path>                      Binary install directory (default: ~/.local/bin)
  --setup <claude|codex|agy|all>    Also run `mp-lint setup` after installing the binary
  --scope <user|project>            Scope for `--setup` (default: user)
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$INSTALL_DIR"

if ! command -v go >/dev/null 2>&1; then
  echo "error: Go 1.25+ is required to build mp-lint from source (https://go.dev/dl/)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/go.mod" && -f "$SCRIPT_DIR/cmd/mp-lint/main.go" ]]; then
  echo "Building mp-lint from local checkout ($SCRIPT_DIR)..."
  (cd "$SCRIPT_DIR" && go build -trimpath -o "$INSTALL_DIR/mp-lint" ./cmd/mp-lint)
else
  echo "Installing mp-lint ($REPO/cmd/mp-lint@$VERSION)..."
  GOBIN="$INSTALL_DIR" go install -trimpath "${REPO}/cmd/mp-lint@${VERSION}"
fi

chmod +x "$INSTALL_DIR/mp-lint"
echo "Installed: $INSTALL_DIR/mp-lint ($("$INSTALL_DIR/mp-lint" version))"

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    echo "NOTE: Add $INSTALL_DIR to your PATH (e.g. export PATH=\"$INSTALL_DIR:\$PATH\")."
    ;;
esac

if [[ -n "$SETUP_AGENT" ]]; then
  echo "Configuring agent skills & hooks (agent=$SETUP_AGENT, scope=$SETUP_SCOPE)..."
  "$INSTALL_DIR/mp-lint" setup --agent "$SETUP_AGENT" --scope "$SETUP_SCOPE" --cli-bin "$INSTALL_DIR/mp-lint"
fi

echo "Done! Run 'mp-lint setup --agent all --scope user' to enable Claude Code, Codex & Antigravity skills/hooks."
