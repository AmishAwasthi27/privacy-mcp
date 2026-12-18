#!/usr/bin/env sh
# One-line install (macOS / Linux):
#   curl -fsSL https://raw.githubusercontent.com/AmishAwasthi27/privacy-mcp/main/install.sh | sh
# Installs the privacy-mcp tool in its own isolated environment, then
# registers /privacy-mcp with every AI tool found on this machine.
set -eu

REPO="${PRIVACY_MCP_REPO:-https://github.com/AmishAwasthi27/privacy-mcp}"
SRC="git+${REPO}"

if command -v uv >/dev/null 2>&1; then
    uv tool install --force "$SRC"
elif command -v pipx >/dev/null 2>&1; then
    pipx install --force "$SRC"
else
    echo "Installing pipx first (python3 -m pip install --user pipx)..."
    python3 -m pip install --user pipx
    python3 -m pipx ensurepath
    python3 -m pipx install --force "$SRC"
    PATH="$HOME/.local/bin:$PATH"
fi

privacy-mcp install "$@"
