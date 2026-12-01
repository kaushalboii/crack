#!/usr/bin/env bash
set -euo pipefail

# CRACK BugHunter multi-harness installer
# Supports Antigravity, Claude Code, Codex CLI, Cursor, and local Python CLI install.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PLUGIN_SRC="${REPO_ROOT}/.agents/plugins/crack-bughunter"

INSTALL_AGY=false
INSTALL_CLAUDE=false
INSTALL_CODEX=false
INSTALL_CURSOR=false
INSTALL_CLI=false

usage() {
  cat <<'EOF'
CRACK BugHunter Installer

Usage: bash scripts/install.sh [OPTIONS]

Options:
  --antigravity   Install plugin to ~/.gemini/config/plugins/crack-bughunter
  --claude        Install skills & commands to ~/.claude/skills and ~/.claude/commands
  --codex         Install skills to ~/.codex/skills
  --cursor        Install skills to ~/.cursor/skills
  --cli           Install editable Python package (`cbh`, `crack-bh`, `appguard`)
  --all           Install all harnesses + Python CLI
  -h, --help      Show this help message
EOF
}

if [[ $# -eq 0 ]]; then
  INSTALL_AGY=true
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --antigravity) INSTALL_AGY=true ;;
    --claude) INSTALL_CLAUDE=true ;;
    --codex) INSTALL_CODEX=true ;;
    --cursor) INSTALL_CURSOR=true ;;
    --cli) INSTALL_CLI=true ;;
    --all)
      INSTALL_AGY=true
      INSTALL_CLAUDE=true
      INSTALL_CODEX=true
      INSTALL_CURSOR=true
      INSTALL_CLI=true
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
  shift
done

if [[ ! -d "${PLUGIN_SRC}" ]]; then
  echo "Error: Plugin directory not found at ${PLUGIN_SRC}" >&2
  exit 1
fi

install_skills_into() {
  local target_dir="$1"
  mkdir -p "${target_dir}"
  for skill_dir in "${PLUGIN_SRC}/skills/"*; do
    [[ -d "${skill_dir}" ]] || continue
    local name
    name="$(basename "${skill_dir}")"
    rm -rf "${target_dir:?}/${name}"
    cp -R "${skill_dir}" "${target_dir}/${name}"
  done
  echo "[+] Installed skills to ${target_dir}"
}

if [[ "${INSTALL_AGY}" == true ]]; then
  AGY_DEST="${HOME}/.gemini/config/plugins/crack-bughunter"
  mkdir -p "$(dirname "${AGY_DEST}")"
  rm -rf "${AGY_DEST}"
  cp -R "${PLUGIN_SRC}" "${AGY_DEST}"
  echo "[+] Installed Antigravity plugin to ${AGY_DEST}"
fi

if [[ "${INSTALL_CLAUDE}" == true ]]; then
  install_skills_into "${HOME}/.claude/skills"
  mkdir -p "${HOME}/.claude/commands"
  for cmd_file in "${PLUGIN_SRC}/commands/"*.md; do
    [[ -f "${cmd_file}" ]] || continue
    cp "${cmd_file}" "${HOME}/.claude/commands/$(basename "${cmd_file}")"
  done
  echo "[+] Installed Claude Code commands to ${HOME}/.claude/commands"
fi

if [[ "${INSTALL_CODEX}" == true ]]; then
  install_skills_into "${HOME}/.codex/skills"
fi

if [[ "${INSTALL_CURSOR}" == true ]]; then
  install_skills_into "${HOME}/.cursor/skills"
fi

if [[ "${INSTALL_CLI}" == true ]]; then
  if command -v python3 >/dev/null 2>&1; then
    python3 -m pip install --user -e "${REPO_ROOT}"
    echo "[+] Installed CRACK BugHunter CLI (`cbh`, `crack-bh`, `appguard`)"
  else
    echo "Warning: python3 not found; skipping CLI installation." >&2
  fi
fi

echo "Done. Run 'PYTHONPATH=src python3 -m appguard.bughunter.cli phases' to verify."
