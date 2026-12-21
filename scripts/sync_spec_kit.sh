#!/usr/bin/env bash
set -euo pipefail

# Mirrors https://github.com/github/spec-kit.git byte-for-byte into vendor/spec-kit/
# Works cleanly inside this SHA-256 Git repository because upstream (SHA-1) is
# cloned into a temporary directory and synced without .git metadata.

UPSTREAM_REPO="${SPEC_KIT_REPO:-https://github.com/github/spec-kit.git}"
UPSTREAM_BRANCH="${SPEC_KIT_BRANCH:-main}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${REPO_ROOT}/vendor/spec-kit"
META_FILE="${REPO_ROOT}/.spec-kit-sync.json"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "Cloning ${UPSTREAM_REPO} (${UPSTREAM_BRANCH})..."
git clone --depth 1 --branch "${UPSTREAM_BRANCH}" "${UPSTREAM_REPO}" "${TMP_DIR}/spec-kit"

UPSTREAM_COMMIT="$(git -C "${TMP_DIR}/spec-kit" rev-parse HEAD)"
UPSTREAM_DATE="$(git -C "${TMP_DIR}/spec-kit" log -1 --format=%cI)"
UPSTREAM_SUBJECT="$(git -C "${TMP_DIR}/spec-kit" log -1 --format=%s)"

# Check if already up to date
if [ -f "${META_FILE}" ] && [ -d "${TARGET_DIR}" ]; then
  CURRENT_COMMIT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("commit",""))' "${META_FILE}" 2>/dev/null || true)"
  if [ "${CURRENT_COMMIT}" = "${UPSTREAM_COMMIT}" ]; then
    echo "Already up to date at ${UPSTREAM_COMMIT}"
    exit 0
  fi
fi

mkdir -p "${TARGET_DIR}"
rsync -a --delete --exclude='.git' "${TMP_DIR}/spec-kit/" "${TARGET_DIR}/"

SYNCED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 - "${META_FILE}" "${UPSTREAM_REPO}" "${UPSTREAM_BRANCH}" "${UPSTREAM_COMMIT}" "${UPSTREAM_DATE}" "${UPSTREAM_SUBJECT}" "${SYNCED_AT}" << 'PYEOF'
import json
import sys
from pathlib import Path

meta_path, repo, branch, commit, commit_date, subject, synced_at = sys.argv[1:8]
payload = {
    "repository": repo,
    "branch": branch,
    "commit": commit,
    "commit_short": commit[:7],
    "commit_date": commit_date,
    "commit_subject": subject,
    "target_path": "vendor/spec-kit",
    "synced_at": synced_at,
}
Path(meta_path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
PYEOF

echo "Synced ${UPSTREAM_REPO}@${UPSTREAM_COMMIT:0:7} into vendor/spec-kit/"
