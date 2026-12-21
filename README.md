# CRACK Security Lab

[![CI](https://github.com/kaushalboii/crack/actions/workflows/ci.yml/badge.svg)](https://github.com/kaushalboii/crack/actions/workflows/ci.yml)
[![Security Scan](https://github.com/kaushalboii/crack/actions/workflows/security.yml/badge.svg)](https://github.com/kaushalboii/crack/actions/workflows/security.yml)
[![Semgrep SAST](https://github.com/kaushalboii/crack/actions/workflows/semgrep.yml/badge.svg)](https://github.com/kaushalboii/crack/actions/workflows/semgrep.yml)
[![CRACK Quality Gate](https://github.com/kaushalboii/crack/actions/workflows/quality-gate.yml/badge.svg)](https://github.com/kaushalboii/crack/actions/workflows/quality-gate.yml)
[![Automated Remediation PR](https://github.com/kaushalboii/crack/actions/workflows/autofix.yml/badge.svg)](https://github.com/kaushalboii/crack/actions/workflows/autofix.yml)
[![Sync github/spec-kit](https://github.com/kaushalboii/crack/actions/workflows/sync-spec-kit.yml/badge.svg)](https://github.com/kaushalboii/crack/actions/workflows/sync-spec-kit.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

A **self-hosted, scope-enforced AppSec & DevSecOps platform** built around **test-verified deterministic remediation**: scan code, dependencies, secrets, and containers; filter noisy findings; verify safe deterministic fixes against unit tests; and open clean pull requests automatically.

> **Authorization Notice:** Run assessments only against source code, APIs, and systems you own or have explicit written permission to test. See [SECURITY.md](./SECURITY.md).

---

## Architecture

```mermaid
flowchart LR
  Code["Source Repo / OpenAPI / Staging App"] --> AppGuard["AppGuard Engine (src/appguard/)"]
  Code --> Backend["FastAPI Backend (backend/)"]
  AppGuard --> Gate["7-Question Validation Gate (cbh)"]
  AppGuard --> Fix["Deterministic Remediator (4-Gate Verify)"]
  Fix --> PR["Automated Remediation PR (autofix.yml)"]
  Backend --> DB[("PostgreSQL / SQLite")]
  Backend --> UI["React + Vite Dashboard (frontend/)"]
  CI["GitHub Actions DevSecOps Suite"] --> SAST["Semgrep + Bandit + AppGuard"]
  CI --> Secrets["Gitleaks + TruffleHog + Detect-Secrets"]
  CI --> SCA["Trivy + pip-audit + npm audit + Hadolint"]
```

## Core Components

| Component | Path | What it does |
| --- | --- | --- |
| **AppGuard Scanner & Remediator** | [`src/appguard/`](./src/appguard/) | Multi-language static rules, secret scanning with automatic redaction, dependency & attack-surface analysis, and deterministic patch verification (`yaml.safe_load`, TLS verification, SHA-256 upgrades). |
| **CRACK BugHunter CLI & Plugin** | [`src/appguard/bughunter/`](./src/appguard/bughunter/), [`.agents/plugins/crack-bughunter/`](./.agents/plugins/crack-bughunter/) | 6-phase assessment workflow (`scope → recon → surface → classify → triage → report`), 24 curated vulnerability patterns, and the 7-Question Validation Gate with noise filtering. |
| **FastAPI Backend** | [`backend/`](./backend/) | Auth + RBAC, organizations/teams, projects, scope-enforced assets, scheduled assessments, notifications, OpenAPI auditing, audit logs, and JSON/CSV/HTML report exports. |
| **React Dashboard** | [`frontend/`](./frontend/) | React + TypeScript + Vite security-operations UI connected to `/api/*`. |
| **Quality Gate Action & CLI** | [`quality-gate/`](./quality-gate/), [`.github/actions/crack-quality-gate/`](./.github/actions/crack-quality-gate/) | Reusable composite GitHub Action and local CLI runner consolidating SAST, SCA, secrets, container, and BugHunter reports. |
| **Upstream `github/spec-kit` Mirror** | [`vendor/spec-kit/`](./vendor/spec-kit/) | Exact byte-for-byte mirror of [`github/spec-kit`](https://github.com/github/spec-kit) synced automatically via [`.github/workflows/sync-spec-kit.yml`](./.github/workflows/sync-spec-kit.yml). |

---

## Capabilities & Honest Limitations

### What `crack` does well
- **Source-code & repository auditing:** AppGuard, Semgrep (`p/security-audit`, `p/owasp-top-ten`), Bandit, Gitleaks, TruffleHog (filesystem mode for SHA-256 Git repos), Detect-Secrets, Trivy, `pip-audit`, `npm audit`, Hadolint, and Dockle.
- **Verified deterministic autofix PRs:** Automatically applies unambiguous security fixes (`PY-YAML-UNSAFE`, `PY-TLS-VERIFY-FALSE`, `PY-WEAK-HASH`, `JS-TLS-DISABLED`, `GO-TLS-INSECURE`), runs the test suite, rolls back if verification fails, and opens a pull request for human review.
- **Non-destructive web & API hygiene (authorized targets only):** Checks TLS/SSL configuration, HTTP security headers, cookie flags, CORS configuration, common exposed config files, stack-trace disclosure, and OpenAPI specifications — strictly bounded by `AssetScope`, rate limits, and `authorization_confirmed=True`.

### Current limitations
- No automated scanner finds *every* bug — business-logic flaws, complex authorization/IDOR edge cases, and multi-step authenticated workflows require human code review and targeted tests.
- `web_assessor.py` performs non-destructive surface hygiene checks only; it does not perform deep browser crawling or active exploitation.
- Playwright DOM inspection, mobile package analyzers, and binary PDF rendering remain future phases.

---

## Quickstart

### 1. AppGuard & BugHunter CLI (no external services required)

```bash
git clone https://github.com/kaushalboii/crack.git
cd crack
python3 -m pip install -e ".[dev]"

# Inspect repository layout & scan for security issues
appguard detect .
appguard scan . --format markdown
appguard scan . --format sarif > appguard-results.sarif

# Preview test-verified deterministic security fixes without modifying files
appguard fix . --dry-run --require-tests

# BugHunter 6-phase workflow & 7-Question Validation Gate
cbh init . --program "My Repo Audit"
cbh phases .
cbh patterns --cwe CWE-918
cbh hunt . --format markdown
```

### 2. Local Backend (FastAPI + SQLite by default)

```bash
python3 -m venv backend/.venv
source backend/.venv/bin/activate
pip install -e . -e "./backend[dev]"
uvicorn app.main:app --app-dir backend --reload --port 8000
```

Set `CRACK_DATABASE_URL=postgresql+psycopg://...` to use PostgreSQL instead of the default local SQLite database (`backend/crack_local.db`).

### 3. Local Frontend (React + TypeScript + Vite)

```bash
cd frontend
npm ci
npm run dev
```

Open `http://localhost:5173`, register an owner account, create a project, register an authorized asset, and run an assessment.

### 4. Docker Compose (PostgreSQL + Redis + Celery + Backend + Frontend)

```bash
docker compose up --build
```

Both `backend/Dockerfile` and `frontend/Dockerfile` run as non-root users (`appuser` / `node`).

### 5. Local Quality Gate CLI & Tests

```bash
# AppGuard & BugHunter unit tests
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Quality Gate runner tests
PYTHONPATH=src python3 -m unittest discover -s quality-gate/tests -v

# Backend API tests
backend/.venv/bin/pytest -v backend/tests/

# Frontend type-check & production build
cd frontend && npx tsc --noEmit && npm run build

# Run consolidated local quality gate
python3 quality-gate/crack-gate . --mode full --threshold high
```

---

## Automated GitHub Actions Workflows

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| [`ci.yml`](./.github/workflows/ci.yml) | Push / PR to `main` | Ruff lint & compileall, TypeScript check, AppGuard + backend pytest (PostgreSQL + Redis), frontend build, AppGuard SARIF gate, Docker build test. |
| [`security.yml`](./.github/workflows/security.yml) | Daily schedule (`02:00 UTC`) / manual | Full & changed-files AppGuard scans with SARIF upload, `pip-audit` + `npm audit`, TruffleHog (filesystem mode), and Gitleaks v3. |
| [`semgrep.yml`](./.github/workflows/semgrep.yml) | Push / PR / weekly / manual | Defensive Semgrep SAST (`p/security-audit`, `p/owasp-top-ten`) with SARIF upload to GitHub Security. |
| [`quality-gate.yml`](./.github/workflows/quality-gate.yml) | Push / PR / weekly / manual | Backend Bandit + Detect-Secrets + pytest coverage, frontend audit & build, Trivy + Hadolint + Dockle container checks, reusable action validation, and CRACK self-assessment. |
| [`autofix.yml`](./.github/workflows/autofix.yml) | Weekly (`04:00 UTC` Mon) / manual | Runs `appguard fix --require-tests`, executes test suites, and opens a pull request automatically if verified fixes are produced. |
| [`sync-spec-kit.yml`](./.github/workflows/sync-spec-kit.yml) | Every 6 hours / manual | Mirrors `https://github.com/github/spec-kit.git` byte-for-byte into `vendor/spec-kit/` and commits upstream changes to `main`. |
| [`crack-bughunter.yml`](./.github/workflows/crack-bughunter.yml) | Manual (`workflow_dispatch`) | Runs template-based BugHunter engagements and uploads report artifacts. |

### Using the Reusable Quality Gate Action

```yaml
- uses: kaushalboii/crack/.github/actions/crack-quality-gate@main
  with:
    project_path: '.'
    severity_threshold: 'high'
    enable_crack_assessment: 'true'
```

---

## Upstream `github/spec-kit` Mirror (Auto-Synced)

This repository keeps an exact mirror of [`github/spec-kit`](https://github.com/github/spec-kit) at [`vendor/spec-kit/`](./vendor/spec-kit/), with upstream commit metadata tracked in [`.spec-kit-sync.json`](./.spec-kit-sync.json) so `vendor/spec-kit/` contains no extra files.

- **Automatic sync:** [`.github/workflows/sync-spec-kit.yml`](./.github/workflows/sync-spec-kit.yml) checks upstream every 6 hours (and on manual `workflow_dispatch`), mirrors changes with `rsync -a --delete --exclude='.git'`, and commits updates directly to `main`.
- **Why vendored sync instead of a submodule:** `kaushalboii/crack` uses **SHA-256** Git object IDs while `github/spec-kit` uses **SHA-1**; mirroring via [`scripts/sync_spec_kit.sh`](./scripts/sync_spec_kit.sh) keeps an exact upstream copy without object-format mismatches.
- **Manual sync:**
  ```bash
  bash scripts/sync_spec_kit.sh
  ```

---

## Project Layout

```text
crack/
├── .github/
│   ├── actions/crack-quality-gate/   # Reusable composite GitHub Action
│   ├── workflows/                    # CI, Security, Semgrep, Quality Gate, Autofix, Spec-Kit sync
│   └── dependabot.yml                # Weekly dependency updates (pip, npm, actions, docker)
├── .agents/plugins/crack-bughunter/  # Agent skills (15), commands (8), and rules
├── backend/                          # FastAPI + SQLAlchemy backend, Alembic, tests, Dockerfile
├── docs/                             # Architecture and CLI reference docs
├── frontend/                         # React + TypeScript + Vite dashboard, Dockerfile
├── quality-gate/                     # Local crack-gate CLI, schemas, example config, tests
├── scripts/                          # install.sh, sync_spec_kit.sh, run_engagement.py
├── src/appguard/                     # Core scanner, analyzers, remediator, BugHunter CLI
├── templates/assessments/            # YAML assessment templates
├── tests/                            # AppGuard & BugHunter unit tests
├── vendor/spec-kit/                  # Auto-synced exact mirror of github/spec-kit
├── .gitleaks.toml                    # Gitleaks v8 config
├── .spec-kit-sync.json               # Upstream spec-kit commit metadata
├── .trufflehog-exclude.txt           # TruffleHog exclusion regexes
├── docker-compose.yml                # Full stack local deployment
├── LICENSE                           # MIT License
└── SECURITY.md                       # Vulnerability reporting & scope policy
```

## Documentation & Community

- [USAGE.md](./USAGE.md) — detailed usage examples
- [docs/architecture.md](./docs/architecture.md) — system design overview
- [docs/cbh-cli.md](./docs/cbh-cli.md) — BugHunter (`cbh`) CLI reference
- [backend/API_SCHEDULED_ASSESSMENTS.md](./backend/API_SCHEDULED_ASSESSMENTS.md) — scheduled assessment API docs
- [SECURITY.md](./SECURITY.md) — security reporting policy
- [LICENSE](./LICENSE) — MIT License
