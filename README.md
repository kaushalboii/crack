# CRACK Security Lab

A private, self-hosted, scope-enforced application security assessment platform combining:
- **CRACK Backend (`backend/`):** FastAPI + SQLAlchemy (PostgreSQL / local SQLite) + JWT auth + normalized asset/scope/assessment/finding/evidence/audit-log schema.
- **CRACK Web & API Engines (`backend/app/engines/`):** Real TLS/SSL certificate inspection, HTTP security header analysis, cookie security checks, CORS inspection, stack-trace disclosure checks, safe config-file exposure checks, and OpenAPI spec auditing—strictly bounded by `AssetScope`, rate limits, and ownership confirmation.
- **CRACK Code (`src/appguard/`):** Multi-language static/AST, secret, dependency, and attack-surface analyzer with 4-gate verified deterministic remediation.
- **CRACK BugHunter (`.agents/plugins/crack-bughunter/` & `cbh` CLI):** Multi-harness AI agent skill bundle (15 specialized `SKILL.md` playbooks, 8 slash-command runbooks, 24 disclosed-report vulnerability patterns, 6-phase assessment methodology, and 7-Question Validation Gate with Never-Submit noise filtering).
- **CRACK Dashboard (`frontend/`):** React + TypeScript + Vite dark security-operations UI connected directly to `/api/*`.

---

## Local Development on macOS

### 1. Start the Backend (FastAPI)

```bash
cd /Users/kaushal/Downloads/crack
# (Already created in backend/.venv; or create with uv venv backend/.venv --python 3.11)
backend/.venv/bin/uvicorn app.main:app --app-dir backend --reload --port 8000
```

*(Defaults to `backend/crack_local.db` SQLite for zero-setup local development; set `CRACK_DATABASE_URL=postgresql+psycopg://...` to connect to PostgreSQL.)*

### 2. Start the Frontend (React + TypeScript + Vite)

```bash
cd /Users/kaushal/Downloads/crack/frontend
npm install
npm run dev
```

Open `http://localhost:5173`, register an owner account, create a project, register an authorized target (e.g. a local staging server or local repository path), and run an assessment.

### 3. Run Automated Tests

```bash
# Source-code engine (AppGuard) tests
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Backend API + real HTTP target assessment tests
backend/.venv/bin/pytest -v backend/tests/test_crack_backend.py

# Frontend TypeScript & Vite production build check
cd frontend && npm run build
```

---

## Docker Compose Deployment (PostgreSQL + Redis + Celery + Frontend)

```bash
cd /Users/kaushal/Downloads/crack
docker compose up --build
```

## Documented Scope & Current Limitations
- **Implemented & Verified:** Auth + RBAC, Projects, Assets + Scope enforcement, Audit Logs, Real Website Assessment (TLS/headers/cookies/CORS/config hygiene/stack-trace checks), Local Repository Code Assessment (AppGuard), CRACK BugHunter Plugin/Skills + `cbh` CLI + 7-Question Validation Gate + `/api/bughunter/*`, OpenAPI Spec Analysis, JSON/CSV/HTML Report Exports, React Dashboard.
- **Planned Next Phases:** Playwright browser DOM inspection, Android/iOS package analyzers, Docker/cloud infra daemon scanners, and binary PDF rendering.

## CRACK BugHunter Plugin & CLI Quickstart

```bash
# Install Antigravity plugin (or --all for Antigravity, Claude Code, Codex, Cursor + CLI)
bash scripts/install.sh --antigravity

# Initialize scoped engagement & inspect 6-phase workflow
PYTHONPATH=src python3 -m appguard.bughunter.cli init . --program "CRACK Audit"
PYTHONPATH=src python3 -m appguard.bughunter.cli phases .

# Search curated vulnerability patterns & run a validated hunt
PYTHONPATH=src python3 -m appguard.bughunter.cli patterns --cwe CWE-918
PYTHONPATH=src python3 -m appguard.bughunter.cli hunt . --format markdown
```

See [USAGE.md](./USAGE.md), [docs/architecture.md](./docs/architecture.md), and [docs/cbh-cli.md](./docs/cbh-cli.md) for full details.

## Upstream `github/spec-kit` Mirror (Auto-Synced)

This repository includes an exact mirror of [`github/spec-kit`](https://github.com/github/spec-kit) at [`vendor/spec-kit/`](./vendor/spec-kit/), with upstream commit metadata tracked in [`.spec-kit-sync.json`](./.spec-kit-sync.json).

- **Automatic sync:** [`.github/workflows/sync-spec-kit.yml`](./.github/workflows/sync-spec-kit.yml) runs every 6 hours (and on manual `workflow_dispatch`) to pull the latest upstream `main`, mirror changes exact byte-for-byte with `rsync --delete`, and commit updates directly to `main`.
- **Why vendored sync instead of a submodule:** `kaushalboii/crack` uses SHA-256 Git object IDs while `github/spec-kit` uses SHA-1; mirroring via `scripts/sync_spec_kit.sh` preserves an exact upstream copy without object-format conflicts.
- **Manual sync:**
  ```bash
  bash scripts/sync_spec_kit.sh
  ```
