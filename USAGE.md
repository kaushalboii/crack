# CRACK BugHunter Usage & Installation Guide

## 1. Install the Multi-Harness Plugin & CLI

CRACK BugHunter ships in `.agents/plugins/crack-bughunter/` and works with **Antigravity**, **Claude Code**, **Codex CLI**, and **Cursor**.

```bash
# Install Antigravity plugin (~/.gemini/config/plugins/crack-bughunter)
bash scripts/install.sh --antigravity

# Install across Antigravity, Claude Code, Codex, Cursor + Python CLI (`cbh`)
bash scripts/install.sh --all
```

## 2. Typical 6-Phase Assessment Walkthrough

1. **Lock Scope:**
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli init /path/to/repo --program "Target App"
   ```
2. **Fingerprint Stack & Surface:**
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli hunt /path/to/repo --phase recon
   PYTHONPATH=src python3 -m appguard.bughunter.cli hunt /path/to/repo --phase surface
   ```
3. **Inspect Relevant Vulnerability Playbooks:**
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli patterns --search ssrf
   ```
4. **Run Validated Hunt & Export Report:**
   ```bash
   PYTHONPATH=src python3 -m appguard.bughunter.cli report /path/to/repo --format markdown --out .appguard/reports/report.md
   ```
5. **Verify Deterministic Fixes (Optional):**
   ```bash
   PYTHONPATH=src python3 -m appguard.cli fix /path/to/repo --dry-run
   ```

## 3. CRACK Backend API Endpoints

When running the FastAPI backend (`backend/.venv/bin/uvicorn app.main:app --app-dir backend --port 8000`), authenticated users can also query:
- `GET /api/bughunter/phases`
- `GET /api/bughunter/patterns?category=...&cwe=...&q=...`
- `POST /api/bughunter/validate`
