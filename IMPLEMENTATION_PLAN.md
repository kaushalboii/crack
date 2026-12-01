# CRACK Security Lab — Implementation Plan

## Milestone 1: Foundation + Website & Code Assessment (Current)
- [x] Preserve existing `appguard` static/secret/SAST/fix-verification engine (`src/appguard/`).
- [ ] Backend package (`backend/`): FastAPI, SQLAlchemy 2.0 (PostgreSQL + local SQLite fallback), Alembic config, Pydantic v2 schemas.
- [ ] Authentication & RBAC: Salted PBKDF2-HMAC-SHA256 password hashing, JWT bearer auth, per-user project/asset ownership, and immutable `AuditLog`.
- [ ] Project, Asset & Scope Management: Register projects and authorized assets (website, API, repo), explicit ownership confirmation, scope rules (`allowed_domains`, `excluded_paths`, `max_requests`, `timeout_seconds`).
- [ ] Website Security Assessment Engine (`web_assessor.py`):
  - Strict scope & redirect enforcement (`scope_guard.py`)
  - Real TLS/SSL certificate & protocol inspection
  - Security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`)
  - Cookie security attributes (`Secure`, `HttpOnly`, `SameSite`)
  - CORS & server information disclosure checks
  - Safe exposure checks (`/.env`, `/.git/HEAD`, `/robots.txt`, `/.well-known/security.txt`) within request budget
  - Evidence-backed `Finding` & `Evidence` DB records with validation states (`Confirmed`, `High confidence`, `Potential`, `Informational`, `False positive`, `Not validated`)
- [ ] Source Code Assessment Adapter (`code_adapter.py`): Bridges local repository assets directly into the `appguard` analyzer.
- [ ] OpenAPI Spec Discovery (`api_assessor.py`): Parses OpenAPI/Swagger JSON specs and inventories endpoint auth coverage.
- [ ] Reporting (`reporter.py`): JSON, CSV, and self-contained HTML security assessment reports.
- [ ] Frontend (`frontend/`): React + TypeScript + Vite + Tailwind dark SecOps dashboard connected to `/api/*`.
- [ ] Deployment (`docker-compose.yml`): PostgreSQL, Redis, FastAPI backend, Celery worker, Vite frontend.

## Documented Limitations & Next Phases
- **Playwright Browser Assessment (Phase 3):** Requires Playwright browser binaries; currently documented as an adapter interface to be added in Phase 3.
- **PDF Binary Export (Phase 7):** HTML, JSON, and CSV exports are implemented natively; print-ready PDF rendering can use browser print-to-PDF on the HTML report or WeasyPrint once system Pango/Cairo libs are installed.
- **Mobile APK/AAB/IPA & Cloud/Infra Scanners (Phases 4 & 6):** Planned as isolated container adapters in upcoming phases.
