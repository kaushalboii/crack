# CRACK BugHunter Architecture

CRACK BugHunter brings a structured, multi-harness security assessment skill bundle, pattern catalog, 7-Question Validation Gate, and CLI (`cbh`) directly into **CRACK Security Lab**.

## 6-Phase Non-Linear Methodology

| Phase | Key | Skill | Slash Command | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `scope` | `crack-scope` | `/scope` | Lock authorized domains/repos, exclusions, and rate limits in `.appguard/` or `AssetScope` |
| 2 | `recon` | `crack-recon` | `/recon` | Fingerprint tech stacks, monorepo units, dependencies, Dockerfiles, CI, and OpenAPI specs |
| 3 | `surface` | `crack-surface` | `/surface` | Map API routes, auth boundaries, outbound fetchers, and file/parser entrypoints |
| 4 | `classify` | `crack-classify` | `/classify` | Match signals against 24 curated disclosed-report vulnerability patterns (`CWE` / `OWASP`) |
| 5 | `triage` | `crack-triage` | `/triage` | Enforce the **7-Question Validation Gate**, **Never-Submit Blacklist**, and secret redaction |
| 6 | `report` | `crack-report` | `/report` | Export reproducible Markdown/JSON/SARIF reports and verify fixes via 4-gate remediation |

## Specialized Vulnerability Playbook Skills

Located under `.agents/plugins/crack-bughunter/skills/`:

- `crack-bughunter`: Master 6-phase orchestrator
- `crack-access-control`: IDOR / BOLA / BFLA / Mass Assignment
- `crack-injection`: SQLi / OS Command Injection / SSTI / XXE / Stored & DOM XSS
- `crack-ssrf-smuggling`: SSRF / Cloud Metadata / Open Redirect / CORS / CSRF
- `crack-auth-oauth-jwt`: OAuth 2.0 / OIDC / JWT / Session Lifecycle / Webhook HMAC
- `crack-files-deser`: Path Traversal / Zip Slip / Unrestricted File Upload / Unsafe Deserialization
- `crack-api-logic`: GraphQL / OpenAPI Auth Gaps / TOCTOU Race Conditions / Business Logic / Prototype Pollution
- `crack-secrets-crypto`: Exposed Secrets / Config Hygiene / Weak Hashing / TLS Bypass
- `crack-cloud-perimeter`: Containers / GitHub Actions Script Injection / Cloud IAM / Perimeter Identity

## 7-Question Validation Gate

Every candidate finding must pass all 7 gates before report generation:
1. Concrete `file_path:line` or reproducible HTTP trace
2. Accepted vulnerability impact (CWE / VRT alignment)
3. Confirmed within authorized scope
4. Privilege and trust-boundary assumptions hold
5. Unmitigated and non-duplicate
6. Practical security consequence and remediation clear
7. Clear of the 7-item **Never-Submit Blacklist** (missing-header-only fluff, theoretical rate-limit, self-XSS, dead test fixtures, version-banner-only, logout CSRF, public publishable keys)
