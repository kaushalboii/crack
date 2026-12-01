---
name: crack-bughunter
description: >-
  Master 6-phase authorized security assessment & bug bounty orchestrator for CRACK Security Lab.
  Use when conducting a full end-to-end security hunt, white-box/black-box assessment, or vulnerability triage workflow.
---

# CRACK BugHunter Orchestrator

Execute authorized application security assessments using the 6-phase methodology, backed by `cbh` (CRACK BugHunter CLI), `appguard`, and the CRACK Security Lab backend (`/api/*`).

## 6-Phase Non-Linear Workflow

1. **Scope (`crack-scope` / `/scope`):** Lock target domains, local repo paths, excluded paths, and written authorization via `cbh init <path>`.
2. **Recon (`crack-recon` / `/recon`):** Fingerprint languages, frameworks, dependencies, Dockerfiles, CI workflows, and OpenAPI specs via `cbh hunt <path> --phase recon`.
3. **Surface (`crack-surface` / `/surface`):** Map API routes, webhooks, auth boundaries, outbound HTTP clients, and file handlers via `cbh hunt <path> --phase surface`.
4. **Classify (`crack-classify` / `/classify`):** Match discovered sinks against the 24 disclosed-report vulnerability patterns (`cbh patterns`) and activate relevant specialized playbooks (`crack-access-control`, `crack-injection`, `crack-ssrf-smuggling`, `crack-auth-oauth-jwt`, `crack-files-deser`, `crack-api-logic`, `crack-secrets-crypto`, `crack-cloud-perimeter`).
5. **Triage (`crack-triage` / `/triage`):** Run every candidate finding through the strict **7-Question Validation Gate** and **Never-Submit Blacklist** (`cbh triage` or `cbh hunt`) and redact all raw secrets.
6. **Report (`crack-report` / `/report`):** Generate reproducible Markdown/JSON/SARIF reports (`cbh report <path>`) and test-verified deterministic patches (`appguard fix`).

## Guardrails

- Never test targets without confirmed scope & authorization.
- Loop back to `recon` or `surface` whenever new endpoints, roles, or tokens are uncovered.
- Reject informational noise before drafting a report.
